#Requires -Version 7.2
<#
    PimCli — activate and renew Privileged Identity Management (PIM) eligibilities from the console,
    across several tenants (profiles), safely callable by humans and by AI agents.

    Sources per profile:
      entra  - Microsoft Entra directory roles      (Microsoft Graph, Graph PowerShell sign-in)
      groups - PIM for Groups memberships/ownership (Microsoft Graph, Graph PowerShell sign-in)
      azure  - Azure resource roles on management groups, subscriptions, resource groups, resources
               (Azure Resource Manager, Azure CLI sign-in; Azure CLI keeps every tenant signed in at once)

    Design rules:
      * Only `login` and `daily` may prompt for sign-in. Every other command reuses cached tokens and
        fails fast with exit code 2 instead of blocking on an interactive prompt.
      * Sign-in uses the device-code flow, so it works in any terminal, including headless agent shells.
#>

Set-StrictMode -Version Latest

$script:GraphBase = 'https://graph.microsoft.com/v1.0'
$script:ArmBase = 'https://management.azure.com'
$script:ArmApiVersion = '2020-10-01'
$script:GraphScopes = @(
    'User.Read'
    'RoleEligibilitySchedule.Read.Directory'
    'RoleAssignmentSchedule.ReadWrite.Directory'
    'PrivilegedEligibilitySchedule.Read.AzureADGroup'
    'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup'
)
$script:AllSources = @('entra', 'groups', 'azure')

# Process exit codes shared by pim.ps1 and documented for agents.
$script:ExitCode = @{
    Ok              = 0
    Error           = 1
    LoginRequired   = 2
    MfaRequired     = 3
    PendingApproval = 4
}

# Minimum time PIM requires between activation and deactivation.
$script:MinMinutesBeforeDeactivate = 5

# ARM access tokens per tenant for the lifetime of the process.
$script:ArmTokens = @{}

# Graph: Microsoft Graph Command Line Tools public client; tokens per profile.
$script:LoginBase = 'https://login.microsoftonline.com'
$script:GraphClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
$script:GraphTokens = @{}
$script:GraphProfile = $null

class PimException : System.Exception {
    [int] $ExitCode
    [string] $Code
    PimException([string] $message, [int] $exitCode, [string] $code) : base($message) {
        $this.ExitCode = $exitCode
        $this.Code = $code
    }
}

#region Configuration

function Get-PimConfigPath {
    if ($env:PIM_CLI_CONFIG) { return $env:PIM_CLI_CONFIG }
    if ($IsWindows) { return Join-Path $env:APPDATA 'pim-cli\config.json' }
    # Linux and macOS: XDG config directory.
    $base = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME } else { Join-Path $HOME '.config' }
    return Join-Path (Join-Path $base 'pim-cli') 'config.json'
}

function Get-PimProfileDefaults {
    [ordered]@{
        tenantId              = $null
        # Optional UPN hint shown in messages; sign-in itself is by device code.
        account               = $null
        sources               = $script:AllSources
        defaultHours          = 8
        justification         = 'Daily work'
        renewThresholdMinutes = 60
        # Public client used for Graph sign-in. Empty means Microsoft Graph Command Line Tools.
        clientId              = $null
        # Names of roles/groups targeted when no name is given. Empty means every eligible item.
        autoActivate          = @()
    }
}

function Read-PimConfigFile {
    <# Returns @{ defaultProfile; profiles = @{ name = settings } }, migrating the old single-tenant layout. #>
    $path = Get-PimConfigPath
    $root = @{ defaultProfile = $null; profiles = [ordered]@{} }
    if (-not (Test-Path -LiteralPath $path)) { return $root }
    $saved = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable
    if ($saved.ContainsKey('profiles')) {
        $root.defaultProfile = $saved.defaultProfile
        foreach ($name in $saved.profiles.Keys) { $root.profiles[$name] = $saved.profiles[$name] }
    }
    elseif ($saved.ContainsKey('tenantId')) {
        $root.defaultProfile = 'default'
        $root.profiles['default'] = $saved
    }
    return $root
}

function Write-PimConfigFile {
    param([Parameter(Mandatory)] [hashtable] $Root)
    $path = Get-PimConfigPath
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $Root | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding utf8
    return $path
}

function Get-PimProfileNames {
    return @((Read-PimConfigFile).profiles.Keys)
}

function Get-PimConfig {
    <# Effective settings of one profile (defaults + saved values). Uses the default profile when none is named. #>
    param([string] $Profile)
    $root = Read-PimConfigFile
    $name = if ($Profile) { $Profile } elseif ($root.defaultProfile) { $root.defaultProfile } else { $null }
    if (-not $name) {
        throw [PimException]::new('No profile configured. Run: pim init -Profile <name> -TenantId <tenant-id>', $script:ExitCode.Error, 'NoProfile')
    }
    if (-not $root.profiles.Contains($name)) {
        $known = ($root.profiles.Keys -join ', ')
        throw [PimException]::new("Unknown profile '$name'. Known profiles: $known", $script:ExitCode.Error, 'UnknownProfile')
    }
    $config = Get-PimProfileDefaults
    $saved = $root.profiles[$name]
    foreach ($key in $saved.Keys) { $config[$key] = $saved[$key] }
    $config.name = $name
    if (-not $config.tenantId) {
        throw [PimException]::new("Profile '$name' has no tenantId.", $script:ExitCode.Error, 'NoTenant')
    }
    return $config
}

function Save-PimProfile {
    param(
        [Parameter(Mandatory)] [string] $Name,
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Settings,
        [switch] $MakeDefault
    )
    $root = Read-PimConfigFile
    $current = if ($root.profiles.Contains($Name)) { $root.profiles[$Name] } else { [ordered]@{} }
    foreach ($key in $Settings.Keys) { $current[$key] = $Settings[$key] }
    $root.profiles[$Name] = $current
    if ($MakeDefault -or -not $root.defaultProfile) { $root.defaultProfile = $Name }
    return Write-PimConfigFile -Root $root
}

#endregion

#region Pure helpers (unit tested)

function ConvertTo-PimIsoDuration {
    <# Converts hours (may be fractional) to an ISO 8601 duration such as PT8H or PT1H30M. #>
    param([Parameter(Mandatory)] [double] $Hours)
    if ($Hours -le 0) { throw [System.ArgumentOutOfRangeException]::new('Hours', 'Hours must be greater than zero.') }
    return [System.Xml.XmlConvert]::ToString([timespan]::FromMinutes([math]::Round($Hours * 60)))
}

function Get-PimDurationCandidates {
    <# Requested duration first, then shorter fallbacks used when the role policy rejects the length. #>
    param([Parameter(Mandatory)] [double] $Hours)
    $list = [System.Collections.Generic.List[double]]::new()
    $list.Add($Hours)
    foreach ($h in 4, 2, 1) { if ($h -lt $Hours) { $list.Add($h) } }
    return $list.ToArray()
}

function Get-PimErrorText {
    param([Parameter(Mandatory)] $ErrorInput)
    if ($ErrorInput -is [System.Management.Automation.ErrorRecord]) {
        $details = if ($ErrorInput.ErrorDetails) { $ErrorInput.ErrorDetails.Message } else { '' }
        return (@($details, $ErrorInput.Exception.Message) -join ' ')
    }
    return [string] $ErrorInput
}

function ConvertFrom-PimGraphError {
    <# Extracts the PIM error code from a Graph/ARM ErrorRecord or message text. Returns 'Unknown' when none is found. #>
    param([Parameter(Mandatory)] $ErrorInput)
    $text = Get-PimErrorText $ErrorInput
    # Graph nests PIM error codes inside an escaped JSON message; prefer the innermost code.
    $codes = [regex]::Matches($text, '\\?"(?:code|errorCode)\\?"\s*:\s*\\?"([A-Za-z0-9_.]+)\\?"') |
        ForEach-Object { $_.Groups[1].Value } |
        Where-Object { $_ -notin 'UnknownError', 'BadRequest', 'Forbidden' }
    if ($codes) { return @($codes)[-1] }
    if ($text -match 'AADSTS50076|AADSTS50079|claims|Acrs') { return 'MfaRequired' }
    if ($text -match 'AADSTS70043|AADSTS700082|interaction_required|az login|Authentication timed out') { return 'LoginRequired' }
    return 'Unknown'
}

function Test-PimDurationRejected {
    <# True when a failed activation was rejected because of its length (role policy maximum). #>
    param([Parameter(Mandatory)] [string] $Code, [string] $Text)
    return ($Code -match 'ExpirationRule|Duration') -or ($Text -match 'ExpirationRule')
}

function Get-PimErrorExitCode {
    param([Parameter(Mandatory)] [string] $Code)
    switch -Regex ($Code) {
        'Acrs|MfaRequired|Mfa' { return $script:ExitCode.MfaRequired }
        'InvalidAuthenticationToken|TokenExpired|LoginRequired|ExpiredAuthenticationToken' { return $script:ExitCode.LoginRequired }
        default { return $script:ExitCode.Error }
    }
}

function Get-PimRemainingMinutes {
    param($EndDateTime, [datetime] $Now = [datetime]::UtcNow)
    if (-not $EndDateTime) { return $null }
    $end = ([datetimeoffset] $EndDateTime).UtcDateTime
    return [int][math]::Floor(($end - $Now).TotalMinutes)
}

function Get-PimRenewAction {
    <#
        Decides what `renew` does with one item:
          activate   - eligible but not active
          reactivate - active and expiring within the threshold (deactivate, then activate)
          wait       - active for less than PIM's 5-minute minimum, cannot be cycled yet
          skip       - active with enough time left, or permanently assigned
    #>
    param(
        [Parameter(Mandatory)] $Item,
        [Parameter(Mandatory)] [int] $ThresholdMinutes,
        [datetime] $Now = [datetime]::UtcNow
    )
    if (-not $Item.Active) { return 'activate' }
    if ($Item.Permanent) { return 'skip' }
    $remaining = Get-PimRemainingMinutes -EndDateTime $Item.ActiveEnd -Now $Now
    if ($null -eq $remaining -or $remaining -ge $ThresholdMinutes) { return 'skip' }
    if ($Item.ActiveStart) {
        $age = ($Now - ([datetimeoffset] $Item.ActiveStart).UtcDateTime).TotalMinutes
        if ($age -lt $script:MinMinutesBeforeDeactivate) { return 'wait' }
    }
    return 'reactivate'
}

function Select-PimTargets {
    <# Picks items by explicit names, else by the configured autoActivate list, else all items. Names match case-insensitively, exact first, then substring. #>
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Items,
        [string[]] $Names,
        [string[]] $AutoActivate
    )
    $wanted = @($Names | Where-Object { $_ })
    if (-not $wanted) { $wanted = @($AutoActivate | Where-Object { $_ }) }
    if (-not $wanted) { return , @($Items) }

    $selected = [System.Collections.Generic.List[object]]::new()
    foreach ($name in $wanted) {
        $hits = @($Items | Where-Object { $_.Name -ieq $name })
        if (-not $hits) { $hits = @($Items | Where-Object { $_.Name -ilike "*$name*" }) }
        if (-not $hits) {
            throw [PimException]::new("No eligible role or group matches '$name'.", $script:ExitCode.Error, 'NoMatch')
        }
        foreach ($hit in $hits) { if (-not $selected.Contains($hit)) { $selected.Add($hit) } }
    }
    return , $selected.ToArray()
}

function New-PimScheduleRequest {
    <# Builds the request (api, method, uri, body) to activate or deactivate one item. #>
    param(
        [Parameter(Mandatory)] $Item,
        [Parameter(Mandatory)] [ValidateSet('selfActivate', 'selfDeactivate')] [string] $Action,
        [Parameter(Mandatory)] [string] $PrincipalId,
        [string] $Justification,
        [double] $Hours,
        [datetime] $Now = [datetime]::UtcNow,
        [string] $RequestId = ([guid]::NewGuid().ToString())
    )
    $start = $Now.ToString('yyyy-MM-ddTHH:mm:ssZ')

    if ($Item.Kind -eq 'AzureRole') {
        $properties = [ordered]@{
            principalId                     = $PrincipalId
            roleDefinitionId                = $Item.Id
            requestType                     = if ($Action -eq 'selfActivate') { 'SelfActivate' } else { 'SelfDeactivate' }
            linkedRoleEligibilityScheduleId = $Item.EligibilityScheduleId
        }
        if ($Action -eq 'selfActivate') {
            $properties.justification = $Justification
            $properties.scheduleInfo = [ordered]@{
                startDateTime = $start
                expiration    = [ordered]@{ type = 'AfterDuration'; duration = (ConvertTo-PimIsoDuration -Hours $Hours) }
            }
        }
        return [pscustomobject]@{
            Api    = 'arm'
            Method = 'PUT'
            Uri    = "$($Item.ScopeId)/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/$($RequestId)?api-version=$script:ArmApiVersion"
            Body   = [ordered]@{ properties = $properties }
        }
    }

    $body = [ordered]@{ action = $Action; principalId = $PrincipalId }
    switch ($Item.Kind) {
        'EntraRole' {
            $uri = '/roleManagement/directory/roleAssignmentScheduleRequests'
            $body.roleDefinitionId = $Item.Id
            $body.directoryScopeId = $Item.ScopeId
        }
        'Group' {
            $uri = '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests'
            $body.groupId = $Item.Id
            $body.accessId = $Item.AccessId
        }
        default { throw "Unknown item kind '$($Item.Kind)'." }
    }
    if ($Action -eq 'selfActivate') {
        $body.justification = $Justification
        $body.scheduleInfo = [ordered]@{
            startDateTime = $start
            expiration    = [ordered]@{ type = 'afterDuration'; duration = (ConvertTo-PimIsoDuration -Hours $Hours) }
        }
    }
    return [pscustomobject]@{ Api = 'graph'; Method = 'POST'; Uri = $uri; Body = $body }
}

function Get-PimResponseStatus {
    <# Reads the request status from a Graph (status) or ARM (properties.status) response. #>
    param($Response)
    if ($null -eq $Response) { return '' }
    $names = $Response.PSObject.Properties.Name
    if ($names -contains 'status') { return [string] $Response.status }
    if ($names -contains 'properties' -and $Response.properties -and ($Response.properties.PSObject.Properties.Name -contains 'status')) {
        return [string] $Response.properties.status
    }
    return ''
}

#endregion

#region Sessions


function Get-PimArmToken {
    <# Gets an ARM token for the tenant from the Azure CLI cache. Never prompts. #>
    param([Parameter(Mandatory)] [string] $TenantId)
    if ($script:ArmTokens.ContainsKey($TenantId)) { return $script:ArmTokens[$TenantId] }
    if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
        throw [PimException]::new('Azure CLI (az) is not installed; it is required for the azure source.', $script:ExitCode.Error, 'AzMissing')
    }
    $output = & az account get-access-token --tenant $TenantId --resource $script:ArmBase --query accessToken -o tsv 2>&1
    if ($LASTEXITCODE -ne 0 -or -not $output) {
        throw [PimException]::new("Azure CLI sign-in required for tenant $TenantId. Run: pim login (or az login --tenant $TenantId --use-device-code --allow-no-subscriptions).", $script:ExitCode.LoginRequired, 'LoginRequired')
    }
    $token = ([string] ($output | Select-Object -Last 1)).Trim()
    $script:ArmTokens[$TenantId] = $token
    return $token
}

function Invoke-PimArm {
    param(
        [Parameter(Mandatory)] [string] $TenantId,
        [Parameter(Mandatory)] [string] $Method,
        [Parameter(Mandatory)] [string] $Uri,
        $Body
    )
    $token = Get-PimArmToken -TenantId $TenantId
    $params = @{
        Method      = $Method
        Uri         = if ($Uri -like 'https://*') { $Uri } else { "$script:ArmBase$Uri" }
        Headers     = @{ Authorization = "Bearer $token" }
        ErrorAction = 'Stop'
    }
    if ($null -ne $Body) {
        $params.Body = $Body | ConvertTo-Json -Depth 10 -Compress
        $params.ContentType = 'application/json'
    }
    Invoke-RestMethod @params
}

function Test-PimGraphSources {
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    return [bool] (@($Config.sources) | Where-Object { $_ -in 'entra', 'groups' })
}

#region Graph session (OAuth device code + refresh token per profile: DPAPI on Windows, owner-only file elsewhere)

function Get-PimTokenPath {
    param([Parameter(Mandatory)] [string] $ProfileName)
    $dir = Join-Path (Split-Path -Parent (Get-PimConfigPath)) 'tokens'
    return Join-Path $dir "$ProfileName.graph"
}

function Get-PimGraphScopeString {
    $scopes = @($script:GraphScopes | ForEach-Object { "https://graph.microsoft.com/$_" }) + 'offline_access', 'openid', 'profile'
    return $scopes -join ' '
}

function Set-PimOwnerOnly {
    <# Linux/macOS: restricts a file or directory to the current user (0600 / 0700). #>
    param([Parameter(Mandatory)] [string] $Path, [switch] $Directory)
    if ($IsWindows) { return }
    $mode = if ($Directory) { 'UserRead, UserWrite, UserExecute' } else { 'UserRead, UserWrite' }
    try { [System.IO.File]::SetUnixFileMode($Path, [System.IO.UnixFileMode] $mode) }
    catch {
        # PowerShell 7.2 runs on .NET 6, which has no SetUnixFileMode.
        & chmod $(if ($Directory) { '700' } else { '600' }) $Path
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $Path." }
    }
}

function Write-PimSecretFile {
    <#
        Writes a secret for the current user only.
        Windows: encrypted with DPAPI. Linux/macOS: a file only the owner can read (0600, in a 0700 directory),
        the same protection the Azure CLI uses for its token cache there.
    #>
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Text)
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-PimOwnerOnly -Path $dir -Directory
    if ($IsWindows) {
        ConvertTo-SecureString -String $Text -AsPlainText -Force | ConvertFrom-SecureString | Set-Content -LiteralPath $Path -Encoding ascii
        return
    }
    # Create the file with owner-only permissions before the secret is written.
    if (-not (Test-Path -LiteralPath $Path)) { [System.IO.File]::WriteAllText($Path, '') }
    Set-PimOwnerOnly -Path $Path
    [System.IO.File]::WriteAllText($Path, $Text)
}

function Read-PimSecretFile {
    <# Returns the parsed JSON secret, or $null when missing or unreadable. #>
    param([Parameter(Mandatory)] [string] $Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $raw = (Get-Content -LiteralPath $Path -Raw).Trim()
        $json = if ($IsWindows) { [System.Net.NetworkCredential]::new('', ($raw | ConvertTo-SecureString)).Password } else { $raw }
        return $json | ConvertFrom-Json
    }
    catch { return $null }
}

function Save-PimRefreshToken {
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $RefreshToken
    )
    $payload = @{ tenantId = $Config.tenantId; refreshToken = $RefreshToken; savedAt = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress
    Write-PimSecretFile -Path (Get-PimTokenPath $Config.name) -Text $payload
}

function Read-PimRefreshToken {
    <# Returns the stored refresh token for the profile, or $null when missing, unreadable or for another tenant. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $data = Read-PimSecretFile -Path (Get-PimTokenPath $Config.name)
    if (-not $data -or $data.tenantId -ne $Config.tenantId) { return $null }
    return $data.refreshToken
}

function Remove-PimRefreshToken {
    param([Parameter(Mandatory)] [string] $ProfileName)
    $script:GraphTokens.Remove($ProfileName)
    Remove-Item -LiteralPath (Get-PimPendingPath $ProfileName) -ErrorAction SilentlyContinue
    $path = Get-PimTokenPath $ProfileName
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force; return $true }
    return $false
}

function Get-PimPendingPath {
    <# Device-code sign-in started with `pim login -NoWait` and not finished yet. #>
    param([Parameter(Mandatory)] [string] $ProfileName)
    $dir = Split-Path -Parent (Get-PimTokenPath $ProfileName)
    return Join-Path $dir "$ProfileName.pending"
}

function Invoke-PimTokenEndpoint {
    <# Posts to the Entra ID v2 endpoint. OAuth errors come back as objects with an `error` property. #>
    param(
        [Parameter(Mandatory)] [string] $TenantId,
        [Parameter(Mandatory)] [string] $Endpoint,
        [Parameter(Mandatory)] [hashtable] $Form
    )
    try {
        return Invoke-RestMethod -Method Post -Uri "$script:LoginBase/$TenantId/oauth2/v2.0/$Endpoint" -Body $Form `
            -ContentType 'application/x-www-form-urlencoded' -TimeoutSec 30 -ErrorAction Stop
    }
    catch {
        $message = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { $null }
        if ($message) {
            try { $body = $message | ConvertFrom-Json } catch { $body = $null }
            if ($body -and $body.PSObject.Properties.Name -contains 'error') { return $body }
        }
        throw
    }
}

function Test-PimOAuthError {
    param($Response)
    return ($null -ne $Response) -and ($Response.PSObject.Properties.Name -contains 'error')
}

function Set-PimGraphToken {
    <# Caches the access token in memory and persists the (rotated) refresh token. #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] $Response
    )
    $script:GraphTokens[$Config.name] = @{
        AccessToken = $Response.access_token
        ExpiresOn   = [datetime]::UtcNow.AddSeconds([int] $Response.expires_in - 300)
    }
    if ($Response.PSObject.Properties.Name -contains 'refresh_token' -and $Response.refresh_token) {
        Save-PimRefreshToken -Config $Config -RefreshToken $Response.refresh_token
    }
}

function Get-PimGraphToken {
    <# Returns a Graph access token for the profile without prompting. Throws LoginRequired or MfaRequired. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $cached = $script:GraphTokens[$Config.name]
    if ($cached -and $cached.ExpiresOn -gt [datetime]::UtcNow) { return $cached.AccessToken }

    $loginMessage = "Graph sign-in required for profile '$($Config.name)'. Run: pim login -Profile $($Config.name)"
    $refreshToken = Read-PimRefreshToken -Config $Config
    if (-not $refreshToken) {
        throw [PimException]::new($loginMessage, $script:ExitCode.LoginRequired, 'LoginRequired')
    }
    $response = Invoke-PimTokenEndpoint -TenantId $Config.tenantId -Endpoint 'token' -Form @{
        grant_type    = 'refresh_token'
        client_id     = Get-PimClientId $Config
        refresh_token = $refreshToken
        scope         = Get-PimGraphScopeString
    }
    if (Test-PimOAuthError $response) {
        if ("$($response.error_description)" -match 'AADSTS50076|AADSTS50079') {
            throw [PimException]::new("MFA required for profile '$($Config.name)'. Run: pim login -Profile $($Config.name)", $script:ExitCode.MfaRequired, 'MfaRequired')
        }
        throw [PimException]::new($loginMessage, $script:ExitCode.LoginRequired, 'LoginRequired')
    }
    Set-PimGraphToken -Config $Config -Response $response
    return $script:GraphTokens[$Config.name].AccessToken
}

function New-PimDeviceCode {
    <# Requests a device code. The code stays valid for the window Entra ID returns (about 15 minutes). #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $device = Invoke-PimTokenEndpoint -TenantId $Config.tenantId -Endpoint 'devicecode' -Form @{
        client_id = Get-PimClientId $Config
        scope     = Get-PimGraphScopeString
    }
    if (Test-PimOAuthError $device) {
        throw [PimException]::new("Device code request failed: $($device.error_description)", $script:ExitCode.Error, 'DeviceCodeFailed')
    }
    return [pscustomobject]@{
        DeviceCode      = $device.device_code
        UserCode        = $device.user_code
        VerificationUri = $device.verification_uri
        Interval        = [math]::Max([int] $device.interval, 1)
        ExpiresOn       = [datetime]::UtcNow.AddSeconds([int] $device.expires_in)
        Message         = $device.message
    }
}

function Wait-PimDeviceLogin {
    <#
        Polls the token endpoint until the user finishes the device-code sign-in.
        Returns $true when signed in, $false when TimeoutSeconds passed while the code is still valid.
        Throws LoginRequired when the code expired or the user declined.
    #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $DeviceCode,
        [Parameter(Mandatory)] [datetime] $ExpiresOn,
        [int] $Interval = 5,
        [int] $TimeoutSeconds = 0
    )
    $deadline = $ExpiresOn
    if ($TimeoutSeconds -gt 0 -and [datetime]::UtcNow.AddSeconds($TimeoutSeconds) -lt $deadline) { $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds) }
    while ([datetime]::UtcNow -lt $deadline) {
        Start-Sleep -Seconds $Interval
        $response = Invoke-PimTokenEndpoint -TenantId $Config.tenantId -Endpoint 'token' -Form @{
            grant_type  = 'urn:ietf:params:oauth:grant-type:device_code'
            client_id   = Get-PimClientId $Config
            device_code = $DeviceCode
        }
        if (-not (Test-PimOAuthError $response)) {
            Set-PimGraphToken -Config $Config -Response $response
            return $true
        }
        if ($response.error -eq 'authorization_pending') { continue }
        if ($response.error -eq 'slow_down') { $Interval += 5; continue }
        throw [PimException]::new("Sign-in failed ($($response.error)): $($response.error_description)", $script:ExitCode.LoginRequired, 'LoginRequired')
    }
    if ([datetime]::UtcNow -lt $ExpiresOn) { return $false }
    throw [PimException]::new("The sign-in code expired. Run: pim login -Profile $($Config.name)", $script:ExitCode.LoginRequired, 'LoginRequired')
}

function Start-PimDeviceLogin {
    <# Interactive device-code sign-in in the foreground. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $device = New-PimDeviceCode -Config $Config
    $minutes = [math]::Floor(($device.ExpiresOn - [datetime]::UtcNow).TotalMinutes)
    Write-Host "[$($Config.name)] $($device.Message)"
    $accountHint = if ($Config.account) { "Sign in as $($Config.account). " } else { '' }
    Write-Host "[$($Config.name)] ${accountHint}The code expires in $minutes minutes."
    Wait-PimDeviceLogin -Config $Config -DeviceCode $device.DeviceCode -ExpiresOn $device.ExpiresOn -Interval $device.Interval | Out-Null
}

function Start-PimPendingLogin {
    <#
        Agent-friendly first half of the sign-in: returns the code at once and keeps the device code
        (stored like the refresh token) so `Complete-PimPendingLogin` can finish it from another process.
    #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $device = New-PimDeviceCode -Config $Config
    $pending = @{
        tenantId   = $Config.tenantId
        deviceCode = $device.DeviceCode
        interval   = $device.Interval
        expiresOn  = $device.ExpiresOn.ToString('o')
    } | ConvertTo-Json -Compress
    Write-PimSecretFile -Path (Get-PimPendingPath $Config.name) -Text $pending
    return $device | Select-Object UserCode, VerificationUri, ExpiresOn
}

function Complete-PimPendingLogin {
    <# Second half: waits up to TimeoutSeconds for the user. Returns $true when signed in, $false when still waiting. #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [int] $TimeoutSeconds = 0
    )
    $path = Get-PimPendingPath $Config.name
    $pending = Read-PimSecretFile -Path $path
    if (-not $pending -or $pending.tenantId -ne $Config.tenantId) {
        throw [PimException]::new("No sign-in is waiting for profile '$($Config.name)'. Run: pim login -NoWait -Profile $($Config.name)", $script:ExitCode.LoginRequired, 'NoPendingLogin')
    }
    $expiresOn = ([datetimeoffset] $pending.expiresOn).UtcDateTime
    try {
        $done = Wait-PimDeviceLogin -Config $Config -DeviceCode $pending.deviceCode -ExpiresOn $expiresOn -Interval ([int] $pending.interval) -TimeoutSeconds $TimeoutSeconds
    }
    catch {
        Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue
        throw
    }
    if ($done) {
        Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue
        $script:GraphProfile = $Config
    }
    return $done
}

function Invoke-PimGraph {
    param(
        [Parameter(Mandatory)] [string] $Method,
        [Parameter(Mandatory)] [string] $Uri,
        $Body
    )
    if (-not $script:GraphProfile) {
        throw [PimException]::new('Graph is not connected. Call Connect-Pim first.', $script:ExitCode.Error, 'NotConnected')
    }
    $token = Get-PimGraphToken -Config $script:GraphProfile
    $params = @{
        Method      = $Method
        Uri         = if ($Uri -like 'https://*') { $Uri } else { "$script:GraphBase$Uri" }
        Headers     = @{ Authorization = "Bearer $token" }
        TimeoutSec  = 60
        ErrorAction = 'Stop'
    }
    if ($null -ne $Body) {
        $params.Body = $Body | ConvertTo-Json -Depth 10 -Compress
        $params.ContentType = 'application/json'
    }
    Invoke-RestMethod @params
}

function Connect-PimGraph {
    <#
        Non-interactive: refreshes the stored token over HTTP and throws LoginRequired/MfaRequired, so agents never hang.
        Interactive: falls back to a device-code sign-in (used by `login` and `daily`). -Force always signs in again.
    #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [switch] $Interactive,
        [switch] $Force
    )
    if (-not $Force) {
        try {
            Get-PimGraphToken -Config $Config | Out-Null
            $script:GraphProfile = $Config
            return
        }
        catch {
            if (-not $Interactive) { throw }
        }
    }
    $script:GraphTokens.Remove($Config.name)
    Start-PimDeviceLogin -Config $Config
    $script:GraphProfile = $Config
}

#endregion


function Connect-PimAzure {
    <# Interactive Azure CLI device-code sign-in for the profile tenant. Other tenants stay signed in. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    & az login --tenant $Config.tenantId --use-device-code --allow-no-subscriptions --output none 2>&1 | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) {
        throw [PimException]::new("Azure CLI sign-in failed for tenant $($Config.tenantId).", $script:ExitCode.LoginRequired, 'LoginRequired')
    }
    $script:ArmTokens.Remove($Config.tenantId)
}

function Connect-Pim {
    <# Connects every source the profile uses. Non-interactive by default (fails fast with exit code 2). #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [switch] $Interactive,
        [switch] $Force
    )
    if (Test-PimGraphSources $Config) {
        Connect-PimGraph -Config $Config -Interactive:$Interactive -Force:$Force
    }
    if ('azure' -in @($Config.sources)) {
        $needsLogin = $Force
        if (-not $needsLogin) {
            try { Get-PimArmToken -TenantId $Config.tenantId | Out-Null }
            catch { if ($Interactive) { $needsLogin = $true } else { throw } }
        }
        if ($needsLogin) { Connect-PimAzure -Config $Config }
    }
}

function Get-PimPrincipal {
    <# Signed-in user for the profile. Uses Graph when available, else the ARM token claims. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    if (Test-PimGraphSources $Config) {
        $me = Invoke-PimGraph -Method GET -Uri '/me?$select=id,userPrincipalName'
        return [pscustomobject]@{ Id = $me.id; Upn = $me.userPrincipalName }
    }
    $claims = ConvertFrom-PimJwt (Get-PimArmToken -TenantId $Config.tenantId)
    $upn = if ($claims.PSObject.Properties.Name -contains 'upn') { $claims.upn } else { $claims.unique_name }
    return [pscustomobject]@{ Id = $claims.oid; Upn = $upn }
}

function ConvertFrom-PimJwt {
    param([Parameter(Mandatory)] [string] $Token)
    $payload = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
    switch ($payload.Length % 4) { 2 { $payload += '==' } 3 { $payload += '=' } }
    return [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
}

#endregion

#region Inventory

function Get-PimValue {
    param($Response)
    if ($null -eq $Response) { return @() }
    if ($Response.PSObject.Properties.Name -contains 'value') { return @($Response.value) }
    return @()
}

function Get-PimProp {
    <# Safe nested property read under StrictMode: Get-PimProp $obj 'properties' 'expandedProperties' 'scope'. #>
    param($Object, [Parameter(ValueFromRemainingArguments)] [string[]] $Path)
    $current = $Object
    foreach ($segment in $Path) {
        if ($null -eq $current) { return $null }
        if ($current -is [System.Collections.IDictionary]) { $current = $current[$segment]; continue }
        if ($current.PSObject.Properties.Name -notcontains $segment) { return $null }
        $current = $current.$segment
    }
    return $current
}

function Get-PimEntraItems {
    param([Parameter(Mandatory)] [string] $PrincipalId)
    $filter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
    $eligible = Get-PimValue (Invoke-PimGraph GET "/roleManagement/directory/roleEligibilityScheduleInstances?`$filter=$filter&`$expand=roleDefinition")
    $assigned = Get-PimValue (Invoke-PimGraph GET "/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=$filter&`$expand=roleDefinition")
    foreach ($e in $eligible) {
        $active = @($assigned | Where-Object { $_.roleDefinitionId -eq $e.roleDefinitionId -and $_.directoryScopeId -eq $e.directoryScopeId }) | Select-Object -First 1
        [pscustomobject]@{
            Kind                  = 'EntraRole'
            Name                  = $e.roleDefinition.displayName
            Id                    = $e.roleDefinitionId
            ScopeId               = $e.directoryScopeId
            AccessId              = $null
            EligibilityScheduleId = $null
            EligibilityEnd        = $e.endDateTime
            Active                = [bool] $active
            Permanent             = [bool] ($active -and $active.assignmentType -ine 'Activated')
            ActiveStart           = if ($active) { $active.startDateTime } else { $null }
            ActiveEnd             = if ($active) { $active.endDateTime } else { $null }
        }
    }
}

function Get-PimGroupItems {
    param([Parameter(Mandatory)] [string] $PrincipalId)
    $filter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
    $eligible = Get-PimValue (Invoke-PimGraph GET "/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?`$filter=$filter&`$expand=group")
    $assigned = Get-PimValue (Invoke-PimGraph GET "/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=$filter")
    foreach ($e in $eligible) {
        $active = @($assigned | Where-Object { $_.groupId -eq $e.groupId -and $_.accessId -eq $e.accessId }) | Select-Object -First 1
        $groupName = Get-PimProp $e 'group' 'displayName'
        if (-not $groupName) { $groupName = $e.groupId }
        [pscustomobject]@{
            Kind                  = 'Group'
            Name                  = "$groupName ($($e.accessId))"
            Id                    = $e.groupId
            ScopeId               = $null
            AccessId              = $e.accessId
            EligibilityScheduleId = $null
            EligibilityEnd        = $e.endDateTime
            Active                = [bool] $active
            Permanent             = [bool] ($active -and $active.assignmentType -ine 'activated')
            ActiveStart           = if ($active) { $active.startDateTime } else { $null }
            ActiveEnd             = if ($active) { $active.endDateTime } else { $null }
        }
    }
}

function Get-PimAzureItems {
    <# Azure resource role eligibilities across the tenant root (management groups) and every subscription. #>
    param([Parameter(Mandatory)] [string] $TenantId)
    $api = "api-version=$script:ArmApiVersion&`$filter=asTarget()"
    $scopes = [System.Collections.Generic.List[string]]::new()
    $scopes.Add('')
    $subs = Get-PimValue (Invoke-PimArm -TenantId $TenantId -Method GET -Uri '/subscriptions?api-version=2022-12-01')
    foreach ($s in $subs) {
        if ((Get-PimProp $s 'state') -in 'Enabled', 'Warned', 'PastDue') { $scopes.Add("/subscriptions/$($s.subscriptionId)") }
    }

    $eligible = @{}
    $assigned = [System.Collections.Generic.List[object]]::new()
    foreach ($scope in $scopes) {
        foreach ($e in (Get-PimValue (Invoke-PimArm -TenantId $TenantId -Method GET -Uri "$scope/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?$api"))) {
            $eligible[$e.id] = $e
        }
        foreach ($a in (Get-PimValue (Invoke-PimArm -TenantId $TenantId -Method GET -Uri "$scope/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?$api"))) {
            $assigned.Add($a)
        }
    }

    foreach ($e in $eligible.Values) {
        $p = $e.properties
        $active = @($assigned | Where-Object {
                $_.properties.roleDefinitionId -eq $p.roleDefinitionId -and $_.properties.scope -eq $p.scope
            }) | Select-Object -First 1
        $roleName = Get-PimProp $p 'expandedProperties' 'roleDefinition' 'displayName'
        $scopeName = Get-PimProp $p 'expandedProperties' 'scope' 'displayName'
        $scopeType = Get-PimProp $p 'expandedProperties' 'scope' 'type'
        $ap = if ($active) { $active.properties } else { $null }
        [pscustomobject]@{
            Kind                  = 'AzureRole'
            Name                  = "$roleName @ $scopeName"
            Id                    = $p.roleDefinitionId
            ScopeId               = $p.scope
            ScopeType             = $scopeType
            AccessId              = $null
            EligibilityScheduleId = $p.roleEligibilityScheduleId
            PrincipalId           = $p.principalId
            EligibilityEnd        = Get-PimProp $p 'endDateTime'
            Active                = [bool] $active
            Permanent             = [bool] ($ap -and (Get-PimProp $ap 'assignmentType') -ine 'Activated')
            ActiveStart           = Get-PimProp $ap 'startDateTime'
            ActiveEnd             = Get-PimProp $ap 'endDateTime'
        }
    }
}

function Get-PimItems {
    <# Every eligibility of the profile's enabled sources, with its current activation state. Failing sources become warnings. #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [string] $PrincipalId
    )
    $items = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $sources = @($Config.sources)

    if ('entra' -in $sources) {
        try { foreach ($i in @(Get-PimEntraItems -PrincipalId $PrincipalId)) { $items.Add($i) } }
        catch { $warnings.Add("Directory roles unavailable: $(ConvertFrom-PimGraphError $_)") }
    }
    if ('groups' -in $sources) {
        try { foreach ($i in @(Get-PimGroupItems -PrincipalId $PrincipalId)) { $items.Add($i) } }
        catch { $warnings.Add("PIM groups unavailable: $(ConvertFrom-PimGraphError $_)") }
    }
    if ('azure' -in $sources) {
        try { foreach ($i in @(Get-PimAzureItems -TenantId $Config.tenantId)) { $items.Add($i) } }
        catch {
            if ($_.Exception -is [PimException]) { throw }
            $warnings.Add("Azure roles unavailable: $(ConvertFrom-PimGraphError $_)")
        }
    }
    return [pscustomobject]@{ Items = $items.ToArray(); Warnings = $warnings.ToArray() }
}

#endregion

#region Actions

function Send-PimRequest {
    param([Parameter(Mandatory)] $Request, [string] $TenantId)
    if ($Request.Api -eq 'arm') {
        return Invoke-PimArm -TenantId $TenantId -Method $Request.Method -Uri $Request.Uri -Body $Request.Body
    }
    return Invoke-PimGraph -Method $Request.Method -Uri $Request.Uri -Body $Request.Body
}

function New-PimResult {
    param([string] $Name, [string] $Action, [string] $Status, $Hours, [string] $Code, [int] $ExitCode)
    [pscustomobject]@{ Name = $Name; Action = $Action; Status = $Status; Hours = $Hours; Code = $Code; ExitCode = $ExitCode }
}

function Invoke-PimActivate {
    <# Activates one item, retrying with shorter durations when the role policy rejects the length. #>
    param(
        [Parameter(Mandatory)] $Item,
        [Parameter(Mandatory)] [string] $PrincipalId,
        [Parameter(Mandatory)] [double] $Hours,
        [Parameter(Mandatory)] [string] $Justification,
        [string] $TenantId
    )
    $lastCode = 'Unknown'
    foreach ($h in (Get-PimDurationCandidates -Hours $Hours)) {
        $request = New-PimScheduleRequest -Item $Item -Action selfActivate -PrincipalId $PrincipalId -Justification $Justification -Hours $h
        try {
            $status = Get-PimResponseStatus (Send-PimRequest -Request $request -TenantId $TenantId)
            $exit = if ($status -ieq 'PendingApproval') { $script:ExitCode.PendingApproval } else { $script:ExitCode.Ok }
            return New-PimResult $Item.Name 'activate' $status $h $null $exit
        }
        catch {
            if ($_.Exception -is [PimException]) { throw }
            $lastCode = ConvertFrom-PimGraphError $_
            if (Test-PimDurationRejected -Code $lastCode -Text (Get-PimErrorText $_)) { continue }
            if ($lastCode -eq 'RoleAssignmentExists') {
                return New-PimResult $Item.Name 'activate' 'AlreadyActive' $null $lastCode $script:ExitCode.Ok
            }
            return New-PimResult $Item.Name 'activate' 'Failed' $h $lastCode (Get-PimErrorExitCode $lastCode)
        }
    }
    return New-PimResult $Item.Name 'activate' 'Failed' $null $lastCode $script:ExitCode.Error
}

function Invoke-PimDeactivate {
    param(
        [Parameter(Mandatory)] $Item,
        [Parameter(Mandatory)] [string] $PrincipalId,
        [string] $TenantId
    )
    $request = New-PimScheduleRequest -Item $Item -Action selfDeactivate -PrincipalId $PrincipalId
    try {
        $status = Get-PimResponseStatus (Send-PimRequest -Request $request -TenantId $TenantId)
        return New-PimResult $Item.Name 'deactivate' $status $null $null $script:ExitCode.Ok
    }
    catch {
        if ($_.Exception -is [PimException]) { throw }
        $code = ConvertFrom-PimGraphError $_
        return New-PimResult $Item.Name 'deactivate' 'Failed' $null $code (Get-PimErrorExitCode $code)
    }
}

function Invoke-PimRenew {
    param(
        [Parameter(Mandatory)] $Item,
        [Parameter(Mandatory)] [string] $PrincipalId,
        [Parameter(Mandatory)] [double] $Hours,
        [Parameter(Mandatory)] [string] $Justification,
        [Parameter(Mandatory)] [int] $ThresholdMinutes,
        [string] $TenantId
    )
    $decision = Get-PimRenewAction -Item $Item -ThresholdMinutes $ThresholdMinutes
    switch ($decision) {
        'activate' { return Invoke-PimActivate -Item $Item -PrincipalId $PrincipalId -Hours $Hours -Justification $Justification -TenantId $TenantId }
        'reactivate' {
            $off = Invoke-PimDeactivate -Item $Item -PrincipalId $PrincipalId -TenantId $TenantId
            if ($off.ExitCode -ne 0) { return $off }
            return Invoke-PimActivate -Item $Item -PrincipalId $PrincipalId -Hours $Hours -Justification $Justification -TenantId $TenantId
        }
        default {
            $status = if ($decision -eq 'wait') { 'TooRecent' } else { 'StillActive' }
            return New-PimResult $Item.Name 'renew' $status $null $null $script:ExitCode.Ok
        }
    }
}

#endregion

#region Tenant discovery and setup helpers

function ConvertTo-PimList {
    <# Splits comma-separated values ("a,b" or "a","b") into a clean list. #>
    param([string[]] $Values)
    return @($Values | ForEach-Object { "$_" -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function ConvertTo-PimSourceList {
    param([string[]] $Values)
    $list = @(ConvertTo-PimList $Values | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    $invalid = @($list | Where-Object { $_ -notin $script:AllSources })
    if ($invalid) { throw "Unknown source '$($invalid -join ', ')'. Use: $($script:AllSources -join ', ')." }
    return $list
}

function Get-PimClientId {
    param([System.Collections.IDictionary] $Config)
    if ($Config -and $Config['clientId']) { return $Config['clientId'] }
    return $script:GraphClientId
}

function Invoke-PimWebGet {
    <# Anonymous GET used for tenant discovery. Separate function so tests can mock it. #>
    param([Parameter(Mandatory)] [string] $Uri)
    Invoke-RestMethod -Method Get -Uri $Uri -TimeoutSec 20 -ErrorAction Stop
}

function Resolve-PimTenant {
    <#
        Resolves an e-mail address, domain or tenant GUID to the tenant id and name without signing in.
        Uses the public OpenID metadata (tenant id) and the user realm endpoint (brand name).
    #>
    param([Parameter(Mandatory)] [string] $Value)
    $text = $Value.Trim()
    $domain = if ($text -match '@') { $text.Split('@')[-1] } else { $text }
    $parsed = [guid]::Empty
    $isGuid = [guid]::TryParse($domain, [ref] $parsed)
    try {
        $metadata = Invoke-PimWebGet "$script:LoginBase/$domain/v2.0/.well-known/openid-configuration"
    }
    catch {
        throw [PimException]::new("No Microsoft Entra tenant found for '$Value'. Check the domain, or pass the tenant GUID.", $script:ExitCode.Error, 'TenantNotFound')
    }
    $tenantId = ([regex]::Match([string] $metadata.issuer, '[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}')).Value
    if (-not $tenantId) {
        throw [PimException]::new("Could not read the tenant id for '$Value'.", $script:ExitCode.Error, 'TenantNotFound')
    }
    $name = $null
    $namespaceType = $null
    if (-not $isGuid) {
        $upn = if ($text -match '@') { $text } else { "user@$domain" }
        try {
            $realm = Invoke-PimWebGet "$script:LoginBase/common/userrealm/$([uri]::EscapeDataString($upn))?api-version=2.1"
            $name = Get-PimProp $realm 'FederationBrandName'
            $namespaceType = Get-PimProp $realm 'NameSpaceType'
        }
        catch { }
    }
    [pscustomobject]@{
        Input         = $text
        Domain        = if ($isGuid) { $null } else { $domain }
        TenantId      = $tenantId
        Name          = $name
        NamespaceType = $namespaceType
        Region        = Get-PimProp $metadata 'tenant_region_scope'
    }
}

function Resolve-PimTenantId {
    <# Tenant GUID from a GUID, domain or e-mail address. #>
    param([Parameter(Mandatory)] [string] $Value)
    $parsed = [guid]::Empty
    if ([guid]::TryParse($Value.Trim(), [ref] $parsed)) { return $parsed.ToString() }
    return (Resolve-PimTenant $Value).TenantId
}

function Get-PimSuggestedProfileName {
    <# Short profile name from the domain (contoso.com -> contoso), unique among existing profiles. #>
    param([string] $Domain, [string] $TenantName, [string[]] $Existing = @())
    $base = if ($Domain) { $Domain.Split('.')[0] } elseif ($TenantName) { $TenantName } else { 'default' }
    $base = ($base.ToLowerInvariant() -replace '[^a-z0-9-]+', '-').Trim('-')
    if (-not $base) { $base = 'default' }
    $candidate = $base
    $suffix = 2
    while ($candidate -in $Existing) { $candidate = "$base$suffix"; $suffix++ }
    return $candidate
}

function Find-PimProfileByTenant {
    <# Name of an existing profile for the same tenant and account, or $null. #>
    param([Parameter(Mandatory)] [string] $TenantId, [string] $Account)
    $root = Read-PimConfigFile
    foreach ($profileName in $root.profiles.Keys) {
        $p = $root.profiles[$profileName]
        if ($p['tenantId'] -eq $TenantId -and ((-not $Account) -or ($p['account'] -eq $Account))) { return $profileName }
    }
    return $null
}

function ConvertFrom-PimSelection {
    <# Parses "1,3", "2-4", "all" or "" (none) into zero-based indexes for a list of Count items. #>
    param([string] $Text, [Parameter(Mandatory)] [int] $Count)
    $value = "$Text".Trim()
    if (-not $value) { return @() }
    if ($value -ieq 'all') { return @(0..($Count - 1)) }
    $indexes = [System.Collections.Generic.List[int]]::new()
    foreach ($part in $value -split '[,\s]+' | Where-Object { $_ }) {
        if ($part -match '^(\d+)-(\d+)$') { $range = [int] $Matches[1]..[int] $Matches[2] }
        elseif ($part -match '^\d+$') { $range = @([int] $part) }
        else { throw "Invalid selection '$part'. Use numbers like 1,3 or 2-4, 'all', or leave empty." }
        foreach ($n in $range) {
            if ($n -lt 1 -or $n -gt $Count) { throw "Selection $n is out of range (1-$Count)." }
            if (($n - 1) -notin $indexes) { $indexes.Add($n - 1) }
        }
    }
    return $indexes.ToArray()
}

function Get-PimOrganization {
    <# Display name and default domain of the signed-in tenant. #>
    $org = Get-PimValue (Invoke-PimGraph GET '/organization?$select=id,displayName,verifiedDomains') | Select-Object -First 1
    if (-not $org) { return $null }
    $defaultDomain = @($org.verifiedDomains | Where-Object { $_.isDefault }) | Select-Object -First 1
    [pscustomobject]@{ Id = $org.id; Name = $org.displayName; DefaultDomain = if ($defaultDomain) { $defaultDomain.name } else { $null } }
}

#endregion

Export-ModuleMember -Function * -Variable ExitCode
