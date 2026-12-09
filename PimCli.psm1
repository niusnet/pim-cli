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
      * Only `login`, `daily` and auto-renew may prompt for sign-in. Every other command reuses cached tokens
        and fails fast with exit code 2 instead of blocking on an interactive prompt.
      * Sign-in opens the system browser (authorization code + PKCE, localhost redirect). The device-code flow
        remains for headless shells and for the agent two-step sign-in.
      * Quiet on managed machines: no compiled code, no encoded commands, no hidden or scheduled processes,
        and by default no SecureString or DPAPI calls (tokenStore 'file').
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
$script:HttpClient = $null

# Graph: Microsoft Graph Command Line Tools public client; tokens per profile.
$script:LoginBase = 'https://login.microsoftonline.com'
$script:GraphClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
$script:GraphTokens = @{}
$script:GraphProfile = $null
$script:ArmScope = 'https://management.azure.com/user_impersonation'
$script:ArmError = $null
$script:SignedInNow = $false

# Sign-in options set by pim.ps1 (Set-PimLoginOptions) and used by interactive sign-ins.
$script:LoginOptions = @{ InfoToStderr = $false; DeviceCode = $false; NoBrowser = $false; Notify = $false; TimeoutSeconds = 300 }

# Progress bar state set by pim.ps1 (Set-PimProgressOptions / Set-PimProgressProfile).
$script:Progress = @{ Enabled = $false; Activity = 'pim'; ProfileIndex = 0; ProfileCount = 1; ProfileName = '' }

# Desktop notification kept alive while a sign-in waits (Windows).
$script:NotifyIcon = $null

# Auto-renew: renew this many minutes before the activation ends.
$script:AutoRenewLeadMinutes = 10
$script:MaxRenewals = 24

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
        # Where the refresh token is kept: 'file' (owner-only file, no crypto APIs) or 'dpapi' (Windows only).
        tokenStore            = 'file'
        # 'browser' (default on a desktop) or 'devicecode'.
        loginMethod           = $null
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

function Format-PimLocalTime {
    <# Formats a UTC/offset timestamp in the machine's local time: HH:mm when today, else yyyy-MM-dd HH:mm. #>
    param(
        $DateTime,
        [datetimeoffset] $Now = [datetimeoffset]::Now
    )
    if (-not $DateTime) { return $null }
    $local = ([datetimeoffset] $DateTime).ToLocalTime()
    if ($local.Date -eq $Now.ToLocalTime().Date) { return $local.ToString('HH:mm') }
    return $local.ToString('yyyy-MM-dd HH:mm')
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

function Get-PimResponseEndTime {
    <# Reads the expiration end time from a Graph (scheduleInfo.expiration.endDateTime) or ARM (properties.scheduleInfo.expiration.endDateTime) response. #>
    param($Response)
    if ($null -eq $Response) { return $null }
    $end = Get-PimProp $Response 'scheduleInfo' 'expiration' 'endDateTime'
    if (-not $end) { $end = Get-PimProp $Response 'properties' 'scheduleInfo' 'expiration' 'endDateTime' }
    if (-not $end) { return $null }
    if ($end -is [datetime] -or $end -is [datetimeoffset]) { return ([datetimeoffset] $end).UtcDateTime.ToString('o') }
    return [string] $end
}

function Get-PimProgressPercent {
    <# Computes an overall 0-100 progress percentage for a phase slice, scaled across multiple profiles. #>
    param(
        [double] $RangeStart = 0,
        [double] $RangeEnd = 100,
        [int] $Done = 0,
        [int] $Total = 1,
        [int] $ProfileIndex = 0,
        [int] $ProfileCount = 1
    )
    $inner = if ($Total -gt 0) {
        $ratio = [math]::Min(1.0, [math]::Max(0.0, $Done / [double] $Total))
        $RangeStart + (($RangeEnd - $RangeStart) * $ratio)
    }
    else {
        $RangeEnd
    }
    $inner = [math]::Max(0.0, [math]::Min(100.0, $inner))
    $overall = if ($ProfileCount -gt 1) {
        (($ProfileIndex * 100.0) + $inner) / $ProfileCount
    }
    else {
        $inner
    }
    return [int] [math]::Max(0, [math]::Min(100, [int] [math]::Round($overall)))
}

function Test-PimInteractiveSession {
    <# True when a human is running in an interactive terminal and interactive sign-in fallback is allowed. #>
    param(
        [bool] $Json = $false,
        [bool] $Short = $false,
        [bool] $NoWait = $false,
        [bool] $OutputRedirected = [Console]::IsOutputRedirected,
        [string] $NonInteractiveEnv = $env:PIM_CLI_NON_INTERACTIVE
    )
    return (-not $Json) -and (-not $Short) -and (-not $NoWait) -and (-not $OutputRedirected) -and ($NonInteractiveEnv -ne '1')
}

function Format-PimOAuthErrorSummary {
    <# Summarizes an OAuth error description to its first line without trailing Entra ID trace metadata. #>
    param(
        [string] $ErrorCode,
        [string] $Description
    )
    $firstLine = if ($Description) { ($Description -split "`r?`n")[0] } else { '' }
    $clean = ($firstLine -replace '(?i)\s*Trace ID:.*$', '').Trim()
    if (-not $clean) { return $ErrorCode }
    if (-not $ErrorCode) { return $clean }
    return "${ErrorCode}: $clean"
}

#endregion

#region Sessions


function Get-PimOwnArmToken {
    <#
        ARM token from the profile's own sign-in (refresh token exchange), so Azure resource roles need no Azure CLI.
        Returns $null when the profile has no sign-in or Entra ID refuses the exchange (reason in $script:ArmError).
    #>
    param([Parameter(Mandatory)] [string] $TenantId)
    $script:ArmError = $null
    $config = $script:GraphProfile
    if (-not $config -or $config.tenantId -ne $TenantId) { return $null }
    $refreshToken = Read-PimRefreshToken -Config $config
    if (-not $refreshToken) { return $null }
    $response = Invoke-PimTokenEndpoint -TenantId $TenantId -Endpoint 'token' -Form @{
        grant_type    = 'refresh_token'
        client_id     = Get-PimClientId $config
        refresh_token = $refreshToken
        scope         = "$script:ArmScope offline_access"
    }
    if (Test-PimOAuthError $response) {
        $desc = Get-PimProp $response 'error_description'
        $script:ArmError = Format-PimOAuthErrorSummary -ErrorCode $response.error -Description "$desc"
        return $null
    }
    if ($response.PSObject.Properties.Name -contains 'refresh_token' -and $response.refresh_token) {
        Save-PimRefreshToken -Config $config -RefreshToken $response.refresh_token
    }
    return $response.access_token
}

function Get-PimArmToken {
    <# ARM token for the tenant: the profile's own sign-in first, the Azure CLI cache as fallback. Never prompts. #>
    param([Parameter(Mandatory)] [string] $TenantId)
    if ($script:ArmTokens.ContainsKey($TenantId)) { return $script:ArmTokens[$TenantId] }
    $token = Get-PimOwnArmToken -TenantId $TenantId
    if (-not $token -and (Get-Command az -ErrorAction SilentlyContinue)) {
        $output = & az account get-access-token --tenant $TenantId --resource $script:ArmBase --query accessToken -o tsv 2>&1
        if ($LASTEXITCODE -eq 0 -and $output) { $token = ([string] ($output | Select-Object -Last 1)).Trim() }
    }
    if (-not $token) {
        $reason = if ($script:ArmError) { " ($script:ArmError)" } else { '' }
        $profileArg = if ($script:GraphProfile) { " -Profile $($script:GraphProfile.name)" } else { '' }
        $fallback = if ($script:ArmError -and $script:ArmError -notmatch 'AADSTS70043|AADSTS50076|AADSTS50079|AADSTS70008') { " If the tenant keeps refusing it, sign in to the Azure CLI instead: az login --tenant $TenantId --allow-no-subscriptions" } else { '' }
        throw [PimException]::new("Azure sign-in required for tenant $TenantId$reason. Run: pim login$profileArg (browser).$fallback", $script:ExitCode.LoginRequired, 'LoginRequired')
    }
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
    <#
        Restricts a file or directory to the current user.
        Windows: an explicit ACL with only the current user (inheritance removed). Linux/macOS: 0600 / 0700.
    #>
    param([Parameter(Mandatory)] [string] $Path, [switch] $Directory)
    if ($IsWindows) {
        try {
            $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
            $inherit = if ($Directory) { 'ContainerInherit, ObjectInherit' } else { 'None' }
            $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $inherit, 'None', 'Allow')
            if ($Directory) {
                $acl = [System.Security.AccessControl.DirectorySecurity]::new()
                $acl.SetAccessRuleProtection($true, $false)
                $acl.AddAccessRule($rule)
                [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]::new($Path), $acl)
            }
            else {
                $acl = [System.Security.AccessControl.FileSecurity]::new()
                $acl.SetAccessRuleProtection($true, $false)
                $acl.AddAccessRule($rule)
                [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]::new($Path), $acl)
            }
        }
        catch { throw "Could not restrict permissions on ${Path}: $($_.Exception.Message)" }
        return
    }
    $mode = if ($Directory) { 'UserRead, UserWrite, UserExecute' } else { 'UserRead, UserWrite' }
    try { [System.IO.File]::SetUnixFileMode($Path, [System.IO.UnixFileMode] $mode) }
    catch {
        # PowerShell 7.2 runs on .NET 6, which has no SetUnixFileMode.
        & chmod $(if ($Directory) { '700' } else { '600' }) $Path
        if ($LASTEXITCODE -ne 0) { throw "Could not restrict permissions on $Path." }
    }
}

function Get-PimTokenStore {
    <#
        'file' (default): owner-only file; no SecureString, NetworkCredential or DPAPI calls, so endpoint
        protection has nothing that looks like credential theft. 'dpapi' (Windows only): encrypted in-process
        with System.Security.Cryptography.ProtectedData for the current user.
    #>
    param([System.Collections.IDictionary] $Config)
    $value = if ($Config -and $Config['tokenStore']) { "$($Config['tokenStore'])".ToLowerInvariant() } else { 'file' }
    if ($value -notin 'file', 'dpapi') {
        throw [PimException]::new("Unknown tokenStore '$value'. Use file or dpapi.", $script:ExitCode.Error, 'BadConfig')
    }
    if ($value -eq 'dpapi' -and -not $IsWindows) { return 'file' }
    return $value
}

function Write-PimSecretFile {
    <# Writes a secret readable only by the current user, in the given store ('file' or 'dpapi'). #>
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Text,
        [ValidateSet('file', 'dpapi')] [string] $Store = 'file'
    )
    $dir = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-PimOwnerOnly -Path $dir -Directory
    # Create the file with owner-only permissions before the secret is written.
    if (-not (Test-Path -LiteralPath $Path)) { [System.IO.File]::WriteAllText($Path, '') }
    Set-PimOwnerOnly -Path $Path
    $content = $Text
    if ($Store -eq 'dpapi') {
        $blob = [System.Security.Cryptography.ProtectedData]::Protect([System.Text.Encoding]::UTF8.GetBytes($Text), $null, 'CurrentUser')
        $content = 'dpapi:' + [Convert]::ToBase64String($blob)
    }
    [System.IO.File]::WriteAllText($Path, $content)
}

function Read-PimSecretFile {
    <#
        Returns the parsed JSON secret, or $null when missing or unreadable.
        A DPAPI file is decrypted only in the 'dpapi' store. Files from pim-cli 1.x (SecureString format)
        are never decrypted: a new sign-in replaces them.
    #>
    param(
        [Parameter(Mandatory)] [string] $Path,
        [ValidateSet('file', 'dpapi')] [string] $Store = 'file'
    )
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    try {
        $raw = ([System.IO.File]::ReadAllText($Path)).Trim()
        if ($raw.StartsWith('dpapi:')) {
            if ($Store -ne 'dpapi') { return $null }
            $bytes = [System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($raw.Substring(6)), $null, 'CurrentUser')
            $raw = [System.Text.Encoding]::UTF8.GetString($bytes)
        }
        if (-not $raw.StartsWith('{')) { return $null }
        return $raw | ConvertFrom-Json
    }
    catch { return $null }
}

function Save-PimRefreshToken {
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $RefreshToken
    )
    $payload = @{ tenantId = $Config.tenantId; refreshToken = $RefreshToken; savedAt = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress
    Write-PimSecretFile -Path (Get-PimTokenPath $Config.name) -Text $payload -Store (Get-PimTokenStore $Config)
}

function Read-PimRefreshToken {
    <# Returns the stored refresh token for the profile, or $null when missing, unreadable or for another tenant. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $data = Read-PimSecretFile -Path (Get-PimTokenPath $Config.name) -Store (Get-PimTokenStore $Config)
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
        Invoke-PimUiPump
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
    <# Interactive device-code sign-in in the foreground. Opens the sign-in page and copies the code unless NoBrowser. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $device = New-PimDeviceCode -Config $Config
    $minutes = [math]::Floor(($device.ExpiresOn - [datetime]::UtcNow).TotalMinutes)
    $accountHint = if ($Config["account"]) { "Sign in as $($Config["account"]). " } else { '' }
    Write-PimInfo "[$($Config.name)] $($device.Message)"
    if (-not $script:LoginOptions.NoBrowser) {
        $copied = Copy-PimText $device.UserCode
        $opened = Open-PimUrl $device.VerificationUri
        $done = @(if ($opened) { 'opened the sign-in page' }; if ($copied) { 'copied the code to the clipboard' })
        if ($done) { Write-PimInfo "[$($Config.name)] pim $($done -join ' and ')." }
    }
    Write-PimInfo "[$($Config.name)] ${accountHint}The code expires in $minutes minutes."
    if ($script:LoginOptions.Notify) {
        Show-PimNotification -Title "pim: sign-in needed ($($Config.name))" -Text "Enter the code $($device.UserCode). Click to open the sign-in page." -Url $device.VerificationUri -Code $device.UserCode | Out-Null
    }
    try {
        Wait-PimDeviceLogin -Config $Config -DeviceCode $device.DeviceCode -ExpiresOn $device.ExpiresOn -Interval $device.Interval | Out-Null
    }
    finally { Close-PimNotification }
}

#region Browser sign-in (authorization code + PKCE, loopback redirect)

function ConvertTo-PimBase64Url {
    param([Parameter(Mandatory)] [byte[]] $Bytes)
    return [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-PimPkceChallenge {
    <# S256 code challenge for a PKCE verifier (RFC 7636). #>
    param([Parameter(Mandatory)] [string] $Verifier)
    $hash = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::ASCII.GetBytes($Verifier))
    return ConvertTo-PimBase64Url $hash
}

function New-PimPkce {
    $bytes = [byte[]]::new(32)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    $verifier = ConvertTo-PimBase64Url $bytes
    return [pscustomobject]@{ Verifier = $verifier; Challenge = (Get-PimPkceChallenge $verifier) }
}

function Get-PimAuthorizeUrl {
    <#
        Authorization URL for the browser sign-in. Azure profiles also consent to Azure Resource Manager in the
        same sign-in, so their ARM tokens come from the stored refresh token without the Azure CLI.
    #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [Parameter(Mandatory)] [string] $RedirectUri,
        [Parameter(Mandatory)] [string] $Challenge,
        [Parameter(Mandatory)] [string] $State
    )
    $scope = Get-PimGraphScopeString
    if ('azure' -in @($Config['sources'])) { $scope = "$scope $script:ArmScope" }
    $query = [ordered]@{
        client_id             = Get-PimClientId $Config
        response_type         = 'code'
        redirect_uri          = $RedirectUri
        response_mode         = 'query'
        scope                 = $scope
        state                 = $State
        code_challenge        = $Challenge
        code_challenge_method = 'S256'
    }
    if ($Config['account']) { $query.login_hint = $Config['account'] }
    $pairs = foreach ($key in $query.Keys) { "$key=$([uri]::EscapeDataString([string] $query[$key]))" }
    return "$script:LoginBase/$($Config.tenantId)/oauth2/v2.0/authorize?$($pairs -join '&')"
}

function ConvertFrom-PimRedirectRequest {
    <# Query parameters of the browser redirect, from the HTTP request line ("GET /?code=..&state=.. HTTP/1.1"). #>
    param([string] $RequestLine)
    $result = @{}
    $parts = "$RequestLine" -split ' '
    if ($parts.Count -lt 2) { return $result }
    $target = $parts[1]
    $index = $target.IndexOf('?')
    if ($index -lt 0) { return $result }
    foreach ($pair in $target.Substring($index + 1) -split '&') {
        if (-not $pair) { continue }
        $kv = $pair -split '=', 2
        $value = if ($kv.Count -gt 1) { [uri]::UnescapeDataString($kv[1].Replace('+', ' ')) } else { '' }
        $result[[uri]::UnescapeDataString($kv[0])] = $value
    }
    return $result
}

function Start-PimLoopbackListener {
    <# Listens on a free port of 127.0.0.1 (and ::1 when available) for the sign-in redirect. #>
    $v4 = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $v4.Start()
    $port = ([System.Net.IPEndPoint] $v4.LocalEndpoint).Port
    $listeners = [System.Collections.Generic.List[object]]::new()
    $listeners.Add($v4)
    try {
        $v6 = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::IPv6Loopback, $port)
        $v6.Start()
        $listeners.Add($v6)
    }
    catch { }
    return [pscustomobject]@{ Port = $port; Listeners = $listeners.ToArray() }
}

function Stop-PimLoopbackListener {
    param($Listener)
    if (-not $Listener) { return }
    foreach ($l in $Listener.Listeners) { try { $l.Stop() } catch { } }
}

function Wait-PimRedirect {
    <#
        Waits for the browser to return to the loopback address. Returns the query parameters, or $null at the deadline.
        With State, requests carrying another state are answered and ignored, so a stray local request cannot end the sign-in.
    #>
    param([Parameter(Mandatory)] $Listener, [Parameter(Mandatory)] [datetime] $Deadline, [string] $State)
    $pending = @{}
    foreach ($l in $Listener.Listeners) { $pending[$l] = $l.AcceptTcpClientAsync() }
    while ([datetime]::UtcNow -lt $Deadline) {
        foreach ($l in @($pending.Keys)) {
            $task = $pending[$l]
            if (-not $task.IsCompleted) { continue }
            $pending[$l] = $l.AcceptTcpClientAsync()
            if ($task.IsFaulted) { continue }
            $client = $task.Result
            $result = $null
            try {
                $client.ReceiveTimeout = 5000
                $stream = $client.GetStream()
                $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::ASCII, $false, 4096, $true)
                $query = ConvertFrom-PimRedirectRequest $reader.ReadLine()
                $isRedirect = ($query.ContainsKey('code') -or $query.ContainsKey('error')) -and (-not $State -or $query['state'] -eq $State)
                if ($isRedirect) { $result = $query }
                $page = if (-not $isRedirect) { 'Not found.' }
                elseif ($query.ContainsKey('code')) { '<h3>pim: signed in.</h3><p>You can close this tab and return to the terminal.</p>' }
                else { '<h3>pim: sign-in failed.</h3><p>Return to the terminal for details.</p>' }
                $status = if ($isRedirect) { '200 OK' } else { '404 Not Found' }
                $body = [System.Text.Encoding]::UTF8.GetBytes("<!doctype html><html><body style=`"font-family:sans-serif`">$page</body></html>")
                $head = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $status`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
                $stream.Write($head, 0, $head.Length)
                $stream.Write($body, 0, $body.Length)
                $stream.Flush()
            }
            catch { }
            finally { $client.Dispose() }
            # The browser may close before the answer is written; the code it sent still counts.
            if ($result) { return $result }
        }
        Invoke-PimUiPump
        Start-Sleep -Milliseconds 200
    }
    return $null
}

function Start-PimBrowserLogin {
    <# Interactive browser sign-in with authorization code + PKCE. Throws LoginRequired on timeout, decline or failure. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $timeout = if ($script:LoginOptions.TimeoutSeconds -gt 0) { $script:LoginOptions.TimeoutSeconds } else { 300 }
    $pkce = New-PimPkce
    $state = [guid]::NewGuid().ToString('N')
    $listener = Start-PimLoopbackListener
    try {
        $redirectUri = "http://localhost:$($listener.Port)"
        $url = Get-PimAuthorizeUrl -Config $Config -RedirectUri $redirectUri -Challenge $pkce.Challenge -State $state
        $accountHint = if ($Config["account"]) { " as $($Config["account"])" } else { '' }
        if (Open-PimUrl $url) {
            Write-PimInfo "[$($Config.name)] Sign in$accountHint in the browser window that just opened (waiting up to $timeout seconds)."
        }
        else {
            Write-PimInfo "[$($Config.name)] Open this address on this computer and sign in${accountHint}:"
            Write-PimInfo $url
        }
        if ($script:LoginOptions.Notify) {
            Show-PimNotification -Title "pim: sign-in needed ($($Config.name))" -Text 'Click to sign in in the browser.' -Url $url | Out-Null
        }
        $query = Wait-PimRedirect -Listener $listener -Deadline ([datetime]::UtcNow.AddSeconds($timeout)) -State $state
    }
    finally {
        Stop-PimLoopbackListener $listener
        Close-PimNotification
    }
    if (-not $query) {
        throw [PimException]::new("The browser sign-in was not completed within $timeout seconds. Run: pim login -Profile $($Config.name)", $script:ExitCode.LoginRequired, 'LoginTimeout')
    }
    if ($query['state'] -ne $state) {
        throw [PimException]::new('The sign-in response does not match this request (state mismatch). Run pim login again.', $script:ExitCode.LoginRequired, 'StateMismatch')
    }
    if ($query.ContainsKey('error')) {
        throw [PimException]::new("Sign-in failed ($($query['error'])): $($query['error_description'])", $script:ExitCode.LoginRequired, 'LoginRequired')
    }
    $response = Invoke-PimTokenEndpoint -TenantId $Config.tenantId -Endpoint 'token' -Form @{
        grant_type    = 'authorization_code'
        client_id     = Get-PimClientId $Config
        code          = $query['code']
        redirect_uri  = $redirectUri
        code_verifier = $pkce.Verifier
        scope         = Get-PimGraphScopeString
    }
    if (Test-PimOAuthError $response) {
        throw [PimException]::new("Sign-in failed ($($response.error)): $($response.error_description)", $script:ExitCode.LoginRequired, 'LoginRequired')
    }
    Set-PimGraphToken -Config $Config -Response $response
}

function Write-PimInfo {
    <# Progress text for people. With -Json it goes to stderr, so stdout stays valid JSON. #>
    param([string] $Text)
    if ($script:LoginOptions.InfoToStderr) { [Console]::Error.WriteLine($Text) } else { Write-Host $Text }
}

function Set-PimProgressOptions {
    <# Enables or disables the live console progress bar for this run (set once by pim.ps1). #>
    param(
        [bool] $Enabled,
        [string] $Activity = 'pim'
    )
    $script:Progress.Enabled = ($Enabled -and $env:PIM_CLI_NO_PROGRESS -ne '1')
    $script:Progress.Activity = $Activity
    $script:Progress.ProfileIndex = 0
    $script:Progress.ProfileCount = 1
    $script:Progress.ProfileName = ''
}

function Set-PimProgressProfile {
    <# Updates the active profile slice shown in the progress bar title and percentage calculation. #>
    param(
        [string] $ProfileName,
        [int] $Index = 0,
        [int] $Count = 1
    )
    $script:Progress.ProfileName = $ProfileName
    $script:Progress.ProfileIndex = $Index
    $script:Progress.ProfileCount = if ($Count -lt 1) { 1 } else { $Count }
}

function Write-PimProgress {
    <# Updates the live progress bar when interactive progress reporting is enabled. #>
    param(
        [Parameter(Mandatory)] [string] $Status,
        [int] $Percent = -1,
        [string] $CurrentOperation
    )
    if (-not $script:Progress.Enabled) { return }
    $activity = if ($script:Progress.ProfileName -and $script:Progress.ProfileCount -gt 1) {
        "$($script:Progress.Activity) [$($script:Progress.ProfileIndex + 1)/$($script:Progress.ProfileCount) $($script:Progress.ProfileName)]"
    }
    elseif ($script:Progress.ProfileName) {
        "$($script:Progress.Activity) [$($script:Progress.ProfileName)]"
    }
    else {
        $script:Progress.Activity
    }
    $params = @{
        Id       = 1
        Activity = $activity
        Status   = $Status
    }
    if ($Percent -ge 0) {
        $params.PercentComplete = [int] [math]::Max(0, [math]::Min(100, $Percent))
    }
    if ($CurrentOperation) {
        $params.CurrentOperation = $CurrentOperation
    }
    Write-Progress @params
}

function Complete-PimProgress {
    <# Clears the live progress bar when enabled. #>
    if (-not $script:Progress.Enabled) { return }
    Write-Progress -Id 1 -Activity $script:Progress.Activity -Completed
}

function Write-PimPhaseProgress {
    <# Computes overall progress for a phase range and updates the live progress bar. #>
    param(
        [Parameter(Mandatory)] [string] $Status,
        [double] $RangeStart = 0,
        [double] $RangeEnd = 100,
        [int] $Done = 0,
        [int] $Total = 1,
        [string] $CurrentOperation
    )
    $percent = Get-PimProgressPercent -RangeStart $RangeStart -RangeEnd $RangeEnd -Done $Done -Total $Total `
        -ProfileIndex $script:Progress.ProfileIndex -ProfileCount $script:Progress.ProfileCount
    $params = @{ Status = $Status; Percent = $percent }
    if ($CurrentOperation) { $params.CurrentOperation = $CurrentOperation }
    Write-PimProgress @params
}

function Set-PimLoginOptions {
    <# Options for interactive sign-ins started later by Connect-Pim (set once by pim.ps1). #>
    param([switch] $DeviceCode, [switch] $NoBrowser, [switch] $Notify, [int] $TimeoutSeconds = 0, [switch] $InfoToStderr)
    $script:LoginOptions = @{
        InfoToStderr   = [bool] $InfoToStderr
        DeviceCode     = [bool] $DeviceCode
        NoBrowser      = [bool] $NoBrowser
        Notify         = [bool] $Notify
        TimeoutSeconds = if ($TimeoutSeconds -gt 0) { $TimeoutSeconds } else { 300 }
    }
}

function Get-PimLoginMethod {
    <# 'browser' or 'devicecode' for an interactive sign-in of the profile. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    if ($script:LoginOptions.DeviceCode -or $script:LoginOptions.NoBrowser) { return 'devicecode' }
    $configured = "$($Config['loginMethod'])".ToLowerInvariant()
    if ($configured -in 'browser', 'devicecode') { return $configured }
    if (Test-PimDesktop) { return 'browser' }
    return 'devicecode'
}

function Start-PimLogin {
    <# Interactive sign-in with the profile's method. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    Complete-PimProgress
    if ((Get-PimLoginMethod -Config $Config) -eq 'browser') { Start-PimBrowserLogin -Config $Config }
    else { Start-PimDeviceLogin -Config $Config }
}

#endregion

#region Desktop helpers (browser, clipboard, notifications)

function Test-PimDesktop {
    <# True when a browser and notifications can reach the user on this machine. #>
    if ($env:PIM_CLI_NO_BROWSER) { return $false }
    if ($env:SSH_CONNECTION -or $env:SSH_TTY) { return $false }
    if ($IsWindows) { return [Environment]::UserInteractive }
    if ($IsMacOS) { return $true }
    return [bool] ($env:DISPLAY -or $env:WAYLAND_DISPLAY)
}

function Open-PimUrl {
    <# Opens the URL in the default browser. Returns $false when there is no desktop or it fails. #>
    param([Parameter(Mandatory)] [string] $Url)
    if (-not (Test-PimDesktop)) { return $false }
    try {
        if ($IsWindows) { Start-Process -FilePath $Url }
        elseif ($IsMacOS) { Start-Process -FilePath 'open' -ArgumentList "`"$Url`"" }
        else { Start-Process -FilePath 'xdg-open' -ArgumentList "`"$Url`"" }
        return $true
    }
    catch { return $false }
}

function Copy-PimText {
    param([Parameter(Mandatory)] [string] $Text)
    if (-not (Test-PimDesktop)) { return $false }
    try { Set-Clipboard -Value $Text -ErrorAction Stop; return $true } catch { return $false }
}

function Show-PimNotification {
    <#
        Desktop notification. On Windows a click opens Url and copies Code while this process keeps running
        (sign-in waits pump the events). macOS and Linux show the text only.
    #>
    param([Parameter(Mandatory)] [string] $Title, [Parameter(Mandatory)] [string] $Text, [string] $Url, [string] $Code)
    if (-not (Test-PimDesktop)) { return $false }
    try {
        if ($IsWindows) {
            Add-Type -AssemblyName System.Windows.Forms, System.Drawing
            Close-PimNotification
            $icon = [System.Windows.Forms.NotifyIcon]::new()
            $icon.Icon = [System.Drawing.SystemIcons]::Shield
            $icon.Text = 'pim'
            $icon.Visible = $true
            if ($Url -or $Code) {
                $clickUrl = $Url
                $clickCode = $Code
                $icon.add_BalloonTipClicked({
                        if ($clickCode) { try { Set-Clipboard -Value $clickCode } catch { } }
                        if ($clickUrl) { try { Start-Process -FilePath $clickUrl } catch { } }
                    }.GetNewClosure())
            }
            $icon.ShowBalloonTip(60000, $Title, $Text, [System.Windows.Forms.ToolTipIcon]::Info)
            $script:NotifyIcon = $icon
            Invoke-PimUiPump
            return $true
        }
        $safeTitle = $Title.Replace('"', "'")
        $safeText = $Text.Replace('"', "'")
        if ($IsMacOS) { & osascript -e "display notification `"$safeText`" with title `"$safeTitle`"" 2>$null | Out-Null; return $true }
        if (Get-Command notify-send -ErrorAction SilentlyContinue) { & notify-send $safeTitle $safeText 2>$null; return $true }
        return $false
    }
    catch { return $false }
}

function Invoke-PimUiPump {
    <# Lets a visible Windows notification handle clicks while pim waits. #>
    if ($script:NotifyIcon) { [System.Windows.Forms.Application]::DoEvents() }
}

function Close-PimNotification {
    if (-not $script:NotifyIcon) { return }
    try { $script:NotifyIcon.Visible = $false; $script:NotifyIcon.Dispose() } catch { }
    $script:NotifyIcon = $null
}

#endregion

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
    Write-PimSecretFile -Path (Get-PimPendingPath $Config.name) -Text $pending -Store (Get-PimTokenStore $Config)
    return $device | Select-Object UserCode, VerificationUri, ExpiresOn
}

function Complete-PimPendingLogin {
    <# Second half: waits up to TimeoutSeconds for the user. Returns $true when signed in, $false when still waiting. #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [int] $TimeoutSeconds = 0
    )
    $path = Get-PimPendingPath $Config.name
    $pending = Read-PimSecretFile -Path $path -Store (Get-PimTokenStore $Config)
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

function Send-PimHttpGetMany {
    <#
        Sends every GET at once over one shared HttpClient and waits for all of them.
        Requests: @{ Url; Token }. Returns @{ Status; Body } per request, in the same order; Status 0 means no response.
        When OnProgress is given, invokes it with ($done, $total) as each response arrives.
    #>
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Requests,
        [scriptblock] $OnProgress
    )
    $total = @($Requests).Count
    if ($total -eq 0) { return , @() }
    if (-not $script:HttpClient) {
        $script:HttpClient = [System.Net.Http.HttpClient]::new()
        $script:HttpClient.Timeout = [timespan]::FromSeconds(60)
    }
    $results = [object[]]::new($total)
    $indexByTask = [System.Collections.Generic.Dictionary[object, int]]::new()
    $pending = [System.Collections.Generic.List[System.Threading.Tasks.Task]]::new()
    for ($i = 0; $i -lt $total; $i++) {
        $r = $Requests[$i]
        $message = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, [string] $r.Url)
        $message.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', [string] $r.Token)
        $task = $script:HttpClient.SendAsync($message)
        $indexByTask[$task] = $i
        $pending.Add($task)
    }
    if ($OnProgress) {
        $done = 0
        while ($pending.Count -gt 0) {
            $completed = [System.Threading.Tasks.Task]::WhenAny([System.Threading.Tasks.Task[]] $pending.ToArray()).GetAwaiter().GetResult()
            $null = $pending.Remove($completed)
            $idx = $indexByTask[$completed]
            $response = $null
            try {
                $response = $completed.GetAwaiter().GetResult()
                $results[$idx] = [pscustomobject]@{ Status = [int] $response.StatusCode; Body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
            }
            catch {
                $results[$idx] = [pscustomobject]@{ Status = 0; Body = $_.Exception.Message }
            }
            finally {
                if ($response) { $response.Dispose() }
            }
            $done++
            & $OnProgress $done $total
        }
    }
    else {
        for ($i = 0; $i -lt $total; $i++) {
            $response = $null
            try {
                $response = $pending[$i].GetAwaiter().GetResult()
                $results[$i] = [pscustomobject]@{ Status = [int] $response.StatusCode; Body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
            }
            catch {
                $results[$i] = [pscustomobject]@{ Status = 0; Body = $_.Exception.Message }
            }
            finally {
                if ($response) { $response.Dispose() }
            }
        }
    }
    return , $results
}

function Invoke-PimGetMany {
    <#
        Runs several Graph/ARM GETs in parallel. Requests: @{ Api = 'graph' | 'arm'; Uri; TenantId (arm) }.
        Returns @{ Uri; Response; Error } per request, in the same order. Error holds the response text, so
        ConvertFrom-PimGraphError reads it like an Invoke-RestMethod failure. Throttled (429) or server (5xx) answers
        are retried once through Invoke-PimGraph / Invoke-PimArm. Token problems throw before anything is sent.
    #>
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Requests,
        [scriptblock] $OnProgress
    )
    $wire = foreach ($r in $Requests) {
        if ($r.Api -eq 'arm') {
            @{ Url = if ($r.Uri -like 'https://*') { $r.Uri } else { "$script:ArmBase$($r.Uri)" }; Token = Get-PimArmToken -TenantId $r.TenantId }
        }
        else {
            if (-not $script:GraphProfile) {
                throw [PimException]::new('Graph is not connected. Call Connect-Pim first.', $script:ExitCode.Error, 'NotConnected')
            }
            @{ Url = if ($r.Uri -like 'https://*') { $r.Uri } else { "$script:GraphBase$($r.Uri)" }; Token = Get-PimGraphToken -Config $script:GraphProfile }
        }
    }
    $answers = if (@($wire).Count) {
        $sendParams = @{ Requests = @($wire) }
        if ($OnProgress) { $sendParams.OnProgress = $OnProgress }
        Send-PimHttpGetMany @sendParams
    }
    else { @() }

    $results = for ($i = 0; $i -lt @($Requests).Count; $i++) {
        $r = @($Requests)[$i]
        $a = @($answers)[$i]
        $result = [pscustomobject]@{ Uri = $r.Uri; Response = $null; Error = $null }
        if ($a.Status -ge 200 -and $a.Status -lt 300) {
            $result.Response = if ($a.Body) { $a.Body | ConvertFrom-Json } else { $null }
        }
        elseif ($a.Status -eq 429 -or $a.Status -ge 500 -or $a.Status -eq 0) {
            try {
                $result.Response = if ($r.Api -eq 'arm') { Invoke-PimArm -TenantId $r.TenantId -Method GET -Uri $r.Uri } else { Invoke-PimGraph -Method GET -Uri $r.Uri }
            }
            catch {
                if ($_.Exception -is [PimException]) { throw }
                $result.Error = Get-PimErrorText $_
            }
        }
        else {
            $result.Error = "HTTP $($a.Status): $($a.Body)"
        }
        $result
    }
    return , @($results)
}

function Get-PimManyValues {
    <# The 'value' arrays of Invoke-PimGetMany results, in order. Throws the first error, as the sequential calls did. #>
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Results)
    $firstError = @($Results | Where-Object { $_.Error }) | Select-Object -First 1
    if ($firstError) { throw $firstError.Error }
    return , @($Results | ForEach-Object { , @(Get-PimValue $_.Response) })
}

function Connect-PimGraph {
    <#
        Non-interactive: refreshes the stored token over HTTP and throws LoginRequired/MfaRequired, so agents never hang.
        Interactive: falls back to an interactive sign-in (used by `login`, `daily`, auto-renew and interactive terminals). -Force always signs in again.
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
            Write-PimInfo "[$($Config.name)] Session expired; opening sign-in..."
        }
    }
    $script:GraphTokens.Remove($Config.name)
    $script:ArmTokens.Remove($Config.tenantId)
    Start-PimLogin -Config $Config
    $script:ArmError = $null
    $script:SignedInNow = $true
    $script:GraphProfile = $Config
}

#endregion


function Connect-PimAzure {
    <# Interactive Azure CLI device-code sign-in for the profile tenant. Other tenants stay signed in. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    Complete-PimProgress
    & az login --tenant $Config.tenantId --use-device-code --allow-no-subscriptions --output none 2>&1 | ForEach-Object { Write-PimInfo $_ }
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
    # The profile's own sign-in also serves Azure Resource Manager (see Get-PimOwnArmToken).
    $script:GraphProfile = $Config
    $script:SignedInNow = $false
    if (Test-PimGraphSources $Config) {
        Connect-PimGraph -Config $Config -Interactive:$Interactive -Force:$Force
    }
    if ('azure' -in @($Config.sources)) {
        $script:ArmTokens.Remove($Config.tenantId)
        if ($Force -and $Interactive -and -not $script:SignedInNow) {
            Start-PimLogin -Config $Config
            $script:ArmError = $null
            $script:SignedInNow = $true
        }
        try { Get-PimArmToken -TenantId $Config.tenantId | Out-Null; return }
        catch { if (-not $Interactive) { throw } }
        if (-not $script:SignedInNow) {
            if (-not $Force) { Write-PimInfo "[$($Config.name)] Session expired; opening sign-in..." }
            Start-PimLogin -Config $Config
            $script:ArmError = $null
            $script:SignedInNow = $true
            try { Get-PimArmToken -TenantId $Config.tenantId | Out-Null; return } catch { }
        }
        # Last resort for tenants that refuse the ARM exchange: the Azure CLI sign-in.
        if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw }
        Connect-PimAzure -Config $Config
        Get-PimArmToken -TenantId $Config.tenantId | Out-Null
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
    param(
        [Parameter(Mandatory)] [string] $PrincipalId,
        [double] $ProgressStart = 0,
        [double] $ProgressEnd = 100
    )
    Write-PimPhaseProgress -Status 'Reading Entra directory roles' -RangeStart $ProgressStart -RangeEnd $ProgressEnd -Done 0 -Total 2
    $filter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
    $onProgress = {
        param($done, $total)
        Write-PimPhaseProgress -Status 'Reading Entra directory roles' -RangeStart $ProgressStart -RangeEnd $ProgressEnd -Done $done -Total $total
    }
    $values = Get-PimManyValues (Invoke-PimGetMany -Requests @(
            @{ Api = 'graph'; Uri = "/roleManagement/directory/roleEligibilityScheduleInstances?`$filter=$filter&`$expand=roleDefinition" }
            @{ Api = 'graph'; Uri = "/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=$filter&`$expand=roleDefinition" }
        ) -OnProgress $onProgress)
    $eligible = $values[0]
    $assigned = $values[1]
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
    param(
        [Parameter(Mandatory)] [string] $PrincipalId,
        [double] $ProgressStart = 0,
        [double] $ProgressEnd = 100
    )
    Write-PimPhaseProgress -Status 'Reading PIM groups' -RangeStart $ProgressStart -RangeEnd $ProgressEnd -Done 0 -Total 2
    $filter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
    $onProgress = {
        param($done, $total)
        Write-PimPhaseProgress -Status 'Reading PIM groups' -RangeStart $ProgressStart -RangeEnd $ProgressEnd -Done $done -Total $total
    }
    $values = Get-PimManyValues (Invoke-PimGetMany -Requests @(
            @{ Api = 'graph'; Uri = "/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances?`$filter=$filter&`$expand=group" }
            @{ Api = 'graph'; Uri = "/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=$filter" }
        ) -OnProgress $onProgress)
    $eligible = $values[0]
    $assigned = $values[1]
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

function Get-PimAzureScopes {
    <# The tenant root ('' = management groups) plus every usable subscription. #>
    param([Parameter(Mandatory)] [string] $TenantId)
    $scopes = [System.Collections.Generic.List[string]]::new()
    $scopes.Add('')
    $subs = Get-PimValue (Invoke-PimArm -TenantId $TenantId -Method GET -Uri '/subscriptions?api-version=2022-12-01')
    foreach ($s in $subs) {
        if ((Get-PimProp $s 'state') -in 'Enabled', 'Warned', 'PastDue') { $scopes.Add("/subscriptions/$($s.subscriptionId)") }
    }
    return , $scopes.ToArray()
}

function Get-PimAzureItems {
    <# Azure resource role eligibilities across the tenant root (management groups) and every subscription. #>
    param(
        [Parameter(Mandatory)] [string] $TenantId,
        [double] $ProgressStart = 0,
        [double] $ProgressEnd = 100
    )
    $scopesEnd = $ProgressStart + (($ProgressEnd - $ProgressStart) * 0.15)
    Write-PimPhaseProgress -Status 'Listing Azure subscriptions' -RangeStart $ProgressStart -RangeEnd $scopesEnd -Done 0 -Total 1
    $api = "api-version=$script:ArmApiVersion&`$filter=asTarget()"
    $scopes = Get-PimAzureScopes -TenantId $TenantId

    # Two reads per scope, all sent at once: with several subscriptions this is the slowest part of status.
    $calls = @(foreach ($scope in $scopes) {
        @{ Api = 'arm'; TenantId = $TenantId; Uri = "$scope/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?$api" }
        @{ Api = 'arm'; TenantId = $TenantId; Uri = "$scope/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?$api" }
    })
    Write-PimPhaseProgress -Status "Reading Azure roles (0/$($calls.Count))" -RangeStart $scopesEnd -RangeEnd $ProgressEnd -Done 0 -Total $calls.Count
    $onProgress = {
        param($done, $total)
        Write-PimPhaseProgress -Status "Reading Azure roles ($done/$total)" -RangeStart $scopesEnd -RangeEnd $ProgressEnd -Done $done -Total $total
    }
    $values = Get-PimManyValues (Invoke-PimGetMany -Requests $calls -OnProgress $onProgress)
    $eligible = @{}
    $assigned = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $values.Count; $i += 2) {
        foreach ($e in $values[$i]) { $eligible[$e.id] = $e }
        foreach ($a in $values[$i + 1]) { $assigned.Add($a) }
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
        [string] $PrincipalId,
        [double] $ProgressStart = 0,
        [double] $ProgressEnd = 100
    )
    $items = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $sources = @($Config['sources'])
    $weights = @{ entra = 1; groups = 1; azure = 3 }
    $activeSources = @('entra', 'groups', 'azure' | Where-Object { $_ -in $sources })
    $totalWeight = 0
    foreach ($s in $activeSources) { $totalWeight += $weights[$s] }
    $cursor = $ProgressStart
    $span = $ProgressEnd - $ProgressStart

    if ('entra' -in $sources) {
        $next = $cursor + ($span * ($weights['entra'] / [double] $totalWeight))
        try { foreach ($i in @(Get-PimEntraItems -PrincipalId $PrincipalId -ProgressStart $cursor -ProgressEnd $next)) { $items.Add($i) } }
        catch { $warnings.Add("Directory roles unavailable: $(ConvertFrom-PimGraphError $_)") }
        $cursor = $next
    }
    if ('groups' -in $sources) {
        $next = $cursor + ($span * ($weights['groups'] / [double] $totalWeight))
        try { foreach ($i in @(Get-PimGroupItems -PrincipalId $PrincipalId -ProgressStart $cursor -ProgressEnd $next)) { $items.Add($i) } }
        catch { $warnings.Add("PIM groups unavailable: $(ConvertFrom-PimGraphError $_)") }
        $cursor = $next
    }
    if ('azure' -in $sources) {
        $next = $ProgressEnd
        try { foreach ($i in @(Get-PimAzureItems -TenantId $Config.tenantId -ProgressStart $cursor -ProgressEnd $next)) { $items.Add($i) } }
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
    param([string] $Name, [string] $Action, [string] $Status, $Hours, [string] $Code, [int] $ExitCode, $ActiveEnd = $null)
    $endText = if ($ActiveEnd -is [datetime] -or $ActiveEnd -is [datetimeoffset]) { ([datetimeoffset] $ActiveEnd).UtcDateTime.ToString('o') } elseif ($ActiveEnd) { [string] $ActiveEnd } else { $null }
    [pscustomobject]@{ Name = $Name; Action = $Action; Status = $Status; Hours = $Hours; Code = $Code; ExitCode = $ExitCode; ActiveEnd = $endText }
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
            $response = Send-PimRequest -Request $request -TenantId $TenantId
            $status = Get-PimResponseStatus $response
            $exit = if ($status -ieq 'PendingApproval') { $script:ExitCode.PendingApproval } else { $script:ExitCode.Ok }
            $activeEnd = $null
            if ($status -ine 'PendingApproval') {
                $activeEnd = Get-PimResponseEndTime $response
                if (-not $activeEnd) { $activeEnd = [datetime]::UtcNow.AddHours([double] $h).ToString('o') }
            }
            return New-PimResult $Item.Name 'activate' $status $h $null $exit $activeEnd
        }
        catch {
            if ($_.Exception -is [PimException]) { throw }
            $lastCode = ConvertFrom-PimGraphError $_
            if (Test-PimDurationRejected -Code $lastCode -Text (Get-PimErrorText $_)) { continue }
            if ($lastCode -eq 'RoleAssignmentExists') {
                return New-PimResult $Item.Name 'activate' 'AlreadyActive' $null $lastCode $script:ExitCode.Ok (Get-PimProp $Item 'ActiveEnd')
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
            return New-PimResult $Item.Name 'renew' $status $null $null $script:ExitCode.Ok (Get-PimProp $Item 'ActiveEnd')
        }
    }
}

#endregion

#region Pending approval requests

function Get-PimPendingRequests {
    <# Activation requests of the signed-in user that wait for an approver, across the profile's sources. #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Config,
        [AllowEmptyCollection()] [object[]] $Items = @(),
        [double] $ProgressStart = 0,
        [double] $ProgressEnd = 100
    )
    $requests = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $sources = @($Config['sources'])
    $pendingFilter = [uri]::EscapeDataString("status eq 'PendingApproval'")
    $weights = @{ entra = 1; groups = 1; azure = 3 }
    $activeSources = @('entra', 'groups', 'azure' | Where-Object { $_ -in $sources })
    $totalWeight = 0
    foreach ($s in $activeSources) { $totalWeight += $weights[$s] }
    $cursor = $ProgressStart
    $span = $ProgressEnd - $ProgressStart

    if ('entra' -in $sources) {
        $next = $cursor + ($span * ($weights['entra'] / [double] $totalWeight))
        Write-PimPhaseProgress -Status 'Reading pending requests' -RangeStart $cursor -RangeEnd $next -Done 0 -Total 1 -CurrentOperation 'Entra directory roles'
        try {
            foreach ($r in (Get-PimValue (Invoke-PimGraph GET "/roleManagement/directory/roleAssignmentScheduleRequests/filterByCurrentUser(on='principal')?`$filter=$pendingFilter"))) {
                $item = @($Items | Where-Object { $_.Kind -eq 'EntraRole' -and $_.Id -eq $r.roleDefinitionId }) | Select-Object -First 1
                $requests.Add([pscustomobject]@{
                        Kind = 'EntraRole'; Name = if ($item) { $item.Name } else { $r.roleDefinitionId }; Id = $r.id
                        Created = Get-PimProp $r 'createdDateTime'; Duration = Get-PimProp $r 'scheduleInfo' 'expiration' 'duration'
                        Justification = Get-PimProp $r 'justification'; Api = 'graph'
                        CancelUri = "/roleManagement/directory/roleAssignmentScheduleRequests/$($r.id)/cancel"
                    })
            }
        }
        catch { $warnings.Add("Directory role requests unavailable: $(ConvertFrom-PimGraphError $_)") }
        $cursor = $next
    }
    if ('groups' -in $sources) {
        $next = $cursor + ($span * ($weights['groups'] / [double] $totalWeight))
        Write-PimPhaseProgress -Status 'Reading pending requests' -RangeStart $cursor -RangeEnd $next -Done 0 -Total 1 -CurrentOperation 'PIM groups'
        try {
            foreach ($r in (Get-PimValue (Invoke-PimGraph GET "/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/filterByCurrentUser(on='principal')?`$filter=$pendingFilter"))) {
                $item = @($Items | Where-Object { $_.Kind -eq 'Group' -and $_.Id -eq $r.groupId -and $_.AccessId -eq $r.accessId }) | Select-Object -First 1
                $requests.Add([pscustomobject]@{
                        Kind = 'Group'; Name = if ($item) { $item.Name } else { "$($r.groupId) ($($r.accessId))" }; Id = $r.id
                        Created = Get-PimProp $r 'createdDateTime'; Duration = Get-PimProp $r 'scheduleInfo' 'expiration' 'duration'
                        Justification = Get-PimProp $r 'justification'; Api = 'graph'
                        CancelUri = "/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/$($r.id)/cancel"
                    })
            }
        }
        catch { $warnings.Add("PIM group requests unavailable: $(ConvertFrom-PimGraphError $_)") }
        $cursor = $next
    }
    if ('azure' -in $sources) {
        $scopesEnd = $cursor + (($ProgressEnd - $cursor) * 0.15)
        Write-PimPhaseProgress -Status 'Reading pending requests' -RangeStart $cursor -RangeEnd $scopesEnd -Done 0 -Total 1 -CurrentOperation 'Listing Azure subscriptions'
        try {
            $seen = @{}
            $calls = @(foreach ($scope in (Get-PimAzureScopes -TenantId $Config.tenantId)) {
                @{ Api = 'arm'; TenantId = $Config.tenantId; Uri = "$scope/providers/Microsoft.Authorization/roleAssignmentScheduleRequests?api-version=$script:ArmApiVersion&`$filter=asRequestor()" }
            })
            Write-PimPhaseProgress -Status "Reading pending requests (0/$($calls.Count))" -RangeStart $scopesEnd -RangeEnd $ProgressEnd -Done 0 -Total $calls.Count -CurrentOperation 'Azure roles'
            $onProgress = {
                param($done, $total)
                Write-PimPhaseProgress -Status "Reading pending requests ($done/$total)" -RangeStart $scopesEnd -RangeEnd $ProgressEnd -Done $done -Total $total -CurrentOperation 'Azure roles'
            }
            foreach ($result in (Invoke-PimGetMany -Requests $calls -OnProgress $onProgress)) {
                if ($result.Error) {
                    # Reading requests needs read access on the scope (the tenant root usually has none): skip it.
                    if ((ConvertFrom-PimGraphError $result.Error) -match 'InsufficientPermissions|AuthorizationFailed') { continue }
                    throw $result.Error
                }
                foreach ($r in (Get-PimValue $result.Response)) {
                    $p = $r.properties
                    if ((Get-PimProp $p 'status') -ne 'PendingApproval' -or $seen.ContainsKey($r.id)) { continue }
                    $seen[$r.id] = $true
                    $roleName = Get-PimProp $p 'expandedProperties' 'roleDefinition' 'displayName'
                    $scopeName = Get-PimProp $p 'expandedProperties' 'scope' 'displayName'
                    $requests.Add([pscustomobject]@{
                            Kind = 'AzureRole'; Name = "$roleName @ $scopeName"; Id = $r.name
                            Created = Get-PimProp $p 'createdOn'; Duration = Get-PimProp $p 'scheduleInfo' 'expiration' 'duration'
                            Justification = Get-PimProp $p 'justification'; Api = 'arm'
                            CancelUri = "$($r.id)/cancel?api-version=$script:ArmApiVersion"
                        })
                }
            }
        }
        catch {
            if ($_.Exception -is [PimException]) { throw }
            $warnings.Add("Azure role requests unavailable: $(ConvertFrom-PimGraphError $_)")
        }
    }
    Write-PimPhaseProgress -Status 'Reading pending requests' -RangeStart $ProgressStart -RangeEnd $ProgressEnd -Done 1 -Total 1
    return [pscustomobject]@{ Requests = $requests.ToArray(); Warnings = $warnings.ToArray() }
}

function Select-PimRequests {
    <# Requests matching a request id, else a name (exact first, then substring). Throws NoMatch. #>
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Requests,
        [Parameter(Mandatory)] [string[]] $Names
    )
    $selected = [System.Collections.Generic.List[object]]::new()
    foreach ($name in @($Names | Where-Object { $_ })) {
        $hits = @($Requests | Where-Object { $_.Id -ieq $name })
        if (-not $hits) { $hits = @($Requests | Where-Object { $_.Name -ieq $name }) }
        if (-not $hits) { $hits = @($Requests | Where-Object { $_.Name -ilike "*$name*" }) }
        if (-not $hits) {
            throw [PimException]::new("No pending request matches '$name'. List them with: pim requests", $script:ExitCode.Error, 'NoMatch')
        }
        foreach ($hit in $hits) { if (-not $selected.Contains($hit)) { $selected.Add($hit) } }
    }
    return , $selected.ToArray()
}

function Invoke-PimCancelRequest {
    param([Parameter(Mandatory)] $Request, [string] $TenantId)
    try {
        if ($Request.Api -eq 'arm') { Invoke-PimArm -TenantId $TenantId -Method POST -Uri $Request.CancelUri | Out-Null }
        else { Invoke-PimGraph -Method POST -Uri $Request.CancelUri | Out-Null }
        return New-PimResult $Request.Name 'cancel' 'Canceled' $null $null $script:ExitCode.Ok
    }
    catch {
        if ($_.Exception -is [PimException]) { throw }
        $code = ConvertFrom-PimGraphError $_
        return New-PimResult $Request.Name 'cancel' 'Failed' $null $code (Get-PimErrorExitCode $code)
    }
}

#endregion

#region Local state (statusline cache; no secrets)

function Get-PimStatePath {
    param([Parameter(Mandatory)] [string] $ProfileName)
    $dir = Join-Path (Split-Path -Parent (Get-PimConfigPath)) 'state'
    return Join-Path $dir "$ProfileName.json"
}

function Read-PimState {
    param([Parameter(Mandatory)] [string] $ProfileName)
    $path = Get-PimStatePath $ProfileName
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try { return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json } catch { return $null }
}

function Save-PimState {
    <# Records the activation state of the profile items, read later by `pim status -Short` without network calls. #>
    param(
        [Parameter(Mandatory)] [string] $ProfileName,
        [AllowEmptyCollection()] [object[]] $Items = @(),
        [switch] $LoginRequired,
        [datetime] $Now = [datetime]::UtcNow
    )
    $path = Get-PimStatePath $ProfileName
    $dir = Split-Path -Parent $path
    try { if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null } }
    catch { Write-Verbose "State cache unavailable: $($_.Exception.Message)"; return }
    $rows = @(foreach ($i in $Items) {
            [ordered]@{
                kind      = $i.Kind
                name      = $i.Name
                active    = [bool] $i.Active
                permanent = [bool] $i.Permanent
                activeEnd = if ($i.ActiveEnd) { ([datetimeoffset] $i.ActiveEnd).UtcDateTime.ToString('o') } else { $null }
            }
        })
    try {
        [ordered]@{ profile = $ProfileName; updatedAt = $Now.ToString('o'); loginRequired = [bool] $LoginRequired; items = $rows } |
            ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $path -Encoding utf8 -ErrorAction Stop
    }
    catch { Write-Verbose "State cache unavailable: $($_.Exception.Message)" }
}

function Set-PimStateLoginRequired {
    <# Marks the profile as needing a sign-in (or clears the mark), keeping the recorded items. #>
    param([Parameter(Mandatory)] [string] $ProfileName, [bool] $Value = $true)
    $state = Read-PimState $ProfileName
    $items = if ($state -and $state.items) {
        @($state.items | ForEach-Object { [pscustomobject]@{ Kind = $_.kind; Name = $_.name; Active = $_.active; Permanent = $_.permanent; ActiveEnd = $_.activeEnd } })
    }
    else { @() }
    Save-PimState -ProfileName $ProfileName -Items $items -LoginRequired:$Value
}

function Update-PimItemsFromResults {
    <# Applies activation results to the item list (for the state cache) without another inventory call. #>
    param(
        [AllowEmptyCollection()] [object[]] $Items = @(),
        [AllowEmptyCollection()] [object[]] $Results = @(),
        [datetime] $Now = [datetime]::UtcNow
    )
    $copy = @($Items | ForEach-Object { $_.PSObject.Copy() })
    foreach ($r in $Results) {
        $item = @($copy | Where-Object { $_.Name -eq $r.Name }) | Select-Object -First 1
        if (-not $item) { continue }
        if ($r.Action -eq 'deactivate' -and $r.ExitCode -eq 0) { $item.Active = $false; $item.ActiveEnd = $null }
        elseif ($r.Action -eq 'activate' -and $r.Status -in 'Provisioned', 'Granted', 'PendingProvisioning', 'PendingScheduleCreation' -and $r.Hours) {
            $item.Active = $true
            $item.ActiveStart = $Now.ToString('o')
            $hasActiveEnd = ($r.PSObject.Properties.Name -contains 'ActiveEnd') -and $r.ActiveEnd
            $item.ActiveEnd = if ($hasActiveEnd -and -not $PSBoundParameters.ContainsKey('Now')) { $r.ActiveEnd } else { $Now.AddHours([double] $r.Hours).ToString('o') }
        }
    }
    return , $copy
}

function Format-PimDuration {
    param([Parameter(Mandatory)] [int] $Minutes)
    if ($Minutes -lt 60) { return "${Minutes}m" }
    return '{0}h{1:00}m' -f [math]::Floor($Minutes / 60), ($Minutes % 60)
}

function Format-PimShortStatus {
    <# One line for statuslines: "<profile>: <item> <time left>, ...", computed from the state cache. #>
    param([Parameter(Mandatory)] [string] $ProfileName, $State, [datetime] $Now = [datetime]::UtcNow)
    if (-not $State) { return "${ProfileName}: no data (run pim status)" }
    if ($State.loginRequired) { return "${ProfileName}: sign-in needed" }
    $parts = @(foreach ($i in @($State.items)) {
            if (-not $i.active) { continue }
            if ($i.permanent) { "$($i.name) permanent"; continue }
            $left = Get-PimRemainingMinutes -EndDateTime $i.activeEnd -Now $Now
            if ($null -ne $left -and $left -gt 0) { "$($i.name) $(Format-PimDuration $left)" }
        })
    if (-not $parts) { return "${ProfileName}: none active" }
    return "${ProfileName}: $($parts -join ', ')"
}

#endregion

#region Auto-renew (foreground; a fixed number of renewals, never open-ended)

function Get-PimAutoRenewWakeTime {
    <# When the next renewal is due: LeadMinutes before the first activation ends. $null when nothing time-bound is active. #>
    param(
        [AllowEmptyCollection()] [object[]] $Items = @(),
        [int] $LeadMinutes = $script:AutoRenewLeadMinutes,
        [datetime] $Now = [datetime]::UtcNow
    )
    $ends = @($Items | Where-Object { $_.Active -and -not $_.Permanent -and $_.ActiveEnd } |
            ForEach-Object { ([datetimeoffset] $_.ActiveEnd).UtcDateTime })
    if (-not $ends) { return $null }
    $wake = ($ends | Measure-Object -Minimum).Minimum.AddMinutes(-$LeadMinutes)
    if ($wake -lt $Now) { return $Now }
    return $wake
}

function Wait-PimUntil {
    <# Sleeps in short steps until the UTC time, so a computer that slept still wakes up on time. #>
    param([Parameter(Mandatory)] [datetime] $Time)
    while ([datetime]::UtcNow -lt $Time) {
        Invoke-PimUiPump
        $seconds = [math]::Min(30, [math]::Max(1, [math]::Ceiling(($Time - [datetime]::UtcNow).TotalSeconds)))
        Start-Sleep -Seconds $seconds
    }
}

function Get-PimAutoRenewTargets {
    <# Reconnects the profile (signing in interactively when needed) and returns its principal and the watched items. #>
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config, [Parameter(Mandatory)] [string[]] $Names)
    try { Connect-Pim -Config $Config }
    catch {
        if (-not ($_.Exception -is [PimException] -and $_.Exception.ExitCode -in 2, 3)) { throw }
        $previous = $script:LoginOptions.Notify
        $script:LoginOptions.Notify = $true
        try { Connect-Pim -Config $Config -Interactive -Force }
        finally { $script:LoginOptions.Notify = $previous }
    }
    $principal = Get-PimPrincipal -Config $Config
    $inventory = Get-PimItems -Config $Config -PrincipalId $principal.Id
    $targets = @(Select-PimTargets -Items @($inventory.Items) -Names $Names -AutoActivate @())
    return [pscustomobject]@{ Principal = $principal; Items = @($inventory.Items); Targets = $targets }
}

function Invoke-PimAutoRenew {
    <#
        Keeps the given items active for a fixed number of extra renewals per profile, then returns.
        Each renewal re-activates the items for the same hours as the initial activation, LeadMinutes before
        they end. Runs in the calling process: no scheduled task and no background process.
        Contexts: @{ Config; Names; Hours; Justification; ExpectedEnd }. ExpectedEnd (UTC) is when the activation
        that was just requested should end; it is used while a new activation does not show in the inventory yet.
        OnCycle receives one result per renewal.
    #>
    param(
        [Parameter(Mandatory)] [object[]] $Contexts,
        [ValidateRange(1, 24)] [int] $Renewals = 1,
        [int] $LeadMinutes = $script:AutoRenewLeadMinutes,
        [scriptblock] $OnCycle
    )
    $state = @(foreach ($ctx in $Contexts) {
            $expected = if ($ctx['ExpectedEnd']) { ([datetimeoffset] $ctx['ExpectedEnd']).UtcDateTime } else { $null }
            [pscustomobject]@{ Ctx = $ctx; Left = $Renewals; Done = 0; Stopped = $null; Wake = $null; NotBefore = $null; ExpectedEnd = $expected }
        })
    $summary = [System.Collections.Generic.List[object]]::new()
    while ($true) {
        $open = @($state | Where-Object { $_.Left -gt 0 -and -not $_.Stopped })
        if (-not $open) { break }
        foreach ($s in $open) {
            if ($s.Wake) { continue }
            try {
                $t = Get-PimAutoRenewTargets -Config $s.Ctx.Config -Names $s.Ctx.Names
                $s.Wake = Get-PimAutoRenewWakeTime -Items $t.Targets -LeadMinutes $LeadMinutes
                if (-not $s.Wake -and $s.ExpectedEnd -and $s.ExpectedEnd -gt [datetime]::UtcNow) {
                    # Still provisioning: plan the renewal from the requested end time.
                    $s.Wake = $s.ExpectedEnd.AddMinutes(-$LeadMinutes)
                    if ($s.Wake -lt [datetime]::UtcNow) { $s.Wake = [datetime]::UtcNow }
                }
                if (-not $s.Wake) { $s.Stopped = 'NothingActive' }
                elseif ($s.NotBefore -and $s.Wake -lt $s.NotBefore) { $s.Wake = $s.NotBefore }
            }
            catch { $s.Stopped = "Error: $($_.Exception.Message)" }
        }
        $waiting = @($state | Where-Object { $_.Left -gt 0 -and -not $_.Stopped -and $_.Wake })
        if (-not $waiting) { break }
        $next = ($waiting | ForEach-Object { $_.Wake } | Measure-Object -Minimum).Minimum
        Complete-PimProgress
        if ($OnCycle) {
            & $OnCycle @{ ok = $true; code = 0; waiting = $true; nextRenewal = $next.ToString('o'); message = "Auto-renew: next renewal at $($next.ToLocalTime().ToString('HH:mm')) ($(@($waiting | ForEach-Object { "$($_.Ctx.Config.name) $($_.Left) left" }) -join ', ')). Ctrl+C stops it." }
        }
        Wait-PimUntil -Time $next
        foreach ($s in @($waiting | Where-Object { $_.Wake -le $next })) {
            $config = $s.Ctx.Config
            $s.Wake = $null
            try {
                $t = Get-PimAutoRenewTargets -Config $config -Names $s.Ctx.Names
                $results = @(foreach ($item in $t.Targets) {
                        $principalId = if ($item.PSObject.Properties.Name -contains 'PrincipalId' -and $item.PrincipalId) { $item.PrincipalId } else { $t.Principal.Id }
                        Invoke-PimRenew -Item $item -PrincipalId $principalId -Hours $s.Ctx.Hours -Justification $s.Ctx.Justification -ThresholdMinutes ($LeadMinutes + 1) -TenantId $config.tenantId
                    })
                $renewed = @($results | Where-Object { $_.Action -eq 'activate' -and $_.ExitCode -in 0, $script:ExitCode.PendingApproval -and $_.Status -ne 'AlreadyActive' })
                if ($renewed) {
                    $s.Left--; $s.Done++
                    $s.ExpectedEnd = [datetime]::UtcNow.AddHours([double] $s.Ctx.Hours)
                    # The new activation is not due before its own lead time, even if the inventory lags behind.
                    $s.NotBefore = $s.ExpectedEnd.AddMinutes(-$LeadMinutes - 2)
                }
                else { $s.NotBefore = [datetime]::UtcNow.AddMinutes(1) }   # nothing was due yet: never spin
                Save-PimState -ProfileName $config.name -Items (Update-PimItemsFromResults -Items $t.Items -Results $results)
                $worst = [int] (($results | Measure-Object -Property ExitCode -Maximum).Maximum)
                if ($OnCycle) {
                    & $OnCycle @{ ok = ($worst -eq 0); code = $worst; profile = $config.name; renewal = $s.Done; renewalsLeft = $s.Left; results = $results }
                }
                if ($worst -notin 0, $script:ExitCode.PendingApproval) { $s.Stopped = "Renewal failed (exit $worst)" }
            }
            catch {
                $code = if ($_.Exception -is [PimException]) { $_.Exception.ExitCode } else { $script:ExitCode.Error }
                if ($code -in 2, 3) { Set-PimStateLoginRequired -ProfileName $config.name }
                $s.Stopped = "Error: $($_.Exception.Message)"
            }
        }
    }
    foreach ($s in $state) {
        $summary.Add([pscustomobject]@{ Profile = $s.Ctx.Config.name; Renewals = $s.Done; Left = $s.Left; Stopped = $s.Stopped })
    }
    return , $summary.ToArray()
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
