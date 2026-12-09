#Requires -Version 7.2
<#
.SYNOPSIS
    Activate and renew Microsoft Entra PIM assignments (directory roles, PIM for Groups, Azure resource roles)
    from the console, across several tenants and accounts (profiles).

.DESCRIPTION
    Commands:
      setup       Guided setup: finds the tenant from your e-mail, signs in and picks what to renew.
      tenant      Identify a tenant (id and name) from an e-mail, domain or GUID. No sign-in needed.
      status      List eligible items and their activation state (default).
                  -Short prints one line for statuslines from the local cache (no network); add -Refresh to query first.
      login       Sign in for the profile. Opens the browser (-DeviceCode for a code, -NoBrowser to only print it).
                  For agents: `login -NoWait` returns a device code at once; `login -Wait [-TimeoutSeconds n]` finishes it.
      activate    Activate eligible items. Without names: profile autoActivate, else all.
      renew       Activate inactive items and re-activate those expiring within the threshold.
      deactivate  Deactivate active items.
      daily       login (only if needed) + renew. Used by the logon task.
      requests    List your activation requests that wait for an approver.
      cancel      Cancel pending requests by name or request id.

    -AutoRenew (activate, renew, daily) keeps this terminal open and renews the items once more, for the same
    hours, 10 minutes before they end. -Renewals N (1-24) renews N times. It never renews without an end.
    -Notify shows a desktop notification when a sign-in is needed.
      profiles    List configured profiles.
      init        Create or update a profile without prompts.
      logout      Delete the stored Graph sign-in of the profile (-Profile) or of every profile.
      update      Update pim-cli to the latest version.
      guide       Print the instructions for coding agents.

    -Profile <name> selects a profile (default: the configured default). -All runs status/renew/daily on every profile.
    Exit codes: 0 ok, 1 error, 2 sign-in required, 3 MFA required, 4 pending approval.

.EXAMPLE
    pim setup
    pim tenant user@contoso.com
    pim init -Profile contoso -TenantId contoso.com -Account user@contoso.com -AutoActivate "Global Reader" -Default
    pim status -Profile contoso -Json
    pim activate "Global Reader" -Hours 4 -Reason "Ticket 123"
    pim renew -All -ThresholdMinutes 90
    pim activate "Global Reader" -Hours 4 -AutoRenew
    pim renew -AutoRenew -Renewals 2
    pim status -Short -All
    pim requests
    pim cancel "Global Reader"
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('setup', 'tenant', 'status', 'login', 'activate', 'renew', 'deactivate', 'daily', 'requests', 'cancel', 'profiles', 'init', 'logout', 'update', 'guide', 'help')]
    [string] $Command = 'status',

    [Parameter(Position = 1, ValueFromRemainingArguments)]
    [string[]] $Name,

    [Alias('P')] [string] $Profile,
    [switch] $All,
    [double] $Hours,
    [string] $Reason,
    [int] $ThresholdMinutes,
    [string] $TenantId,
    [string] $Account,
    # Lists also accept one comma-separated string: the pim shims call pwsh -File, which does not parse arrays.
    [string[]] $Sources,
    [string[]] $AutoActivate,
    [string] $ClientId,
    [switch] $Default,
    [switch] $NoWait,
    [switch] $Wait,
    [int] $TimeoutSeconds = 0,
    [switch] $Json,
    [switch] $Force,
    # Auto-renew: one extra renewal by default; -Renewals sets how many (and implies -AutoRenew).
    [switch] $AutoRenew,
    [ValidateRange(1, 24)] [int] $Renewals = 1,
    [switch] $Short,
    [switch] $Refresh,
    [switch] $Notify,
    [switch] $DeviceCode,
    [switch] $NoBrowser,
    [ValidateSet('file', 'dpapi')] [string] $TokenStore,
    [ValidateSet('browser', 'devicecode')] [string] $LoginMethod
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PimCli.psm1') -Force

function Write-PimOutput {
    param([Parameter(Mandatory)] [object[]] $Results, [switch] $Compress)
    Complete-PimProgress
    if ($Json) {
        if ($Results.Count -eq 1) { $Results[0] | ConvertTo-Json -Depth 6 -Compress:$Compress } else { , $Results | ConvertTo-Json -Depth 6 -Compress:$Compress }
        return
    }
    foreach ($r in $Results) {
        $header = if ($r['profile']) { "[$($r.profile)] " } else { '' }
        if ($r['message']) { Write-Host "$header$($r.message)" -ForegroundColor $(if ($r.ok) { 'Gray' } else { 'Red' }) }
        if ($r['items']) {
            $r.items | Select-Object Kind, Name, Active,
            @{ n = 'MinutesLeft'; e = { if ($_.Permanent) { 'permanent' } elseif ($_.Active) { Get-PimRemainingMinutes $_.ActiveEnd } } },
            @{ n = 'ExpiresAt'; e = { if ($_.Permanent) { 'permanent' } elseif ($_.Active) { Format-PimLocalTime $_.ActiveEnd } } },
            @{ n = 'EligibleUntil'; e = { if ($_.EligibilityEnd) { ([datetimeoffset] $_.EligibilityEnd).ToLocalTime().ToString('yyyy-MM-dd') } else { 'permanent' } } } |
            Format-Table -AutoSize | Out-Host
        }
        if ($r['results']) {
            $r.results | Select-Object Name, Action, Status, Hours,
            @{ n = 'MinutesLeft'; e = { if ($_.PSObject.Properties.Name -contains 'ActiveEnd' -and $_.ActiveEnd) { Get-PimRemainingMinutes $_.ActiveEnd } } },
            @{ n = 'ExpiresAt'; e = { if ($_.PSObject.Properties.Name -contains 'ActiveEnd' -and $_.ActiveEnd) { Format-PimLocalTime $_.ActiveEnd } } },
            Code | Format-Table -AutoSize | Out-Host
        }
        if ($r['requests']) { $r.requests | Select-Object Kind, Name, Id, Duration, Created | Format-Table -AutoSize | Out-Host }
        if ($r['profiles']) { $r.profiles | Format-Table -AutoSize | Out-Host }
        if ($r['tenants']) { $r.tenants | Select-Object Input, Name, TenantId, Domain, NamespaceType | Format-Table -AutoSize | Out-Host }
        if ($r['next']) { Write-Host ''; Write-Host 'Next:'; foreach ($line in $r.next) { Write-Host "  $line" } }
        foreach ($w in @($r['warnings'])) { if ($w) { Write-Warning "$header$w" } }
    }
}

function New-ErrorResult {
    param($ErrorRecord, [string] $ProfileName)
    $ex = $ErrorRecord.Exception
    $code = if ($ex.PSObject.Properties.Name -contains 'ExitCode') { $ex.ExitCode } else { $null }
    $errorCode = if ($ex.PSObject.Properties.Name -contains 'Code') { $ex.Code } else { ConvertFrom-PimGraphError $ErrorRecord }
    if ($null -eq $code) { $code = Get-PimErrorExitCode $errorCode }
    @{ ok = $false; code = [int] $code; profile = $ProfileName; error = $errorCode; message = "ERROR [$errorCode]: $($ex.Message)" }
}

function Invoke-ProfileCommand {
    param([Parameter(Mandatory)] [string] $ProfileName)
    $config = Get-PimConfig -Profile $ProfileName
    try { return Invoke-ProfileCommandCore -Config $config }
    catch {
        # Statuslines show "sign-in needed" until the next successful sign-in.
        if ($_.Exception.PSObject.Properties.Name -contains 'ExitCode' -and $_.Exception.ExitCode -in 2, 3) {
            try { Set-PimStateLoginRequired -ProfileName $config.name } catch { }
        }
        throw
    }
}

function Invoke-ProfileCommandCore {
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Config)
    $config = $Config
    $hours = if ($script:HoursGiven) { $script:Hours } else { [double] $config.defaultHours }
    $reason = if ($script:Reason) { $script:Reason } else { $config.justification }
    $threshold = if ($script:ThresholdGiven) { $script:ThresholdMinutes } else { [int] $config.renewThresholdMinutes }
    $interactive = ($Command -eq 'daily' -or $script:InteractiveConnect)

    switch ($Command) {
        'login' {
            $profileArg = "-Profile $($config.name)"
            if ($NoWait) {
                # Agents: get the code now, finish later with `pim login -Wait` (any process).
                $device = Start-PimPendingLogin -Config $config
                $who = if ($config.account) { " as $($config.account)" } else { '' }
                $helped = @()
                if (-not $NoBrowser) {
                    if (Copy-PimText $device.UserCode) { $helped += 'The code is on the clipboard.' }
                    if (Open-PimUrl $device.VerificationUri) { $helped += 'The sign-in page is open in the browser.' }
                }
                $helpText = if ($helped) { ' ' + ($helped -join ' ') } else { '' }
                return @{
                    ok              = $true
                    code            = 0
                    profile         = $config.name
                    pending         = $true
                    userCode        = $device.UserCode
                    verificationUri = $device.VerificationUri
                    expiresAt       = $device.ExpiresOn.ToString('o')
                    message         = "Open $($device.VerificationUri) and enter the code $($device.UserCode) to sign in$who. The code expires at $($device.ExpiresOn.ToLocalTime().ToString('HH:mm')).$helpText Then run: pim login -Wait $profileArg."
                }
            }
            if ($Wait) {
                $done = Complete-PimPendingLogin -Config $config -TimeoutSeconds $TimeoutSeconds
                if (-not $done) {
                    return @{ ok = $false; code = 2; profile = $config.name; pending = $true; error = 'LoginPending'; message = "Still waiting for the code to be entered. Run again: pim login -Wait $profileArg" }
                }
                Set-PimStateLoginRequired -ProfileName $config.name -Value $false
                $principal = Get-PimPrincipal -Config $config
                return @{ ok = $true; code = 0; profile = $config.name; account = $principal.Upn; message = "Signed in as $($principal.Upn)." }
            }
            Connect-Pim -Config $config -Interactive -Force:$Force
            Set-PimStateLoginRequired -ProfileName $config.name -Value $false
            $principal = Get-PimPrincipal -Config $config
            return @{ ok = $true; code = 0; profile = $config.name; account = $principal.Upn; message = "Signed in as $($principal.Upn)." }
        }
        'status' {
            if ($Short -and -not $Refresh) {
                return @{ ok = $true; code = 0; profile = $config.name; short = (Format-PimShortStatus -ProfileName $config.name -State (Read-PimState $config.name)) }
            }
            Write-PimPhaseProgress -Status 'Connecting' -RangeStart 0 -RangeEnd 10 -Done 0 -Total 1
            Connect-Pim -Config $config -Interactive:$interactive
            if (Get-PimProp (Read-PimState $config.name) 'loginRequired') { Set-PimStateLoginRequired -ProfileName $config.name -Value $false }
            Write-PimPhaseProgress -Status 'Identifying account' -RangeStart 10 -RangeEnd 15 -Done 0 -Total 1
            $principal = Get-PimPrincipal -Config $config
            $inv = Get-PimItems -Config $config -PrincipalId $principal.Id -ProgressStart 15 -ProgressEnd 95
            Write-PimPhaseProgress -Status 'Saving state' -RangeStart 95 -RangeEnd 100 -Done 0 -Total 1
            Save-PimState -ProfileName $config.name -Items @($inv.Items)
            Write-PimPhaseProgress -Status 'Done' -RangeStart 95 -RangeEnd 100 -Done 1 -Total 1
            if ($Short) {
                return @{ ok = $true; code = 0; profile = $config.name; short = (Format-PimShortStatus -ProfileName $config.name -State (Read-PimState $config.name)) }
            }
            return @{ ok = $true; code = 0; profile = $config.name; account = $principal.Upn; items = @($inv.Items); warnings = @($inv.Warnings); message = "Account: $($principal.Upn) | tenant $($config.tenantId)" }
        }
        'requests' {
            Write-PimPhaseProgress -Status 'Connecting' -RangeStart 0 -RangeEnd 10 -Done 0 -Total 1
            Connect-Pim -Config $config -Interactive:$interactive
            if (Get-PimProp (Read-PimState $config.name) 'loginRequired') { Set-PimStateLoginRequired -ProfileName $config.name -Value $false }
            Write-PimPhaseProgress -Status 'Identifying account' -RangeStart 10 -RangeEnd 15 -Done 0 -Total 1
            $principal = Get-PimPrincipal -Config $config
            $inv = Get-PimItems -Config $config -PrincipalId $principal.Id -ProgressStart 15 -ProgressEnd 65
            $pending = Get-PimPendingRequests -Config $config -Items @($inv.Items) -ProgressStart 65 -ProgressEnd 100
            $message = if ($pending.Requests) { "$(@($pending.Requests).Count) request(s) wait for approval. Cancel with: pim cancel `"<name or id>`"" } else { 'No requests wait for approval.' }
            return @{ ok = $true; code = 0; profile = $config.name; account = $principal.Upn; requests = @($pending.Requests); warnings = @($inv.Warnings) + @($pending.Warnings); message = $message }
        }
        'cancel' {
            if (-not $Name) { throw 'Name the request to cancel (or its id). List them with: pim requests' }
            Write-PimPhaseProgress -Status 'Connecting' -RangeStart 0 -RangeEnd 10 -Done 0 -Total 1
            Connect-Pim -Config $config -Interactive:$interactive
            if (Get-PimProp (Read-PimState $config.name) 'loginRequired') { Set-PimStateLoginRequired -ProfileName $config.name -Value $false }
            Write-PimPhaseProgress -Status 'Identifying account' -RangeStart 10 -RangeEnd 15 -Done 0 -Total 1
            $principal = Get-PimPrincipal -Config $config
            $inv = Get-PimItems -Config $config -PrincipalId $principal.Id -ProgressStart 15 -ProgressEnd 45
            $pending = Get-PimPendingRequests -Config $config -Items @($inv.Items) -ProgressStart 45 -ProgressEnd 75
            $chosen = Select-PimRequests -Requests @($pending.Requests) -Names $Name
            $results = @(for ($i = 0; $i -lt $chosen.Count; $i++) {
                    $r = $chosen[$i]
                    Write-PimPhaseProgress -Status "Canceling $($r.Name) ($($i + 1)/$($chosen.Count))" -RangeStart 75 -RangeEnd 100 -Done $i -Total $chosen.Count
                    Invoke-PimCancelRequest -Request $r -TenantId $config.tenantId
                })
            Write-PimPhaseProgress -Status 'Done' -RangeStart 75 -RangeEnd 100 -Done 1 -Total 1
            $worst = [int] (($results | Measure-Object -Property ExitCode -Maximum).Maximum)
            return @{ ok = ($worst -eq 0); code = $worst; profile = $config.name; account = $principal.Upn; results = $results; warnings = @($pending.Warnings) }
        }
        default {
            Write-PimPhaseProgress -Status 'Connecting' -RangeStart 0 -RangeEnd 10 -Done 0 -Total 1
            Connect-Pim -Config $config -Interactive:$interactive
            if (Get-PimProp (Read-PimState $config.name) 'loginRequired') { Set-PimStateLoginRequired -ProfileName $config.name -Value $false }
            Write-PimPhaseProgress -Status 'Identifying account' -RangeStart 10 -RangeEnd 15 -Done 0 -Total 1
            $principal = Get-PimPrincipal -Config $config
            $inv = Get-PimItems -Config $config -PrincipalId $principal.Id -ProgressStart 15 -ProgressEnd 60
            $items = @($inv.Items)
            if ($Command -eq 'deactivate') { $items = @($items | Where-Object { $_.Active -and -not $_.Permanent }) }
            if (-not $items) {
                Write-PimPhaseProgress -Status 'Done' -RangeStart 60 -RangeEnd 100 -Done 1 -Total 1
                return @{ ok = $true; code = 0; profile = $config.name; account = $principal.Upn; results = @(); warnings = @($inv.Warnings); message = 'Nothing to do: no matching eligible items.' }
            }
            $targets = Select-PimTargets -Items $items -Names $Name -AutoActivate $config.autoActivate
            $verb = switch ($Command) {
                'activate' { 'Activating' }
                'deactivate' { 'Deactivating' }
                default { 'Renewing' }
            }
            $results = @(for ($i = 0; $i -lt $targets.Count; $i++) {
                    $item = $targets[$i]
                    Write-PimPhaseProgress -Status "$verb $($item.Name) ($($i + 1)/$($targets.Count))" -RangeStart 60 -RangeEnd 98 -Done $i -Total $targets.Count
                    # Azure role requests must use the principal id recorded on the eligibility.
                    $principalId = if ($item.PSObject.Properties.Name -contains 'PrincipalId' -and $item.PrincipalId) { $item.PrincipalId } else { $principal.Id }
                    switch ($Command) {
                        'activate' {
                            if ($item.Active) { New-PimResult $item.Name 'activate' 'AlreadyActive' $null $null 0 (Get-PimProp $item 'ActiveEnd') }
                            else { Invoke-PimActivate -Item $item -PrincipalId $principalId -Hours $hours -Justification $reason -TenantId $config.tenantId }
                        }
                        'deactivate' { Invoke-PimDeactivate -Item $item -PrincipalId $principalId -TenantId $config.tenantId }
                        default { Invoke-PimRenew -Item $item -PrincipalId $principalId -Hours $hours -Justification $reason -ThresholdMinutes $threshold -TenantId $config.tenantId }
                    }
                })
            $worst = [int] (($results | Measure-Object -Property ExitCode -Maximum).Maximum)
            Write-PimPhaseProgress -Status 'Saving state' -RangeStart 98 -RangeEnd 100 -Done 0 -Total 1
            Save-PimState -ProfileName $config.name -Items (Update-PimItemsFromResults -Items @($inv.Items) -Results $results)
            Write-PimPhaseProgress -Status 'Done' -RangeStart 98 -RangeEnd 100 -Done 1 -Total 1
            if ($script:AutoRenewOn -and $Command -ne 'deactivate') {
                $script:AutoRenewContexts.Add(@{ Config = $config; Names = @($targets | ForEach-Object { $_.Name }); Hours = $hours; Justification = $reason; ExpectedEnd = [datetime]::UtcNow.AddHours($hours) })
            }
            return @{ ok = ($worst -eq 0); code = $worst; profile = $config.name; account = $principal.Upn; results = $results; warnings = @($inv.Warnings) }
        }
    }
}

$script:ArchiveUrl = 'https://github.com/niusnet/pim-cli/archive/refs/heads/main.zip'

function Read-PimValue {
    <# Prompts the user. With -Json (agents) it fails instead, so automation never blocks on input. #>
    param([Parameter(Mandatory)] [string] $Prompt)
    if ($Json) { throw "Missing input: $Prompt. Pass it as a parameter (see: pim help)." }
    Complete-PimProgress
    $value = Read-Host $Prompt
    if (-not $value) { throw "No value entered for: $Prompt." }
    return $value.Trim()
}

function Format-PimTenant {
    param($Tenant)
    $label = if ($Tenant.Name) { $Tenant.Name } elseif ($Tenant.Domain) { $Tenant.Domain } else { 'tenant' }
    return "$label ($($Tenant.TenantId))"
}

function Invoke-PimSetup {
    # 1. Account and tenant: the tenant comes from the e-mail domain unless another one is given.
    $account = if ($Account) { $Account.Trim() } else { Read-PimValue 'Work account (e-mail)' }
    Write-PimPhaseProgress -Status 'Resolving tenant' -RangeStart 0 -RangeEnd 15 -Done 0 -Total 1
    $tenant = Resolve-PimTenant $(if ($TenantId) { $TenantId } else { $account })
    Complete-PimProgress
    Write-Host "Tenant: $(Format-PimTenant $tenant)"
    if (-not $TenantId -and -not $Json) {
        Complete-PimProgress
        $other = Read-Host 'Press Enter to use it, or type another domain or tenant GUID (for example a client tenant where you are a guest)'
        if ($other) {
            Write-PimPhaseProgress -Status 'Resolving tenant' -RangeStart 0 -RangeEnd 15 -Done 0 -Total 1
            $tenant = Resolve-PimTenant $other
            Complete-PimProgress
            Write-Host "Tenant: $(Format-PimTenant $tenant)"
        }
    }

    # 2. Profile name: reuse the profile for this tenant and account, else suggest one from the domain.
    $existing = Find-PimProfileByTenant -TenantId $tenant.TenantId -Account $account
    $profileName = if ($Profile) { $Profile }
    elseif ($existing) { $existing }
    else {
        $suggested = Get-PimSuggestedProfileName -Domain $tenant.Domain -TenantName $tenant.Name -Existing @(Get-PimProfileNames)
        Complete-PimProgress
        $answer = if ($Json) { $null } else { Read-Host "Profile name [$suggested]" }
        if ($answer) { $answer.Trim() } else { $suggested }
    }

    # 3. Sources: Entra roles and PIM groups always; Azure resource roles only on request (needs Azure CLI).
    $selectedSources = if ($Sources) { @($Sources) }
    else {
        $list = @('entra', 'groups')
        if (-not $Json -and (Get-Command az -ErrorAction SilentlyContinue)) {
            Complete-PimProgress
            $azAnswer = Read-Host 'Also manage Azure resource roles on subscriptions (uses the Azure CLI sign-in)? [y/N]'
            if ($azAnswer -match '^(y|s)') { $list += 'azure' }
        }
        $list
    }

    $settings = [ordered]@{ tenantId = $tenant.TenantId; account = $account; sources = $selectedSources }
    if ($ClientId) { $settings.clientId = $ClientId }
    if ($Reason) { $settings.justification = $Reason }
    if ($script:HoursGiven) { $settings.defaultHours = $Hours }
    Save-PimProfile -Name $profileName -Settings $settings -MakeDefault:$Default | Out-Null
    $config = Get-PimConfig -Profile $profileName

    # 4. Sign in and read what the account can activate.
    Set-PimProgressProfile -ProfileName $profileName
    Write-PimPhaseProgress -Status 'Connecting' -RangeStart 15 -RangeEnd 30 -Done 0 -Total 1
    Connect-Pim -Config $config -Interactive -Force:$Force
    Write-PimPhaseProgress -Status 'Identifying account' -RangeStart 30 -RangeEnd 40 -Done 0 -Total 1
    $principal = Get-PimPrincipal -Config $config
    Complete-PimProgress
    Write-Host "Signed in as $($principal.Upn)."
    if (Test-PimGraphSources $config) {
        try {
            $org = Get-PimOrganization
            if ($org) { Write-Host "Organization: $($org.Name)" }
        }
        catch { }
    }
    $inventory = Get-PimItems -Config $config -PrincipalId $principal.Id -ProgressStart 40 -ProgressEnd 100
    Complete-PimProgress
    foreach ($warning in @($inventory.Warnings)) { if ($warning) { Write-Warning $warning } }
    $items = @($inventory.Items)

    # 5. Pick what `pim renew` keeps active.
    $chosen = $null
    if ($script:AutoActivateGiven) { $chosen = @($AutoActivate) }
    elseif ($items -and -not $Json) {
        Write-Host ''
        Write-Host 'Eligible items:'
        for ($i = 0; $i -lt $items.Count; $i++) {
            $state = if ($items[$i].Active) { ' (active)' } else { '' }
            Write-Host ("  {0}. [{1}] {2}{3}" -f ($i + 1), $items[$i].Kind, $items[$i].Name, $state)
        }
        while ($true) {
            Complete-PimProgress
            $selection = Read-Host 'Which ones should "pim renew" keep active? Numbers like 1,3 or 2-4, or Enter for all'
            try { $indexes = ConvertFrom-PimSelection -Text $selection -Count $items.Count; break }
            catch { Write-Host $_.Exception.Message -ForegroundColor Yellow }
        }
        $chosen = @($indexes | ForEach-Object { $items[$_].Name })
    }
    if ($null -ne $chosen) { Save-PimProfile -Name $profileName -Settings @{ autoActivate = @($chosen) } | Out-Null }

    $isDefault = ((Read-PimConfigFile).defaultProfile -eq $profileName)
    $suffix = if ($isDefault) { '' } else { " -Profile $profileName" }
    $renewTargets = if ($chosen) { $chosen -join ', ' } else { 'all eligible items' }
    $message = if ($items) { "Profile '$profileName' is ready. 'pim renew' keeps active: $renewTargets." }
    else { "Profile '$profileName' is ready, but this account has no PIM eligibility in this tenant." }
    return @{
        ok      = $true
        code    = 0
        profile = $profileName
        account = $principal.Upn
        tenant  = $tenant
        message = $message
        next    = @("pim status$suffix", "pim renew$suffix", "pim activate `"<name>`"$suffix")
    }
}

function Invoke-PimUpdate {
    if (Test-Path -LiteralPath (Join-Path $PSScriptRoot '.git')) {
        & git -C $PSScriptRoot pull --ff-only 2>&1 | ForEach-Object { Write-Host $_ }
        if ($LASTEXITCODE -ne 0) { throw "git pull failed in $PSScriptRoot." }
        return @{ ok = $true; code = 0; message = "Updated the git clone at $PSScriptRoot." }
    }
    # Download the archive and run the installer from the extracted files: no piped or in-memory script.
    $appDir = if ($IsWindows) { Join-Path $env:LOCALAPPDATA 'pim-cli\app' }
    else { Join-Path $(if ($env:XDG_DATA_HOME) { $env:XDG_DATA_HOME } else { Join-Path $HOME '.local/share' }) 'pim-cli/app' }
    $work = Join-Path ([IO.Path]::GetTempPath()) ('pim-cli-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    try {
        $zip = Join-Path $work 'pim-cli.zip'
        Write-PimProgress -Status 'Downloading update' -Percent 15
        Invoke-WebRequest -Uri $script:ArchiveUrl -OutFile $zip -TimeoutSec 120 -ErrorAction Stop
        Write-PimProgress -Status 'Extracting update' -Percent 55
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, (Join-Path $work 'x'))
        $extracted = Get-ChildItem -LiteralPath (Join-Path $work 'x') -Directory | Select-Object -First 1
        if (-not $extracted -or -not (Test-Path -LiteralPath (Join-Path $extracted.FullName 'pim.ps1'))) { throw 'The download does not contain pim.ps1.' }
        $parent = Split-Path -Parent $appDir
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        if (Test-Path -LiteralPath $appDir) { Remove-Item -LiteralPath $appDir -Recurse -Force }
        Move-Item -LiteralPath $extracted.FullName -Destination $appDir
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    Write-PimProgress -Status 'Installing update' -Percent 85
    if ($IsWindows) { & (Join-Path $appDir 'install.ps1') }
    else {
        & bash (Join-Path $appDir 'install.sh')
        if ($LASTEXITCODE -ne 0) { throw 'The installer failed.' }
    }
    return @{ ok = $true; code = 0; message = "pim-cli updated to the latest version in $appDir." }
}

$script:AutoActivateGiven = $PSBoundParameters.ContainsKey('AutoActivate')
$script:HoursGiven = $PSBoundParameters.ContainsKey('Hours')
$script:ThresholdGiven = $PSBoundParameters.ContainsKey('ThresholdMinutes')
$script:AutoRenewOn = $AutoRenew -or $PSBoundParameters.ContainsKey('Renewals')
$script:AutoRenewContexts = [System.Collections.Generic.List[object]]::new()
$script:InteractiveConnect = Test-PimInteractiveSession -Json:$Json -Short:$Short -NoWait:$NoWait
$script:LastProfileName = $null
Set-PimLoginOptions -DeviceCode:$DeviceCode -NoBrowser:$NoBrowser -Notify:$Notify -TimeoutSeconds $TimeoutSeconds -InfoToStderr:$Json
$showProgress = (-not $Json) -and (-not ($Short -and $Command -eq 'status')) -and (-not [Console]::IsOutputRedirected) -and ($Command -notin 'help', 'guide', 'profiles')
Set-PimProgressOptions -Enabled $showProgress -Activity "pim $Command"

$results = [System.Collections.Generic.List[object]]::new()
try {
    if ($Sources) { $Sources = ConvertTo-PimSourceList $Sources }
    if ($AutoActivate) { $AutoActivate = ConvertTo-PimList $AutoActivate }
    switch ($Command) {
        'help' { Get-Help $PSCommandPath -Detailed | Out-Host; exit 0 }
        'guide' {
            # Instructions for coding agents (the same text as the installed skill).
            Get-Content -LiteralPath (Join-Path $PSScriptRoot 'skills/pim/SKILL.md') -Raw | Write-Output
            exit 0
        }
        'profiles' {
            $root = Read-PimConfigFile
            $rows = foreach ($n in $root.profiles.Keys) {
                $p = $root.profiles[$n]
                [pscustomobject]@{
                    Profile  = $n
                    Default  = ($n -eq $root.defaultProfile)
                    TenantId = $p['tenantId']
                    Account  = $p['account']
                    Sources  = (@($(if ($p['sources']) { $p['sources'] } else { 'entra', 'groups', 'azure' })) -join ',')
                }
            }
            $results.Add(@{ ok = $true; code = 0; profiles = @($rows); message = "Config: $(Get-PimConfigPath)" })
        }
        'init' {
            # Not $name: PowerShell variables are case-insensitive and $Name is the item-name parameter.
            $profileName = if ($Profile) { $Profile } else { 'default' }
            $settings = [ordered]@{}
            # A domain or e-mail is accepted and resolved to the tenant GUID.
            if ($TenantId) { $settings.tenantId = (Resolve-PimTenantId $TenantId) }
            if ($ClientId) { $settings.clientId = $ClientId }
            if ($TokenStore) { $settings.tokenStore = $TokenStore }
            if ($LoginMethod) { $settings.loginMethod = $LoginMethod }
            if ($Account) { $settings.account = $Account }
            if ($Sources) { $settings.sources = @($Sources) }
            if ($script:HoursGiven) { $settings.defaultHours = $Hours }
            if ($Reason) { $settings.justification = $Reason }
            if ($script:ThresholdGiven) { $settings.renewThresholdMinutes = $ThresholdMinutes }
            if ($PSBoundParameters.ContainsKey('AutoActivate')) { $settings.autoActivate = @($AutoActivate) }
            $path = Save-PimProfile -Name $profileName -Settings $settings -MakeDefault:$Default
            $null = Get-PimConfig -Profile $profileName   # validates the profile (tenantId present)
            $results.Add(@{ ok = $true; code = 0; profile = $profileName; message = "Profile '$profileName' saved to $path" })
        }
        'tenant' {
            $inputs = @(if ($Name) { $Name } elseif ($TenantId) { $TenantId } elseif ($Account) { $Account } else { Read-PimValue 'E-mail, domain or tenant GUID' })
            $rows = @(for ($i = 0; $i -lt $inputs.Count; $i++) {
                    Write-PimPhaseProgress -Status "Resolving tenant ($($i + 1)/$($inputs.Count))" -RangeStart 0 -RangeEnd 100 -Done $i -Total $inputs.Count -CurrentOperation $inputs[$i]
                    Resolve-PimTenant $inputs[$i]
                })
            Write-PimPhaseProgress -Status 'Done' -RangeStart 0 -RangeEnd 100 -Done 1 -Total 1
            $results.Add(@{ ok = $true; code = 0; tenants = $rows; message = 'Tenant lookup (public metadata, no sign-in).' })
        }
        'setup' {
            $results.Add((Invoke-PimSetup))
        }
        'update' {
            $results.Add((Invoke-PimUpdate))
        }
        'logout' {
            $targets = if ($Profile) { @($Profile) } else { @(Get-PimProfileNames) }
            $removed = @($targets | Where-Object { Remove-PimRefreshToken -ProfileName $_ })
            $results.Add(@{ ok = $true; code = 0; profiles = $removed; message = "Graph sign-in removed for: $(if ($removed) { $removed -join ', ' } else { 'none' }). Azure CLI sessions are untouched (use az logout)." })
        }
        default {
            if ($script:AutoRenewOn -and $Command -notin 'activate', 'renew', 'daily') { throw '-AutoRenew works with activate, renew and daily.' }
            $profileNames = @(if ($All) {
                if ($Command -notin 'status', 'renew', 'daily', 'requests') { throw '-All only works with status, renew, daily and requests.' }
                Get-PimProfileNames
            }
            else { (Get-PimConfig -Profile $Profile).name })
            for ($idx = 0; $idx -lt $profileNames.Count; $idx++) {
                $p = $profileNames[$idx]
                $script:LastProfileName = $p
                Set-PimProgressProfile -ProfileName $p -Index $idx -Count $profileNames.Count
                try { $results.Add((Invoke-ProfileCommand -ProfileName $p)) }
                catch {
                    if (-not $All) { throw }
                    $results.Add((New-ErrorResult $_ $p))
                }
            }
        }
    }
}
catch {
    $results.Add((New-ErrorResult $_ $(if ($Profile) { $Profile } else { $script:LastProfileName })))
}
finally {
    Complete-PimProgress
}

# Statusline: plain text on stdout only.
if ($Short -and -not $Json -and $Command -eq 'status') {
    $lines = @($results | ForEach-Object { if ($_['short']) { $_.short } elseif ($_['profile']) { "$($_.profile): error" } else { 'pim: error' } })
    [Console]::Out.WriteLine(($lines -join ' | '))
    exit 0
}

if ($script:AutoRenewOn -and $script:AutoRenewContexts.Count -gt 0) {
    # Report the activation now, then stay in the foreground for the requested renewals only.
    Write-PimOutput -Results $results.ToArray() -Compress
    $cycleCodes = [System.Collections.Generic.List[int]]::new()
    $cycleCodes.Add([int] (($results | ForEach-Object { $_.code } | Measure-Object -Maximum).Maximum))
    $results.Clear()
    $summary = try {
        Invoke-PimAutoRenew -Contexts $script:AutoRenewContexts.ToArray() -Renewals $Renewals -OnCycle {
            param($record)
            $cycleCodes.Add([int] $record.code)
            Write-PimOutput -Results @($record) -Compress
        }
    }
    finally { Complete-PimProgress }
    $stopped = @($summary | Where-Object { $_.Stopped -and $_.Stopped -ne 'NothingActive' })
    $text = (@($summary | ForEach-Object { "$($_.Profile): $($_.Renewals) renewal(s)$(if ($_.Stopped) { " - stopped: $($_.Stopped)" })" }) -join '; ')
    $worstCycle = [int] (($cycleCodes | Measure-Object -Maximum).Maximum)
    $code = if ($stopped) { [math]::Max(1, $worstCycle) } else { $worstCycle }
    $results.Add(@{ ok = ($code -eq 0); code = [int] $code; autoRenew = @($summary); message = "Auto-renew finished. $text" })
}

$exitCode = [int] (($results | ForEach-Object { $_.code } | Measure-Object -Maximum).Maximum)
if ($Notify -and $exitCode -in 2, 3) {
    $who = @($results | Where-Object { $_.code -in 2, 3 } | ForEach-Object { $_['profile'] } | Where-Object { $_ }) -join ', '
    if (Show-PimNotification -Title 'pim: sign-in needed' -Text "Run: pim login$(if ($who) { " ($who)" })") {
        # Keep the notification on screen for a few seconds before the process exits.
        foreach ($i in 1..16) { Invoke-PimUiPump; Start-Sleep -Milliseconds 500 }
        Close-PimNotification
    }
}
Write-PimOutput -Results $results.ToArray() -Compress:$script:AutoRenewOn
exit $exitCode
