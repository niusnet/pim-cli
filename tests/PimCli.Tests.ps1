BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\PimCli.psm1') -Force
    # Tests never open a browser, the clipboard or notifications.
    $env:PIM_CLI_NO_BROWSER = '1'

    $script:Now = [datetime]::new(2026, 12, 3, 12, 0, 0, [DateTimeKind]::Utc)

    function New-TestItem {
        param([string] $Kind = 'EntraRole', [string] $Name = 'Global Reader', [bool] $Active = $false,
            [object] $ActiveStart = $null, [object] $ActiveEnd = $null, [bool] $Permanent = $false)
        [pscustomobject]@{
            Kind = $Kind; Name = $Name; Id = 'role-def-id'; ScopeId = '/'; AccessId = 'member'
            EligibilityEnd = $null; Active = $Active; Permanent = $Permanent
            ActiveStart = $ActiveStart; ActiveEnd = $ActiveEnd
        }
    }

    function Get-FakeManyResults {
        <# Stands in for Invoke-PimGetMany: answers each request with $Answer (given the Uri), capturing throws as Error text. #>
        param([object[]] $Requests, [scriptblock] $Answer)
        , @(foreach ($r in $Requests) {
                $result = [pscustomobject]@{ Uri = $r.Uri; Response = $null; Error = $null }
                try { $result.Response = & $Answer $r.Uri } catch { $result.Error = "$_" }
                $result
            })
    }
}

Describe 'ConvertTo-PimIsoDuration' {
    It 'converts whole hours' { ConvertTo-PimIsoDuration -Hours 8 | Should -Be 'PT8H' }
    It 'converts fractional hours' { ConvertTo-PimIsoDuration -Hours 1.5 | Should -Be 'PT1H30M' }
    It 'rejects zero' { { ConvertTo-PimIsoDuration -Hours 0 } | Should -Throw }
}

Describe 'Get-PimDurationCandidates' {
    It 'starts with the requested duration and falls back to shorter ones' {
        Get-PimDurationCandidates -Hours 8 | Should -Be @(8, 4, 2, 1)
    }
    It 'does not add fallbacks longer than the request' {
        Get-PimDurationCandidates -Hours 2 | Should -Be @(2, 1)
    }
}

Describe 'ConvertFrom-PimGraphError' {
    It 'extracts the inner PIM code from an escaped Graph message' {
        $msg = '{"error":{"code":"UnknownError","message":"{\"errorCode\":\"RoleAssignmentExists\",\"message\":\"The Role assignment already exists.\"}"}}'
        ConvertFrom-PimGraphError $msg | Should -Be 'RoleAssignmentExists'
    }
    It 'extracts a plain code' {
        ConvertFrom-PimGraphError '{"error":{"code":"RoleAssignmentRequestAcrsValidationFailed","message":"x"}}' | Should -Be 'RoleAssignmentRequestAcrsValidationFailed'
    }
    It 'detects MFA from AADSTS text' {
        ConvertFrom-PimGraphError 'AADSTS50076: Due to a configuration change ... you must use multi-factor authentication' | Should -Be 'MfaRequired'
    }
    It 'returns Unknown when nothing matches' {
        ConvertFrom-PimGraphError 'boom' | Should -Be 'Unknown'
    }
}

Describe 'Get-PimErrorExitCode' {
    It 'maps ACRS validation to the MFA exit code' { Get-PimErrorExitCode 'RoleAssignmentRequestAcrsValidationFailed' | Should -Be 3 }
    It 'maps expired tokens to the login exit code' { Get-PimErrorExitCode 'InvalidAuthenticationToken' | Should -Be 2 }
    It 'maps anything else to 1' { Get-PimErrorExitCode 'SomethingElse' | Should -Be 1 }
}

Describe 'Get-PimRenewAction' {
    It 'activates an inactive item' {
        Get-PimRenewAction -Item (New-TestItem) -ThresholdMinutes 60 -Now $Now | Should -Be 'activate'
    }
    It 'skips an item with more time left than the threshold' {
        $item = New-TestItem -Active $true -ActiveStart $Now.AddHours(-1) -ActiveEnd $Now.AddHours(3)
        Get-PimRenewAction -Item $item -ThresholdMinutes 60 -Now $Now | Should -Be 'skip'
    }
    It 'reactivates an item expiring within the threshold' {
        $item = New-TestItem -Active $true -ActiveStart $Now.AddHours(-7) -ActiveEnd $Now.AddMinutes(30)
        Get-PimRenewAction -Item $item -ThresholdMinutes 60 -Now $Now | Should -Be 'reactivate'
    }
    It 'waits when the activation is younger than PIM''s 5-minute minimum' {
        $item = New-TestItem -Active $true -ActiveStart $Now.AddMinutes(-2) -ActiveEnd $Now.AddMinutes(20)
        Get-PimRenewAction -Item $item -ThresholdMinutes 60 -Now $Now | Should -Be 'wait'
    }
    It 'skips permanent assignments' {
        $item = New-TestItem -Active $true -Permanent $true
        Get-PimRenewAction -Item $item -ThresholdMinutes 60 -Now $Now | Should -Be 'skip'
    }
}

Describe 'Select-PimTargets' {
    BeforeAll {
        $script:items = @(
            (New-TestItem -Name 'Global Reader'),
            (New-TestItem -Name 'Global Administrator'),
            (New-TestItem -Kind Group -Name 'PIM-Azure-Owners (member)')
        )
    }
    It 'returns all items when no names or autoActivate are given' {
        (Select-PimTargets -Items $items).Count | Should -Be 3
    }
    It 'prefers an exact match over substring matches' {
        $r = Select-PimTargets -Items $items -Names 'global reader'
        $r.Count | Should -Be 1
        $r[0].Name | Should -Be 'Global Reader'
    }
    It 'falls back to substring matching' {
        (Select-PimTargets -Items $items -Names 'Azure-Owners')[0].Kind | Should -Be 'Group'
    }
    It 'uses autoActivate when no names are given' {
        (Select-PimTargets -Items $items -AutoActivate 'Global Administrator')[0].Name | Should -Be 'Global Administrator'
    }
    It 'explicit names win over autoActivate' {
        (Select-PimTargets -Items $items -Names 'Global Reader' -AutoActivate 'Global Administrator')[0].Name | Should -Be 'Global Reader'
    }
    It 'throws when a name matches nothing' {
        { Select-PimTargets -Items $items -Names 'Nope' } | Should -Throw -ExpectedMessage "*Nope*"
    }
}

Describe 'New-PimScheduleRequest' {
    It 'builds a directory-role activation' {
        $r = New-PimScheduleRequest -Item (New-TestItem) -Action selfActivate -PrincipalId 'me' -Justification 'why' -Hours 8 -Now $Now
        $r.Uri | Should -Be '/roleManagement/directory/roleAssignmentScheduleRequests'
        $r.Body.action | Should -Be 'selfActivate'
        $r.Body.roleDefinitionId | Should -Be 'role-def-id'
        $r.Body.directoryScopeId | Should -Be '/'
        $r.Body.justification | Should -Be 'why'
        $r.Body.scheduleInfo.expiration.duration | Should -Be 'PT8H'
        $r.Body.scheduleInfo.startDateTime | Should -Be '2026-12-03T12:00:00Z'
    }
    It 'builds a group activation' {
        $r = New-PimScheduleRequest -Item (New-TestItem -Kind Group) -Action selfActivate -PrincipalId 'me' -Justification 'why' -Hours 2 -Now $Now
        $r.Uri | Should -Be '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests'
        $r.Body.groupId | Should -Be 'role-def-id'
        $r.Body.accessId | Should -Be 'member'
        $r.Body.Contains('roleDefinitionId') | Should -BeFalse
    }
    It 'omits schedule and justification on deactivation' {
        $r = New-PimScheduleRequest -Item (New-TestItem) -Action selfDeactivate -PrincipalId 'me'
        $r.Body.action | Should -Be 'selfDeactivate'
        $r.Body.Contains('scheduleInfo') | Should -BeFalse
    }
}

Describe 'Invoke-PimActivate' {
    It 'reports a provisioned activation with exit code 0' {
        Mock -ModuleName PimCli Invoke-PimGraph { [pscustomobject]@{ status = 'Provisioned' } }
        $r = Invoke-PimActivate -Item (New-TestItem) -PrincipalId 'me' -Hours 8 -Justification 'why'
        $r.Status | Should -Be 'Provisioned'
        $r.Hours | Should -Be 8
        $r.ExitCode | Should -Be 0
    }
    It 'reports pending approval with exit code 4' {
        Mock -ModuleName PimCli Invoke-PimGraph { [pscustomobject]@{ status = 'PendingApproval' } }
        (Invoke-PimActivate -Item (New-TestItem) -PrincipalId 'me' -Hours 8 -Justification 'why').ExitCode | Should -Be 4
    }
    It 'retries with a shorter duration when the policy rejects the length' {
        Mock -ModuleName PimCli Invoke-PimGraph {
            if ($Body.scheduleInfo.expiration.duration -eq 'PT8H') { throw '{"error":{"code":"RoleAssignmentRequestPolicyValidationFailed","message":"{\"errorCode\":\"ExpirationRule\"}"}}' }
            [pscustomobject]@{ status = 'Provisioned' }
        }
        $r = Invoke-PimActivate -Item (New-TestItem) -PrincipalId 'me' -Hours 8 -Justification 'why'
        $r.Hours | Should -Be 4
        $r.Status | Should -Be 'Provisioned'
        Should -Invoke -ModuleName PimCli Invoke-PimGraph -Times 2 -Exactly
    }
    It 'treats an existing assignment as already active' {
        Mock -ModuleName PimCli Invoke-PimGraph { throw '{"error":{"code":"RoleAssignmentExists","message":"exists"}}' }
        $r = Invoke-PimActivate -Item (New-TestItem) -PrincipalId 'me' -Hours 8 -Justification 'why'
        $r.Status | Should -Be 'AlreadyActive'
        $r.ExitCode | Should -Be 0
    }
    It 'maps an MFA rejection to exit code 3' {
        Mock -ModuleName PimCli Invoke-PimGraph { throw '{"error":{"code":"RoleAssignmentRequestAcrsValidationFailed","message":"mfa"}}' }
        (Invoke-PimActivate -Item (New-TestItem) -PrincipalId 'me' -Hours 8 -Justification 'why').ExitCode | Should -Be 3
    }
}

Describe 'Invoke-PimRenew' {
    It 'deactivates then activates an item about to expire' {
        $script:calls = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName PimCli Invoke-PimGraph { $script:calls.Add($Body.action); [pscustomobject]@{ status = 'Provisioned' } }
        $item = New-TestItem -Active $true -ActiveStart ([datetime]::UtcNow.AddHours(-7)) -ActiveEnd ([datetime]::UtcNow.AddMinutes(20))
        $r = Invoke-PimRenew -Item $item -PrincipalId 'me' -Hours 8 -Justification 'why' -ThresholdMinutes 60
        $r.Status | Should -Be 'Provisioned'
        $script:calls | Should -Be @('selfDeactivate', 'selfActivate')
    }
    It 'leaves an item with plenty of time untouched' {
        Mock -ModuleName PimCli Invoke-PimGraph { throw 'should not be called' }
        $item = New-TestItem -Active $true -ActiveStart ([datetime]::UtcNow.AddHours(-1)) -ActiveEnd ([datetime]::UtcNow.AddHours(5))
        (Invoke-PimRenew -Item $item -PrincipalId 'me' -Hours 8 -Justification 'why' -ThresholdMinutes 60).Status | Should -Be 'StillActive'
        Should -Invoke -ModuleName PimCli Invoke-PimGraph -Times 0 -Exactly
    }
}

Describe 'Get-PimItems' {
    It 'merges eligibility with active assignments for roles and groups' {
        Mock -ModuleName PimCli Invoke-PimGetMany { Get-FakeManyResults $Requests { param($Uri)
            switch -Wildcard ($Uri) {
                '/roleManagement/directory/roleEligibilityScheduleInstances*' {
                    [pscustomobject]@{ value = @([pscustomobject]@{ roleDefinitionId = 'r1'; directoryScopeId = '/'; endDateTime = '2027-01-01T00:00:00Z'; roleDefinition = [pscustomobject]@{ displayName = 'Global Reader' } }) }
                }
                '/roleManagement/directory/roleAssignmentScheduleInstances*' {
                    [pscustomobject]@{ value = @([pscustomobject]@{ roleDefinitionId = 'r1'; directoryScopeId = '/'; assignmentType = 'Activated'; startDateTime = '2026-12-03T08:00:00Z'; endDateTime = '2026-12-03T16:00:00Z' }) }
                }
                '/identityGovernance/privilegedAccess/group/eligibilityScheduleInstances*' {
                    [pscustomobject]@{ value = @([pscustomobject]@{ groupId = 'g1'; accessId = 'member'; endDateTime = $null; group = [pscustomobject]@{ displayName = 'PIM-Owners' } }) }
                }
                '/identityGovernance/privilegedAccess/group/assignmentScheduleInstances*' { [pscustomobject]@{ value = @() } }
            } }
        }
        $r = Get-PimItems -Config @{ tenantId = 't'; sources = @('entra', 'groups') } -PrincipalId 'me'
        $r.Warnings.Count | Should -Be 0
        $r.Items.Count | Should -Be 2
        $role = $r.Items | Where-Object Kind -eq 'EntraRole'
        $role.Active | Should -BeTrue
        $role.Permanent | Should -BeFalse
        $group = $r.Items | Where-Object Kind -eq 'Group'
        $group.Name | Should -Be 'PIM-Owners (member)'
        $group.Active | Should -BeFalse
    }
    It 'keeps going and warns when one source is forbidden' {
        Mock -ModuleName PimCli Invoke-PimGetMany { Get-FakeManyResults $Requests { param($Uri)
                if ($Uri -like '/identityGovernance/*') { throw '{"error":{"code":"Forbidden","message":"{\"errorCode\":\"PermissionScopeNotGranted\"}"}}' }
                [pscustomobject]@{ value = @() }
            } }
        $r = Get-PimItems -Config @{ tenantId = 't'; sources = @('entra', 'groups') } -PrincipalId 'me'
        $r.Warnings | Should -HaveCount 1
        $r.Warnings[0] | Should -BeLike '*PermissionScopeNotGranted*'
    }
}

Describe 'Profiles' {
    BeforeEach {
        $script:cfgPath = Join-Path ([System.IO.Path]::GetTempPath()) "pim-cli-test-$([guid]::NewGuid()).json"
        $env:PIM_CLI_CONFIG = $cfgPath
    }
    AfterEach {
        Remove-Item -LiteralPath $cfgPath -ErrorAction SilentlyContinue
        Remove-Item Env:PIM_CLI_CONFIG -ErrorAction SilentlyContinue
    }
    It 'fails with a clear message when no profile exists' {
        { Get-PimConfig } | Should -Throw -ExpectedMessage '*pim init*'
    }
    It 'saves profiles, makes the first one default and merges defaults' {
        Save-PimProfile -Name contoso -Settings @{ tenantId = 'tenant-a'; defaultHours = 4 } | Out-Null
        Save-PimProfile -Name client -Settings @{ tenantId = 'tenant-b'; sources = @('azure') } | Out-Null
        $c = Get-PimConfig
        $c.name | Should -Be 'contoso'
        $c.defaultHours | Should -Be 4
        $c.renewThresholdMinutes | Should -Be 60
        $b = Get-PimConfig -Profile client
        $b.tenantId | Should -Be 'tenant-b'
        $b.sources | Should -Be @('azure')
    }
    It 'switches the default profile with MakeDefault' {
        Save-PimProfile -Name contoso -Settings @{ tenantId = 'a' } | Out-Null
        Save-PimProfile -Name client -Settings @{ tenantId = 'b' } -MakeDefault | Out-Null
        (Get-PimConfig).name | Should -Be 'client'
    }
    It 'updating a profile keeps its other settings' {
        Save-PimProfile -Name contoso -Settings @{ tenantId = 'a'; account = 'me@x' } | Out-Null
        Save-PimProfile -Name contoso -Settings @{ defaultHours = 2 } | Out-Null
        $c = Get-PimConfig -Profile contoso
        $c.account | Should -Be 'me@x'
        $c.defaultHours | Should -Be 2
    }
    It 'rejects an unknown profile and lists the known ones' {
        Save-PimProfile -Name contoso -Settings @{ tenantId = 'a' } | Out-Null
        { Get-PimConfig -Profile nope } | Should -Throw -ExpectedMessage '*contoso*'
    }
    It 'migrates the old single-tenant config into a default profile' {
        @{ tenantId = 'old-tenant'; defaultHours = 6 } | ConvertTo-Json | Set-Content -LiteralPath $cfgPath
        $c = Get-PimConfig
        $c.name | Should -Be 'default'
        $c.tenantId | Should -Be 'old-tenant'
        $c.defaultHours | Should -Be 6
    }
}

Describe 'Azure resource roles' {
    BeforeAll {
        $script:azItem = [pscustomobject]@{
            Kind = 'AzureRole'; Name = 'Contributor @ Prod'; Id = '/subscriptions/s1/providers/Microsoft.Authorization/roleDefinitions/rd'
            ScopeId = '/subscriptions/s1'; EligibilityScheduleId = '/subscriptions/s1/providers/Microsoft.Authorization/roleEligibilitySchedules/e1'
            PrincipalId = 'oid'; Active = $false; Permanent = $false; ActiveStart = $null; ActiveEnd = $null; AccessId = $null
        }
    }
    It 'builds an ARM SelfActivate PUT at the eligibility scope' {
        $r = New-PimScheduleRequest -Item $azItem -Action selfActivate -PrincipalId 'oid' -Justification 'why' -Hours 8 -Now $Now -RequestId 'req-1'
        $r.Api | Should -Be 'arm'
        $r.Method | Should -Be 'PUT'
        $r.Uri | Should -Be '/subscriptions/s1/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/req-1?api-version=2020-10-01'
        $r.Body.properties.requestType | Should -Be 'SelfActivate'
        $r.Body.properties.linkedRoleEligibilityScheduleId | Should -Be $azItem.EligibilityScheduleId
        $r.Body.properties.scheduleInfo.expiration.type | Should -Be 'AfterDuration'
        $r.Body.properties.scheduleInfo.expiration.duration | Should -Be 'PT8H'
    }
    It 'builds an ARM SelfDeactivate without schedule' {
        $r = New-PimScheduleRequest -Item $azItem -Action selfDeactivate -PrincipalId 'oid'
        $r.Body.properties.requestType | Should -Be 'SelfDeactivate'
        $r.Body.properties.Contains('scheduleInfo') | Should -BeFalse
    }
    It 'activates through ARM and reads properties.status' {
        Mock -ModuleName PimCli Invoke-PimArm { [pscustomobject]@{ properties = [pscustomobject]@{ status = 'Provisioned' } } }
        Mock -ModuleName PimCli Invoke-PimGraph { throw 'graph must not be called' }
        $r = Invoke-PimActivate -Item $azItem -PrincipalId 'oid' -Hours 8 -Justification 'why' -TenantId 't'
        $r.Status | Should -Be 'Provisioned'
        Should -Invoke -ModuleName PimCli Invoke-PimArm -Times 1 -Exactly -ParameterFilter { $TenantId -eq 't' -and $Method -eq 'PUT' }
    }
    It 'retries when ARM reports ExpirationRule only in the message text' {
        Mock -ModuleName PimCli Invoke-PimArm {
            if ($Body.properties.scheduleInfo.expiration.duration -eq 'PT8H') { throw '{"error":{"code":"RoleAssignmentRequestPolicyValidationFailed","message":"The following policy rules failed: [ExpirationRule]"}}' }
            [pscustomobject]@{ properties = [pscustomobject]@{ status = 'Provisioned' } }
        }
        (Invoke-PimActivate -Item $azItem -PrincipalId 'oid' -Hours 8 -Justification 'why' -TenantId 't').Hours | Should -Be 4
    }
    It 'lists eligibilities across the tenant root and subscriptions without duplicates' {
        Mock -ModuleName PimCli Invoke-PimArm {
            $elig = [pscustomobject]@{ id = 'e1'; properties = [pscustomobject]@{
                    roleDefinitionId = 'rd'; scope = '/subscriptions/s1'; principalId = 'oid'; roleEligibilityScheduleId = 'sched'; endDateTime = $null
                    expandedProperties = [pscustomobject]@{ roleDefinition = [pscustomobject]@{ displayName = 'Contributor' }; scope = [pscustomobject]@{ displayName = 'Prod'; type = 'subscription' } } } }
            switch -Wildcard ($Uri) {
                '/subscriptions?*' { [pscustomobject]@{ value = @([pscustomobject]@{ subscriptionId = 's1'; state = 'Enabled' }, [pscustomobject]@{ subscriptionId = 's2'; state = 'Disabled' }) } }
            }
        }
        Mock -ModuleName PimCli Invoke-PimGetMany { Get-FakeManyResults $Requests { param($Uri)
                $elig = [pscustomobject]@{ id = 'e1'; properties = [pscustomobject]@{
                        roleDefinitionId = 'rd'; scope = '/subscriptions/s1'; principalId = 'oid'; roleEligibilityScheduleId = 'sched'; endDateTime = $null
                        expandedProperties = [pscustomobject]@{ roleDefinition = [pscustomobject]@{ displayName = 'Contributor' }; scope = [pscustomobject]@{ displayName = 'Prod'; type = 'subscription' } } } }
                switch -Wildcard ($Uri) {
                    '*roleEligibilityScheduleInstances*' { [pscustomobject]@{ value = @($elig) } }
                    '*roleAssignmentScheduleInstances*' { [pscustomobject]@{ value = @() } }
                }
            } }
        $items = @(Get-PimAzureItems -TenantId 't')
        $items | Should -HaveCount 1
        $items[0].Name | Should -Be 'Contributor @ Prod'
        $items[0].PrincipalId | Should -Be 'oid'
        $items[0].Active | Should -BeFalse
        # The tenant root and the enabled subscription, two reads each, sent together; the disabled one is never read.
        Should -Invoke -ModuleName PimCli Invoke-PimGetMany -Times 1 -Exactly -ParameterFilter {
            @($Requests).Count -eq 4 -and -not ($Requests | Where-Object { $_.Uri -like '/subscriptions/s2/*' })
        }
    }
}

Describe 'Get-PimResponseStatus' {
    It 'reads Graph status' { Get-PimResponseStatus ([pscustomobject]@{ status = 'Provisioned' }) | Should -Be 'Provisioned' }
    It 'reads ARM properties.status' { Get-PimResponseStatus ([pscustomobject]@{ properties = [pscustomobject]@{ status = 'PendingApproval' } }) | Should -Be 'PendingApproval' }
    It 'returns empty for null' { Get-PimResponseStatus $null | Should -Be '' }
}

Describe 'ConvertFrom-PimGraphError login cases' {
    It 'maps a device-code timeout to LoginRequired' {
        ConvertFrom-PimGraphError 'Authentication timed out after 120 seconds due to inactivity.' | Should -Be 'LoginRequired'
    }
    It 'maps sign-in frequency expiry to LoginRequired' {
        ConvertFrom-PimGraphError 'AADSTS70043: The refresh token has expired' | Should -Be 'LoginRequired'
    }
}

Describe 'Graph token store' {
    BeforeEach {
        $script:tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "pim-cli-test-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $tmpDir | Out-Null
        $env:PIM_CLI_CONFIG = Join-Path $tmpDir 'config.json'
        $script:cfg = @{ name = 'demo'; tenantId = 'tenant-a'; account = 'user@contoso.com' }
        InModuleScope PimCli { $script:GraphTokens = @{}; $script:GraphProfile = $null }
    }
    AfterEach {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item Env:PIM_CLI_CONFIG -ErrorAction SilentlyContinue
    }
    It 'round-trips the refresh token' {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt-secret-value'
        Read-PimRefreshToken -Config $cfg | Should -Be 'rt-secret-value'
    }
    It 'encrypts the token with DPAPI on Windows when tokenStore is dpapi' -Skip:(-not $IsWindows) {
        $dp = @{ name = 'demo'; tenantId = 'tenant-a'; tokenStore = 'dpapi' }
        Save-PimRefreshToken -Config $dp -RefreshToken 'rt-secret-value'
        Get-Content -Raw (Get-PimTokenPath 'demo') | Should -Not -Match 'rt-secret-value'
        Read-PimRefreshToken -Config $dp | Should -Be 'rt-secret-value'
    }
    It 'restricts the token file and folder to the owner on Linux and macOS' -Skip:$IsWindows {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt-secret-value'
        $file = Get-PimTokenPath 'demo'
        [System.IO.File]::GetUnixFileMode($file) | Should -Be ([System.IO.UnixFileMode] 'UserRead, UserWrite')
        [System.IO.File]::GetUnixFileMode((Split-Path -Parent $file)) | Should -Be ([System.IO.UnixFileMode] 'UserRead, UserWrite, UserExecute')
    }
    It 'ignores a stored token that belongs to another tenant' {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt'
        Read-PimRefreshToken -Config @{ name = 'demo'; tenantId = 'tenant-b' } | Should -BeNullOrEmpty
    }
    It 'requires sign-in (exit 2) when no token is stored' {
        $err = { Get-PimGraphToken -Config $cfg } | Should -Throw -PassThru
        $err.Exception.ExitCode | Should -Be 2
        $err.Exception.Code | Should -Be 'LoginRequired'
    }
    It 'refreshes silently, caches the access token and stores the rotated refresh token' {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt-old'
        Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
            [pscustomobject]@{ access_token = 'at-1'; expires_in = 3600; refresh_token = 'rt-new' }
        }
        Get-PimGraphToken -Config $cfg | Should -Be 'at-1'
        Get-PimGraphToken -Config $cfg | Should -Be 'at-1'
        Should -Invoke -ModuleName PimCli Invoke-PimTokenEndpoint -Times 1 -Exactly
        Read-PimRefreshToken -Config $cfg | Should -Be 'rt-new'
    }
    It 'maps an MFA challenge on refresh to exit 3' {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt'
        Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
            [pscustomobject]@{ error = 'invalid_grant'; error_description = 'AADSTS50076: multi-factor authentication required' }
        }
        $err = { Get-PimGraphToken -Config $cfg } | Should -Throw -PassThru
        $err.Exception.ExitCode | Should -Be 3
    }
    It 'maps an expired sign-in on refresh to exit 2' {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt'
        Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
            [pscustomobject]@{ error = 'invalid_grant'; error_description = 'AADSTS70043: The refresh token has expired' }
        }
        $err = { Get-PimGraphToken -Config $cfg } | Should -Throw -PassThru
        $err.Exception.ExitCode | Should -Be 2
    }
    It 'never starts a device-code sign-in when not interactive' {
        Mock -ModuleName PimCli Start-PimDeviceLogin { throw 'must not prompt' }
        { Connect-PimGraph -Config $cfg } | Should -Throw -ExpectedMessage '*pim login*'
        Should -Invoke -ModuleName PimCli Start-PimDeviceLogin -Times 0 -Exactly
    }
    It 'falls back to an interactive sign-in when interactive and no token is stored' {
        Mock -ModuleName PimCli Start-PimLogin { }
        Connect-PimGraph -Config $cfg -Interactive
        Should -Invoke -ModuleName PimCli Start-PimLogin -Times 1 -Exactly
    }
    It 'logout removes only the selected profile token' {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt'
        Save-PimRefreshToken -Config @{ name = 'other'; tenantId = 'tenant-b' } -RefreshToken 'rt2'
        Remove-PimRefreshToken -ProfileName 'demo' | Should -BeTrue
        Test-Path (Get-PimTokenPath 'demo') | Should -BeFalse
        Test-Path (Get-PimTokenPath 'other') | Should -BeTrue
    }
}

Describe 'Tenant discovery' {
    BeforeEach {
        Mock -ModuleName PimCli Invoke-PimWebGet {
            if ($Uri -like '*openid-configuration') {
                if ($Uri -like '*unknown.example*') { throw 'AADSTS90002: Tenant not found' }
                return [pscustomobject]@{ issuer = 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0'; tenant_region_scope = 'NA' }
            }
            return [pscustomobject]@{ FederationBrandName = 'Contoso Ltd'; NameSpaceType = 'Managed' }
        }
    }
    It 'resolves an e-mail address to tenant id and brand name' {
        $t = Resolve-PimTenant 'user@contoso.com'
        $t.TenantId | Should -Be '11111111-2222-3333-4444-555555555555'
        $t.Name | Should -Be 'Contoso Ltd'
        $t.Domain | Should -Be 'contoso.com'
        Should -Invoke -ModuleName PimCli Invoke-PimWebGet -ParameterFilter { $Uri -like '*/contoso.com/v2.0/.well-known/openid-configuration' }
    }
    It 'resolves a tenant GUID without the realm lookup' {
        $t = Resolve-PimTenant '11111111-2222-3333-4444-555555555555'
        $t.Domain | Should -BeNullOrEmpty
        Should -Invoke -ModuleName PimCli Invoke-PimWebGet -Times 1 -Exactly
    }
    It 'fails with TenantNotFound for an unknown domain' {
        $err = { Resolve-PimTenant 'unknown.example' } | Should -Throw -PassThru
        $err.Exception.Code | Should -Be 'TenantNotFound'
    }
    It 'returns a GUID unchanged without network calls' {
        Resolve-PimTenantId 'AAAAAAAA-2222-3333-4444-555555555555' | Should -Be 'aaaaaaaa-2222-3333-4444-555555555555'
        Should -Invoke -ModuleName PimCli Invoke-PimWebGet -Times 0 -Exactly
    }
    It 'turns a domain into the tenant GUID' {
        Resolve-PimTenantId 'contoso.com' | Should -Be '11111111-2222-3333-4444-555555555555'
    }
}

Describe 'Setup helpers' {
    It 'suggests a profile name from the domain' {
        Get-PimSuggestedProfileName -Domain 'contoso.onmicrosoft.com' | Should -Be 'contoso'
    }
    It 'makes the suggestion unique' {
        Get-PimSuggestedProfileName -Domain 'contoso.com' -Existing 'contoso', 'contoso2' | Should -Be 'contoso3'
    }
    It 'falls back to the tenant name' {
        Get-PimSuggestedProfileName -TenantName 'Fabrikam Inc' | Should -Be 'fabrikam-inc'
    }
    It 'parses selections' {
        ConvertFrom-PimSelection -Text '1,3' -Count 3 | Should -Be @(0, 2)
        ConvertFrom-PimSelection -Text '2-3' -Count 3 | Should -Be @(1, 2)
        ConvertFrom-PimSelection -Text 'all' -Count 2 | Should -Be @(0, 1)
        @(ConvertFrom-PimSelection -Text '' -Count 2).Count | Should -Be 0
    }
    It 'rejects out-of-range and invalid selections' {
        { ConvertFrom-PimSelection -Text '4' -Count 3 } | Should -Throw -ExpectedMessage '*out of range*'
        { ConvertFrom-PimSelection -Text 'x' -Count 3 } | Should -Throw -ExpectedMessage '*Invalid selection*'
    }
    It 'uses the profile client id when set' {
        Get-PimClientId @{ clientId = 'my-app' } | Should -Be 'my-app'
        Get-PimClientId @{ } | Should -Be '14d82eec-204b-4c2f-b7e8-296a70dab67e'
    }
    Context 'existing profiles' {
        BeforeEach {
            $script:cfgPath = Join-Path ([System.IO.Path]::GetTempPath()) "pim-cli-test-$([guid]::NewGuid()).json"
            $env:PIM_CLI_CONFIG = $cfgPath
            Save-PimProfile -Name 'work' -Settings @{ tenantId = 'tenant-a'; account = 'me@contoso.com' } | Out-Null
        }
        AfterEach {
            Remove-Item -LiteralPath $cfgPath -ErrorAction SilentlyContinue
            Remove-Item Env:PIM_CLI_CONFIG -ErrorAction SilentlyContinue
        }
        It 'finds the profile for the same tenant and account' {
            Find-PimProfileByTenant -TenantId 'tenant-a' -Account 'me@contoso.com' | Should -Be 'work'
            Find-PimProfileByTenant -TenantId 'tenant-a' -Account 'other@contoso.com' | Should -BeNullOrEmpty
            Find-PimProfileByTenant -TenantId 'tenant-b' | Should -BeNullOrEmpty
        }
    }
}

Describe 'Config location' {
    BeforeEach { $script:saved = $env:PIM_CLI_CONFIG; Remove-Item Env:PIM_CLI_CONFIG -ErrorAction SilentlyContinue }
    AfterEach { if ($saved) { $env:PIM_CLI_CONFIG = $saved } }
    It 'uses APPDATA on Windows' -Skip:(-not $IsWindows) {
        Get-PimConfigPath | Should -Be (Join-Path $env:APPDATA 'pim-cli\config.json')
    }
    It 'uses the XDG config folder on Linux and macOS' -Skip:$IsWindows {
        $old = $env:XDG_CONFIG_HOME
        try {
            $env:XDG_CONFIG_HOME = '/tmp/xdg-test'
            Get-PimConfigPath | Should -Be '/tmp/xdg-test/pim-cli/config.json'
            Remove-Item Env:XDG_CONFIG_HOME
            Get-PimConfigPath | Should -Be (Join-Path $HOME '.config/pim-cli/config.json')
        }
        finally { if ($old) { $env:XDG_CONFIG_HOME = $old } }
    }
    It 'honours PIM_CLI_CONFIG everywhere' {
        $env:PIM_CLI_CONFIG = 'custom.json'
        Get-PimConfigPath | Should -Be 'custom.json'
        Remove-Item Env:PIM_CLI_CONFIG
    }
}

Describe 'List arguments' {
    It 'splits a single comma-separated string (pwsh -File passes arrays that way)' {
        ConvertTo-PimSourceList @('entra,groups') | Should -Be @('entra', 'groups')
    }
    It 'accepts real arrays, spaces, case and duplicates' {
        ConvertTo-PimSourceList @('Entra', ' groups ', 'entra') | Should -Be @('entra', 'groups')
    }
    It 'rejects unknown sources' {
        { ConvertTo-PimSourceList @('entra,teams') } | Should -Throw -ExpectedMessage "*Unknown source 'teams'*"
    }
    It 'splits item names' {
        ConvertTo-PimList @('Global Reader, Azure Admins') | Should -Be @('Global Reader', 'Azure Admins')
    }
}

Describe 'Agent sign-in in two steps (login -NoWait / -Wait)' {
    BeforeEach {
        $script:tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) "pim-cli-test-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $tmpDir | Out-Null
        $env:PIM_CLI_CONFIG = Join-Path $tmpDir 'config.json'
        $script:cfg = @{ name = 'demo'; tenantId = 'tenant-a'; account = 'user@contoso.com' }
        InModuleScope PimCli { $script:GraphTokens = @{}; $script:GraphProfile = $null }
        Mock -ModuleName PimCli Start-Sleep { [System.Threading.Thread]::Sleep(200) }
        $script:tokenReply = 'authorization_pending'
        Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
            if ($Endpoint -eq 'devicecode') {
                return [pscustomobject]@{ device_code = 'dev-123'; user_code = 'ABCD1234'; verification_uri = 'https://login.microsoft.com/device'; interval = 1; expires_in = 900; message = 'enter the code ABCD1234' }
            }
            switch ($script:tokenReply) {
                'ok' { [pscustomobject]@{ access_token = 'at'; expires_in = 3600; refresh_token = 'rt-from-device' } }
                'expired' { [pscustomobject]@{ error = 'expired_token'; error_description = 'AADSTS70020: expired' } }
                default { [pscustomobject]@{ error = 'authorization_pending'; error_description = 'pending' } }
            }
        }
    }
    AfterEach {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item Env:PIM_CLI_CONFIG -ErrorAction SilentlyContinue
    }
    It 'returns the code at once and keeps the pending sign-in protected on disk' {
        $d = Start-PimPendingLogin -Config $cfg
        $d.UserCode | Should -Be 'ABCD1234'
        $d.VerificationUri | Should -Be 'https://login.microsoft.com/device'
        $path = Get-PimPendingPath 'demo'
        Test-Path $path | Should -BeTrue
        $acl = if ($IsWindows) { (Get-Acl -LiteralPath $path).Access } else { $null }
        if ($IsWindows) { @($acl).Count | Should -Be 1 }
        Should -Invoke -ModuleName PimCli Invoke-PimTokenEndpoint -Times 0 -Exactly -ParameterFilter { $Endpoint -eq 'token' }
    }
    It 'finishes the sign-in later, stores the refresh token and clears the pending file' {
        Start-PimPendingLogin -Config $cfg | Out-Null
        $script:tokenReply = 'ok'
        Complete-PimPendingLogin -Config $cfg -TimeoutSeconds 30 | Should -BeTrue
        Read-PimRefreshToken -Config $cfg | Should -Be 'rt-from-device'
        Test-Path (Get-PimPendingPath 'demo') | Should -BeFalse
    }
    It 'returns false and keeps the pending sign-in when the user has not finished' {
        Start-PimPendingLogin -Config $cfg | Out-Null
        Complete-PimPendingLogin -Config $cfg -TimeoutSeconds 1 | Should -BeFalse
        Test-Path (Get-PimPendingPath 'demo') | Should -BeTrue
    }
    It 'clears the pending sign-in and requires a new one when the code expired' {
        Start-PimPendingLogin -Config $cfg | Out-Null
        $script:tokenReply = 'expired'
        $err = { Complete-PimPendingLogin -Config $cfg -TimeoutSeconds 30 } | Should -Throw -PassThru
        $err.Exception.ExitCode | Should -Be 2
        Test-Path (Get-PimPendingPath 'demo') | Should -BeFalse
    }
    It 'fails clearly when no sign-in was started' {
        $err = { Complete-PimPendingLogin -Config $cfg } | Should -Throw -PassThru
        $err.Exception.Code | Should -Be 'NoPendingLogin'
    }
    It 'logout also clears a pending sign-in' {
        Start-PimPendingLogin -Config $cfg | Out-Null
        Remove-PimRefreshToken -ProfileName 'demo' | Out-Null
        Test-Path (Get-PimPendingPath 'demo') | Should -BeFalse
    }
}
