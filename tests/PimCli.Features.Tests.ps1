BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'PimCli.psm1') -Force
    # Tests never open a browser, the clipboard or notifications.
    $env:PIM_CLI_NO_BROWSER = '1'
    $script:Root = Join-Path $PSScriptRoot '..'

    function New-TempConfig {
        $dir = Join-Path ([System.IO.Path]::GetTempPath()) "pim-cli-test-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $dir | Out-Null
        $env:PIM_CLI_CONFIG = Join-Path $dir 'config.json'
        return $dir
    }

    function Invoke-Pim {
        <# Runs pim.ps1 in a child process with the temp config; returns stdout and the exit code. #>
        param([string[]] $Arguments)
        $out = & pwsh -NoProfile -File (Join-Path $Root 'pim.ps1') @Arguments 2>&1
        return [pscustomobject]@{ Output = ($out | Out-String).Trim(); ExitCode = $LASTEXITCODE }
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

AfterAll {
    Remove-Item Env:PIM_CLI_CONFIG -ErrorAction SilentlyContinue
}

Describe 'Token store (EDR-quiet default)' {
    BeforeEach {
        $script:tmpDir = New-TempConfig
        $script:cfg = @{ name = 'demo'; tenantId = 'tenant-a' }
    }
    AfterEach { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'defaults to the file store' {
        Get-PimTokenStore $cfg | Should -Be 'file'
        (Get-PimProfileDefaults).tokenStore | Should -Be 'file'
    }
    It 'never calls SecureString cmdlets in the file store' {
        Mock -ModuleName PimCli ConvertTo-SecureString { throw 'must not be called' }
        Mock -ModuleName PimCli ConvertFrom-SecureString { throw 'must not be called' }
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt-1'
        Read-PimRefreshToken -Config $cfg | Should -Be 'rt-1'
        Should -Invoke -ModuleName PimCli ConvertTo-SecureString -Times 0 -Exactly
        Should -Invoke -ModuleName PimCli ConvertFrom-SecureString -Times 0 -Exactly
    }
    It 'contains no SecureString, NetworkCredential, download cradle or Bypass patterns' {
        foreach ($file in 'PimCli.psm1', 'pim.ps1', 'install.ps1', 'install.sh') {
            $text = Get-Content -Raw (Join-Path $Root $file)
            $text | Should -Not -Match 'ConvertTo-SecureString|ConvertFrom-SecureString|NetworkCredential]::' -Because $file
            $text | Should -Not -Match 'ExecutionPolicy Bypass|EncodedCommand|Invoke-Expression|\biex\b \(|scriptblock\]::Create' -Because $file
            $text | Should -Not -Match '-TypeDefinition' -Because $file
        }
        Get-Content -Raw (Join-Path $Root 'pim.ps1') | Should -Not -Match '\|\s*bash'
    }
    It 'does not decrypt a DPAPI file while the store is file' -Skip:(-not $IsWindows) {
        Save-PimRefreshToken -Config @{ name = 'demo'; tenantId = 'tenant-a'; tokenStore = 'dpapi' } -RefreshToken 'rt-dp'
        (Get-Content -Raw (Get-PimTokenPath 'demo')) | Should -Match '^dpapi:'
        Read-PimRefreshToken -Config $cfg | Should -BeNullOrEmpty
    }
    It 'ignores sign-ins saved by pim-cli 1.x (SecureString format) instead of decrypting them' {
        $path = Get-PimTokenPath 'demo'
        New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
        Set-Content -LiteralPath $path -Value '01000000d08c9ddf0115d1118c7a00c04fc297eb0100' -Encoding ascii
        Read-PimRefreshToken -Config $cfg | Should -BeNullOrEmpty
    }
    It 'rejects an unknown store and uses file for dpapi outside Windows' {
        { Get-PimTokenStore @{ tokenStore = 'vault' } } | Should -Throw -ExpectedMessage "*Unknown tokenStore 'vault'*"
        if (-not $IsWindows) { Get-PimTokenStore @{ tokenStore = 'dpapi' } | Should -Be 'file' }
    }
    It 'gives only the current user access to the token on Windows' -Skip:(-not $IsWindows) {
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt'
        $acl = Get-Acl -LiteralPath (Get-PimTokenPath 'demo')
        $acl.AreAccessRulesProtected | Should -BeTrue
        @($acl.Access).Count | Should -Be 1
        $acl.Access[0].IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value |
            Should -Be ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    }
}

Describe 'Browser sign-in (PKCE)' {
    It 'computes the RFC 7636 S256 challenge' {
        Get-PimPkceChallenge 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk' | Should -Be 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'
    }
    It 'creates a fresh verifier with a matching challenge' {
        $a = New-PimPkce; $b = New-PimPkce
        $a.Verifier | Should -Not -Be $b.Verifier
        $a.Verifier.Length | Should -Be 43
        Get-PimPkceChallenge $a.Verifier | Should -Be $a.Challenge
    }
    It 'builds the authorize URL with PKCE, state, login hint and a localhost redirect' {
        $url = Get-PimAuthorizeUrl -Config @{ tenantId = 't1'; account = 'me@contoso.com'; sources = @('entra') } -RedirectUri 'http://localhost:5000' -Challenge 'ch' -State 'st'
        $url | Should -BeLike 'https://login.microsoftonline.com/t1/oauth2/v2.0/authorize?*'
        $url | Should -Match 'redirect_uri=http%3A%2F%2Flocalhost%3A5000'
        $url | Should -Match 'code_challenge=ch&code_challenge_method=S256'
        $url | Should -Match 'state=st'
        $url | Should -Match 'login_hint=me%40contoso.com'
        $url | Should -Not -Match 'management.azure.com'
    }
    It 'asks Azure profiles to consent to Azure Resource Manager in the same sign-in' {
        $url = Get-PimAuthorizeUrl -Config @{ tenantId = 't1'; sources = @('entra', 'azure') } -RedirectUri 'http://localhost:5000' -Challenge 'ch' -State 'st'
        $url | Should -Match ([regex]::Escape([uri]::EscapeDataString('https://management.azure.com/user_impersonation')))
    }
    It 'parses the redirect request line' {
        $q = ConvertFrom-PimRedirectRequest 'GET /?code=abc%2F1&state=xyz&session_state=s HTTP/1.1'
        $q['code'] | Should -Be 'abc/1'
        $q['state'] | Should -Be 'xyz'
        $e = ConvertFrom-PimRedirectRequest 'GET /?error=access_denied&error_description=User+declined HTTP/1.1'
        $e['error'] | Should -Be 'access_denied'
        $e['error_description'] | Should -Be 'User declined'
        (ConvertFrom-PimRedirectRequest 'GET /favicon.ico HTTP/1.1').Count | Should -Be 0
    }
    It 'receives the redirect on the loopback listener and answers the browser' {
        $listener = Start-PimLoopbackListener
        $http = [System.Net.Http.HttpClient]::new()
        try {
            $task = $http.GetAsync("http://127.0.0.1:$($listener.Port)/?code=c1&state=s1")
            $q = Wait-PimRedirect -Listener $listener -Deadline ([datetime]::UtcNow.AddSeconds(10))
            $q['code'] | Should -Be 'c1'
            $task.Wait(5000) | Should -BeTrue
            [int] $task.Result.StatusCode | Should -Be 200
        }
        finally { Stop-PimLoopbackListener $listener; $http.Dispose() }
    }
    Context 'full sign-in with a simulated browser' {
        BeforeEach {
            $script:tmpDir = New-TempConfig
            $script:cfg = @{ name = 'demo'; tenantId = 'tenant-a'; sources = @('entra') }
            InModuleScope PimCli { $script:GraphTokens = @{} }
            Set-PimLoginOptions -TimeoutSeconds 10
            Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
                if ($Form.grant_type -ne 'authorization_code' -or $Form.code -ne 'good-code' -or -not $Form.code_verifier) { throw 'unexpected token request' }
                [pscustomobject]@{ access_token = 'at'; expires_in = 3600; refresh_token = 'rt-from-browser' }
            }
        }
        AfterEach { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }

        It 'stores the refresh token after the browser returns the code' {
            Mock -ModuleName PimCli Open-PimUrl {
                $redirect = [uri]::UnescapeDataString(([regex]::Match($Url, 'redirect_uri=([^&]+)')).Groups[1].Value)
                $state = ([regex]::Match($Url, 'state=([^&]+)')).Groups[1].Value
                $script:browser = [System.Net.Http.HttpClient]::new()
                $script:browserTask = $script:browser.GetAsync("$($redirect.Replace('localhost', '127.0.0.1'))/?code=good-code&state=$state")
                return $true
            }
            Start-PimBrowserLogin -Config $cfg
            Read-PimRefreshToken -Config $cfg | Should -Be 'rt-from-browser'
        }
        It 'ignores a response with another state and never redeems its code' {
            Set-PimLoginOptions -TimeoutSeconds 2
            Mock -ModuleName PimCli Open-PimUrl {
                $redirect = [uri]::UnescapeDataString(([regex]::Match($Url, 'redirect_uri=([^&]+)')).Groups[1].Value)
                $script:browser = [System.Net.Http.HttpClient]::new()
                $script:browserTask = $script:browser.GetAsync("$($redirect.Replace('localhost', '127.0.0.1'))/?code=good-code&state=forged")
                return $true
            }
            $err = { Start-PimBrowserLogin -Config $cfg } | Should -Throw -PassThru
            $err.Exception.Code | Should -Be 'LoginTimeout'
            Should -Invoke -ModuleName PimCli Invoke-PimTokenEndpoint -Times 0 -Exactly
            Read-PimRefreshToken -Config $cfg | Should -BeNullOrEmpty
        }
        It 'keeps the code when the browser closes before the answer is written' {
            Mock -ModuleName PimCli Open-PimUrl {
                $port = [int] ([regex]::Match([uri]::UnescapeDataString($Url), 'localhost:(\d+)')).Groups[1].Value
                $state = ([regex]::Match($Url, 'state=([^&]+)')).Groups[1].Value
                $tcp = [System.Net.Sockets.TcpClient]::new('127.0.0.1', $port)
                $bytes = [System.Text.Encoding]::ASCII.GetBytes("GET /?code=good-code&state=$state HTTP/1.1`r`nHost: localhost`r`n`r`n")
                $tcp.GetStream().Write($bytes, 0, $bytes.Length)
                $tcp.Client.LingerState = [System.Net.Sockets.LingerOption]::new($true, 0)
                $tcp.Close()
                return $true
            }
            Start-PimBrowserLogin -Config $cfg
            Read-PimRefreshToken -Config $cfg | Should -Be 'rt-from-browser'
        }
        It 'times out with exit code 2 when nobody signs in' {
            Set-PimLoginOptions -TimeoutSeconds 1
            Mock -ModuleName PimCli Open-PimUrl { $true }
            $err = { Start-PimBrowserLogin -Config $cfg } | Should -Throw -PassThru
            $err.Exception.Code | Should -Be 'LoginTimeout'
            $err.Exception.ExitCode | Should -Be 2
        }
    }
    It 'chooses the device code when asked, when there is no desktop, or by profile' {
        Set-PimLoginOptions -DeviceCode
        Get-PimLoginMethod @{ } | Should -Be 'devicecode'
        Set-PimLoginOptions
        Get-PimLoginMethod @{ } | Should -Be 'devicecode'   # PIM_CLI_NO_BROWSER is set in tests
        Get-PimLoginMethod @{ loginMethod = 'browser' } | Should -Be 'browser'
        Set-PimLoginOptions -NoBrowser
        Get-PimLoginMethod @{ loginMethod = 'browser' } | Should -Be 'devicecode'
        Set-PimLoginOptions
    }
}

Describe 'Device-code sign-in helps the user' {
    BeforeEach {
        Mock -ModuleName PimCli New-PimDeviceCode {
            [pscustomobject]@{ DeviceCode = 'dc'; UserCode = 'CODE42'; VerificationUri = 'https://login.microsoft.com/device'; Interval = 1; ExpiresOn = [datetime]::UtcNow.AddMinutes(15); Message = 'enter CODE42' }
        }
        Mock -ModuleName PimCli Wait-PimDeviceLogin { $true }
        Mock -ModuleName PimCli Copy-PimText { $true }
        Mock -ModuleName PimCli Open-PimUrl { $true }
    }
    It 'copies the code and opens the sign-in page' {
        Set-PimLoginOptions
        Start-PimDeviceLogin -Config @{ name = 'demo'; tenantId = 't' } 6>$null
        Should -Invoke -ModuleName PimCli Copy-PimText -Times 1 -Exactly -ParameterFilter { $Text -eq 'CODE42' }
        Should -Invoke -ModuleName PimCli Open-PimUrl -Times 1 -Exactly -ParameterFilter { $Url -eq 'https://login.microsoft.com/device' }
    }
    It 'only prints the code with -NoBrowser' {
        Set-PimLoginOptions -NoBrowser
        Start-PimDeviceLogin -Config @{ name = 'demo'; tenantId = 't' } 6>$null
        Should -Invoke -ModuleName PimCli Copy-PimText -Times 0 -Exactly
        Should -Invoke -ModuleName PimCli Open-PimUrl -Times 0 -Exactly
        Set-PimLoginOptions
    }
}

Describe 'Azure resource roles without the Azure CLI' {
    BeforeEach {
        $script:tmpDir = New-TempConfig
        $script:cfg = @{ name = 'demo'; tenantId = 'tenant-a'; sources = @('azure') }
        InModuleScope PimCli { $script:GraphTokens = @{}; $script:ArmTokens = @{}; $script:ArmError = $null }
        Save-PimRefreshToken -Config $cfg -RefreshToken 'rt-1'
    }
    AfterEach { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'exchanges the profile refresh token for an ARM token' {
        Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
            if ($Form.scope -notlike 'https://management.azure.com/user_impersonation*') { throw 'wrong scope' }
            [pscustomobject]@{ access_token = 'arm-at'; expires_in = 3600; refresh_token = 'rt-2' }
        }
        Mock -ModuleName PimCli Get-Command { throw 'az must not be looked up' } -ParameterFilter { $Name -eq 'az' }
        InModuleScope PimCli -Parameters @{ c = $cfg } { param($c) $script:GraphProfile = $c }
        Get-PimArmToken -TenantId 'tenant-a' | Should -Be 'arm-at'
        Read-PimRefreshToken -Config $cfg | Should -Be 'rt-2'
    }
    It 'asks for pim login with the reason when the exchange fails and no Azure CLI is installed' {
        Mock -ModuleName PimCli Invoke-PimTokenEndpoint { [pscustomobject]@{ error = 'invalid_grant'; error_description = 'AADSTS65001: consent required' } }
        Mock -ModuleName PimCli Get-Command { $null } -ParameterFilter { $Name -eq 'az' }
        InModuleScope PimCli -Parameters @{ c = $cfg } { param($c) $script:GraphProfile = $c }
        $err = { Get-PimArmToken -TenantId 'tenant-a' } | Should -Throw -PassThru
        $err.Exception.ExitCode | Should -Be 2
        $err.Exception.Message | Should -Match 'AADSTS65001'
        $err.Exception.Message | Should -Match 'pim login -Profile demo'
    }
    It 'connects an Azure-only profile without prompting' {
        Mock -ModuleName PimCli Invoke-PimTokenEndpoint { [pscustomobject]@{ access_token = 'arm-at'; expires_in = 3600 } }
        Mock -ModuleName PimCli Start-PimLogin { throw 'must not prompt' }
        Connect-Pim -Config $cfg
        Get-PimArmToken -TenantId 'tenant-a' | Should -Be 'arm-at'
    }
}

Describe 'Statusline (status -Short)' {
    BeforeEach { $script:tmpDir = New-TempConfig; $script:now = [datetime]::new(2026, 12, 3, 12, 0, 0, [DateTimeKind]::Utc) }
    AfterEach { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'shows the time left of active items from the cache' {
        $items = @(
            [pscustomobject]@{ Kind = 'Group'; Name = 'Azure Admins (member)'; Active = $true; Permanent = $false; ActiveEnd = $now.AddMinutes(312).ToString('o') }
            [pscustomobject]@{ Kind = 'EntraRole'; Name = 'Global Reader'; Active = $false; Permanent = $false; ActiveEnd = $null }
            [pscustomobject]@{ Kind = 'EntraRole'; Name = 'Reports Reader'; Active = $true; Permanent = $false; ActiveEnd = $now.AddMinutes(45).ToString('o') }
        )
        Save-PimState -ProfileName 'demo' -Items $items -Now $now
        Format-PimShortStatus -ProfileName 'demo' -State (Read-PimState 'demo') -Now $now | Should -Be 'demo: Azure Admins (member) 5h12m, Reports Reader 45m'
    }
    It 'drops items whose end time passed' {
        Save-PimState -ProfileName 'demo' -Items @([pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $true; Permanent = $false; ActiveEnd = $now.AddMinutes(-1).ToString('o') }) -Now $now
        Format-PimShortStatus -ProfileName 'demo' -State (Read-PimState 'demo') -Now $now | Should -Be 'demo: none active'
    }
    It 'says when a sign-in is needed, and keeps the items' {
        Save-PimState -ProfileName 'demo' -Items @([pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $true; Permanent = $false; ActiveEnd = $now.AddHours(1).ToString('o') }) -Now $now
        Set-PimStateLoginRequired -ProfileName 'demo'
        Format-PimShortStatus -ProfileName 'demo' -State (Read-PimState 'demo') -Now $now | Should -Be 'demo: sign-in needed'
        Set-PimStateLoginRequired -ProfileName 'demo' -Value $false
        Format-PimShortStatus -ProfileName 'demo' -State (Read-PimState 'demo') -Now $now | Should -Be 'demo: G 1h00m'
    }
    It 'says when there is no data yet' {
        Format-PimShortStatus -ProfileName 'demo' -State $null | Should -Be 'demo: no data (run pim status)'
    }
    It 'applies activation results to the cache without another query' {
        $items = @([pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $false; Permanent = $false; ActiveStart = $null; ActiveEnd = $null })
        $results = @(New-PimResult 'G' 'activate' 'Provisioned' 4 $null 0)
        $updated = Update-PimItemsFromResults -Items $items -Results $results -Now $now
        $updated[0].Active | Should -BeTrue
        ([datetimeoffset] $updated[0].ActiveEnd).UtcDateTime | Should -Be $now.AddHours(4)
        $items[0].Active | Should -BeFalse
    }
    It 'prints one plain line from pim status -Short without signing in' {
        Save-PimProfile -Name 'demo' -Settings @{ tenantId = 'tenant-a' } | Out-Null
        Save-PimState -ProfileName 'demo' -Items @([pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $true; Permanent = $false; ActiveEnd = [datetime]::UtcNow.AddMinutes(90).ToString('o') })
        $r = Invoke-Pim 'status', '-Short'
        $r.ExitCode | Should -Be 0
        $r.Output | Should -Match '^demo: G 1h(29|30)m$'
    }
}

Describe 'Pending approval requests' {
    BeforeAll {
        $script:items = @(
            [pscustomobject]@{ Kind = 'EntraRole'; Name = 'Global Reader'; Id = 'rd-1'; AccessId = $null }
            [pscustomobject]@{ Kind = 'Group'; Name = 'Admins (member)'; Id = 'g-1'; AccessId = 'member' }
        )
    }
    BeforeEach {
        Mock -ModuleName PimCli Invoke-PimGraph {
            switch -Wildcard ($Uri) {
                '/roleManagement/*filterByCurrentUser*' { [pscustomobject]@{ value = @([pscustomobject]@{ id = 'req-e'; roleDefinitionId = 'rd-1'; createdDateTime = '2026-12-03T10:00:00Z'; justification = 'j'; scheduleInfo = [pscustomobject]@{ expiration = [pscustomobject]@{ duration = 'PT8H' } } }) } }
                '/identityGovernance/*filterByCurrentUser*' { [pscustomobject]@{ value = @([pscustomobject]@{ id = 'req-g'; groupId = 'g-1'; accessId = 'member' }) } }
                default { throw "unexpected $Method $Uri" }
            }
        }
    }
    It 'lists Entra role and group requests with their names and filters on PendingApproval' {
        $r = Get-PimPendingRequests -Config @{ tenantId = 't'; sources = @('entra', 'groups') } -Items $items
        $r.Requests | Should -HaveCount 2
        $r.Requests[0].Name | Should -Be 'Global Reader'
        $r.Requests[0].Duration | Should -Be 'PT8H'
        $r.Requests[1].Name | Should -Be 'Admins (member)'
        Should -Invoke -ModuleName PimCli Invoke-PimGraph -Times 2 -Exactly -ParameterFilter { $Uri -match 'PendingApproval' }
    }
    It 'lists Azure requests made by the user that wait for approval' {
        Mock -ModuleName PimCli Get-PimAzureScopes { , @('', '/subscriptions/s1') }
        Mock -ModuleName PimCli Invoke-PimGetMany { Get-FakeManyResults $Requests { param($Uri)
                $pending = [pscustomobject]@{ id = '/subscriptions/s1/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/r1'; name = 'r1'; properties = [pscustomobject]@{
                        status = 'PendingApproval'; expandedProperties = [pscustomobject]@{ roleDefinition = [pscustomobject]@{ displayName = 'Owner' }; scope = [pscustomobject]@{ displayName = 'Prod' } } } }
                $done = [pscustomobject]@{ id = 'x/r2'; name = 'r2'; properties = [pscustomobject]@{ status = 'Provisioned' } }
                [pscustomobject]@{ value = @($pending, $done) }
            } }
        $r = Get-PimPendingRequests -Config @{ tenantId = 't'; sources = @('azure') }
        $r.Requests | Should -HaveCount 1
        $r.Requests[0].Name | Should -Be 'Owner @ Prod'
        $r.Requests[0].CancelUri | Should -Be '/subscriptions/s1/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/r1/cancel?api-version=2020-10-01'
        Should -Invoke -ModuleName PimCli Invoke-PimGetMany -Times 1 -Exactly -ParameterFilter { @($Requests | Where-Object { $_.Uri -like '*asRequestor()*' }).Count -eq 2 }
    }
    It 'skips Azure scopes the user cannot read, such as the tenant root, without a warning' {
        Mock -ModuleName PimCli Get-PimAzureScopes { , @('', '/subscriptions/s1') }
        Mock -ModuleName PimCli Invoke-PimGetMany { Get-FakeManyResults $Requests { param($Uri)
                if ($Uri -like '/providers/*') { throw '{"error":{"code":"InsufficientPermissions","message":"no access"}}' }
                [pscustomobject]@{ value = @() }
            } }
        $r = Get-PimPendingRequests -Config @{ tenantId = 't'; sources = @('azure') }
        $r.Requests | Should -HaveCount 0
        $r.Warnings | Should -HaveCount 0
    }
    It 'warns when an Azure scope fails for another reason' {
        Mock -ModuleName PimCli Get-PimAzureScopes { , @('/subscriptions/s1') }
        Mock -ModuleName PimCli Invoke-PimGetMany { Get-FakeManyResults $Requests { param($Uri) throw '{"error":{"code":"InvalidResourceType","message":"bad"}}' } }
        $r = Get-PimPendingRequests -Config @{ tenantId = 't'; sources = @('azure') }
        $r.Warnings | Should -HaveCount 1
        $r.Warnings[0] | Should -BeLike '*InvalidResourceType*'
    }
    It 'selects requests by id, exact name or substring and fails clearly otherwise' {
        $reqs = @([pscustomobject]@{ Id = 'req-e'; Name = 'Global Reader' }, [pscustomobject]@{ Id = 'req-g'; Name = 'Admins (member)' })
        (Select-PimRequests -Requests $reqs -Names 'req-g')[0].Name | Should -Be 'Admins (member)'
        (Select-PimRequests -Requests $reqs -Names 'global reader')[0].Id | Should -Be 'req-e'
        (Select-PimRequests -Requests $reqs -Names 'Admins')[0].Id | Should -Be 'req-g'
        $err = { Select-PimRequests -Requests $reqs -Names 'Owner' } | Should -Throw -PassThru
        $err.Exception.Code | Should -Be 'NoMatch'
    }
    It 'cancels through the request cancel action' {
        Mock -ModuleName PimCli Invoke-PimGraph { $null }
        $r = Invoke-PimCancelRequest -Request ([pscustomobject]@{ Name = 'Global Reader'; Api = 'graph'; CancelUri = '/roleManagement/directory/roleAssignmentScheduleRequests/req-e/cancel' })
        $r.Status | Should -Be 'Canceled'
        Should -Invoke -ModuleName PimCli Invoke-PimGraph -Times 1 -Exactly -ParameterFilter { $Method -eq 'POST' -and $Uri -eq '/roleManagement/directory/roleAssignmentScheduleRequests/req-e/cancel' }
    }
}

Describe 'Parallel reads (Invoke-PimGetMany)' {
    BeforeEach {
        InModuleScope PimCli { $script:GraphProfile = @{ name = 'p'; tenantId = 't' } }
        Mock -ModuleName PimCli Get-PimGraphToken { 'graph-token' }
        Mock -ModuleName PimCli Get-PimArmToken { 'arm-token' }
    }
    It 'keeps the request order, parses success and keeps error text that ConvertFrom-PimGraphError reads' {
        Mock -ModuleName PimCli Send-PimHttpGetMany {
            , @(
                [pscustomobject]@{ Status = 200; Body = '{"value":[{"id":"a"}]}' }
                [pscustomobject]@{ Status = 403; Body = '{"error":{"code":"InsufficientPermissions","message":"no"}}' }
                [pscustomobject]@{ Status = 200; Body = '{"value":[{"id":"c"}]}' }
            )
        }
        $r = Invoke-PimGetMany -Requests @(
            @{ Api = 'graph'; Uri = '/a' }
            @{ Api = 'arm'; TenantId = 't'; Uri = '/b' }
            @{ Api = 'arm'; TenantId = 't'; Uri = 'https://management.azure.com/c' }
        )
        $r | Should -HaveCount 3
        $r[0].Response.value[0].id | Should -Be 'a'
        ConvertFrom-PimGraphError $r[1].Error | Should -Be 'InsufficientPermissions'
        $r[2].Response.value[0].id | Should -Be 'c'
        Should -Invoke -ModuleName PimCli Send-PimHttpGetMany -Times 1 -Exactly -ParameterFilter {
            $Requests[0].Url -eq 'https://graph.microsoft.com/v1.0/a' -and $Requests[0].Token -eq 'graph-token' -and
            $Requests[1].Url -eq 'https://management.azure.com/b' -and $Requests[1].Token -eq 'arm-token' -and
            $Requests[2].Url -eq 'https://management.azure.com/c'
        }
    }
    It 'retries a throttled or failed read once through the sequential call' {
        Mock -ModuleName PimCli Send-PimHttpGetMany {
            , @([pscustomobject]@{ Status = 429; Body = '' }, [pscustomobject]@{ Status = 503; Body = '' })
        }
        Mock -ModuleName PimCli Invoke-PimArm { [pscustomobject]@{ value = @('ok') } }
        Mock -ModuleName PimCli Invoke-PimGraph { throw '{"error":{"code":"ServiceUnavailable","message":"down"}}' }
        $r = Invoke-PimGetMany -Requests @(@{ Api = 'arm'; TenantId = 't'; Uri = '/x' }, @{ Api = 'graph'; Uri = '/y' })
        $r[0].Response.value | Should -Be 'ok'
        $r[1].Error | Should -BeLike '*ServiceUnavailable*'
        Should -Invoke -ModuleName PimCli Invoke-PimArm -Times 1 -Exactly -ParameterFilter { $Uri -eq '/x' }
        Should -Invoke -ModuleName PimCli Invoke-PimGraph -Times 1 -Exactly -ParameterFilter { $Uri -eq '/y' }
    }
    It 'throws sign-in problems before sending anything' {
        $signIn = InModuleScope PimCli { [PimException]::new('Azure sign-in required', 2, 'LoginRequired') }
        Mock -ModuleName PimCli Get-PimArmToken { throw $signIn }
        Mock -ModuleName PimCli Send-PimHttpGetMany { throw 'should not be called' }
        $err = { Invoke-PimGetMany -Requests @(@{ Api = 'arm'; TenantId = 't'; Uri = '/x' }) } | Should -Throw -PassThru
        $err.Exception.Code | Should -Be 'LoginRequired'
        Should -Invoke -ModuleName PimCli Send-PimHttpGetMany -Times 0 -Exactly
    }
    It 'turns the first failed read into the error the sequential calls threw' {
        $results = @(
            [pscustomobject]@{ Uri = '/a'; Response = [pscustomobject]@{ value = @(1, 2) }; Error = $null }
            [pscustomobject]@{ Uri = '/b'; Response = $null; Error = '{"error":{"code":"Forbidden2"}}' }
        )
        { Get-PimManyValues -Results $results } | Should -Throw '*Forbidden2*'
        $ok = Get-PimManyValues -Results @($results[0], [pscustomobject]@{ Uri = '/c'; Response = [pscustomobject]@{ value = @() }; Error = $null })
        $ok | Should -HaveCount 2
        $ok[0] | Should -HaveCount 2
        $ok[1] | Should -HaveCount 0
    }
    It 'sends every request at once over HTTP and returns the answers in order' {
        # The server answers only after all three requests have arrived, so sequential sends would never complete.
        $port = Get-Random -Minimum 20000 -Maximum 40000
        $server = [powershell]::Create()
        $null = $server.AddScript({
                param($Port)
                $listener = [System.Net.HttpListener]::new()
                $listener.Prefixes.Add("http://localhost:$Port/")
                $listener.Start()
                try {
                    $contexts = [System.Collections.Generic.List[object]]::new()
                    while ($contexts.Count -lt 3) {
                        $task = $listener.GetContextAsync()
                        if (-not $task.Wait(8000)) { return }
                        $contexts.Add($task.Result)
                    }
                    foreach ($c in $contexts) {
                        $c.Response.StatusCode = if ($c.Request.Url.AbsolutePath -eq '/missing') { 404 } else { 200 }
                        $bytes = [Text.Encoding]::UTF8.GetBytes("$($c.Request.Url.AbsolutePath)|$($c.Request.Headers['Authorization'])")
                        $c.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                        $c.Response.Close()
                    }
                }
                finally { $listener.Stop() }
            }).AddArgument($port)
        $handle = $server.BeginInvoke()
        Start-Sleep -Milliseconds 300
        try {
            $answers = Send-PimHttpGetMany -Requests @(
                @{ Url = "http://localhost:$port/one"; Token = 't1' }
                @{ Url = "http://localhost:$port/missing"; Token = 't2' }
                @{ Url = "http://localhost:$port/three"; Token = 't3' }
            )
        }
        finally { $server.EndInvoke($handle); $server.Dispose() }
        $answers | Should -HaveCount 3
        $answers[0].Status | Should -Be 200
        $answers[0].Body | Should -Be '/one|Bearer t1'
        $answers[1].Status | Should -Be 404
        $answers[2].Body | Should -Be '/three|Bearer t3'
    }
}

Describe 'Auto-renew' {
    BeforeAll { $script:now = [datetime]::new(2026, 12, 3, 12, 0, 0, [DateTimeKind]::Utc) }

    It 'wakes LeadMinutes before the first activation ends' {
        $items = @(
            [pscustomobject]@{ Active = $true; Permanent = $false; ActiveEnd = $now.AddHours(8).ToString('o') }
            [pscustomobject]@{ Active = $true; Permanent = $false; ActiveEnd = $now.AddHours(4).ToString('o') }
        )
        Get-PimAutoRenewWakeTime -Items $items -LeadMinutes 10 -Now $now | Should -Be $now.AddHours(4).AddMinutes(-10)
    }
    It 'has nothing to wait for when no time-bound item is active' {
        $items = @([pscustomobject]@{ Active = $true; Permanent = $true; ActiveEnd = $null }, [pscustomobject]@{ Active = $false; Permanent = $false; ActiveEnd = $null })
        Get-PimAutoRenewWakeTime -Items $items -Now $now | Should -BeNullOrEmpty
    }

    Context 'loop' {
        BeforeEach {
            $script:tmpDir = New-TempConfig
            $script:ctx = @{ Config = @{ name = 'demo'; tenantId = 't' }; Names = @('G'); Hours = 4; Justification = 'why' }
            Mock -ModuleName PimCli Wait-PimUntil { }
            Mock -ModuleName PimCli Get-PimAutoRenewTargets {
                # Always due: the activation ends within the lead time.
                $item = [pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $true; Permanent = $false; ActiveStart = [datetime]::UtcNow.AddHours(-4).ToString('o'); ActiveEnd = [datetime]::UtcNow.AddMinutes(5).ToString('o') }
                [pscustomobject]@{ Principal = [pscustomobject]@{ Id = 'oid' }; Items = @($item); Targets = @($item) }
            }
            Mock -ModuleName PimCli Invoke-PimRenew { New-PimResult $Item.Name 'activate' 'Provisioned' $Hours $null 0 }
        }
        AfterEach { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }

        It 'renews exactly once by default, for the same hours' {
            $summary = Invoke-PimAutoRenew -Contexts @($ctx)
            Should -Invoke -ModuleName PimCli Invoke-PimRenew -Times 1 -Exactly -ParameterFilter { $Hours -eq 4 -and $Justification -eq 'why' }
            $summary[0].Renewals | Should -Be 1
            $summary[0].Left | Should -Be 0
        }
        It 'renews the number of times asked and then stops' {
            $summary = Invoke-PimAutoRenew -Contexts @($ctx) -Renewals 3
            Should -Invoke -ModuleName PimCli Invoke-PimRenew -Times 3 -Exactly
            $summary[0].Renewals | Should -Be 3
        }
        It 'refuses an open-ended or out-of-range number of renewals' {
            { Invoke-PimAutoRenew -Contexts @($ctx) -Renewals 0 } | Should -Throw
            { Invoke-PimAutoRenew -Contexts @($ctx) -Renewals 25 } | Should -Throw
        }
        It 'stops without renewing when nothing is active' {
            Mock -ModuleName PimCli Get-PimAutoRenewTargets {
                $item = [pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $false; Permanent = $false; ActiveEnd = $null }
                [pscustomobject]@{ Principal = [pscustomobject]@{ Id = 'oid' }; Items = @($item); Targets = @($item) }
            }
            $summary = Invoke-PimAutoRenew -Contexts @($ctx) -Renewals 2
            Should -Invoke -ModuleName PimCli Invoke-PimRenew -Times 0 -Exactly
            $summary[0].Stopped | Should -Be 'NothingActive'
        }
        It 'stops after a failed renewal' {
            Mock -ModuleName PimCli Invoke-PimRenew { New-PimResult $Item.Name 'activate' 'Failed' 4 'SomeError' 1 }
            $summary = Invoke-PimAutoRenew -Contexts @($ctx) -Renewals 3
            Should -Invoke -ModuleName PimCli Invoke-PimRenew -Times 1 -Exactly
            $summary[0].Stopped | Should -BeLike 'Renewal failed*'
        }
        It 'waits for a new activation that is still provisioning instead of stopping' {
            Mock -ModuleName PimCli Get-PimAutoRenewTargets {
                $item = [pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $false; Permanent = $false; ActiveEnd = $null }
                [pscustomobject]@{ Principal = [pscustomobject]@{ Id = 'oid' }; Items = @($item); Targets = @($item) }
            }
            $c = $ctx.Clone(); $c.ExpectedEnd = [datetime]::UtcNow.AddMinutes(5)
            $summary = Invoke-PimAutoRenew -Contexts @($c)
            Should -Invoke -ModuleName PimCli Invoke-PimRenew -Times 1 -Exactly
            $summary[0].Renewals | Should -Be 1
        }
        It 'never renews twice in a row when the inventory lags behind' {
            Mock -ModuleName PimCli Wait-PimUntil { $script:waitedUntil.Add($Time) }
            $script:waitedUntil = [System.Collections.Generic.List[datetime]]::new()
            Invoke-PimAutoRenew -Contexts @($ctx) -Renewals 2 | Out-Null
            $waitedUntil.Count | Should -Be 2
            ($waitedUntil[1] - $waitedUntil[0]).TotalHours | Should -BeGreaterThan 3.5
        }
        It 'reports every renewal to the caller' {
            $script:records = [System.Collections.Generic.List[object]]::new()
            Invoke-PimAutoRenew -Contexts @($ctx) -Renewals 2 -OnCycle { param($r) $script:records.Add($r) } | Out-Null
            @($records | Where-Object { $_['renewal'] }).Count | Should -Be 2
        }
    }
    It 'pim refuses -AutoRenew on commands that do not activate' {
        $dir = New-TempConfig
        try {
            Save-PimProfile -Name 'demo' -Settings @{ tenantId = 'tenant-a' } | Out-Null
            $r = Invoke-Pim 'status', '-AutoRenew', '-Json'
            $r.ExitCode | Should -Be 1
            $r.Output | Should -Match 'AutoRenew works with activate, renew and daily'
            (Invoke-Pim 'renew', '-Renewals', '0').ExitCode | Should -Not -Be 0
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Progress reporting' {
    BeforeEach {
        $script:savedNoProgress = $env:PIM_CLI_NO_PROGRESS
        Remove-Item Env:PIM_CLI_NO_PROGRESS -ErrorAction SilentlyContinue
        Set-PimProgressOptions -Enabled $false
    }
    AfterEach {
        Set-PimProgressOptions -Enabled $false
        if ($null -ne $script:savedNoProgress) { $env:PIM_CLI_NO_PROGRESS = $script:savedNoProgress }
        else { Remove-Item Env:PIM_CLI_NO_PROGRESS -ErrorAction SilentlyContinue }
    }

    It 'interpolates range progress for a single profile, slices multi-profile runs, clamps and handles zero total' {
        Get-PimProgressPercent -RangeStart 20 -RangeEnd 80 -Done 0 -Total 4 | Should -Be 20
        Get-PimProgressPercent -RangeStart 20 -RangeEnd 80 -Done 2 -Total 4 | Should -Be 50
        Get-PimProgressPercent -RangeStart 20 -RangeEnd 80 -Done 4 -Total 4 | Should -Be 80

        # Two profiles: profile 0 occupies 0..50, profile 1 occupies 50..100.
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 100 -Done 0 -Total 2 -ProfileIndex 0 -ProfileCount 2 | Should -Be 0
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 100 -Done 1 -Total 2 -ProfileIndex 0 -ProfileCount 2 | Should -Be 25
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 100 -Done 2 -Total 2 -ProfileIndex 0 -ProfileCount 2 | Should -Be 50
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 100 -Done 0 -Total 2 -ProfileIndex 1 -ProfileCount 2 | Should -Be 50
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 100 -Done 1 -Total 2 -ProfileIndex 1 -ProfileCount 2 | Should -Be 75
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 100 -Done 2 -Total 2 -ProfileIndex 1 -ProfileCount 2 | Should -Be 100

        # Clamping and zero total.
        Get-PimProgressPercent -RangeStart 10 -RangeEnd 90 -Done -5 -Total 4 | Should -Be 10
        Get-PimProgressPercent -RangeStart 10 -RangeEnd 90 -Done 99 -Total 4 | Should -Be 90
        Get-PimProgressPercent -RangeStart -50 -RangeEnd 150 -Done 1 -Total 1 | Should -Be 100
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 100 -Done 1 -Total 1 -ProfileIndex 5 -ProfileCount 2 | Should -Be 100
        Get-PimProgressPercent -RangeStart 15 -RangeEnd 65 -Done 0 -Total 0 | Should -Be 65
        Get-PimProgressPercent -RangeStart 0 -RangeEnd 80 -Done 0 -Total 0 -ProfileIndex 1 -ProfileCount 2 | Should -Be 90
    }

    It 'calls Write-Progress when enabled and respects Complete-PimProgress' {
        Mock -ModuleName PimCli Write-Progress { }
        Set-PimProgressOptions -Enabled $true -Activity 'pim status'
        Set-PimProgressProfile -ProfileName 'contoso' -Index 1 -Count 2
        Write-PimProgress -Status 'Reading Azure roles (1/4)' -Percent 62 -CurrentOperation 'Sub 1'
        Should -Invoke -ModuleName PimCli Write-Progress -Times 1 -Exactly -ParameterFilter {
            $Id -eq 1 -and $Activity -eq 'pim status [2/2 contoso]' -and $Status -eq 'Reading Azure roles (1/4)' -and $PercentComplete -eq 62 -and $CurrentOperation -eq 'Sub 1'
        }

        Complete-PimProgress
        Should -Invoke -ModuleName PimCli Write-Progress -Times 1 -Exactly -ParameterFilter {
            $Id -eq 1 -and $Activity -eq 'pim status' -and $Completed
        }
    }

    It 'does not call Write-Progress when disabled or when PIM_CLI_NO_PROGRESS is 1' {
        Mock -ModuleName PimCli Write-Progress { }
        Set-PimProgressOptions -Enabled $false -Activity 'pim status'
        Write-PimProgress -Status 'Connecting' -Percent 10
        Complete-PimProgress
        Should -Invoke -ModuleName PimCli Write-Progress -Times 0 -Exactly

        $env:PIM_CLI_NO_PROGRESS = '1'
        Set-PimProgressOptions -Enabled $true -Activity 'pim status'
        Write-PimProgress -Status 'Connecting' -Percent 10
        Complete-PimProgress
        Should -Invoke -ModuleName PimCli Write-Progress -Times 0 -Exactly
    }

    It 'reports monotonic completion counts via Send-PimHttpGetMany -OnProgress while preserving request order' {
        $probe = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $probe.Start()
        $port = ([System.Net.IPEndPoint] $probe.LocalEndpoint).Port
        $probe.Stop()

        $ready = [System.Threading.ManualResetEventSlim]::new($false)
        $server = [powershell]::Create()
        $null = $server.AddScript({
                param($Port, $Ready)
                $listener = [System.Net.HttpListener]::new()
                $listener.Prefixes.Add("http://localhost:$Port/")
                $listener.Start()
                $Ready.Set()
                try {
                    $byPath = @{}
                    while ($byPath.Count -lt 3) {
                        $task = $listener.GetContextAsync()
                        if (-not $task.Wait(8000)) { return }
                        $ctx = $task.Result
                        $byPath[$ctx.Request.Url.AbsolutePath] = $ctx
                    }
                    # Respond in reverse request order with small delays so completions arrive out of order.
                    foreach ($path in '/third', '/second', '/first') {
                        if ($path -ne '/third') { Start-Sleep -Milliseconds 80 }
                        $c = $byPath[$path]
                        $c.Response.StatusCode = 200
                        $bytes = [Text.Encoding]::UTF8.GetBytes($path)
                        $c.Response.OutputStream.Write($bytes, 0, $bytes.Length)
                        $c.Response.Close()
                    }
                }
                finally { $listener.Stop() }
            }).AddArgument($port).AddArgument($ready)
        $handle = $server.BeginInvoke()
        $ready.Wait(5000) | Should -BeTrue
        $events = [System.Collections.Generic.List[string]]::new()
        try {
            $answers = Send-PimHttpGetMany -Requests @(
                @{ Url = "http://localhost:$port/first"; Token = 't1' }
                @{ Url = "http://localhost:$port/second"; Token = 't2' }
                @{ Url = "http://localhost:$port/third"; Token = 't3' }
            ) -OnProgress {
                param($done, $total)
                $events.Add("$done/$total")
            }
        }
        finally { $server.EndInvoke($handle); $server.Dispose(); $ready.Dispose() }

        $events.ToArray() | Should -Be @('1/3', '2/3', '3/3')
        $answers | Should -HaveCount 3
        $answers[0].Body | Should -Be '/first'
        $answers[1].Body | Should -Be '/second'
        $answers[2].Body | Should -Be '/third'
    }

    It 'keeps pim status -Short and -Json subprocess outputs clean with no progress leakage' {
        $dir = New-TempConfig
        try {
            Save-PimProfile -Name 'demo' -Settings @{ tenantId = 'tenant-a' } | Out-Null
            Save-PimState -ProfileName 'demo' -Items @([pscustomobject]@{ Kind = 'Group'; Name = 'G'; Active = $true; Permanent = $false; ActiveEnd = [datetime]::UtcNow.AddMinutes(90).ToString('o') })

            $short = Invoke-Pim 'status', '-Short'
            $short.ExitCode | Should -Be 0
            $short.Output | Should -Match '^demo: G 1h(29|30)m$'

            $jsonProfiles = Invoke-Pim 'profiles', '-Json'
            $jsonProfiles.ExitCode | Should -Be 0
            $parsedProfiles = $jsonProfiles.Output | ConvertFrom-Json
            $parsedProfiles.ok | Should -BeTrue
            $parsedProfiles.profiles[0].Profile | Should -Be 'demo'

            $jsonStatus = Invoke-Pim 'status', '-Short', '-Json'
            $jsonStatus.ExitCode | Should -Be 0
            $parsedStatus = $jsonStatus.Output | ConvertFrom-Json
            $parsedStatus.ok | Should -BeTrue
            $parsedStatus.short | Should -Match '^demo: G 1h(29|30)m$'
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Local expiration time (ExpiresAt / ActiveEnd)' {
    It 'formats same-day local timestamps as HH:mm, other days as yyyy-MM-dd HH:mm, and empty as null' {
        $localNow = [datetimeoffset]::new([datetime]::new(2026, 12, 3, 10, 0, 0, [DateTimeKind]::Local))
        $sameDayUtc = $localNow.AddHours(4).ToUniversalTime().ToString('o')
        $nextDayUtc = $localNow.AddDays(1).AddHours(2).ToUniversalTime().ToString('o')

        Format-PimLocalTime -DateTime $sameDayUtc -Now $localNow | Should -Be '14:00'
        Format-PimLocalTime -DateTime $nextDayUtc -Now $localNow | Should -Be '2026-12-04 12:00'
        Format-PimLocalTime -DateTime $null -Now $localNow | Should -BeNullOrEmpty
        Format-PimLocalTime -DateTime '' -Now $localNow | Should -BeNullOrEmpty
    }

    It 'returns item ActiveEnd from Invoke-PimRenew when StillActive or TooRecent' {
        Mock -ModuleName PimCli Invoke-PimGraph { throw 'should not be called' }

        $stillEnd = [datetime]::UtcNow.AddHours(5).ToString('o')
        $stillItem = [pscustomobject]@{
            Kind = 'EntraRole'; Name = 'Global Reader'; Id = 'r1'; ScopeId = '/'; AccessId = $null
            Active = $true; Permanent = $false; ActiveStart = [datetime]::UtcNow.AddHours(-1).ToString('o'); ActiveEnd = $stillEnd
        }
        $stillResult = Invoke-PimRenew -Item $stillItem -PrincipalId 'me' -Hours 8 -Justification 'why' -ThresholdMinutes 60
        $stillResult.Status | Should -Be 'StillActive'
        $stillResult.ActiveEnd | Should -Be $stillEnd

        $recentEnd = [datetime]::UtcNow.AddMinutes(20).ToString('o')
        $recentItem = [pscustomobject]@{
            Kind = 'EntraRole'; Name = 'Global Reader'; Id = 'r1'; ScopeId = '/'; AccessId = $null
            Active = $true; Permanent = $false; ActiveStart = [datetime]::UtcNow.AddMinutes(-1).ToString('o'); ActiveEnd = $recentEnd
        }
        $recentResult = Invoke-PimRenew -Item $recentItem -PrincipalId 'me' -Hours 8 -Justification 'why' -ThresholdMinutes 60
        $recentResult.Status | Should -Be 'TooRecent'
        $recentResult.ActiveEnd | Should -Be $recentEnd
    }

    It 'populates ActiveEnd from Invoke-PimActivate response endDateTime for Graph and ARM' {
        $graphItem = [pscustomobject]@{
            Kind = 'EntraRole'; Name = 'Global Reader'; Id = 'r1'; ScopeId = '/'; AccessId = $null
            Active = $false; Permanent = $false; ActiveStart = $null; ActiveEnd = $null
        }
        Mock -ModuleName PimCli Invoke-PimGraph {
            [pscustomobject]@{
                status       = 'Provisioned'
                scheduleInfo = [pscustomobject]@{ expiration = [pscustomobject]@{ endDateTime = '2026-12-03T20:00:00Z' } }
            }
        }
        $graphResult = Invoke-PimActivate -Item $graphItem -PrincipalId 'me' -Hours 8 -Justification 'why'
        $graphResult.Status | Should -Be 'Provisioned'
        $graphResult.ActiveEnd | Should -Be '2026-12-03T20:00:00Z'

        $armItem = [pscustomobject]@{
            Kind = 'AzureRole'; Name = 'Contributor @ Prod'; Id = 'rd'; ScopeId = '/subscriptions/s1'
            EligibilityScheduleId = 'e1'; AccessId = $null; Active = $false; Permanent = $false; ActiveStart = $null; ActiveEnd = $null
        }
        Mock -ModuleName PimCli Invoke-PimArm {
            [pscustomobject]@{
                properties = [pscustomobject]@{
                    status       = 'Provisioned'
                    scheduleInfo = [pscustomobject]@{ expiration = [pscustomobject]@{ endDateTime = '2026-12-03T22:30:00Z' } }
                }
            }
        }
        $armResult = Invoke-PimActivate -Item $armItem -PrincipalId 'oid' -Hours 4 -Justification 'why' -TenantId 't'
        $armResult.Status | Should -Be 'Provisioned'
        $armResult.ActiveEnd | Should -Be '2026-12-03T22:30:00Z'
    }

    It 'falls back to calculated UTC end time when response omits endDateTime and leaves ActiveEnd empty on PendingApproval or Failed' {
        $item = [pscustomobject]@{
            Kind = 'EntraRole'; Name = 'Global Reader'; Id = 'r1'; ScopeId = '/'; AccessId = $null
            Active = $false; Permanent = $false; ActiveStart = $null; ActiveEnd = $null
        }

        Mock -ModuleName PimCli Invoke-PimGraph { [pscustomobject]@{ status = 'Provisioned' } }
        $before = [datetime]::UtcNow.AddHours(4).AddSeconds(-5)
        $fallback = Invoke-PimActivate -Item $item -PrincipalId 'me' -Hours 4 -Justification 'why'
        $after = [datetime]::UtcNow.AddHours(4).AddSeconds(5)
        $fallback.ActiveEnd | Should -Not -BeNullOrEmpty
        $parsedEnd = ([datetimeoffset] $fallback.ActiveEnd).UtcDateTime
        $parsedEnd | Should -BeGreaterOrEqual $before
        $parsedEnd | Should -BeLessOrEqual $after

        Mock -ModuleName PimCli Invoke-PimGraph { [pscustomobject]@{ status = 'PendingApproval'; scheduleInfo = [pscustomobject]@{ expiration = [pscustomobject]@{ endDateTime = '2026-12-03T20:00:00Z' } } } }
        $pending = Invoke-PimActivate -Item $item -PrincipalId 'me' -Hours 4 -Justification 'why'
        $pending.Status | Should -Be 'PendingApproval'
        $pending.ActiveEnd | Should -BeNullOrEmpty

        Mock -ModuleName PimCli Invoke-PimGraph { throw '{"error":{"code":"SomeError","message":"boom"}}' }
        $failed = Invoke-PimActivate -Item $item -PrincipalId 'me' -Hours 4 -Justification 'why'
        $failed.Status | Should -Be 'Failed'
        $failed.ActiveEnd | Should -BeNullOrEmpty
    }
}

Describe 'Interactive sign-in fallback and OAuth error formatting' {
    It 'detects an interactive terminal and disables fallback for non-interactive modes' {
        Test-PimInteractiveSession -Json $false -Short $false -NoWait $false -OutputRedirected $false -NonInteractiveEnv '' | Should -BeTrue
        Test-PimInteractiveSession -Json $true -Short $false -NoWait $false -OutputRedirected $false -NonInteractiveEnv '' | Should -BeFalse
        Test-PimInteractiveSession -Json $false -Short $true -NoWait $false -OutputRedirected $false -NonInteractiveEnv '' | Should -BeFalse
        Test-PimInteractiveSession -Json $false -Short $false -NoWait $true -OutputRedirected $false -NonInteractiveEnv '' | Should -BeFalse
        Test-PimInteractiveSession -Json $false -Short $false -NoWait $false -OutputRedirected $true -NonInteractiveEnv '' | Should -BeFalse
        Test-PimInteractiveSession -Json $false -Short $false -NoWait $false -OutputRedirected $false -NonInteractiveEnv '1' | Should -BeFalse
    }

    It 'strips Entra ID trace metadata from OAuth error summaries while preserving code and message' {
        $raw = "AADSTS70043: The refresh token has expired or is invalid due to sign-in frequency checks. Trace ID: 11111111-2222-3333-4444-555555555555 Correlation ID: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee Timestamp: 2026-12-09 01:02:03Z`r`nMore details"
        Format-PimOAuthErrorSummary -ErrorCode 'invalid_grant' -Description $raw |
            Should -Be 'invalid_grant: AADSTS70043: The refresh token has expired or is invalid due to sign-in frequency checks.'
        Format-PimOAuthErrorSummary -ErrorCode 'invalid_grant' -Description '' | Should -Be 'invalid_grant'
    }

    Context 'ARM token fallback hint' {
        BeforeEach {
            $script:tmpDir = New-TempConfig
            $script:cfg = @{ name = 'demo'; tenantId = 'tenant-a'; sources = @('azure') }
            InModuleScope PimCli { $script:GraphTokens = @{}; $script:ArmTokens = @{}; $script:ArmError = $null }
            Save-PimRefreshToken -Config $cfg -RefreshToken 'rt-1'
            Mock -ModuleName PimCli Get-Command { $null } -ParameterFilter { $Name -eq 'az' }
            InModuleScope PimCli -Parameters @{ c = $cfg } { param($c) $script:GraphProfile = $c }
        }
        AfterEach { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue }

        It 'omits the az login hint on AADSTS70043 expired session errors' {
            Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
                [pscustomobject]@{
                    error             = 'invalid_grant'
                    error_description = 'AADSTS70043: The refresh token has expired. Trace ID: 1111 Correlation ID: 2222 Timestamp: 2026-12-09'
                }
            }
            $err = { Get-PimArmToken -TenantId 'tenant-a' } | Should -Throw -PassThru
            $err.Exception.ExitCode | Should -Be 2
            $err.Exception.Message | Should -Match 'AADSTS70043'
            $err.Exception.Message | Should -Not -Match 'Trace ID:'
            $err.Exception.Message | Should -Not -Match 'az login'
        }

        It 'includes the az login hint on AADSTS65001 consent refused errors' {
            Mock -ModuleName PimCli Invoke-PimTokenEndpoint {
                [pscustomobject]@{
                    error             = 'invalid_grant'
                    error_description = 'AADSTS65001: The user or administrator has not consented. Trace ID: 1111 Correlation ID: 2222'
                }
            }
            $err = { Get-PimArmToken -TenantId 'tenant-a' } | Should -Throw -PassThru
            $err.Exception.ExitCode | Should -Be 2
            $err.Exception.Message | Should -Match 'AADSTS65001'
            $err.Exception.Message | Should -Not -Match 'Trace ID:'
            $err.Exception.Message | Should -Match 'az login --tenant tenant-a --allow-no-subscriptions'
        }
    }
}
