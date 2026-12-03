<#
.SYNOPSIS
    Installs or updates pim-cli for the current Windows user.

.DESCRIPTION
    One-liner (PowerShell 5.1 or 7):
        irm https://raw.githubusercontent.com/niusnet/pim-cli/main/install.ps1 | iex

    With options:
        & ([scriptblock]::Create((irm https://raw.githubusercontent.com/niusnet/pim-cli/main/install.ps1))) -LogonTask

    What it does:
    - Downloads the latest pim-cli into %LOCALAPPDATA%\pim-cli\app. When run from a git clone, the clone is used instead.
    - Writes `pim.cmd` (PowerShell/cmd) and `pim` (Git Bash) to ~/.local/bin and adds that folder to the user PATH.
    - Installs the agent skill to ~/.claude/skills/pim when Claude Code is present.
    - With -LogonTask, registers a scheduled task that runs `pim daily -All` one minute after logon.
    - With -Uninstall, removes all of the above. Profiles and sign-ins in %APPDATA%\pim-cli are kept.

    Runs on Windows PowerShell 5.1 so the one-liner works on a clean machine; pim itself needs PowerShell 7.2+.
#>
[CmdletBinding()]
param(
    [switch] $LogonTask,
    [switch] $Uninstall,
    [switch] $NoPath,
    [switch] $NoSkill,
    [string] $Ref = 'main'
)

$ErrorActionPreference = 'Stop'
$repo = 'niusnet/pim-cli'
$binDir = Join-Path $HOME '.local\bin'
$appDir = Join-Path $env:LOCALAPPDATA 'pim-cli\app'
$skillDir = Join-Path $HOME '.claude\skills\pim'
$taskName = 'pim-cli daily'

function Write-Step([string] $Text) { Write-Host "pim-cli: $Text" }

if ($Uninstall) {
    Remove-Item -LiteralPath (Join-Path $binDir 'pim.cmd'), (Join-Path $binDir 'pim') -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $appDir) { Remove-Item -LiteralPath $appDir -Recurse -Force }
    if (Test-Path -LiteralPath (Join-Path $skillDir 'SKILL.md')) { Remove-Item -LiteralPath $skillDir -Recurse -Force }
    Write-Step 'removed the command, the logon task, the downloaded app and the skill.'
    Write-Step "profiles and sign-ins are kept in $(Join-Path $env:APPDATA 'pim-cli'); delete that folder to remove them."
    return
}

# 1. Source: a local clone when this file sits next to pim.ps1, else a fresh download.
$localRoot = if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'pim.ps1'))) { $PSScriptRoot } else { $null }
if ($localRoot) {
    $source = $localRoot
    Write-Step "using local copy $source"
}
else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $work = Join-Path ([IO.Path]::GetTempPath()) ("pim-cli-" + [guid]::NewGuid().ToString('N'))
    $zip = "$work.zip"
    Write-Step "downloading $repo ($Ref)"
    Invoke-WebRequest -Uri "https://github.com/$repo/archive/refs/heads/$Ref.zip" -OutFile $zip -UseBasicParsing
    # .NET directly: Expand-Archive can resolve to an incompatible module version when 5.1 and 7 share PSModulePath.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($zip, $work)
    $extracted = Get-ChildItem -LiteralPath $work -Directory | Select-Object -First 1
    if (-not $extracted -or -not (Test-Path -LiteralPath (Join-Path $extracted.FullName 'pim.ps1'))) { throw 'Downloaded archive does not contain pim.ps1.' }
    $parent = Split-Path -Parent $appDir
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    if (Test-Path -LiteralPath $appDir) { Remove-Item -LiteralPath $appDir -Recurse -Force }
    Move-Item -LiteralPath $extracted.FullName -Destination $appDir
    Remove-Item -LiteralPath $zip, $work -Recurse -Force -ErrorAction SilentlyContinue
    $source = $appDir
    Write-Step "installed to $appDir"
}
$script = Join-Path $source 'pim.ps1'

# 2. Command shims.
if (-not (Test-Path -LiteralPath $binDir)) { New-Item -ItemType Directory -Path $binDir -Force | Out-Null }
Set-Content -LiteralPath (Join-Path $binDir 'pim.cmd') -Encoding Ascii -Value "@echo off`r`npwsh -NoProfile -ExecutionPolicy Bypass -File `"$script`" %*"
$bashScript = $script.Replace('\', '/')
[IO.File]::WriteAllText((Join-Path $binDir 'pim'), "#!/usr/bin/env bash`nexec pwsh -NoProfile -ExecutionPolicy Bypass -File `"$bashScript`" `"`$@`"`n")
Write-Step "command 'pim' written to $binDir"

# 3. PATH: append the folder to the user PATH once; existing entries are never rewritten.
if (-not $NoPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @($userPath -split ';' | Where-Object { $_ })
    $present = $entries | Where-Object { $_.TrimEnd('\') -ieq $binDir }
    if (-not $present) {
        $newPath = if ($userPath) { $userPath.TrimEnd(';') + ';' + $binDir } else { $binDir }
        [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
        Write-Step "added $binDir to your user PATH (open a new terminal to use 'pim')"
    }
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $binDir })) { $env:Path = "$env:Path;$binDir" }
}

# 4. Agent skill for Claude Code.
$skillSource = Join-Path $source 'skills\pim\SKILL.md'
if (-not $NoSkill -and (Test-Path -LiteralPath (Join-Path $HOME '.claude')) -and (Test-Path -LiteralPath $skillSource)) {
    if (-not (Test-Path -LiteralPath $skillDir)) { New-Item -ItemType Directory -Path $skillDir -Force | Out-Null }
    Copy-Item -LiteralPath $skillSource -Destination (Join-Path $skillDir 'SKILL.md') -Force
    Write-Step "agent skill installed to $skillDir"
}

# 5. Dependencies.
$pwsh = Get-Command pwsh -ErrorAction SilentlyContinue
if (-not $pwsh) {
    Write-Warning 'PowerShell 7 is required to run pim. Install it with: winget install --id Microsoft.PowerShell -e'
}
if (-not (Get-Command az -ErrorAction SilentlyContinue)) {
    Write-Step 'Azure CLI not found: fine for Entra roles and PIM groups; needed only for Azure resource roles.'
}

# 6. Optional logon task.
if ($LogonTask) {
    $pwshPath = if ($pwsh) { $pwsh.Source } else { 'pwsh.exe' }
    $wt = Get-Command wt.exe -ErrorAction SilentlyContinue
    if ($wt) {
        $action = New-ScheduledTaskAction -Execute 'wt.exe' -Argument "`"$pwshPath`" -NoProfile -NoExit -ExecutionPolicy Bypass -File `"$script`" daily -All"
    }
    else {
        $action = New-ScheduledTaskAction -Execute $pwshPath -Argument "-NoProfile -NoExit -ExecutionPolicy Bypass -File `"$script`" daily -All"
    }
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $trigger.Delay = 'PT1M'
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
    Write-Step "logon task '$taskName' runs 'pim daily -All' one minute after you sign in to Windows"
}

Write-Host ''
Write-Step "done. Next: run 'pim setup' to configure your tenant."
