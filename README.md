# pim-cli

Activate and renew Microsoft Entra Privileged Identity Management (PIM) assignments from the console, in any tenant, with any number of accounts. Works for people and for coding agents.

It covers the three kinds of PIM assignment:

- Entra directory roles (for example Global Reader)
- PIM for Groups (for example a group that grants Azure access)
- Azure resource roles on management groups, subscriptions and resources

Runs on Windows, Linux and macOS (PowerShell 7.2+).

## Install

**Windows** (PowerShell 5.1 or 7):

```powershell
irm https://raw.githubusercontent.com/niusnet/pim-cli/main/install.ps1 | iex
```

**Linux and macOS**:

```bash
curl -fsSL https://raw.githubusercontent.com/niusnet/pim-cli/main/install.sh | bash
```

The installer downloads pim-cli, adds the `pim` command to `~/.local/bin` and, when Claude Code is installed, adds the agent skill. On Windows it also adds `~/.local/bin` to your user PATH; on Linux and macOS it tells you when that folder is missing from PATH. Open a new terminal afterwards.

Requirements:

- PowerShell 7.2+: `winget install --id Microsoft.PowerShell -e` (Windows), `brew install --cask powershell` (macOS), or the [Linux packages](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux).
- Azure CLI, only for Azure resource roles.

Installer options:

```powershell
# Windows
$install = [scriptblock]::Create((irm https://raw.githubusercontent.com/niusnet/pim-cli/main/install.ps1))
& $install -LogonTask    # also run "pim daily -All" one minute after you sign in to Windows
& $install -Uninstall    # remove everything except your profiles and sign-ins
```

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/niusnet/pim-cli/main/install.sh | bash -s -- --uninstall
```

Update later with `pim update`.

| | Windows | Linux / macOS |
|---|---|---|
| App | `%LOCALAPPDATA%\pim-cli\app` | `~/.local/share/pim-cli/app` |
| Profiles | `%APPDATA%\pim-cli\config.json` | `~/.config/pim-cli/config.json` |
| Sign-ins | `%APPDATA%\pim-cli\tokens` (DPAPI) | `~/.config/pim-cli/tokens` (mode 0600) |

`PIM_CLI_CONFIG` overrides the profiles file; sign-ins are kept next to it. `XDG_CONFIG_HOME` and `XDG_DATA_HOME` are honoured.

## Set up a tenant

```powershell
pim setup
```

The setup asks for your work e-mail and does the rest:

1. Finds the tenant from the e-mail domain and shows its name and ID. Type another domain or tenant ID if your account is a guest in a client tenant.
2. Suggests a profile name (`contoso` for `contoso.com`).
3. Signs you in with a device code (valid for about 15 minutes).
4. Lists what you are eligible for and asks which items `pim renew` keeps active.

Run it once per tenant or account. Each one becomes a profile.

To look up a tenant without signing in:

```powershell
pim tenant user@contoso.com     # or a domain, or a tenant GUID
```

## Daily use

```powershell
pim status                      # what you have and how long it lasts
pim renew                       # activate the profile's items, re-activate those about to expire
pim activate "Global Reader" -Hours 4 -Reason "Ticket 123"
pim deactivate "Global Reader"
pim renew -All                  # every profile
pim status -Profile fabrikam    # another profile
```

Names match exactly first, then by substring. If the role policy rejects the requested duration, shorter ones are tried.

Many tenants require a new sign-in every day. When that happens, commands stop with exit code 2 and `pim login` shows a new code. `pim daily` does both steps for you.

## Profiles

`pim setup` writes profiles; `pim init` does the same without prompts:

```powershell
pim init -Profile contoso -TenantId contoso.com -Account me@contoso.com -Sources entra,groups -AutoActivate "Global Reader" -Default
pim profiles
```

| Setting | Default | Meaning |
|---|---|---|
| `tenantId` | | Tenant GUID (`-TenantId` also accepts a domain) |
| `account` | | Your account, shown in messages |
| `sources` | entra, groups, azure | Assignment types to query |
| `autoActivate` | all eligible | Items that `renew` and `activate` use when no names are given |
| `defaultHours` | 8 | Activation length |
| `justification` | Daily work | Reason sent with each activation |
| `renewThresholdMinutes` | 60 | `renew` re-activates items with less time left |
| `clientId` | Microsoft Graph Command Line Tools | Public client used to sign in |

## Sign-in

`pim` signs in with the OAuth device-code flow against the tenant of the profile, using the Microsoft Graph Command Line Tools public client (`14d82eec-204b-4c2f-b7e8-296a70dab67e`, the same app as Microsoft Graph PowerShell). The refresh token is stored per profile and never leaves the machine: encrypted with DPAPI for the current user on Windows, and in a file only your user can read (mode 0600) on Linux and macOS, the same protection the Azure CLI uses there. Other commands refresh it silently over HTTP and fail fast instead of prompting.

The first sign-in asks for consent to these delegated permissions: `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.ReadWrite.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup`. Some need admin consent. If your tenant blocks the Graph Command Line Tools app, register your own public client app with those permissions and set it with `pim init -Profile x -ClientId <app-id>`.

Azure resource roles use the Azure CLI sign-in for that tenant (`az login --tenant <id>`); `pim login` runs it when needed.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error |
| 2 | Sign-in required (`pim login`) |
| 3 | MFA required (`pim login`) |
| 4 | Activation pending approval |

With `-All`, the exit code is the highest one of all profiles.

## Agents

`pim` is built to be driven by coding agents (Claude Code, Codex, OpenCode, Copilot, Gemini, Cursor, Pi and others):

- Every command takes `-Json` and returns a stable exit code. With `-Json`, nothing waits for keyboard input.
- Sign-in works in two steps, so an agent needs no background process:

  ```bash
  pim login -NoWait -Json                      # returns userCode + verificationUri at once
  pim login -Wait -TimeoutSeconds 90 -Json     # exit 0 signed in; exit 2 + LoginPending: run it again
  ```

- The installer copies the skill [`skills/pim/SKILL.md`](skills/pim/SKILL.md) to `~/.agents/skills/pim` and to the skills folder of every agent it finds (`~/.claude`, `~/.codex`, `~/.config/opencode`, `~/.copilot`, `~/.gemini`, `~/.cursor`, `~/.pi/agent`, `~/.factory`).
- For any other agent, add one line to its instructions file (`AGENTS.md`, `CLAUDE.md`, rules): *"For Microsoft Entra PIM tasks, run `pim guide` and follow it."*

## Development

```powershell
git clone https://github.com/niusnet/pim-cli.git
pwsh -File .\pim-cli\install.ps1          # Windows: the command then points at the clone; pim update runs git pull
bash ./pim-cli/install.sh                  # Linux / macOS
pwsh -NoProfile -Command 'Import-Module Pester -MinimumVersion 5.6; Invoke-Pester .\pim-cli\tests'
```

## License

MIT
