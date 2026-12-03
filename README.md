# pim-cli

Activate and renew Microsoft Entra Privileged Identity Management (PIM) assignments from the console, in any tenant, with any number of accounts. Works for people and for coding agents.

It covers the three kinds of PIM assignment:

- Entra directory roles (for example Global Reader)
- PIM for Groups (for example a group that grants Azure access)
- Azure resource roles on management groups, subscriptions and resources

Runs on Windows, Linux and macOS (PowerShell 7.2+).

## Install

**Windows**, recommended on machines with endpoint protection (download the file, then run it):

```powershell
irm https://raw.githubusercontent.com/niusnet/pim-cli/main/install.ps1 -OutFile pim-install.ps1
./pim-install.ps1
```

**Windows**, one line (PowerShell 5.1 or 7):

```powershell
irm https://raw.githubusercontent.com/niusnet/pim-cli/main/install.ps1 | iex
```

**Linux and macOS**:

```bash
curl -fsSL https://raw.githubusercontent.com/niusnet/pim-cli/main/install.sh -o pim-install.sh
bash pim-install.sh
```

**From a clone** (any OS; `pim update` then runs `git pull`):

```bash
git clone https://github.com/niusnet/pim-cli.git
pwsh -File ./pim-cli/install.ps1     # Windows
bash ./pim-cli/install.sh             # Linux / macOS
```

The installer adds the `pim` command to `~/.local/bin` and the agent skill to the agents it finds. On Windows it also adds `~/.local/bin` to your user PATH; on Linux and macOS it tells you when that folder is missing from PATH. Open a new terminal afterwards.

Requirements: PowerShell 7.2+ (`winget install --id Microsoft.PowerShell -e`, `brew install --cask powershell`, or the [Linux packages](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux)). The Azure CLI is optional.

Installer options: `-LogonTask` (Windows: run `pim daily -All` one minute after you sign in), `-Uninstall`, `-NoPath`, `-NoSkill`; `bash pim-install.sh --uninstall` on Linux and macOS. Update later with `pim update`.

| | Windows | Linux / macOS |
|---|---|---|
| App | `%LOCALAPPDATA%\pim-cli\app` | `~/.local/share/pim-cli/app` |
| Profiles | `%APPDATA%\pim-cli\config.json` | `~/.config/pim-cli/config.json` |
| Sign-ins | `%APPDATA%\pim-cli\tokens` (only your user) | `~/.config/pim-cli/tokens` (mode 0600) |
| Statusline cache | `%APPDATA%\pim-cli\state` | `~/.config/pim-cli/state` |

`PIM_CLI_CONFIG` overrides the profiles file; sign-ins and the cache are kept next to it. `XDG_CONFIG_HOME` and `XDG_DATA_HOME` are honoured.

## Set up a tenant

```powershell
pim setup
```

The setup asks for your work e-mail and does the rest:

1. Finds the tenant from the e-mail domain and shows its name and ID. Type another domain or tenant ID if your account is a guest in a client tenant.
2. Suggests a profile name (`contoso` for `contoso.com`).
3. Signs you in in the browser.
4. Lists what you are eligible for and asks which items `pim renew` keeps active.

Run it once per tenant or account. Each one becomes a profile. `pim tenant user@contoso.com` looks up a tenant without signing in.

## Daily use

```powershell
pim status                      # what you have and how long it lasts
pim renew                       # activate the profile's items, re-activate those about to expire
pim activate "Global Reader" -Hours 4 -Reason "Ticket 123"
pim deactivate "Global Reader"
pim renew -All                  # every profile
pim status -Profile fabrikam    # another profile
pim requests                    # your requests that wait for an approver
pim cancel "Global Reader"      # cancel a pending request (name or request id)
```

Names match exactly first, then by substring. If the role policy rejects the requested duration, shorter ones are tried.

Many tenants require a new sign-in every day. When that happens, commands stop with exit code 2; `pim login` opens the browser, and `pim daily` signs in only when needed and then renews.

### Automatic renewal

Renewal is never automatic unless you ask for it, and it always ends:

```powershell
pim activate "Global Reader" -Hours 4 -AutoRenew     # one more renewal, for 4 hours, 10 minutes before the end
pim renew -AutoRenew -Renewals 3                      # three more renewals, then stop
```

`-AutoRenew` keeps the terminal open, waits, re-activates the items for the same hours as the first activation, and exits after the last renewal (`-Renewals` accepts 1 to 24, and implies `-AutoRenew`). Ctrl+C stops it. If the tenant asks for a new sign-in meanwhile, pim shows a notification and opens the browser. It creates no scheduled task and no background process.

### Statusline

```bash
pim status -Short          # "contoso: Global Reader 3h12m"
pim status -Short -All     # every profile on one line
```

`-Short` reads the cache that every other command updates, so it never waits for the network; it shows `sign-in needed` when the last command needed one. Add `-Refresh` to query first.

## Profiles

`pim setup` writes profiles; `pim init` does the same without prompts:

```powershell
pim init -Profile contoso -TenantId contoso.com -Account me@contoso.com -Sources entra,groups -AutoActivate "Global Reader" -Default
pim profiles
```

| Setting | Default | Meaning |
|---|---|---|
| `tenantId` | | Tenant GUID (`-TenantId` also accepts a domain) |
| `account` | | Your account, used as the sign-in hint |
| `sources` | entra, groups, azure | Assignment types to query |
| `autoActivate` | all eligible | Items that `renew` and `activate` use when no names are given |
| `defaultHours` | 8 | Activation length |
| `justification` | Daily work | Reason sent with each activation |
| `renewThresholdMinutes` | 60 | `renew` re-activates items with less time left |
| `clientId` | Microsoft Graph Command Line Tools | Public client used to sign in |
| `tokenStore` | `file` | `file` or `dpapi` (Windows); see below |
| `loginMethod` | browser on a desktop | `browser` or `devicecode` |

## Sign-in

`pim login` opens the system browser and signs in with the authorization code flow and PKCE, using the Microsoft Graph Command Line Tools public client (`14d82eec-204b-4c2f-b7e8-296a70dab67e`, the same app as Microsoft Graph PowerShell) and a `http://localhost` redirect. A browser that already has your session usually signs you in with one click.

Without a desktop (SSH, containers), or with `-DeviceCode`, pim uses a device code instead; it copies the code to the clipboard and opens the sign-in page when it can (`-NoBrowser` only prints them). Some tenants block the device-code flow with Conditional Access, which is one reason the browser is the default.

The refresh token is stored per profile and never leaves the machine. Other commands refresh it silently over HTTP and fail fast instead of prompting. The same sign-in serves Azure Resource Manager, so Azure resource roles do not need the Azure CLI; when a tenant refuses that, pim falls back to an existing `az login` session.

The first sign-in asks for consent to these delegated permissions: `RoleEligibilitySchedule.Read.Directory`, `RoleAssignmentSchedule.ReadWrite.Directory`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup`, plus Azure Service Management for profiles with the `azure` source. Some need admin consent. If your tenant blocks the Graph Command Line Tools app, register your own public client app (redirect `http://localhost`) with those permissions and set it with `pim init -Profile x -ClientId <app-id>`.

## Security and endpoint protection

pim is meant to run on machines you do not manage, without looking like malware to endpoint protection (EDR):

- **Token store.** By default (`tokenStore: file`) the refresh token sits in a file only your user can open (an explicit ACL on Windows, mode 0600 elsewhere), like the Azure CLI on Linux. pim makes no SecureString, DPAPI or credential-manager calls, which security tools associate with credential theft. On a machine you control you can encrypt it with DPAPI instead: `pim init -Profile x -TokenStore dpapi` (Windows; pim calls DPAPI in-process, never through a child PowerShell). Sign-ins saved by older versions are not decrypted; pim asks for a new sign-in once.
- **Processes.** pim runs as `pwsh -NoProfile -File pim.ps1`: no `-ExecutionPolicy Bypass`, no encoded commands, no compiled code, no hidden windows. It starts other programs only to open the browser and show notifications (`open`/`osascript` on macOS, `xdg-open`/`notify-send` on Linux), for `az` (fallback for Azure roles), `git` (`pim update` in a clone), `chmod` (Linux and macOS on .NET 6) and the installer during `pim update`, which it downloads as a file first.
- **Persistence.** Automatic renewal runs in your terminal and ends by itself. The only scheduled task is the optional `-LogonTask`; leave it off on managed machines.
- **Network.** pim talks only to `login.microsoftonline.com`, `graph.microsoft.com`, `management.azure.com` and, for `pim update`, `github.com`. The sign-in listens on `localhost` only, for the few seconds the browser needs.
- **Install.** Prefer the download-then-run or clone installs above to `irm | iex`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error |
| 2 | Sign-in required (`pim login`) |
| 3 | MFA required (`pim login`) |
| 4 | Activation pending approval (`pim requests`) |

With `-All`, the exit code is the highest one of all profiles. `-Notify` shows a desktop notification when a command ends with 2 or 3.

## Agents

`pim` is built to be driven by coding agents (Claude Code, Codex, OpenCode, Copilot, Gemini, Cursor, Pi and others):

- Every command takes `-Json` and returns a stable exit code. With `-Json`, nothing waits for keyboard input.
- Sign-in, when the user sits at the same computer: `pim login -Json -TimeoutSeconds 110` opens the browser and returns when the user finishes.
- Sign-in from anywhere, in two steps so the agent needs no background process:

  ```bash
  pim login -NoWait -Json                      # returns userCode + verificationUri at once
  pim login -Wait -TimeoutSeconds 90 -Json     # exit 0 signed in; exit 2 + LoginPending: run it again
  ```

- The installer copies the skill [`skills/pim/SKILL.md`](skills/pim/SKILL.md) to `~/.agents/skills/pim` and to the skills folder of every agent it finds (`~/.claude`, `~/.codex`, `~/.config/opencode`, `~/.copilot`, `~/.gemini`, `~/.cursor`, `~/.pi/agent`, `~/.factory`).
- For any other agent, add one line to its instructions file (`AGENTS.md`, `CLAUDE.md`, rules): *"For Microsoft Entra PIM tasks, run `pim guide` and follow it."*

## Development

```powershell
git clone https://github.com/niusnet/pim-cli.git
pwsh -File .\pim-cli\install.ps1          # Windows: the command then points at the clone
pwsh -NoProfile -Command 'Import-Module Pester -MinimumVersion 5.6; Invoke-Pester .\pim-cli\tests'
```

## License

MIT
