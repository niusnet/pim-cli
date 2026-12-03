---
name: pim
description: "Trigger: PIM, activar PIM, renovar PIM, Privileged Identity Management, elevate role, activate role, rol elegible, grupo PIM, tenant id. Activate, renew, check or deactivate the user's Microsoft Entra PIM roles and groups across tenants with the `pim` CLI."
---

# PIM activation with the `pim` CLI

The user's Microsoft Entra PIM assignments (directory roles, PIM for Groups, Azure resource roles) are managed with the `pim` command (https://github.com/niusnet/pim-cli). It is on PATH on Windows, Linux and macOS.

## Rules

- Always pass `-Json` and read the result from stdout. Branch on the process exit code.
- Activating or deactivating is a privileged action: do it only when the user asked for it in this conversation.
- `status`, `tenant` and `renew` are safe to run whenever the user asks about or needs PIM access. `renew` only activates the profile's `autoActivate` items and skips items with more than the threshold left.
- Never print, read or copy the stored sign-ins (the `tokens` folder next to the profiles file).
- Never run `az logout`; it signs out other tenants.

## Commands

| Goal | Command |
|---|---|
| What is eligible and active | `pim status -Json` (add `-Profile <name>` or `-All`) |
| Activate named items | `pim activate "<name>" -Hours 8 -Reason "<why>" -Json` |
| Renew (autoActivate items) | `pim renew -Json` or `pim renew -All -Json` |
| Deactivate | `pim deactivate "<name>" -Json` |
| Configured profiles | `pim profiles -Json` |
| Identify a tenant (no sign-in) | `pim tenant <e-mail, domain or GUID> -Json` |
| These instructions (any agent) | `pim guide` |

Names match exactly first, then by substring.

## No profile yet (error NoProfile or UnknownProfile)

1. Ask the user for their work e-mail, and the client domain if the account is a guest there.
2. `pim tenant <e-mail or domain> -Json` and confirm the tenant name with the user.
3. `pim init -Profile <short-name> -TenantId <tenant GUID> -Account <e-mail> -Sources entra,groups -Json`
4. Run the sign-in flow below, then `pim status -Profile <short-name> -Json`.
5. Ask which items to keep active and save them: `pim init -Profile <short-name> -AutoActivate "<name>,<name>" -Json`.

Suggest `pim setup` instead when the user prefers to answer the questions in their own terminal.

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | OK | Report the result (item, status, minutes left). |
| 1 | Error | Report `message`. |
| 2 | Sign-in required | Run the sign-in flow, then retry the original command once. |
| 3 | MFA required | Same as 2: the device-code sign-in performs MFA. |
| 4 | Pending approval | Tell the user the request waits for an approver. Do not retry. |

## Sign-in flow (exit 2 or 3)

The user must complete the sign-in; you only start it and relay the code. Two commands, no background process needed:

1. `pim login -NoWait -Profile <name> -Json` returns at once with `userCode`, `verificationUri` and `expiresAt`.
2. Immediately show the user the URL, the code and the account. The code is valid for about 15 minutes.
3. `pim login -Wait -Profile <name> -TimeoutSeconds 90 -Json` waits for the user.
   - Exit 0 (`Signed in as ...`): retry the original command once.
   - Exit 2 with `error: LoginPending`: the user has not finished yet; run the same command again (keep the timeout under your tool's command limit).
   - Exit 2 with another error (code expired or declined): tell the user and offer a new code. Do not loop.

Never run `pim login` (without `-NoWait`/`-Wait`) or `pim setup` without `-Json`: they wait for keyboard input.

Profiles that include the `azure` source also need an Azure CLI sign-in for that tenant; the `-NoWait` message says so. Run `az login --tenant <id> --use-device-code` the same way: start it, relay its code, wait.

## Output fields

`items[]`: `Kind` (EntraRole, Group, AzureRole), `Name`, `Active`, `ActiveEnd`, `EligibilityEnd`, `Permanent`. Activation results: `Status` is `Provisioned`, `StillActive`, `AlreadyActive`, `PendingApproval` or `Failed`.
