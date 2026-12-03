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

Names match exactly first, then by substring.

## No profile yet (error NoProfile or UnknownProfile)

1. Ask the user for their work e-mail, and the client domain if the account is a guest there.
2. `pim tenant <e-mail or domain> -Json` and confirm the tenant name with the user.
3. `pim init -Profile <short-name> -TenantId <tenant GUID> -Account <e-mail> -Sources entra,groups -Json`
4. Run the sign-in flow below, then `pim status -Profile <short-name> -Json`.
5. Ask which items to keep active and save them: `pim init -Profile <short-name> -AutoActivate "<name>","<name>" -Json`.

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

The user must complete the sign-in; you only start it and relay the code.

1. Run `pim login -Profile <name>` **in the background**, writing output to a log file.
2. Poll the log until it contains `enter the code` (a few seconds).
3. Immediately show the user `https://login.microsoft.com/device`, the code, and the account. The code is valid for about 15 minutes.
4. Wait for the background task. `Signed in as ...` with exit 0 means success; retry the original command.
5. If it ends with exit 2, the code expired: offer a new one. Do not loop.

Never run `pim login` or `pim setup` in the foreground without `-Json`: they wait for the user.

## Output fields

`items[]`: `Kind` (EntraRole, Group, AzureRole), `Name`, `Active`, `ActiveEnd`, `EligibilityEnd`, `Permanent`. Activation results: `Status` is `Provisioned`, `StillActive`, `AlreadyActive`, `PendingApproval` or `Failed`.
