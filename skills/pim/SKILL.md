---
name: pim
description: "Trigger: PIM, activar PIM, renovar PIM, Privileged Identity Management, elevate role, activate role, rol elegible, grupo PIM, solicitud pendiente, tenant id. Activate, renew, check or deactivate the user's Microsoft Entra PIM roles and groups across tenants with the `pim` CLI."
---

# PIM activation with the `pim` CLI

The user's Microsoft Entra PIM assignments (directory roles, PIM for Groups, Azure resource roles) are managed with the `pim` command (https://github.com/niusnet/pim-cli). It is on PATH on Windows, Linux and macOS.

## Rules

- Always pass `-Json` and read the result from stdout. Branch on the process exit code.
- Activating, deactivating or cancelling is a privileged action: do it only when the user asked for it in this conversation.
- `status`, `requests`, `tenant` and `renew` are safe to run whenever the user asks about or needs PIM access. `renew` only activates the profile's `autoActivate` items and skips items with more than the threshold left.
- Use `-AutoRenew` only when the user asks for automatic renewal. It keeps the process running until the last renewal (one by default; `-Renewals N` for N), so start it in a background terminal and tell the user it is running.
- Never print, read or copy the stored sign-ins (the `tokens` folder next to the profiles file).
- Never run `az logout`; it signs out other tenants.

## Commands

| Goal | Command |
|---|---|
| What is eligible and active | `pim status -Json` (add `-Profile <name>` or `-All`) |
| One-line state (cache, no network) | `pim status -Short` |
| Activate named items | `pim activate "<name>" -Hours 8 -Reason "<why>" -Json` |
| Activate and renew once more automatically | `pim activate "<name>" -Hours 8 -AutoRenew -Json` (background terminal) |
| Renew (autoActivate items) | `pim renew -Json` or `pim renew -All -Json` |
| Deactivate | `pim deactivate "<name>" -Json` |
| Requests waiting for an approver | `pim requests -Json` |
| Cancel a pending request | `pim cancel "<name or request id>" -Json` |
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
| 3 | MFA required | Same as 2: the sign-in performs MFA. |
| 4 | Pending approval | Tell the user the request waits for an approver (`pim requests`). Do not retry. |

## Sign-in flow (exit 2 or 3)

The user must complete the sign-in; you only start it.

**The user is at this computer** (usual case): run `pim login -Profile <name> -TimeoutSeconds 110 -Json`. It opens the browser; tell the user to finish the sign-in there. Exit 0: retry the original command once. Exit 2 with `LoginTimeout`: ask the user and run it again, or use the device code below.

**Remote shell, or the browser did not open**: two commands, no background process needed.

1. `pim login -NoWait -Profile <name> -Json` returns at once with `userCode`, `verificationUri` and `expiresAt` (and copies the code / opens the page when it can).
2. Immediately show the user the URL, the code and the account. The code is valid for about 15 minutes.
3. `pim login -Wait -Profile <name> -TimeoutSeconds 90 -Json` waits for the user.
   - Exit 0 (`Signed in as ...`): retry the original command once.
   - Exit 2 with `error: LoginPending`: the user has not finished yet; run the same command again (keep the timeout under your tool's command limit).
   - Exit 2 with another error (code expired or declined): tell the user and offer a new code. Do not loop.

Never run `pim setup` without `-Json`, or `pim login` without `-Json`, `-NoWait` or `-Wait`: they wait for keyboard input.

The same sign-in covers Azure resource roles. If an Azure-only error mentions consent (AADSTS65001), tell the user an administrator must allow it, or that an existing `az login --tenant <id>` session is used as a fallback.

## Output fields

`items[]`: `Kind` (EntraRole, Group, AzureRole), `Name`, `Active`, `ActiveEnd`, `EligibilityEnd`, `Permanent`. Activation results: `Status` is `Provisioned`, `StillActive`, `AlreadyActive`, `PendingApproval`, `Canceled` or `Failed`. `requests[]`: `Kind`, `Name`, `Id`, `Duration`, `Created`. With `-AutoRenew -Json`, each renewal prints one compact JSON line; the last line has `autoRenew`.
