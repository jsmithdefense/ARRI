# ARRI reference

This page has the details of ARRI v0.3.0. It also describes the [access cleanup check](#access-cleanup-check), which is on the `main` branch and is not in a release yet. The [README](../README.md) has the short version.

ARRI reads the role assignments of your Azure subscriptions. It puts each assigned role in a class by its permissions. It ranks the principals (users, groups, service principals and managed identities) by the access that is assigned to them directly. The principals that can change access come first, then the principals with full control. Next come the principals that can change access only within a condition. After them come the other principals, and the principals that can only read come last. Inside each tier, a wider scope ranks higher. The result is one ranked list of who holds the most directly assigned access across the subscriptions that you select. ARRI also lists the assignments of deleted principals ("Identity not found") and flags subscriptions with one owner or more than three owners. Where Microsoft documents a rule, the report gives the Microsoft Learn page.

The scan needs no AI model. An optional AI step describes what each principal that you select can do, and what an attacker who controls it could do. ARRI describes access. It does not recommend changes, and it does not change Azure.

v0.3.0 changes the output. See [Breaking change in v0.3.0](#breaking-change-in-v030).

**Not in this version:**

- The ranking uses Azure role assignments only. It does not use Microsoft Entra directory roles, PIM eligible assignments or deny assignments. The [access cleanup check](#access-cleanup-check) also reads the active Entra roles and the members of groups. ARRI ranks by a condition only when the condition is a list of the roles that the holder can assign. See [Known limits](#known-limits).
- The terminal shows only the first 10 principals in the ranking. The report file has the details of the first 50 principals and a short list of all of them (`all_principals`). The orphan list holds the orphans of all principals.
- `arri` and `arri cleanup scan` always ask questions. They have no flag to run without them. `arri cleanup check` asks no question.

## Install

ARRI needs Python 3.11 or later. The live sign-in was tested on macOS only. CI runs the tests on Linux.

```bash
git clone https://github.com/jsmithdefense/ARRI
cd ARRI
pipx install .
```

Without pipx, use `pip install .` in a virtual environment. The install gives two commands: `arri` (the CLI) and `arri-mcp`, a server for AI assistants that use the [Model Context Protocol](https://modelcontextprotocol.io) (MCP).

## Quick start

```bash
arri --demo
```

The demo reads a demo tenant that is in the package. It needs no Azure account and no sign-in, and it makes no Azure call.

A run has these steps:

1. Select the subscriptions from a numbered list (`0` is all).
2. ARRI scans them, prints the results and saves a JSON report. If it cannot read one subscription, the scan stops, names the subscription and the HTTP error, and writes no report. Thus a report never hides a subscription that failed. If Azure refuses the sign-in for that subscription (HTTP 401), sign in again or select other subscriptions. If ARRI cannot list the subscriptions, it tells the error and stops.
3. If you set an AI model, ARRI asks about the AI step.
4. ARRI asks `Export report as PDF? [y/N]`.

For a real tenant:

```bash
arri login
arri
arri logout
```

`arri login` opens one browser sign-in. `arri` scans the subscriptions that you select. `arri logout` removes the saved sign-in.

- Sign in with an account that has the `Reader` role on the subscriptions. For the names of principals, ARRI also uses the directory read permissions that a member user has by default. A guest account can see IDs in place of some names. This depends on the guest access setting of the tenant. ARRI only reads Azure.
- ARRI keeps the tokens in the encrypted store of the operating system. Later scans open no browser, unless Microsoft asks for a new sign-in.
- ARRI lists and scans only subscriptions with the state `Enabled`. It tells how many visible subscriptions have another state. The report file has this number as `metadata.subscriptions_skipped`.
- `~/.arri/signin.json` holds who signed in, the tenant ID and the time of the sign-in. It holds no token.
- If your account is in more than one tenant, or a scan finds no subscriptions, use `arri login --tenant TENANT`. `TENANT` is the tenant ID or the domain name.
- Reports go to `reports/` in the working directory, or to the folder that `ARRI_REPORTS_DIR` names.

## Desktop GUI

The desktop GUI is an optional window for the same scan. To install it, use the `gui` extra in the ARRI folder:

```bash
pipx install ".[gui]"
```

Without pipx, use `pip install ".[gui]"` in a virtual environment.

```bash
arri gui
arri gui --demo
```

`arri gui` opens the window for a real tenant. `arri gui --demo` opens the window on the demo tenant (no sign-in, no Azure call).

The window walks you through six steps. A step bar at the top shows the six steps, the current step and the steps that are done. **Back** and **Next** move between the steps. While a job runs, the navigation is disabled.

1. **Sign in:** click **Sign in**. The window shows the user name and the sign-in time. It does not show the tenant ID. The optional field **Tenant (ID or domain)** limits the sign-in to one tenant. Leave it empty to let Microsoft pick the tenant. If ARRI finds no subscriptions, type the tenant ID or the domain of the subscription and click **Sign in** again. ARRI clears this field after the sign-in. The saved sign-in is for that tenant, and `~/.arri/signin.json` holds the tenant ID. Demo mode shows the banner "Demo tenant, no Azure call", starts at step 2 and marks this step as not needed.
2. **Subscriptions:** select the subscriptions (all are selected first). **Next** needs at least one subscription. A line tells how many subscriptions are not in the list because their state is not Enabled.
3. **AI model (optional):** set the AI model for the Insight step (see [Summarize with AI](#summarize-with-ai) below), or click **Skip AI**.
4. **Scan:** click **Scan**. A progress bar shows the current step. When the scan is done, the window goes to the Insight step.
5. **Insight:** read the tenant summary, the subscriptions table, the first 10 principals in rank order and the assignments of deleted principals. The subscriptions table shows the owners, the owner flags and the direct user assignments. **Show 10 more** adds the next rows, up to 50. The line next to it tells how many principals the scan found. Each principal row shows the rank, the name, the type and the result of the Graph check. It also shows the access summary, the other capabilities and the number of assignments. Click a principal to see its assignments. Each assignment shows the role, the class, the tier (with the result of the condition check) and the action that decided the class. It also shows the scope type, the scope, the subscription and the Microsoft Learn source. The first 3 principals are ticked. Change the ticks, then click **Summarize with AI (N)** to get the AI insight for each ticked principal. With no AI model, the step says "AI is off": go back to the AI model step or go on to the report.
6. **Report:** the step lists the principals with insight. It also lists each principal without insight that failed in a run of the ticked principals, with the error. Click **Export PDF** and select a file in the save dialog.

A move between the steps keeps the results and the insight. When results exist, a click on **Scan** asks first: a new scan makes a new report. Export the PDF first if you want to keep the insight. While a job, a run or the PDF export runs, the AI model settings are locked.

**Sign out** shows in each step after a sign-in. It returns to step 1. **Sign out** in the window also signs out the arri CLI and the MCP server on this computer, because they use the same saved sign-in. It does the same as `arri logout`. It clears the results in the window. The GUI does not change Azure.

Limits:

- The GUI was tested on macOS only. Windows needs the Microsoft Edge WebView2 Runtime. Linux needs a pywebview backend (Qt or GTK). On Linux, the extra installs the Qt backend.
- If you close the browser before the sign-in is complete, the window waits for the azure-identity time-out (300 s) and then shows an error.
- The GUI keeps the sign-in only in the encrypted token store of the operating system (for example, the keyring on Linux). With no usable token store, the GUI cannot sign in. It shows the error. Use the CLI (`arri`) in a terminal: it can keep a sign-in in memory for one run.
- pywebview 6.2.1 does not have the hardening of the JS bridge that is planned upstream. Thus ARRI sets the protections itself: no file URLs, no downloads, no debug port and a Content Security Policy that permits no outside source. The policy permits `unsafe-eval` for scripts, because pywebview 6.2.1 needs it. The window shows only the page of the package.
- The GUI shows the first 10 principals, and up to 50 with **Show 10 more**. The report file lists all of them.
- The tests check the API key store only with fakes. A live check of the store is planned on macOS only.

### Summarize with AI

**Summarize with AI** sends the data of one principal to your AI model. This is the same data as the AI step of the CLI. In the GUI, **Summarize with AI** gives insight only. Under the heading "Capability summary", it tells what the principal can do across the environment. Under the heading "If compromised", it tells how an attacker who controls the principal can use each role at its scope. The GUI, the CLI and the MCP server use the same instructions for the model, and none of them gives recommendations. The AI text has the label "AI output from <model>. Check it before you act." The summary does not tell why a principal matters to your business. Business context is not in this version.

- **The ticked principals:** **Summarize with AI (N)** in the Insight step summarizes the N ticked principals one at a time. First a confirm step shows the endpoint, whether it has a local address or is remote, and whether the data leaves this machine. It shows where the API key goes, or that no key is sent. It also shows the number of principals, the summed estimated tokens and the summed estimated cost (or "no cost estimate"). A local model can take a minute or more for each principal. Click **Send** to start, or **Cancel** to send nothing. The confirm step shows for each run. The progress line shows "Summarizing k of N: <name>". **Stop** ends the run after the current principal. A principal that fails does not stop the run. The Report step shows its error only when the principal has no insight from an earlier summary. Otherwise the earlier insight stays.
- **One principal:** click **Summarize with AI** in the principal detail. After a result, the button shows **Summarize again with AI**. The first summary with an endpoint in a window shows the confirm step. Later summaries of one principal with the same endpoint run at once until you close the window.
- **AI model settings:** click **AI model settings** in the header. Choose a provider: **Ollama (local)** uses the URL of the packaged Ollama preset, or **Custom endpoint** takes the URL of any OpenAI-compatible endpoint that you type. Other providers are not tested in this release. There is no promise that a later release adds them. Type the model name. For **Ollama (local)**, you can also click **Load models** and choose a name. For a new custom endpoint, first type any model name and click **Save**. **Load models** then gets the names from the saved endpoint. This request sends no RBAC data. Add an API key if the endpoint needs one. Click **Save**. **Clear key** deletes the saved key. Each field shows its value in use or "Not set". The key line says "A key is saved for <endpoint>", "Key from the environment" or "No key". It also tells you when the saved key is for a different endpoint. It never shows the key.
- **The key:** the GUI keeps the key in the secret store of the operating system: the Keychain on macOS or libsecret on Linux. On Windows, the GUI keeps the key in a file that DPAPI encrypts. The saved key is used only for the endpoint it was saved for: ARRI saves the key with the origin (scheme, host and port) of the endpoint, and sends it only to that origin. After you change the endpoint, save the key again. A non-empty `LLM_API_KEY` in the environment comes first and goes to any endpoint. The CLI and the MCP server read the key only from `LLM_API_KEY`, never from the secret store.
- **The settings file:** the GUI writes the endpoint URL and the model name to `llm.json` in the ARRI state folder (`~/.arri/llm.json`, or `$ARRI_STATE_DIR/llm.json`). The file never holds a key. The order: if `ARRI_LLM_CONFIG` is set, that file replaces all files. Else ARRI reads the packaged settings, and the keys of `~/.arri/llm.json` replace them. `LLM_BASE_URL` and `LLM_MODEL` in the environment replace both. The screen names each variable that replaces a saved value.
- **The CLI and the MCP server also read this file.** For the MCP server and the model run tool, an endpoint in this file counts as set by the operator.
- **The PDF:** Section 5 shows each principal that you summarized with AI in this report, also a principal that you summarized from its detail. It gives the model name and the line "This section is AI output. Check it before you act." The PDF also shows the assignments of the first 10 principals, and of each other principal that you summarized. A PDF with failed principals is allowed.
- **Demo:** **Summarize with AI** works on the demo tenant too, but it still needs a model endpoint. For example, start a local Ollama server, then choose **Ollama (local)** and a model name in the AI model settings.

## What ARRI needs access to

| What | Why | Access |
|---|---|---|
| Sign-in | A browser sign-in with the public "Microsoft Azure CLI" application. ARRI registers no application. | Delegated: ARRI has the access of the signed-in user, no more. Your Conditional Access policies apply, for example a policy for Azure management or a policy for all resources. |
| Azure Resource Manager | Lists subscriptions, and reads role assignments and role definitions | Read only. The built-in `Reader` role includes these read operations. |
| Microsoft Graph | The names of principals, the check for deleted principals and the member counts of groups. For the [access cleanup check](#access-cleanup-check): users, app identities, active Entra roles and group members | Read only. For the ranking, Microsoft documents that a member user with the default permissions has enough. For the access cleanup check, use an account that also has the `Directory Readers` role in Microsoft Entra ID. For the ranking, ARRI sends one to three Graph lookups for each principal of the scan. When Graph answers a lookup with HTTP 429 (throttled), ARRI waits for the Retry-After time (at most 10 seconds) and retries that lookup one time. Thus one principal needs at most 6 Graph requests. A group also needs one request for its member count, and one retry of it after a 429. After a temporary failure, for example HTTP 429, the access cleanup check sends a request again at most 3 times. It waits at most 60 seconds before each retry. |
| AI endpoint | The optional AI step, only when you set an endpoint | The CLI sends data only after your `y`. The GUI sends data only after **Send** in the confirm step. The step shows before each run of the ticked principals. For one principal, it shows only before the first summary with an endpoint in a window. The MCP tool sends data only when the client sets `dry_run` to false. |
| Your machine | The tokens, `~/.arri/signin.json`, the reports, and the scan and CSV files of the access cleanup check | These files hold names, IDs and scope paths. Protect them. On macOS and Linux, only your user can read them (mode 600). |

ARRI's own code contacts only the Microsoft sign-in host, `management.azure.com`, `graph.microsoft.com`, and the AI endpoint that you set. The demo contacts no Microsoft host.

## What a scan prints

Part of the output of `arri --demo`:

```
SUBSCRIPTIONS
==============================================================================================================
Subscription                       Assignments Principals Change access Full control Owners Direct user  Owner flags
--------------------------------------------------------------------------------------------------------------
demo-sub-dev                                10          8             2            2      0           6  none
demo-sub-prod                               15         13             1            3      1           9  single owner
...
Principals with the most access:

Rank 1 | demo-owner | Resolved | Owner at subscription scope on 2 scopes
  Type = User | ID = 00000000-0000-0000-0000-000000000011 | Assignments = 3 | Other capabilities = credential_access
  - Owner | Tier = change access | Action = * | Classification = privilege_escalation | Scope = subscription (subscription) | Sub = ...00000001
  - User Access Administrator | Tier = change access | Action = microsoft.authorization/* | Classification = privilege_escalation | Scope = subscription (subscription) | Sub = ...00000002
  - Key Vault Administrator | Tier = other | Action = microsoft.keyvault/vaults/* | Classification = credential_access | Scope = rg-app (resource_group) | Sub = ...00000001
...
Rank 3 | demo-contributor | Resolved | Contributor at subscription scope
...
Rank 3 | demo-group | Resolved | Contributor at subscription scope; group, 4 direct members
...
Rank 7 | demo-vault-admin | Resolved | Key Vault Data Access Administrator at resource group scope, limited by a condition
  Type = User | ID = 00000000-0000-0000-0000-000000000020 | Assignments = 1 | Other capabilities = none
  - Key Vault Data Access Administrator | Tier = change access, limited by a condition | Action = microsoft.authorization/roleassignments/write | Classification = privilege_escalation | Scope = rg-app (resource_group) | Sub = ...00000001
    Limited by a condition: can assign only Key Vault Administrator, Key Vault Certificates Officer, Key Vault Crypto Officer, Key Vault Crypto Service Encryption User, Key Vault Crypto User, Key Vault Reader, Key Vault Secrets Officer, Key Vault Secrets User.

Rank 8 | demo-auditors | Resolved | Monitoring Reader at subscription scope on 2 scopes; group, 2 direct members
...
Rank 10 | demo-network-team | Resolved | Network Contributor at resource group scope
...
Showing 10 of 16 principals. The report file lists all of them.

Assignments of deleted principals (Identity not found)
==========================================================================================
...
- Contributor | Scope = /subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-old (resource_group) | Principal = 00000000-0000-0000-0000-00000000001d (User)
  az role assignment delete --ids "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-old/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000055"
```

`Action` is the permission that put the role in its class. `Other capabilities` are the classes of the principal, without the classes `privilege_escalation` and `resource_control_broad`, which the tier shows. The resolution is `Resolved`, `Identity not found` (Microsoft Graph did not find the principal) or `Could not check`. With an AI model, the report and the PDF also get a capability summary and an if-compromised analysis for each principal that you select. [How ARRI ranks](#how-arri-ranks) tells how ARRI orders the principals.

## Access cleanup check

The check shows what an access cleanup changed. ARRI scans before the cleanup and again after it, and compares the two scans.

1. Before the cleanup, run `arri cleanup scan`. ARRI saves a scan file and prints its path.
2. Do the cleanup in the Azure portal, in the Microsoft Entra admin center or with your own tools. ARRI does not change access.
3. After the cleanup, run `arri cleanup check FILE`. `FILE` is the scan file of step 1.

`arri cleanup check` reads the same subscriptions again and saves a second scan file. It then looks up each missing item directly in Azure or Microsoft Graph, when the second list is complete. It prints a summary and writes a CSV file with one row for each item. The file also has a `could not confirm` row for each list that ARRI did not read completely. The last row has the same state, and tells what the check does not read.

To see the check with no Azure account, run `arri cleanup check --demo`. It compares two invented scans in the package, and it makes no Azure call.

**What the check reads:**

- all users and all app identities (service principals and managed identities) of the tenant
- the active Microsoft Entra role assignments
- each Azure role assignment of the subscriptions that you select, also those from a management group or root
- the group members of each group that holds a role, with the members of nested groups

**What the check does not read:** app permissions, app owners, last use, PIM eligible roles and group memberships, deny assignments, Azure Lighthouse access, and subscriptions that you did not select. Each output has this list.

### The five states

| State | Meaning |
|---|---|
| `gone` | A direct lookup did not find the item, and ARRI found no other way to the same access. The item was not active at the time of the check. |
| `gone, but the same access is still held another way` | The item is gone. The same person, app or group still has the same role at the same or a wider scope, directly or through a group. For a removed group role, one member of the group who still has that role is sufficient. For a removed group member, one role of the group that the member still has is sufficient. |
| `still there` | The item is in the second scan, or a direct lookup found it. |
| `new` | The item is only in the second scan. |
| `could not confirm` | ARRI could not read a list completely, or a lookup gave no clear answer. The note tells the reason. |

ARRI gives `gone` only when nothing is in doubt. The list must be complete, and the direct lookup must say that the item is not there. ARRI also tests the lookup: it must find an item of the same kind that is there. This test is not necessary for an account or a group that Microsoft lists in the deleted items. For a group member, ARRI compares the list with the member count of Microsoft.

"The same access" means the same role. ARRI does not compare the permissions of different roles.

### Two columns to read with the state

- `restorable_until` has the last date on which an administrator can restore a deleted account or group. Microsoft keeps it for [30 days](https://learn.microsoft.com/entra/architecture/recover-from-deletions). A restored user has the same group memberships and Microsoft Entra roles as before. A removed Azure role has no date, because a restore does not bring it back. The value `not known` means that ARRI could not check this.
- `other_roles_held` has the other roles that the same person, app or group still has in the same place. An example is a person who lost Contributor and still has Owner. For a group role, it also tells how many members have other roles there. The value `not known` means that ARRI found no other role, but could not check everything. When ARRI did not read a list completely, the column can miss a role. The column is always empty in `still there`, `new` and `could not confirm` rows, and in the rows of users and app identities.

### Access for the check

The check uses the same sign-in as `arri`, and it only reads. Use an account with the `Reader` role on the subscriptions and the `Directory Readers` role in Microsoft Entra ID. Microsoft names `Directory Readers` as a role that can [list the Entra role assignments](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0). A list that the account cannot read shows as not complete, never as empty. Use the same account for the two scans.

The scan files and the CSV file stay on your computer, in the same folder as the reports. On macOS and Linux, only your user can read these files. Protect them: they have names and IDs. ARRI never sends them to an AI model.

### Limits of the check

- A different role that gives the same access shows in the column `other_roles_held`, not in the state.
- ARRI does not know what you planned to remove. A removal that failed is a `still there` row.
- A disabled account is `still there`, with a note.
- A deleted account that comes from an on-premises directory can come back at the next synchronization. The restore date does not show this.
- An assignment gives `could not confirm` when its resource group, resource or subscription is deleted. Azure does not say clearly that the assignment is gone.
- A deleted subscription also blocks the management group and root assignments that it listed.
- A group with hidden members gives `could not confirm`.
- Just after you remove a group member, the count of Microsoft can be old. The result is then `could not confirm`. Run the check again later.
- When a deleted nested group gave the membership, the restore date is only on the row of the nested group.
- A person who was deleted and created again is one `gone` row and one `new` row.
- An app that was deleted and created again is also one `gone` row and one `new` row. When the application ID is the same, ARRI compares its roles as for the same app. A role that it has again shows as access that is still held.
- When Microsoft does not find a group, ARRI needs a proof that the group is gone. The group is in the deleted items, or the account can find a different group. Without a proof, the result is `could not confirm`.
- A new group that Microsoft does not find yet gives `could not confirm`. Run the check again later.
- When a role moved to a different management group, ARRI cannot always tell which management group contains the other. The result is then `could not confirm`.
- ARRI does not read the members of a group in a different tenant.
- Do not move management groups or subscriptions between the two scans. ARRI can then miss a role at a management group above.
- When the first scan did not read the Entra roles or a selected subscription, a removed group member gives `could not confirm`. `arri cleanup scan` prints each list that it did not read.
- A condition that was added to an assignment or removed from it does not show.
- App identities that Microsoft owns are also in the list.
- Two scans show two moments. A change and its reversal between them does not show. Do not change access while the check runs.
- A new assignment does not show when Microsoft leaves out that assignment from a list with no sign.
- ARRI does not follow a PIM activation. A role that ended with its activation can look like a removal. Each `gone` role has a note about this.
- The check was not run on a real tenant yet. The tests use fake clients.

## AI model (optional)

ARRI ships with no AI endpoint and no model. To use the AI step, set an endpoint that accepts the OpenAI-compatible chat completions protocol:

| Setting | Meaning |
|---|---|
| `LLM_BASE_URL` | The endpoint URL. |
| `LLM_MODEL` | The model name. |
| `LLM_API_KEY` | The key, from the environment only. A local server usually needs none. The GUI can also use a key from the secret store (see [Summarize with AI](#summarize-with-ai)). |
| `ARRI_LLM_CONFIG` | A JSON file with `base_url`, `model`, `max_tokens` and other request settings. |
| `~/.arri/llm.json` | The endpoint and the model that the GUI saved. Read when `ARRI_LLM_CONFIG` is not set. |

A local example with Ollama:

```bash
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=<model name>
arri --demo
```

If a local model gives an answer that is cut off or empty, set a higher `max_tokens` (the default is 4000) in the `ARRI_LLM_CONFIG` file.

**Before ARRI sends data:**

1. If the endpoint is remote and `LLM_API_KEY` is not set, ARRI asks `Continue without a key? [y/N]`.
2. Select the principals from a numbered list of the first 10: numbers with commas (`1,3`), `0` for all, or `S` to skip.
3. ARRI shows the endpoint, whether it is local or remote, and the estimated size. It asks `Proceed with AI enrichment? [y/N]`. Only `y` sends data.

**What ARRI sends:** for each principal that you select, ARRI sends its ID, name, type, rank, tier, breadth and spread. It also sends the access summary, the capabilities and the result of the Graph check. ARRI does not send the raw text of a condition on the assignment or in the role definition. For each assignment of the principal, ARRI sends:

- the assignment ID, the role, the class and the tier
- the status of the condition check, and where the condition is (on the assignment or in the role definition)
- the names of the roles that the principal can assign, and the sentence about the condition that the report shows
- the permission that put the role in its class
- the basis of the class and its source, for example a Microsoft Learn page
- the scope, the subscription and whether the principal is a user

**Local or remote:** an endpoint is local when its host is one of these:

- this machine: `localhost`, `0.0.0.0`, `host.docker.internal` or a loopback address
- a private address: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`
- a link-local address

Each other address and each other host name is remote. ARRI judges only the address: a gateway on a local address that sends the request on to a cloud provider still shows as local.

ARRI sends a request for a local endpoint directly, never through a proxy. Thus a proxy setting cannot send the data for a local endpoint to a different server. A request for a remote endpoint uses your proxy settings. ARRI follows no redirect of the AI endpoint. If the endpoint answers with a redirect, that request fails with an error, and ARRI sends nothing to the new address. Set the final URL of the endpoint.

## MCP server

`arri-mcp` is an MCP server over stdio. No tool changes Azure.

| Name | Kind | What it does |
|---|---|---|
| `azure_rbac_analyze` | tool | Full analysis. Saves a report file and returns its `report_id`. |
| `azure_rbac_most_access` | tool | The first principals in the ranking (tier, then breadth, then spread). |
| `azure_rbac_explain_role` | tool | The class and the permissions of one role. |
| `azure_rbac_enrich` | tool | The AI step for a saved report: capability summaries and if-compromised analysis. By default (`dry_run` true), it only shows the plan and sends nothing. |
| `azure_rbac_export_pdf` | tool | A PDF of a saved report. |
| `access_insight` | prompt | Gives the AI insight instructions and the report data to the client's own model. |
| `azure-rbac://taxonomy` | resource | The classes, with the meaning and the tier of each one. |

- The server never opens a browser. It uses the sign-in that `arri login` saved.
- The tools give names, IDs and scope paths to the MCP client. A client that uses a hosted model sends them to that provider. The analysis tools show `<tenant-id>` in place of the tenant ID.
- `ARRI_DEMO=1` makes the tools read the demo tenant.
- `AZURE_SUBSCRIPTION_ID` sets the subscription for a tool call that names none. The demo ignores it.
- `ARRI_MCP_MAX_PRINCIPALS` sets the maximum number of principals in one `azure_rbac_enrich` call.

An entry for a client that reads `mcpServers` (for example Claude Desktop):

```json
{
  "mcpServers": {
    "arri": {
      "command": "arri-mcp",
      "env": { "ARRI_REPORTS_DIR": "~/arri-reports" }
    }
  }
}
```

## How ARRI ranks

ARRI reads the permissions of each role definition. The first class that matches is the class of the role:

| Class | The role can | Tier |
|---|---|---|
| `privilege_escalation` | write role assignments, role definitions or deny assignments, or elevate access | change access, or "change access, limited by a condition" |
| `resource_control_broad` | keep `*`, `*/write` or `*/delete` after its `notActions` | full control |
| `credential_access` | get or reset a key, a secret, a token or a connection string. It also includes attaching a managed identity or adding a federated credential to it, because the holder can then act as that identity. Attaching also needs control of a compute resource. | other |
| `data_write` | change, delete, send, receive or sign data through the data plane | other |
| `data_read` | read stored data through the data plane | other |
| `resource_control_narrow` | write to some resource types, but not to all | other |
| `read_only` | read the settings of resources. The settings can include sensitive details. In ARRI's judgment, writes to support tickets, classic alert rules and deployments also count as read. The same is true for an `/action` operation with a read-style name (for example `list` or `get`). | read only when each action of the role ends with `/read`, no action names a key, a secret or a token, and no action has a wildcard, else other. `*/read` and `Microsoft.Authorization/*/read` are exceptions (see [Known limits](#known-limits)). |
| `custom_or_unknown` | (ARRI found no class for the role: "Not classified: review the actions") | other |

ARRI gives no score. It ranks each principal by three keys, in this order:

1. **Tier:** the best tier of its assignments. The order is change access, full control, "change access, limited by a condition", other, read only. ARRI bases the first two tiers on the Microsoft definition of [privileged administrator roles](https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition). The split into two tiers and their order are ARRI's choice. For Microsoft, a role that can only delete role assignments, role definitions or deny assignments is also privileged. ARRI does not put such a role in the first two tiers. The limited tier (see [Conditions](#conditions-in-the-ranking)) and the read only tier are ARRI's choice. A principal has the tier read only when each of its assignments has it. Many built-in reader roles also have a support-ticket action or a read-style action, for example Monitoring Reader. They stay in the tier other, above the read only tier. A role with a `/read` action that can return a key, a secret or a token (for example `Microsoft.OperationalInsights/workspaces/sharedkeys/read`) also stays in the tier other. A read action with a wildcard (for example `Microsoft.Web/*/read`) does the same, because it can include such an action. Only `*/read` and `Microsoft.Authorization/*/read` do not. ARRI finds the other reads by words in their names after the provider name. Thus a harmless read can also match, for example a read of an SSH public key. ARRI can also miss a read of a key, a secret or a token that has no such word.
2. **Breadth:** the widest scope of the assignments of that tier: root, management group, subscription, resource group, resource.
3. **Spread:** the number of distinct scopes at that tier and breadth.

Principals with the same three keys have the same rank (1, 1, 3). Equal rank means the same access by ARRI's keys. Inside one rank, the list is in name order. The other classes of a principal show as its other capabilities. Putting the tier before the scope is ARRI's choice.

**Microsoft-rule flags.** For each subscription, ARRI counts the distinct principals with the built-in Owner role at the subscription, at a management group above it, or at root. A group counts as one principal. A deleted principal ("Identity not found") does not count. A principal that ARRI could not check counts. With 0 owners, the output says "No Owner that still exists is visible to this sign-in." More than 3 owners gives the flag `too_many_owners`, and 1 owner gives `single_owner`. These flags follow two Azure Policy rules that [Microsoft Defender for Cloud](https://learn.microsoft.com/azure/defender-for-cloud/recommendations-reference-identity-access) names. The first is "A maximum of 3 owners should be designated for your subscription". The second is "There should be more than one owner assigned to your subscription". The Azure Policy count can be different. ARRI also counts the direct user assignments of each subscription: Microsoft says to [assign roles to groups, not users](https://learn.microsoft.com/azure/role-based-access-control/best-practices#assign-roles-to-groups-not-users).

**Deleted principals.** ARRI checks each principal of the scan in Microsoft Graph, not only the first 10. Each principal needs one to three Graph requests, one for each lookup. ARRI asks the endpoint of its type first, then the other endpoints (users, groups, service principals). A retry after a 429 answer adds one request (see Known limits). ARRI follows no redirect of Graph. When all three answer "not found", the principal shows as "Identity not found". Each of its assignments goes into the orphan list with a command to remove it: `az role assignment delete --ids "<assignment ID>"`. ARRI never runs this command. If the assignment ID has a character that a shell can read as a command, ARRI gives no command. Remove that assignment in the Azure portal. Microsoft does not remove these assignments automatically ([Learn](https://learn.microsoft.com/azure/role-based-access-control/role-assignments#role-assignments-with-identity-not-found)). Any other answer shows as "Could not check", for example no permission, a second 429 after the retry, or a time-out. ARRI does not list that principal as an orphan.

"Identity not found" also shows for a new principal while Microsoft Entra ID replicates it. If the principal is new, wait some minutes and scan again. Source: Microsoft Learn, "Troubleshoot Azure RBAC", the symptom "Role assignments with identity not found".

### Conditions in the ranking

A condition can [limit the roles that a principal can assign](https://learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-overview). It can be on the role assignment or inside the role definition. Some built-in roles have one, for example [Key Vault Data Access Administrator](https://learn.microsoft.com/azure/role-based-access-control/delegate-role-assignments-overview#built-in-roles-with-conditions).

An assignment gets the tier "change access, limited by a condition" only when all of these are true:

- The role can change access only by creating and deleting role assignments. A condition on Owner or User Access Administrator does not change the tier. ARRI tests this strictly: see [Known limits](#known-limits).
- The condition is a plain list of the roles that the principal can assign. It can also limit the principal types or the principals.
- ARRI knows each role in the list. No role in the list has the tier change access or full control, or can change access in another way.

Each other condition gets the text "Has a condition, not evaluated." and does not change the rank. In the subscriptions table, the columns "Change access" and "Full control" do not count a principal that a condition limits.

Microsoft also calls a role that a condition limits a [privileged role](https://learn.microsoft.com/azure/role-based-access-control/role-definitions#privileged-administrator-role-definition), because only the actions of the role decide that. ARRI puts the limited tier lower by its own choice. In the [lab](#lab-result-2026-12-19), the tab "Privileged administrator roles" of the Azure portal did not count an assignment of Key Vault Data Access Administrator.

### Known limits

These limits are about the ranking. The access cleanup check has [its own limits](#limits-of-the-check).

- ARRI ranks only active role assignments that are assigned directly. This is standing access, and also a role that PIM gives for a limited time. ARRI does not show when such a role ends. ARRI does not expand group members: a group is one principal. It does not read PIM eligible assignments or deny assignments.
- ARRI does not read the API permissions of an app (app roles and delegated grants, for example in Microsoft Graph). It also does not read the owners of an app. Thus an app can have much access that ARRI does not show. An owner of an app can add a credential and use the access of that app.
- ARRI does not read when a principal last signed in or last used its access. Access that nobody uses looks the same as access in daily use.
- Access through [Azure Lighthouse](https://learn.microsoft.com/azure/lighthouse/concepts/architecture) (a different tenant that manages your subscription) is not in the list.
- ARRI lists only the access from Azure role assignments. It does not read access that a service gives inside itself. Examples are [Key Vault access policies](https://learn.microsoft.com/azure/key-vault/general/assign-access-policy), the [ACLs of Data Lake Storage](https://learn.microsoft.com/azure/storage/blobs/data-lake-storage-access-control) and the [data role assignments of Azure Cosmos DB](https://learn.microsoft.com/azure/cosmos-db/how-to-connect-role-based-access-control).
- A principal that can run code on a resource can use the managed identity of that resource. Examples of such a resource are a virtual machine and a web app. ARRI does not follow this access.
- `*/read`, the action of the built-in `Reader` role, also matches operations that Microsoft describes as reading keys. ARRI did not test which of them return a value to `Reader`. ARRI still puts `Reader` last.
- The tenant root group ranks as any other management group. Thus Owner on two small management groups ranks above Owner on the tenant root group, because the spread is larger.
- In the tier other, only the width and the number of scopes decide the order, not the type of access. For example, at one scope, a role that can read keys and a role that can write to some resource types have the same rank.
- ARRI ranks by a condition only when the condition is a list of the roles that the holder can assign. Each other condition (for example a list of roles that the holder cannot assign) gets a label and does not change the rank. The limited tier is ARRI's choice, not a Microsoft tier.
- For the limited tier, ARRI looks at each action of the role, except reads, that can match an operation in one of three providers. These are `Microsoft.Authorization/`, `Microsoft.Management/` and `Microsoft.ManagedServices/`. The second is in the list because a subscription that moves to a management group [inherits its access](https://learn.microsoft.com/azure/governance/management-groups/manage#move-management-groups-and-subscriptions). The third is in the list because [Azure Lighthouse](https://learn.microsoft.com/azure/lighthouse/concepts/architecture) gives access to another tenant. The role can have only the write and delete operations of `roleAssignments` and of `locks` (resource locks). In the list of the condition, only a role that is itself limited can have `roleAssignments/write`. This rule is strict: it ignores `notActions`, and it reads a wildcard only up to the first `*`. Thus a role can keep the tier change access when a condition does limit it.
- Azure gives the conditions inside role definitions only from API version `2022-05-01-preview` ([change log](https://learn.microsoft.com/azure/templates/microsoft.authorization/change-log/roledefinitions)). If that read fails or its reply is not complete, ARRI uses the default API version, continues, and prints a notice. Thus a role that a condition limits can then rank too high. The tests use fake clients for this read. The read was also tested in one small lab: see [What is validated](#what-is-validated).
- The conditions in the packaged role data come from Microsoft Learn. Only the demo uses that data; a scan of a real tenant reads the conditions from Azure. Besides Owner, User Access Administrator and Role Based Access Control Administrator, 9 packaged roles that can change access are not in the Microsoft Learn list of built-in roles. Thus the packaged data holds no condition for them, but Azure can have one. For example, the packaged description of Azure Sphere Owner names an ABAC condition.
- Management-group and root assignments show only as ARRI finds them through the subscriptions that you scan. ARRI calls no management-group API.
- The check for deleted principals needs Graph read access. What a guest account can read depends on the guest access setting of the tenant. Thus a guest account can get "Could not check" for some principals.
- ARRI looks up only users, groups, service principals and managed identities in Microsoft Graph. Each other type, for example a device or a foreign group, shows as "Could not check", and ARRI does not list it as an orphan.
- The check costs one to three Graph lookups for each principal. Each lookup that gets a 429 answer is retried one time, so one principal needs at most 6 Graph requests. A group needs one more request for its member count (and one retry of it after a 429). A large tenant needs many requests.
- If Azure gives no definition for an assigned role, ARRI shows the role as `UNKNOWN_ROLE` in the tier other. If the definition has no permission data, ARRI shows the name of the role, and the tier is also other. In the two cases, the assignment shows "Not classified: review the actions", and the principal can rank too low. ARRI then shows a notice with the number of these assignments in the terminal, the GUI, the PDF, the report file and the MCP result. The tests use fake clients for this notice. A role with no definition did not occur in the [lab](#lab-result-2026-12-19).
- `credential_access` counts only the operations in ARRI's own list. A credential operation that is not in the list gets a different class.
- ARRI does not find privilege escalation paths. For these paths, see [EntraOps](https://github.com/Cloud-Architekt/EntraOps), [PEASSo-CSPM](https://github.com/peass-ng/PEASSo-CSPM) and [BloodHound](https://github.com/SpecterOps/BloodHound).
- ARRI checks each assignment alone. Two assignments of one principal can together give more access than each one. An example is a limited role that assigns roles, plus Management Group Contributor at a management group.

### See an orphan in your lab

Use a test tenant, not a production tenant.

1. Create a test user in Microsoft Entra ID.
2. Assign the user the `Reader` role on a resource group.
3. Delete the user.
4. Wait some minutes, so that the delete replicates.
5. Run `arri` and select the subscription of the resource group.
6. Find the assignment in the section "Assignments of deleted principals (Identity not found)".
7. Remove the assignment with the printed `az role assignment delete --ids "..."` command.

## Breaking change in v0.3.0

- v0.3.0 replaced the score and the severity with the rank by access. The report file has `metadata.report_format` 2. The PDF export, the GUI and the MCP server refuse an older report: "This report was made by an older ARRI version. Run a new scan."
- The report has `subscriptions` in place of the older subscription ranking, and `orphaned_assignments`.
- The MCP tool `azure_rbac_get_high_risk` is now `azure_rbac_most_access`.
- v0.3.0 removed the weights file and `ARRI_RISK_WEIGHTS`. ARRI prints one line when the variable is set, and continues.
- The PDF title is now "Azure RBAC Access Report".
- `--allow-remove-assignments` was removed, with the remediation engine. ARRI does not change Azure. With the flag, `arri` prints one line and stops with exit code 2.
- The AI step no longer gives recommended actions. Each AI call (CLI, GUI and MCP) gives a capability summary and an if-compromised analysis. A report keeps no action list.
- The MCP prompt `remediation_plan` was removed. `access_insight` replaces `remediation_plan`.

## Potential additions

ARRI does not do these things. They are ideas for whoever builds on ARRI, with no plan or date:

- **Microsoft Entra ID:** directory roles (for example Global Administrator) in the ranking, next to the Azure roles.
- **More of Azure RBAC:** PIM eligible assignments, deny assignments, more forms of conditions (for example a list of roles that the holder cannot assign), a management-group API, and the members of a group as principals.
- **Credential operations from Microsoft data:** take the list from Microsoft's provider operations data, in place of ARRI's own list of names.
- **A check for new built-in roles:** compare the packaged role data with Microsoft's current list.
- **Use of access:** the last sign-in of a principal, to find access that nobody uses.
- **Attack paths:** how one permission leads to another. Other tools already do this (see [Known limits](#known-limits)).
- **A ranking scan in the CLI with no questions:** for scripts and CI.

## What is validated

- [x] The test suite passes on macOS. CI runs it on Linux with Python 3.11 and 3.15 for each push and pull request, with a secret scan.
- [x] CI installs ARRI with pipx on a clean runner and runs `arri --help` and `arri-mcp --help`. A separate CI job runs `arri --demo` with the outbound network blocked.
- [x] A live sign-in and two scans on macOS against a test tenant (2026-12-14).
- [x] A local model run with Ollama on the demo tenant (2026-12-14). This shows that the local path worked on a version before v0.3.0. It is not a model benchmark. The AI step was not run with a real model on v0.3.0.
- [x] `arri-mcp` as its own process: an MCP client listed the tools and called one on the demo tenant.
- [x] The ranking and the orphan list against one small lab with known access (2026-12-19). See [Lab result](#lab-result-2026-12-19).
- [x] Conditions, and the read with the preview API version, against one small lab (2026-12-19)
- [ ] Management-group and root inheritance, and more than one subscription, on live Azure
- [x] The member count of a group that has a service principal in it, on live Azure (2026-12-21). The test used one group with one user and one service principal, in a test tenant. A direct request to the v1.0 member count, which ARRI uses, gave 2, the same number as the Azure portal. This was not an ARRI scan. Microsoft documents that the v1.0 [list of group members](https://learn.microsoft.com/graph/api/group-list-members?view=graph-rest-1.0) leaves out service principals, and the test showed this. The ranking uses only the count, not that list. The access cleanup check reads a different list, which also has the members of nested groups. A managed identity and a nested group were not tested as members.
- [x] A scan with only the Reader role (2026-12-20, v0.3.0): a user with only `Reader` on one subscription in a test tenant. The 3 role assignments (an Owner, that user and a deleted user) matched the Azure portal. The deleted user was the only orphan, and no principal showed "Could not check".
- [ ] The access cleanup check on a real tenant
- [ ] The GUI and the PDF, checked row by row on live data
- [ ] Sign-in on Windows and on a Linux desktop
- [ ] A hosted AI endpoint on this version
- [ ] The API key store of the GUI on a real system (the tests use fakes; a live check is planned on macOS only)
- [ ] The accuracy of the AI text (one summary from the local run had a wrong claim)
- [ ] A comparison of models (ARRI recommends none)
- [ ] Large tenants

### Lab result (2026-12-19)

The lab was one subscription in a test tenant, with 18 role assignments and 16 principals. The expected results were written down before the scan. Azure's own list in the portal was also recorded before the scan. All 18 assignments and all 16 principals matched.

The final lab scan used commit `b47e45fa`. The same 18 assignments were scanned before and after the scope fix of that commit, with the same result. After that scan, the code that combines several subscriptions changed, and the notice for role definitions that ARRI cannot read was added. The 18 assignments were not scanned again on that code.

| Rank | Access in the lab | What it shows |
|---|---|---|
| 1 (three principals) | Owner of the subscription, as a user, a group and a deleted user | The same access gives the same rank, also for a group and for a deleted user |
| 4 | Owner of two resource groups | More scopes rank higher |
| 5 (four principals) | Two custom roles that can write role assignments; a Role Based Access Control Administrator with an "all except" condition; a Role Based Access Control Administrator with a list that has a custom role that can itself write role assignments | These conditions do not lower the rank |
| 9 | Contributor of the subscription | The tier comes before the scope |
| 10 (two principals) | Contributor of a resource group, as a deleted group and a deleted managed identity | In the same tier, a resource group ranks below the subscription |
| 12 (two principals) | A Role Based Access Control Administrator limited to two backup roles; Key Vault Data Access Administrator | Change access that is limited by a condition ranks below full control |
| 14 | Reader of the subscription and Key Vault Secrets User of a resource group | The best tier decides, not the widest scope |
| 15 | Reader of a resource group | The tier read only comes last, and membership in a group with Owner does not raise the rank (a [known limit](#known-limits)) |
| 16 | Reader of one resource (a managed identity) | In the same tier, one resource ranks below a resource group |

The 3 deleted principals (a user, a group and a managed identity) were in the orphan list. No other principal was in that list.

The expected results were written with knowledge of the code of ARRI. Thus this is not an independent validation. One small lab does not show that ARRI is correct in each tenant.
