# ARRI: Azure RBAC Risk Intelligence

> **Development stopped (December 2026).** v0.3.0 is the last release. The ranking and the reports work as described below. The commands `arri cleanup scan` and `arri cleanup check` were never released and never run on a real tenant. `arri cleanup check` can say `gone` when a different role still gives the same access. Do not use it to close a cleanup.

ARRI shows who has the most directly assigned access in your Azure subscriptions.

- It ranks users, groups and app identities.
- It lists the role assignments of deleted principals.
- It shows subscriptions with one owner, or more than three.

ARRI only reads Azure. The results stay on your computer, unless you use AI summaries or `arri-mcp`.

```
Rank 1 | demo-owner | Resolved | Owner at subscription scope on 2 scopes
```

## Install

Use Python 3.11 or later.

```bash
git clone https://github.com/jsmithdefense/ARRI
cd ARRI
pipx install .
```

With the desktop window: `pipx install ".[gui]"`.

## Use

| Command | Result |
|---|---|
| `arri --demo` | Scans a demo tenant. No Azure account. |
| `arri login` | Opens the browser and saves the sign-in. |
| `arri` | Scans your subscriptions and saves a report. |
| `arri cleanup scan` | Saves a scan before a cleanup. |
| `arri cleanup check FILE` | Shows what is gone after it. |
| `arri gui` | Opens the desktop window. |
| `arri logout` | Removes the sign-in. |
| `arri-mcp` | Starts the MCP server for AI assistants. |

- Role: `Reader`. The cleanup commands also need [`Directory Readers`](docs/REFERENCE.md#access-for-the-check).
- Protect the saved files. They have names and IDs.
- AI summaries are optional: [set a model](docs/REFERENCE.md#ai-model-optional).

## Rank order

1. Change access
2. Full control
3. Change access, limited by a condition
4. Other
5. Read only

This order is [ARRI's choice](docs/REFERENCE.md#how-arri-ranks). A low rank does not prove low access.

## Limits

- The ranking does not show group members, PIM eligible roles, Microsoft Entra roles, app permissions, app owners or last use.
- The ranking was checked only in [one small lab](docs/REFERENCE.md#lab-result-2026-12-19), on macOS.
- This early release is not stable.

[All details](docs/REFERENCE.md) | [Apache License 2.0](LICENSE)
