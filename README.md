# ARRI: Azure RBAC Risk Intelligence

ARRI shows who has the most directly assigned access in your Azure subscriptions.

- It ranks users, groups, service principals and managed identities.
- It lists the role assignments of deleted principals.
- It shows subscriptions with one owner, or more than three.

ARRI only reads Azure. The results stay on your computer, unless you use AI summaries or `arri-mcp`.

```
Rank 1 | demo-owner | Resolved | Owner at subscription scope on 2 scopes
Rank 3 | demo-contributor | Resolved | Contributor at subscription scope
```

## Install

Use Python 3.11 or later.

```bash
git clone https://github.com/jsmithdefense/ARRI
cd ARRI
pipx install .
```

For the desktop window, use `pipx install ".[gui]"` instead.

## Use

| Command | Result |
|---|---|
| `arri --demo` | Scans a demo tenant. No Azure account. |
| `arri login` | Opens the browser and saves the sign-in. |
| `arri` | Scans your subscriptions and saves a report. |
| `arri gui` | Opens the desktop window. |
| `arri logout` | Removes the sign-in. |
| `arri-mcp` | Starts the MCP server for AI assistants. |

- Sign in with an account that has only the `Reader` role.
- Protect the reports. They have names and IDs.
- AI summaries are optional: [set a model](docs/REFERENCE.md#ai-model-optional).

## Rank order

1. Change access
2. Full control
3. Change access, limited by a condition
4. Other
5. Read only

In each tier, a wider scope ranks higher. This order is [ARRI's choice](docs/REFERENCE.md#how-arri-ranks). A low rank does not prove low access.

## Limits

- Not shown: group members, PIM eligible roles, Microsoft Entra roles, app permissions, app owners, last use.
- The results were checked only in [one small lab](docs/REFERENCE.md#lab-result-2026-12-19), on macOS.
- This early release is not stable.

[All details and limits](docs/REFERENCE.md) | [Apache License 2.0](LICENSE)
