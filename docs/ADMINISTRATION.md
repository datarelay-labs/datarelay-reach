# Administration

People sign in to Reach with a username and a password. An administrator makes the accounts in the portal, and the same pages
change the address, the certificate, backups and what is kept. This page says what each part does, who may use it, how the
accounts of before are carried over, and how it compares with DataRelay Control. How the service is installed is in
[REACH_OPERATIONS](REACH_OPERATIONS.md#administration-of-a-server).

## Who may do what

| Role | Accounts | Teams | Server (address, certificate, backup, retention, health) | Own password, sign-ins, timezone |
|---|---|---|---|---|
| Member | - | - | - | yes |
| Team Administrator | the members of the own team, never an administrator of the server and nobody who is in two teams | what the team may use, open Work and AI connections of its people | - | yes |
| Platform Administrator | everybody | all; makes and deletes teams | yes | yes |

The server decides at every call (`member/accounts.rs`, `member/console/api.rs`); the pages only leave out what would be
refused. Role, team and what a person may use are three settings: Browser, RDP and Native API are allowed one by one for each
person, and each desktop too. What a team may not use, nobody in it may use. The last active Platform Administrator and the
last Team Administrator of a team stay, whoever asks, and nobody changes the own role.

What an administrator changes holds at once for what is open: a part that is taken away is refused in the next call and not
offered any more; an account that is disabled loses its browsers, AI connections, Work and desktops.

| Change | Browsers signed in to Reach | AI connections and Work | Registered applications | Saved target sign-ins |
|---|---|---|---|---|
| Own password | the others end, this one stays | stay | stay | stay |
| Password reset by an administrator | end; the new password is replaced at the first sign-in | stay (the review says so) | stay | stay |
| Disabled | end | end; clients connect again after it is enabled | stay | stay |
| Other team | end | end | those of the former team stay with it | those of the former team stay with it |
| Deleted | end | end | a later account of the same name has none of them | deleted |

Whoever changes the server (address, certificate, backups, retention) or gives or takes its administration types the own
password again, once in 15 minutes. Every change, and every refusal, is in **Audit** with who, what and when. No password, code
or key is.

## Signing in, and the accounts of before

Passwords have 10 to 128 characters, are not among the common ones and do not contain the username. They are kept as Argon2id
hashes. The one an administrator gives (typed or generated, shown once) opens a single page: the one to choose an own password.
Five wrong ones pause signing in with that name for 60 seconds. There is no self-registration and no e-mail.

The invitation codes are not used for new people, and there is no page to join a team with a code. A person of before
becomes an account at the start of the new version, with the same ID and the same key everything is stored under. So nothing
has to be moved, and nobody is signed out:

- Browsers that are signed in, AI connections, open Work, registered applications and saved sign-ins go on.
- At the next sign-in the person types the code once in the field *Password*, and chooses a password. From then on the code
  is refused. The list of accounts says who has not done that yet. An administrator can also set a password for them.
- A Team Admin of before is a Team Administrator. Nobody becomes a Platform Administrator by an upgrade: the operator names
  the first one on the server (`reach-core account grant-admin`).
- The roster file (`members_file`) is read for the people it names. A new server has an empty one: `[]`.

**Going back to the release before** (`rollback-core.sh --previous-release`) works on the same state. That release knows
nothing of accounts: the invitation codes of before are good again, accounts made since cannot sign in, and everybody
signs in once more. Nothing is lost by it; after the next upgrade the accounts, their passwords and their applications
are there as they were. Give the address of before back first (Administration > Network), and take the address service
away with `edge.sh remove`: the release before reads its address from its own configuration.

## Address, ports and certificate

A service of its own, `reach-edge`, writes the nginx file of this Reach and keeps its certificates. It runs as root and answers
only the Core and root, over a local socket. The Core cannot name a command or a file to it. It writes one
file in the folder nginx includes; its unit lets root write there, in its own state, in the folders of certbot and in the webroot,
and takes the other rights of root away: `nginx.conf`, the sites of others, units and programs cannot be changed from there. Without the service the portal has
no pages Network and HTTPS.

1. **Check** says what stands against the change (a port of another program, a certificate that is for another name or has
   expired, a name that is none) and what to know before it (DNS that does not lead here, AI clients that have to be connected
   again). Nothing can be saved that cannot work.
2. **Save for later** keeps it apart from what is in use, and the page shows both. **Apply** puts it on trial.
3. The page names the new address. It has to be opened there and kept with **Keep this address**, which the server takes only
   from a request that came in through the new configuration.
4. When nobody does that within five minutes, when nginx refuses the file or when Reach does not answer there, the address of
   before comes back by itself. **Go back now** does it at once, and `reach-edge restore` on the server.

Sign-in, MCP and OAuth use HTTPS always. Plain HTTP sends browsers on, is off, or is accepted from the named addresses of an
own proxy in front, which has to say that people came to it by HTTPS. The Core learns its address from `reach-edge`, so the
OAuth metadata, the callback, the MCP address and the links to sign-ins name one address. After a change the former one leads
people on and tells AI clients the new one. Each AI client has to be connected again, because it keeps the address it was
given; those of the former address work again when Reach goes back to it.

Certificates come from Let's Encrypt (when `certbot` is installed; port 80 has to be reachable), from files, or are made on the
server for closed networks. A new one is only stored until it is chosen and applied. Those of Let's Encrypt are renewed by
themselves.

## Backup, retention, records and health

- **Backup & Restore** writes a checked copy of the state on the server. A restore brings registered applications and settings
  back. Accounts, teams, passwords, AI connections and the audit stay as they are now, so nobody who was removed comes back.
  The present state is copied first, and Reach starts again. Captured files, the key of the state, the address and its
  certificates are not in a backup ([REACH_OPERATIONS](REACH_OPERATIONS.md#7-artifact-backup-and-recovery)).
- **Retention** deletes audit entries and backups after a number of days. Both are off until somebody turns them on.
  Files of Work have fixed times of their own.
- **Audit** can be searched by action, kind and result. A Team Administrator sees what concerns the own team.
- **System Health** shows the engines, room on the disk and for browsers, the certificate, the newest backup and the address.
- **Display timezone** is a default of the server and a choice of each person. Records are kept in UTC.

## Compared with Control and the Foundation

Read on 2026-12-26: Control `main-v2` (`d909b32a`; `app/platform_admin`, `app/backup`, `app/audit`, `frontend/src/components/settings`)
and the Foundation (`746e0a7`, the version Control uses, PF-5B and `SHARED_PRODUCT_SURFACE_STANDARD.md`). *Shared page* means the
component of the Foundation, with an adapter to Reach's own server.

| Control | Foundation | Reach before | Reach now |
|---|---|---|---|
| Login page | `DataRelayLoginPage` | an older layout, member name and invitation code | shared page, username and password |
| First password, own password (`POST /password`) | `PasswordChangeForm`, `PasswordManagementPage` | none | shared page; the first sign-in opens nothing else |
| Sidebar with groups | `ProductShell` | shared shell | shared shell, Administration and Teams under *System* |
| Administration hub, four groups | `AdministrationHub`, standard tasks | five cards that could only be read | shared hub with the ten tasks below, and *Reach* for what only this product has |
| Users (`/users`: list, create, change, delete) | `UserManagementPage` | a Team Admin sent codes | shared page. Added in the Foundation: team, allowed parts, generated password, what a change ends, and refusals in the product's words |
| HTTPS (`/https-settings`) | `HttpsSettingsPage` | none | Reach's page: Control writes a self-signed certificate for a list of names, Reach also imports, issues and renews |
| Network (`/network-settings`, `/apply`) | `NetworkSettingsPage` | none | Reach's page: Control saves and applies two ports, Reach also the name, and a trial that is confirmed at the new address |
| Display timezone | `DisplayTimezoneSettings` | none | shared page |
| Retention (`/retention-policy`, `/run`) | `RetentionSettingsPage`, bound to Control's categories of delivery data | none | Reach's page with audit entries and backups |
| Backup & Import: workspace as JSON | `BackupImportPage`, bound to connectors and streams | on the server only | Reach's page: copies of the state on the server |
| Audit log | `AuditExplorerPage` | a list per team | shared page |
| System health, maintenance, alerts | `SystemHealthPage` | five lines | shared page. Reach has no alerting, and the page says so |
| Sessions | `SessionManagementPage` | a list of the own browsers | shared page, and an administrator sees those of others |
| MFA, access lists, roles editor | shared pages | none | not offered: Reach has no server side for them, so they are not listed |
| Configuration versions, support bundle, connectors, streams, delivery | - | - | Control's own; not taken over |

What was missing in the Foundation itself was added there (version `0.1.0-rc.51`): the parts of User Management named above, a
way for a product to say that it refused something and changed nothing, a session that is gone from the list after it was
ended, and examples in the audit filters. Reach pins that exact version.

## Commands on the server

With the Core stopped, as its user, the password read from the terminal or the input and never an argument:

```sh
reach-core account list CONFIG
reach-core account create CONFIG USERNAME TEAM --server-admin   # the first administrator of a new server
reach-core account grant-admin CONFIG USERNAME                  # one of the accounts of before
reach-core account reset-password CONFIG USERNAME               # nobody can sign in any more
```

As root, with everything running: `reach-edge status /etc/reach-edge/edge.json`, and `restore` to end a trial.
