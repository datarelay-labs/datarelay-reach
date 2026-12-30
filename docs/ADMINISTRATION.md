# Administration

People sign in to Reach with a username and a password. An administrator makes the accounts in the portal, and the same pages
change the address, the certificate, backups and what is kept. This page says what each part does, who may use it, how the
accounts of before are carried over, and how it compares with DataRelay Control. How the service is installed is in
[REACH_OPERATIONS](REACH_OPERATIONS.md#administration-of-a-server).

## Who may do what

Four things are kept apart, on the pages as well as in the server:

- **Role:** whom somebody may manage.
- **Function:** what somebody may work with: Browser, Native API and RDP. A function works when it is on for the user *and* for
  the group. A group can only take away.
- **Target:** which desktops RDP may reach. RDP without a desktop is on and reaches nothing. A desktop is registered by a
  Platform Administrator and given to each user, see [Remote desktops](#remote-desktops). Which web applications and DPs
  somebody works in is their own registration, inside what the server allows.
- **Session:** what is open now: a browser signed in to Reach, the connection of an AI client, a Work, the sign-in to a target.
  Each ends by itself; none of them is a role or gives one.

| Role | Accounts | Groups | Server (address, certificate, backup, retention, health) | Own applications, AI clients, Work, files, password, sign-ins, timezone |
|---|---|---|---|---|
| User | - | - | - | yes |
| Group Administrator | the users of the own group, never an administrator of the server and nobody who is in two groups | the own group: what it may use, what each user has registered and open | - | yes |
| Platform Administrator | everybody | all; makes and deletes groups | yes | yes |

| Action (`/native-login/member/api/…`) | User | Group Administrator | Platform Administrator |
|---|---|---|---|
| `applications/add`, `change`, `test` | own | own | own |
| `desktops` (read), `desktops/test` | the desktops one was given | the desktops one was given | all |
| `desktops/check`, `add`, `change`, `delete` | refused | refused | yes |
| `desktop-networks` (read, add, change, remove, and the look before) | refused | refused | yes, a change with the password again |
| `application-access` (read, look at a certificate, every change, and the look before) | refused | refused | yes, a change with the password again |
| `password`, `timezone` (personal), `mfa`, `sessions` | own | own; `sessions` and `mfa/reset` of the group's users | own; of every user |
| `users`, `users/preview`, `users/apply` | refused | the group's users, not a Platform Administrator | all |
| `groups?group=`, `groups/capability`, `groups/end-work`, `groups/disconnect` | refused | the own group | all |
| `groups/create`, `groups/delete` | refused | refused | yes |
| `audit` | refused | what concerns the own group | all |
| `timezone` (server), `network`, `retention`, `backup`, `health`, `alerts`, `support` | refused | refused | yes, with the password again where it changes something |

No role shows somebody else's password, saved sign-in, screen or file. Whoever administers a group sees that an application is
registered and that a Work is open, and can end it.

The server decides at every call (`member/accounts.rs`, `member/console/api.rs`, `groups.rs`); the pages only leave out what
would be refused. The last active Platform Administrator and the last Group Administrator of a group stay, whoever asks, and
nobody changes the own role. On the disk, in the journal and in the names of calls a group is still called `team` and a user
`member`; only what people read was renamed on 2026-12-28.

**Two administrators at once.** A change says which state of the accounts it was made from. Signing in, choosing a timezone and
one's own earlier change do not count as somebody else's. When the accounts did move on, the page reads them again, keeps what
was typed and asks the server anew: at once if another account was changed, and after telling which setting changed if it was
this one. Between the review and the last click it shows the review once more. Nothing is applied that was not looked at, and
nothing is repeated without being seen (`portal-ui/src/admin/users.tsx`).

What an administrator changes holds at once for what is open: a part that is taken away is refused in the next call and not
offered any more; an account that is disabled loses its browsers, AI connections, Work and desktops.

| Change | Browsers signed in to Reach | AI connections and Work | Registered applications | Saved target sign-ins |
|---|---|---|---|---|
| Own password | the others end, this one stays | stay | stay | stay |
| Password reset by an administrator | end; the new password is replaced at the first sign-in | stay (the review says so) | stay | stay |
| Disabled | end | end; clients connect again after it is enabled | stay | stay |
| Other group | end | end | those of the former group stay with it | those of the former group stay with it |
| Deleted | end | end | a later account of the same name has none of them | deleted |

**Changing the group.** Applications, files and saved sign-ins belong to the group they were made in, so that nothing of one
customer goes with a person to another. Under *Add application* the person sees what they had registered before and adds what
they want again: addresses, accounts and names. They sign in to each anew. A **deleted group** keeps its history in Audit, for
Platform Administrators. Its name can be used again; the new group has nothing of the old one, and its administrator does not see
what happened in it.

Whoever changes the server (address, certificate, backups, retention) or gives or takes its administration types the own
password again, once in 15 minutes. Every change, and every refusal, is in **Audit** with who, what and when. No password, code
or key is.

## Signing in, and the accounts of before

Passwords have 10 to 128 characters, are not among the common ones and do not contain the username. They are kept as Argon2id
hashes. The rules stand on the page before anything is typed. The one an administrator gives (typed or generated, shown once) opens a single page: the one to choose an own password.
Five wrong ones pause signing in with that name for 60 seconds. There is no self-registration and no e-mail.

**Authenticator app.** Each person can turn a second factor on for the own account (Administration > Multi-Factor
Authentication; `member/mfa.rs`). It is off until then. The person gives the password, scans a key into an app (RFC 6238, six
digits, 30 seconds) within five minutes and enters a code; eight recovery codes are shown once. From then on a right password
opens nothing but a page that asks for the code, for three minutes and in that browser. A code and a recovery code are good
once, also over a restart; eight wrong ones pause the factor for five minutes. Turning it on signs the person's other browsers
out; AI connections and Work go on. The key is sealed under a key derived from the key of the state; of the recovery codes only
digests are kept. Whoever lost the app is reset by an administrator (*Reset authenticator* at the user in User Management, with the own password
again) or on the server with `reach-core account reset-mfa`.
The same place shows when the account was made and last signed in.

The invitation codes are not used for new people, and there is no page to join a group with a code. A person of before
becomes an account at the start of the new version, with the same ID and the same key everything is stored under. So nothing
has to be moved, and nobody is signed out:

- Browsers that are signed in, AI connections, open Work, registered applications and saved sign-ins go on.
- At the next sign-in the person types the code once in the field *Password*, and chooses a password. From then on the code
  is refused. The list of accounts says who has not done that yet. An administrator can also set a password for them.
- A Team Admin of before is a Group Administrator. Nobody becomes a Platform Administrator by an upgrade: the operator names
  the first one on the server (`reach-core account grant-admin`).
- The roster file (`members_file`) is read for the people it names. A new server has an empty one: `[]`.

**Going back to the release before** works on the state as it is now, not on an old copy. So accounts, passwords, second
factors, ended connections and the record of native changes stay as they are. What a release does not know it would pass
over, and what was withdrawn would be open again. That is prevented in three places:

- Whoever sets a restriction (the networks and the applications of *Application access*, the desktops and their networks,
  the review after a recovery) leaves its name in the state, in the same step. A release that does not honour one of the
  names does not start on that state, and does not restore a backup over it.
- `rollback-core.sh --previous-release` and a deploy that failed ask the release before whether it honours them. One that
  does not, or does not know the question, is refused with exit 6, and what serves goes on. This cannot be waived.
- A release has a number for its security fixes (`reach-core security-level`). Going back to a lower one is refused unless
  the operator adds `--accept-older-security`.

On a customer's server `reach-install upgrade` goes back only when the new version did not come up, and an older version is
never installed over a newer one. What people ended while the new version was up stays ended. An update that was cut off after the new version
had come up is finished, not taken back.

## Remote desktops

*Add application* offers three types: a web application, a Stellar Cyber DP and a Remote Desktop (RDP). The first two are each
person's own registration. A desktop is an address inside the network of this server, so it is different (since 2026-12-29):

- **A Platform Administrator registers it** with a name, a host name or IP address and a port (3389 unless changed). Reach first
  looks at the desktop and shows the certificate it answers with; it is registered with the certificate that was accepted, and
  connects only while the desktop shows that one. It is given to whoever registered it, and holds at once, without a restart.
- **Everybody else chooses** among the desktops they were given; nobody else can enter an address, and nobody else is shown one.
  Who may use a desktop is chosen for each user under *Users*, as before, and needs the function RDP.
- **Where it may lie** is set under *Administration, Remote Desktop networks*, see below. A name must lead into these networks with
  every address it has, and is looked up again at each connection. This server itself, link-local and multicast addresses are
  never allowed. A server without an `rdp` section says that Remote Desktop is not set up.
- **Under the same entry of Applications** a person signs in to Windows, sees whether it is connected and who is in control, and
  tests whether it answers with the accepted certificate. An administrator changes it, accepts a new certificate (Windows makes a
  new one every six months) or deletes it there. A change or a deletion ends what is open on it. Sessions lists the open Work.
- Desktops named in the members file stay as they are: the same people have them, and they are changed in that file. Those
  registered in the portal are kept in the state (`desktops/registered.json`) and are part of its backups. An earlier version of
  Reach ignores them.

### Application access

A Platform Administrator sees and changes which web applications and DPs Reach may open: the private networks they may lie in, the
names they may have, and the certificates that hold although no authority vouches for them. A change needs the password again, holds
at once, and restarts nothing.

- **They begin as what the configuration says** (`dp.allowCidrs`, `dp.allowHosts`, `dp.approvedPins` of the members file, or
  `network` in `core.json`). The first change takes these over into the state, where they survive a restart and an upgrade. What the
  operator adds to the file or takes out of it later is added or taken out here too; what was removed here does not come back
  because it is still in the file. After a restore only what is allowed in both, the state of now and the snapshot, is allowed.
- **Networks** are for private addresses. An application on the public internet needs none. Every address a name has must be
  allowed. The public web pages an AI client opens never reach a private address, whatever is allowed here.
- **Names** are any until one is listed. The page says before which applications the first entry takes away.
- **Certificates.** One of a public authority needs no approval. For another one the page shows what the server shows now: for whom,
  by whom, until when, and its SHA-256, to be compared with the one on the server. Approving looks again and holds for exactly the
  key that was looked at. After a renewal with another key the application is refused until the new one is approved.
- **Adding ends nothing.** Taking something away says first which applications cannot be opened any more, how many people registered
  one of them and how many browsers are open there. Then these browsers end, and of other browsers only the connections to an
  address that is not allowed. Registrations and saved sign-ins stay, and are of use again when the application is allowed.
- **On the way:** a Platform Administrator whose application is refused for its network, name or certificate gets a button that
  leads here with the value, and back to the form with what was entered. Everybody else is told what to ask for.
- **What cannot be allowed:** this server itself, addresses of the machine it runs on, link-local and multicast ones, every address
  at once, and a whole top level such as `*.com`.
- When the state cannot be read, what was allowed last stays in force, nothing can be changed, and System Health says so. A start is
  refused then, because the file could allow what an administrator took away.

### Remote Desktop networks

A Platform Administrator sees, adds, changes and removes the networks Reach may open desktops in, one address (`10.20.30.5`) or a
network (`10.20.30.0/24`) at a time. A change needs the password again like everything that administers the server, holds at once,
and restarts nothing.

- **They begin as what the members file allows** (`rdp.allowCidrs`). The first change takes these over into the state, where they
  survive a restart, an upgrade and a restore. What the operator adds to the file or takes out of it later is added or taken out
  here too, at the next start or with SIGHUP; what was removed here does not come back because it is still in the file.
- **Adding ends nothing.** Desktops, browsers, Native API and the connections of AI clients go on.
- **Changing or removing says first** which desktops go out of reach and how many sessions are open there. Then it ends these
  sessions, judged by the address each was really connected to, and no other. The desktops stay registered and given to their
  people, and Reach does not connect to them until their address is allowed again.
- **What cannot be allowed:** something that is no address or network, a network written from an address inside it (the page says
  which network that is), every address at once, and this server itself. Nothing is changed by a refused entry.
- **On the way:** a desktop whose address is not allowed yet is refused with a button that leads here with the address, and back
  to the registration with what was entered.
- The audit log has every change with who made it and what went out of reach, how many sessions ended, and attempts of others.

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

- **Backup & Restore** writes a checked local snapshot. Restore keeps the current record of product changes,
  accounts and second factors, memberships, registered sites, desktops and pins. It intersects saved desktop networks and
  application access with the current ones. An older snapshot can be used after another product change. Damaged access state can prevent restore.
- **Backup files.** Format 2 wraps the state key and seals the snapshot with Argon2id and AES-256-GCM.
  Choose a passphrase of 12 to 128 characters. Keep it separately. Download needs a browser with the File System Access API.
  The server transfers encrypted parts in order. Import verifies the file before listing it. Format 1 is refused.
  Evidence, retired Native segments, external configuration, the roster and edge credentials need separate protection.
  A local snapshot alone does not replace a portable export.
- **Recovery review.** The platform administrator who exported the snapshot must be present and enabled in it.
  Other restored accounts wait for review. The administration JSON for `backup` lists pending accounts and registered
  desktop data. After checking access, post `{"id":"member-id"}` to `backup/review`. Disabled accounts stay disabled.
  The `backup/trial` action takes a backup ID and restores its metadata in isolation. This does not test a new machine.
- **Retention** deletes audit entries and backups after a number of days. Both are off until somebody turns them on.
  Files of Work have fixed times of their own.
- **Audit** can be searched by action, kind and result. A Group Administrator sees what concerns the own group.
- **Capacity** shows workers and waiting places by account and class, the last refusal, memory and open files.
  A Platform Administrator can preview a limit, confirm their password and save it. Refresh after a stale-generation
  warning. Both reserves must fit the total. The personal limit includes desktops across all groups. Unused places
  above the reserves are shared. Reducing a limit leaves every running session alone. A save records the new
  generation in Audit. A waiting place of zero means the line could not accept the request.
- **System Health** shows the engines, room on the disk and for browsers, the certificate, the newest backup and the address.
- **Alerts** (on the page System Health; `alerts.rs`). Every minute Reach looks at free space, the public address, the
  certificate, the record of product changes and the age of the newest backup, and sends a message to one webhook, with three
  tries. The same kind of message is sent once in the pause that is set (one hour unless changed). Until a webhook is saved
  nothing is sent. Its address is never shown again. Messages are sent with the `curl` of `client_metadata.curl`; without one
  the page has no alerts. Slack and e-mail are not channels of their own: Control has only names for them too. The message has a
  `text` field that chat services show.
- **Support bundle** (same page; `support.rs`). A ZIP file with health, address, retention, accounts, alerts and the last 100
  audit entries. It holds no password, key, token or webhook address, no registered application and nothing of Work.
- **Display timezone** is a default of the server and a choice of each person. Every page shows its times in it, with the offset;
  a time that was not recorded is shown as *Unknown* or *Not yet*. Records, the API and what AI clients get stay in UTC.

## Compared with Control and the Foundation

Read on 2026-12-26: Control `main-v2` (`d909b32a`; `app/platform_admin`, `app/backup`, `app/audit`, `frontend/src/components/settings`)
and the Foundation (`746e0a7`, the version Control uses, PF-5B and `SHARED_PRODUCT_SURFACE_STANDARD.md`). *Shared page* means the
component of the Foundation, with an adapter to Reach's own server.

| Control | Foundation | Reach before | Reach now |
|---|---|---|---|
| Login page | `DataRelayLoginPage` | an older layout, member name and invitation code | shared page, username and password |
| First password, own password (`POST /password`) | `PasswordChangeForm`, `PasswordManagementPage` | none | shared page; the first sign-in opens nothing else |
| Sidebar with groups | `ProductShell` | shared shell | shared shell, Administration and Groups under *System* |
| Administration hub, four groups | `AdministrationHub`, standard tasks | five cards that could only be read | shared hub with the ten tasks below, and *Reach* for what only this product has |
| Users (`/users`: list, create, change, delete) | `UserManagementPage` | a Team Admin sent codes | Reach's page since 2026-12-28: the shared one cannot keep what was typed when the accounts moved on, nor tell functions from desktops |
| HTTPS (`/https-settings`) | `HttpsSettingsPage` | none | Reach's page: Control writes a self-signed certificate for a list of names, Reach also imports, issues and renews |
| Network (`/network-settings`, `/apply`) | `NetworkSettingsPage` | none | Reach's page: Control saves and applies two ports, Reach also the name, and a trial that is confirmed at the new address |
| Display timezone | `DisplayTimezoneSettings` | none | Reach's page since 2026-12-28: found by city, country (also in Korean) or ID, with the choice apart from the results |
| Retention (`/retention-policy`, `/run`) | `RetentionSettingsPage`, bound to Control's categories of delivery data | none | Reach's page with audit entries and backups |
| Backup & Import: workspace as JSON | `BackupImportPage`, bound to connectors and streams | on the server only | Reach's page: copies of the state on the server, downloaded and brought in as sealed files |
| Audit log | `AuditExplorerPage` | a list per team | shared page |
| System health, maintenance, alerts | `SystemHealthPage` | five lines | shared page, with alerts to a webhook and a support bundle |
| Sessions | `SessionManagementPage` | a list of the own browsers | shared page, and an administrator sees those of others |
| MFA (`/auth/mfa`, `/users/{id}/mfa/reset`) | `MfaChallengeForm`, `MfaEnrollmentPanel`, `RecoveryCodesPanel` | none | shared forms, with the steps and limits of Control |
| Alert settings, test and history | `OperationalAlerts` | none | shared list and test; the settings are Reach's form, because the shared one wants a second factor of everybody who changes them |
| Support bundle | `SupportBundleWorkflow` | none | Reach's button, for the same reason |
| Management access list | `ManagementAccessPage` | none | not offered: in Control it is a preview that limits nothing |
| Roles editor | `RoleManagementPage` | none | not offered: the three roles are fixed |
| Configuration versions, connectors, streams, delivery | - | - | Control's own; not taken over |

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
reach-core account reset-mfa CONFIG USERNAME                    # the authenticator app and its codes are lost
```

As root, with everything running: `reach-edge status /etc/reach-edge/edge.json`, and `restore` to end a trial.

## Operation

A Platform Administrator can change desktop and browser session times, sign-in protection and limits per person.
Review the changes, tick each risk you accept and confirm your password when asked. Use the default removes a choice
and brings back the installation value or, if there is none, the built-in default. A shorter session can end immediately.
Turning Remote Desktop off ends open desktops. People must sign in to Windows again after you turn it on.

Reach counts submissions per person. It counts password failures across people and desktops for a domain account,
and on one desktop for a local account. A desktop override follows the registration when renamed.
A hold shows who last tried the account, never its name. Check the password before releasing one hold.
Windows may lock the account if its password is still wrong. After server recovery, Reach waits for the longest
account failure window or lock hold because it cannot tell what Windows counted since the backup.
