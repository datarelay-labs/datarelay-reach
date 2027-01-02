# Installing DataRelay Reach

For the administrator of a Linux server. Nothing is built on the server, and nothing is downloaded by the installer. The archive
holds Reach, its address service, its desktop and browser workers, Node.js and the browser.

## What you need

| | |
|---|---|
| System | Linux on x86_64 with systemd: Ubuntu 22.04 or later, Debian 12 or later, RHEL 10 or later |
| Size | 4 processors and 8 GB for a trial of two people; 8 and 16 GB for five people at the same time; 16 and 32 GB for ten |
| Disk | 1 GB for the programs, 6 GB for the files people work with and keep, and 2 GB that always stay free, or 5 % of a larger disk. So 10 GB have to be free on a disk of 40 GB, and 23 GB on one of 300 GB. Backups come on top. `preflight` names the number for your server. Where the state of an earlier Reach is, it asks for the programs and what stays free only |
| Packages | `nginx`, `curl`, `openssl`, `iproute2`, and the libraries of the browser. `preflight` names those that are missing |
| Name | A host name, such as `reach.example.com`, that people and AI clients can look up |
| Ports | 443 and 80 from outside. ChatGPT and Claude reach Reach over the internet on 443 |
| Certificate | One of a public authority, before AI clients are connected. You can install first and choose it in Reach |

## Install

1. Copy the archive to the server and compare it with the SHA-256 it was published with.

   ```sh
   sha256sum datarelay-reach-1.0.0-linux-x86_64.tar.gz
   tar -xzf datarelay-reach-1.0.0-linux-x86_64.tar.gz
   cd datarelay-reach-1.0.0-linux-x86_64
   ```

2. When the archive is signed and you have the public key of DataRelay Labs:

   ```sh
   openssl pkeyutl -verify -rawin -pubin -inkey datarelay-labs.pub -in SHA256SUMS -sigfile SHA256SUMS.sig
   ```

3. Ask what is missing. This changes nothing.

   ```sh
   sudo ./reach-install preflight --host reach.example.com
   ```

4. Install. It asks for the password of the first Platform Administrator, 10 to 128 characters.

   ```sh
   sudo ./reach-install install --host reach.example.com --admin yourname
   ```

   With a certificate you have already, add `--cert /path/fullchain.pem --key /path/privkey.pem`.

5. Open the address it prints and sign in. Reach asks for a new password at once.
6. Without a certificate of your own: choose one in **Administration, HTTPS** (Let's Encrypt, or your files). Then connect AI clients.
7. Copy `/etc/reach/session-state.key` to a safe place apart from the server. Turn on backups in **Administration, Retention**, and
   take one sealed backup file to another place in **Administration, Backup & Restore**.

When a step fails, everything that was made is taken away again and the message says why. You can run the command again. The same
holds when the server was switched off in the middle: run `install` again.

## Update

1. Take a sealed backup file in **Administration, Backup & Restore**.
2. Unpack the new archive beside the old one and run, in its folder:

   ```sh
   sudo ./reach-install upgrade
   ```

Reach finishes what is under way, takes no new calls for a moment, and saves the sign-ins of its browsers. Open Windows desktops
end, because a Windows sign-in is never kept: the command stops and names whose they are. Wait for them, or go on with
`--end-sessions`.

The state is backed up first. When the new version does not serve, the version before and its state come back by themselves. The
version before and the last three such backups are kept. An older version is not put over a newer one: it may not understand the
state. Your settings are kept.

## Restore and recover

- **Something was changed that you want back:** restore a backup in **Administration, Backup & Restore**. What was taken away since
  (people, access, networks) stays taken away.
- **The server is lost:** install on a new, empty server from the sealed backup file. The passphrase is asked for.

  ```sh
  sudo ./reach-install recover /root/reach-backup.file --host reach.example.com
  ```

  All accounts wait for a review, and AI clients have to be connected again. Sign in as the administrator who made the file.

## Remove

```sh
sudo ./reach-install remove           # keeps configuration, keys, state and backups, and says where
sudo ./reach-install remove --purge   # deletes them too, after you typed the name of the server
```

## Where things are

| | |
|---|---|
| `/opt/reach/current` | The version that serves. `/opt/reach/releases` has the one before, too |
| `/etc/reach` | `core.json`, the key of the state, the members file, the settings of the address service |
| `/var/lib/reach`, `/var/lib/reach-edge` | State of Reach, and certificates of the address service |
| `/var/backups/reach` | The state before each update |
| `reach-core.service`, `reach-edge.service` | The two services. `journalctl -u reach-core -u reach-edge` has their messages |

`sudo /opt/reach/current/reach-install status` says which version is installed, whether it works and whether a program was changed.
Settings that are not in the portal are in [REACH_OPERATIONS](REACH_OPERATIONS.md#5-configuration-and-data-migration). After a
change: `sudo systemctl restart reach-core`.

## What the messages mean

| Message | What to do |
|---|---|
| A file is not the one that was packed | The archive was cut short or changed. Copy it again and compare its SHA-256 |
| Libraries of the browser are missing | Install the packages it names, then run the command again |
| User namespaces are turned off | The browser keeps web pages apart with them. Turn them on as it says. Reach never runs its browser without them |
| Port 443 is used by … | Another program has the port. Stop it, or name another port. Only nginx may be there already |
| … does not answer through nginx | `sudo nginx -t` names a mistake in the configuration of nginx |
| The browser does not open a page | Run the command it prints. Most often a library or the AppArmor profile is missing |
| The new version does not take this configuration | A setting was changed by hand to something the new version refuses. `check-config` in the journal names it |
| … would end that people have to begin again | Somebody works at a Windows desktop or signs in. Wait, or use `--end-sessions` |
| Another reach-install is running | Wait for it. The lock goes away with that command |

What was tested on which system is in [INSTALLATION_VM_TEST](INSTALLATION_VM_TEST.md).
