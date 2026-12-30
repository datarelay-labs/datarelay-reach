# The installer on new machines

`poc/reach-core/release/test-install.sh` runs every command of `reach-install`, with every step failing once and being the last
one once, against a server that is a folder. What only a real machine shows is tested here. A row counts for the archive whose
SHA-256 is written in it and for no other.

## Before

- A new virtual machine with a snapshot of its empty state: 4 processors, 8 GB, 40 GB. No Docker, no Node.js, no compiler on it.
- A name for it in the DNS or in `/etc/hosts` of the machine and of the browser that is used for the test.
- The archive, copied by `scp`. For row 7 the outgoing internet is closed except for the name service.

## Steps

| # | Do | It has to be so |
|---|---|---|
| 1 | `sha256sum` of the archive, `tar -xzf`, `sudo ./reach-install preflight --host NAME` | It names what is missing with the command that installs it. No file was made outside the folder |
| 2 | Install the packages it named, `preflight` again | “This server is ready for Reach.” |
| 3 | `sudo ./reach-install install --host NAME --admin tester` | The address is printed. `systemctl is-active reach-core reach-edge` says active twice |
| 4 | Open the address, sign in, choose a new password, open Administration, System Health | Nothing is bad there |
| 5 | Add a web application, connect Claude or ChatGPT, open the application from it and take a picture. Under Operation set the largest file to 400 MiB and turn Remote Desktop off | The picture is there. The service was not restarted for it. `systemd-cgls -u reach-core` shows browser processes with the sandbox |
| 6 | Restart the machine | Reach serves without a hand. The saved sign-in is used again |
| 7 | Steps 1 to 4 on a snapshot without internet | The same |
| 8 | `sudo ./reach-install upgrade` from the next archive while the application is open | It serves again within a minute, and the application opens without a new sign-in. What was set under Operation in step 5 still holds |
| 9 | The same with power off in the middle (stop the machine from outside after “takes no new calls”), start it, `upgrade` again | The new version serves, or the one before, and never half of each |
| 10 | A sealed backup file, then `recover` on another empty machine | Sign in as the administrator who made it. Every other account waits for review. The application is still registered, and what was set under Operation holds |
| 11 | `remove`, `install` again | Accounts and applications are there |
| 12 | `remove --purge` | `find / -name '*reach*'` finds the unpacked archive only |

## Results

| Archive SHA-256 | System | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | Who, when |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| | Ubuntu 24.04 (AppArmor restricts user namespaces) | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | |
| | Ubuntu 22.04 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | |
| | Debian 12 | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | |
| | RHEL 10 (SELinux enforcing) | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | |
