# SSH account of the monitored servers

LifecycleGuard needs an ordinary account on each server, never `root`. It reads versions, writes nothing and installs nothing.
Give it only the rights that this needs, and use it for nothing else.

## 1. Create a key

On your computer, not on a server. The application does not need a passphrase, but accepts one:

```sh
ssh-keygen -t ed25519 -f lifecycleguard -C lifecycleguard
```

Prefer a key to a password. A key is never sent to the server, so the first host key can be accepted automatically. With a password, an admin approves each
host key before anything is sent.

## 2. Create the account

On each server, as `root`. Replace the last line with the content of `lifecycleguard.pub`:

```sh
useradd --create-home --shell /bin/sh lifecycleguard
install -d -m 700 -o lifecycleguard -g lifecycleguard /home/lifecycleguard/.ssh
cat > /home/lifecycleguard/.ssh/authorized_keys <<'KEY'
restrict ssh-ed25519 AAAA... lifecycleguard
KEY
chown lifecycleguard:lifecycleguard /home/lifecycleguard/.ssh/authorized_keys
chmod 600 /home/lifecycleguard/.ssh/authorized_keys
```

`restrict` forbids the redirections of ports, the agent and the terminal: the application uses none of them. You can also only accept
the address of the application, with `from="192.0.2.10",restrict ssh-ed25519 …`.

Then paste the content of the file `lifecycleguard`, the private key, in a new SSH profile. It is encrypted, and never displayed again.
Delete the file after the check of section 6.

Install the package `sudo` if you follow section 4: without it, the containers are displayed as unknown.

## 3. What works without any privilege

- the packages of Debian, Ubuntu, Red Hat Enterprise Linux, Rocky Linux and AlmaLinux, and who provides them;
- the APT pins, in `/etc/apt/preferences` and `/etc/apt/preferences.d`;
- the running kernel, and every software that prints its version with a command;
- the discovery of the software that nothing watches: names of the active services, open ports, packages of these services. It has no other right, and reads neither a
  command line, an environment variable nor the content of a file;
- a local HTTP page that displays a version, with `curl`. Without a version, the software is *unknown*, never absent: prefer a package or a command.

`sudo` is useless if none of the servers of this SSH profile uses Docker.

## 4. Containers

Reading the containers needs the right to talk to Docker. **Do not add the account to the group `docker`**: it would become `root`.

### Install the script

`sudo` allows a single program, `deploy/lifecycleguard-containers`, which accepts no argument. It lists the containers, also the stopped ones, and prints five
fields for each one: its identifier, its image with the tag, its label of version, the identifier of its image, and if it runs. It never prints an environment
variable, a command line or a volume.

Read it, then copy it on each server that uses this SSH profile, **also those without Docker**: without the script, their Docker components are *unknown*, not absent.

```sh
scp deploy/lifecycleguard-containers admin@web-1.example.com:
```

It arrives in the home folder of `admin`, where no other account can change it. On the server, as `root`, from this folder:

```sh
stat -c '%U %G %a %n' /usr/local /usr/local/sbin
install -o root -g root -m 755 lifecycleguard-containers /usr/local/sbin/lifecycleguard-containers
cat /etc/sudoers.d/lifecycleguard
cat > /etc/sudoers.d/lifecycleguard.new <<'SUDO'
Defaults!/usr/local/sbin/lifecycleguard-containers env_reset, !env_keep, !env_check
lifecycleguard ALL=(root) NOPASSWD: /usr/local/sbin/lifecycleguard-containers ""
SUDO
chmod 440 /etc/sudoers.d/lifecycleguard.new
visudo -cf /etc/sudoers.d/lifecycleguard.new && mv /etc/sudoers.d/lifecycleguard.new /etc/sudoers.d/lifecycleguard
```

- **The two folders of the first command must belong to `root`, and nobody else may write in them**: else another account could replace the script. Some Debian servers give
  `/usr/local/sbin` to the group `staff`, with the mode `2775`: `chmod g-w /usr/local /usr/local/sbin`, or check that this group has no member.
- **The last command replaces the whole file.** If the one displayed before it also has your own commands (section 5) or `docker exec`, add these lines to the new file first:
  without them, their software becomes *unknown*. "No such file" is normal for a new account.
- `sudo` then refuses a variable given by the account, unless your own files have `Defaults setenv`: `grep -rn setenv /etc/sudoers /etc/sudoers.d` must find nothing.
- The two quotes at the end of the last line are needed: with them, `sudo` refuses any argument.
- If `command -v docker` gives another path than `/usr/bin/docker`, change the line `DOCKER=` of the installed script. The path must be complete, and only `root` may change this file.

Check it, still as `root`. The first command prints the containers between two lines, or says that Docker is not here on a server without it. The second one is refused:

```sh
su -s /bin/sh lifecycleguard -c 'sudo -n /usr/local/sbin/lifecycleguard-containers'
su -s /bin/sh lifecycleguard -c 'sudo -n /usr/local/sbin/lifecycleguard-containers x'
```

Then enable **use sudo for Docker** in the SSH profile.

### Remove the other rights on Docker

An account that existed before this guide can have other lines, such as `docker ps` or `docker inspect`. **`docker inspect` lets the account read the environment
variables of every container**, where many keep passwords. Look for them, and remove them with `visudo -f FILE`:

```sh
grep -rn docker /etc/sudoers /etc/sudoers.d
su -s /bin/sh lifecycleguard -c 'sudo -n -l; sudo -n docker ps -q --no-trunc'
```

The list must only have the script, and the last command must be refused. If someone else may have used this account, change the passwords that these variables contain.

### Versions that the tag does not give

With a tag such as `latest`, the version can only be read inside the container. Without the line below, it is displayed as *unknown*,
never as absent. Add it to the file, below the other one:

```text
lifecycleguard ALL=(root) NOPASSWD: /usr/bin/docker exec *
```

The application runs `sudo -n docker exec`: this path must be the one that `sudo` finds first in its `secure_path`.

**`docker exec` lets this account do anything in every container, read its environment variables, and often become `root` on the server.** The script then protects nothing.
Prefer precise tags. Use it only on servers where this is acceptable, with another SSH profile and another key.

## 5. Your own commands

A component can have its own command, entered by an admin. If it needs `sudo`, write `sudo -n` in the command, and add this exact command to the list,
with its complete path and its arguments. Never allow a shell, an editor, or a program that can run another one.

What `sudo` refuses or does not find is *unknown*, never absent. If only some servers have this software, test its presence first:
`if [ -x /opt/tool/bin/tool ]; then sudo -n /opt/tool/bin/tool --version; fi`.

## 6. Check

Use **Test the connection** in the page of the server, then collect it. What could not be read is listed with its reason. To check the
account by hand, then delete the private key of your computer:

```sh
ssh -i lifecycleguard lifecycleguard@web-1.example.com 'id; sudo -n -l'
```

## 7. Remove it

```sh
rm -f /etc/sudoers.d/lifecycleguard /usr/local/sbin/lifecycleguard-containers
userdel --remove lifecycleguard
```
