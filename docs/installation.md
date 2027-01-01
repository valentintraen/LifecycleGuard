# Installation

This guide installs LifecycleGuard on a Linux machine, from nothing to the first collection.

## 1. What you need

- A Linux machine with 2 processors, 4 GB of memory and 10 GB of free disk. The complete CVE data of the NVD takes about 1 GB of
  it, and 3 GB must be free during its import.
- Git 2.34 and OpenSSH 8.2, or later, that check the signature of the new versions, `openssl`, and Docker Engine with the Compose plugin, version 2.24 or later: `docker compose version`. Follow the
  [guide of Docker](https://docs.docker.com/engine/install/) for your system.
- An account that can run `docker`. This right is close to `root`: keep it for the administrators.
- Free ports 80 and 443.
- Network access from this machine to the SSH port of your servers, and to the sites of step 6 and of your webhooks. The complete list for a firewall, with the ports and the
  sites that build the images, is in [Network flows](../README.md#network-flows).

### Recommended: open and allow only what is needed

This application can connect to all your servers, and knows what is vulnerable on them. Limit what it can reach, and what its account can do, before the first collection:

- **Network: open only the necessary flows**, and refuse the others.
  - *To this machine*: port 443, only from the networks of your users and of the tools that use the API. Port 80 is only necessary with `CERTIFICATE=automatic`.
    Docker opens the ports that it publishes by itself, often before the rules of `ufw` or `firewalld`: put the rule on a firewall in front of the machine, or in the chain
    [`DOCKER-USER`](https://docs.docker.com/engine/network/packet-filtering-firewalls/), then try from a network that must be refused.
  - *From this machine*: the SSH port of the monitored servers only, your DNS server, and the sites of the features that you use. In [Network flows](../README.md#network-flows), the column
    *Needed* says which ones are optional. The sites that build the images are only contacted during an installation or an update.
  - *On each monitored server*: accept SSH for this account only from the address of this machine. Nothing else has to be opened there.
- **Account: an identity of its own, that can only read the versions of the components.** Never `root`, the account of a person, nor one that another tool uses.
  - Follow the [SSH guide](ssh-account.md): an ordinary account, a key with `restrict` and `from="address of this machine"`, and no right to write anywhere outside its home folder.
  - Most versions are read without any privilege. Give `sudo` only for what needs it: the script that lists the containers, or an exact command. Never `ALL`, a shell, nor the group `docker`.
  - Use another account and another key for the servers that need more rights: the others do not get them.

Starting with too little hides nothing: what the account cannot read is displayed as *unknown*, with the reason, never as absent. Add a right when you see that it is missing.

## 2. Get the application

```sh
git clone https://github.com/valentintraen/LifecycleGuard.git lifecycleguard
cd lifecycleguard
```

## 3. Configure it

Give the name that the users type in their browser, or `localhost` for a trial:

```sh
deploy/configure.sh guard.example.com
```

It creates `.env`, readable by you only, with random secrets. It never replaces a file that exists.

**Keep a copy of `ENCRYPTION_KEY` in a safe place, away from the backups of the database.** It encrypts the SSH secrets, and those of the proxy and the webhooks. If it is lost, they must
be entered again.

Three passwords of the database are in it, and must be different:

- `APP_DB_PASSWORD`, of the application: it can only read and write rows. To change it, change it in `.env`, then run `docker compose up -d --wait proxy`.
- `BACKUP_DB_PASSWORD`, of the [backups made by the application](backup.md#back-up-from-the-application): it can only read. It is changed in the same way.
- `DB_PASSWORD`, of the administration, used by the migrations only. It is only applied when the database is created: if you change it in `.env` later, change it in PostgreSQL too.

## 4. Choose the certificate

The application only answers in HTTPS. Set `CERTIFICATE` in `.env`:

| Value | For | What you do |
|---|---|---|
| `automatic` (default) | A public domain, or `localhost` | The name must lead to this machine, and its ports 80 and 443 must be reachable from the Internet. The certificate is obtained and renewed alone |
| `files` | An internal name, with the authority of your organization | Put `server.crt` and `server.key` in `certificates/`: see [its page](../certificates/README.md). You renew them |
| `local` | A trial with any name | The browsers show a warning, unless you install the authority of the proxy on each computer |

**`automatic` was not tested yet with a public domain**, only with `localhost`. The other modes were.

The names of the public certificates are published in open registers: with `automatic`, everybody can read the name of this server.

With `local`, this command prints the authority to install:

```sh
docker compose exec proxy cat /data/caddy/pki/authorities/local/root.crt
```

## 5. Start

```sh
docker compose up -d --build --wait proxy
docker compose ps -a
```

`migrate` stops by itself once it has prepared the database: this is normal. Everything else is running. Then create the first
admin account:

```sh
docker compose exec web python manage.py createsuperuser
```

Log in at `https://<your name>/`. If every admin loses access later, run this command again with a new username.

## 6. First steps

The home page tells what waits for you. Each page is described in [Features](features.md). The dashboards are in the main menu, and these pages are in the **Administration** area, opened from your
account name:

1. **SSH profiles**: add the account created with the [SSH guide](ssh-account.md), which has [only the necessary rights](#recommended-open-and-allow-only-what-is-needed).
2. **Servers**: add a server, test the connection, then collect it. A list can be pasted too.
3. **Schedules**: enable each import and the collections, except the updates of the NVD. Nothing is enabled by default. Choose a time at night.
4. **NVD data**: confirm the download of the complete files, about 265 MB. **When it is finished, go back to Schedules and enable the updates of the
   NVD**: they are refused before, and without them the new CVEs are never found.
5. **End of life** and **CVE products**: decide about what is displayed as **To decide**. Before that, it is not checked, or not completely.
6. **Webhooks**: to be told by a chat or a ticket tool. Add a **contact point** and send a test, then add **notifications**: what it is told, for which tags, and when. If your users open the
   application at another address than `SITE_HOST`, enter it in **Links of the messages**.
7. **Suggestions**, optional: look for the software of your servers that no component watches, and declare it. Nothing does it without you.
8. **Users**: create an account for each person. A viewer reads, a manager collects and marks CVEs, an admin configures. **Choose their tags
   too**: a viewer or a manager only sees the servers that have one of them, and nothing without any.

Good to know:

- The CVEs of each version have a priority, from P1 to P4. Without the EPSS scores, it only comes from CVSS, and only those known to be exploited can be P1.
- The libraries inside a software are not detected. Declare them in **Contains code of**, in the page of the component: their CVEs are then to review.
- A manager can mark a CVE as not concerned, with a reason, when they see every server that has this version. It stays counted apart.
- A webhook that leads to the machine of LifecycleGuard, or to a container on one of its networks, is refused (with Docker Desktop, `host.docker.internal` too): publish the port of
  this site, and use the address of the machine on your network.

The worker downloads its data over HTTPS from these sites. Nothing about your servers or your software is sent,
except by the webhooks that an admin adds: open the way to their sites too, or clear **Use the outbound proxy** for an internal one.

| Site | Data |
|---|---|
| `endoflife.date` | End of life |
| `security-tracker.debian.org`, `osv-vulnerabilities.storage.googleapis.com` | CVEs of the packages of the distributions |
| `nvd.nist.gov` | CVEs of the other software |
| `epss.empiricalsecurity.com` | Probability of exploitation |
| `api.github.com` | Versions of LifecycleGuard. Only if an admin asks for the check, see [Update](update.md) |

If this machine needs a proxy to reach them, set it in **Internet access**.

## 7. Update

```sh
deploy/update.sh
```

It backs up, asks you before it changes anything, installs the most recent version, and returns to the former one after a failure. The images of Python, PostgreSQL and Caddy are only updated by a new version: do not leave an old one in service. See
[Update](update.md), also to be told of the new versions.

## 8. When something is wrong

```sh
docker compose ps -a                 # state of each service
docker compose logs --tail 50 web    # or worker, migrate, proxy, db
```

- **The proxy does not start**: `CERTIFICATE` has a value that does not exist, or a file is missing in `certificates/`.
- **A short server name is not found**: containers do not use the domain suffix of the machine. Register the full name or the IP address, or
  set `DNS_SEARCH` in `.env`.
- **A server is unreachable only from the application**: Docker chooses a private address range for each network of the stack, and one of them can contain the
  address of the server. Compare them with `docker network inspect`, and set other ranges in `compose.override.yaml`, which Git ignores:

  ```yaml
  networks:
    egress:
      ipam: { config: [{ subnet: 192.0.2.0/26 }] }    # example: use a free private range
  ```

- **The jobs stay in the queue**: look at the worker. It needs about 1 GB of memory during an import of CVEs.
- **The disk is full**: an import is cancelled, but PostgreSQL can stop too.

To stop the application and keep the data: `docker compose down`. With `-v`, **the database is deleted** too.

## 9. Your own components

Each start adds the components of the starter catalog that are missing, then 74 products of endoflife.date, except those that your
components already find. Those you changed, renamed or deleted are left alone. To declare
yours, use the **Components** page, or a file: see [private/README.md](../private/README.md).
