# Demonstration

A complete installation with 50 fictional servers, to try the application, show it, and take its
pictures. Its servers are named `*.example.com`, with addresses of `192.0.2.0/24`: none exists.

It is separate from a real installation: another Compose project (`lifecycleguard-demo`), so other
containers, volumes and networks, and another port, open only on this machine.

## Commands

Docker with Compose, `openssl`, and about 6 GB of disk are needed.

```sh
demo/demo.sh up       # create it
demo/demo.sh down     # delete it, with its data
```

- **Address**: <https://localhost:8443>, with a certificate that the browser does not know. For
  another port: `DEMO_PORT=9443 demo/demo.sh up`, and the same for the pictures.
- **Password** of all the accounts: written by `up`, different on each machine.
- **Duration**: a few minutes, for the comparison with the CVEs. The first time, the public data is
  downloaded as in a real installation (NVD, EPSS, CISA KEV, endoflife.date, distributions): about
  500 MB more, and 10 minutes or more. It is kept in `~/.cache/lifecycleguard-demo/`, for the next
  time. Delete `public-data.dump` in this folder to have fresh data.

| Account | Role | Sees |
|---|---|---|
| `admin` | Admin | Everything |
| `morgan` | Manager | Tag *Production* |
| `alex` | Viewer | Tag *Paris* |
| `sam` | Viewer | Tags *Databases* and *Tools* |
| `jo`, `kim` | Manager, Viewer | Nothing: they have no tag |

## What it shows

- 50 software of the catalog, in old and recent versions that were really published. Their CVEs,
  their priorities and their end-of-life dates are the real ones.
- 8 tags given by regular expressions, and servers with several of them.
- Servers that cannot be reached, a host key that changed, a suspended server, and one that is
  decommissioned.
- Software that was installed, updated and removed, in the histories.
- The warnings of the home page for an admin: users and API tokens without a tag, messages that were
  not sent, host keys to approve, products to choose, a new version of LifecycleGuard, a failed
  backup, old data. One year of the NVD is missing, so the CVEs are displayed as not complete. Two that exclude each other cannot be shown together: *The last backup failed*
  hides *No backup is known*, and data that is too old hides data that was never imported.

**The dates, the messages, the backups and these failures are written by a script**: nothing was
collected, sent or saved. `Version 1.0.1 is available` is one of them.

## What it cannot do

- **Collect, or test a connection**: no server exists.
- **Add or change a contact point**: the address of a site is checked before it is saved, and that needs a name server. The demonstration has none, so
  each address is refused with *The networks of this machine could not be read*. The two contact points that are displayed were written by the
  script, and *Send a test* cannot reach them.
- **Import again, or look for a new version**: these jobs fail, as they would without access to the Internet.

## A trial of the real installation

`demo/trial.py` copies the last commit in a folder, as an installation with its own name, volumes,
port and image. The commands of the main README can then be tried there, beside a real installation.

```sh
demo/trial.py new FOLDER      # create it
demo/trial.py check FOLDER    # stop if a command there could reach another installation
demo/trial.py delete FOLDER   # delete it, with its data
```

## Safety

- `demo/seed.py` refuses a database that has a user, a server, a tag, a contact or a component added
  by hand: `demo.sh` always checks it first. The last step then changes what the script created and
  the imported data (dates, scores, a failed import) to show old data and failures. Never run
  `python -m demo.seed finish` by hand on another database: this step alone does not check.
- No SSH profile exists, and the web and the worker have no way out of their networks: nothing can
  be contacted. The worker gets one only while the public data is downloaded, before any server
  exists.
- `demo/tables.txt` lists the tables that are kept for the next time: only what public sites
  publish.
- The images of a real installation do not have this folder.

## Pictures

```sh
uv run playwright install chromium                                    # once
uv run --with pillow==12.1.0 python demo/captures.py docs/images      # all of them
uv run --with pillow==12.1.0 python demo/captures.py /tmp/x home tour # some of them
```

They are in English, in the dark theme (and in the light one for `calendar-light`), always of 1920 x 1080 pixels, from the same 50 servers. They have the exact
colors of the pages; the animated one, those of the areas, since a GIF has 256 colors at most. The script refuses an
installation whose servers are not those of the demonstration. The dates and the numbers follow the
day and the public data: look at each picture before you publish it.
