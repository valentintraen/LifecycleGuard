# Update

The application tells the admins when a version is published. It never installs one: it has no access to Docker, nor to its own code. An
administrator of the machine runs `deploy/update.sh`.

## Install a version

```sh
deploy/update.sh                 # the most recent one
deploy/update.sh v1.2.0          # this one
```

The images of Python, PostgreSQL and Caddy are fixed by each version: their corrections arrive with a new version, and building again does not bring them.

The versions come from the official address, `github.com/valentintraen/LifecycleGuard`, which is fixed in the code. No account, token or key is needed. Only a **tag signed with the key of the project** is
installed, never a branch: the signature is compared with `deploy/release-keys` of the **installed** version. An older version is refused, except with `--back`. A candidate, such as `v1.2.0-rc1`, is only proposed by default when a candidate is
installed. It comes before the version: `v1.2.0-rc2`, then `v1.2.0`. The first published version is `v1.0.0`.

The script does this, and stops at the first problem:

1. **Checks**: tools, disk space, no modified file, the four services run, no job is running.
2. **Displays** the installed version and the target, then asks you to type `yes`. Nothing was changed until then.
3. **Backs up** the database in `backups/`, and keeps the current image.
4. **Builds** the new version, while the application still runs.
5. **Stops** the application, copies the database beside itself, and starts the new version, which updates the database. It takes a few minutes.
6. **Checks** the services, the migrations, the health, the version that answers, and the worker.

After a failure, `Ctrl+C` or a terminal that is closed, the former code, image and data come back by themselves, and the former version is started
again. When the terminal is closed, the messages are in `backups/update.log`. If the script itself was killed, or the machine stopped, run
`deploy/update.sh --back`: it undoes what was started. It can be run again after a failure.

### Passwords that a version adds

`APP_DB_PASSWORD` and `BACKUP_DB_PASSWORD` are in `.env`, like the others: they are the ones of the accounts that the application uses for its database, with fewer rights. **You have nothing to do**: `deploy/configure.sh`
writes them for a new installation, and `deploy/update.sh` adds those that are missing, after your confirmation. It neither displays them nor replaces a value, and keeps the owner and the rights of the file. When it cannot write in `.env`, it stops
before anything changes.

- **An update made by hand**, with `git checkout` and `docker compose`: run `deploy/update.sh --env` once the new code is there. It only does that. Without it, `docker compose` refuses to start and says so.
- **To change one**: write another value in `.env`, of 16 characters or more, letters and digits, different from the others. Then `docker compose up -d --wait proxy`.
- After `--back`, the lines stay in `.env`: a former version that does not know them ignores them.

The machine contacts the site of the repository and those that build the images: see [Network flows](../README.md#network-flows).

Until the next collection of a server, everything that it could not determine stays among the unknown ones. Collect all the servers after the update.

## Return to the former version

```sh
deploy/update.sh --back
```

It returns to the version, the image and the **data** of before the last update. Everything that was saved since is no longer in the application:
the script says so, and asks you to type `yes`. The current database is kept under another name, `lifecycleguard_undone_…`.

Once the new version is right, free the space: the script displays the commands that delete the former database and the former image. It is then
no longer possible to return with `--back`: only the backup is left.

### By hand

If the former version could not be started again, the script displays the commit, the image and the name of the databases:

```sh
git checkout --detach <commit>
docker tag <image> lifecycleguard
docker compose stop web worker
docker compose exec db psql -U lifecycleguard -d postgres -l      # is lifecycleguard_before_… still there?
```

If it is, exchange the names, then start:

```sh
docker compose exec db psql -U lifecycleguard -d postgres \
  -c 'ALTER DATABASE lifecycleguard RENAME TO lifecycleguard_failed' \
  -c 'ALTER DATABASE lifecycleguard_before_… RENAME TO lifecycleguard'
docker compose up -d --no-build --wait proxy
```

If it is not, `lifecycleguard` is already the former database: only the last command is needed. The file of `backups/` can be restored in any case:
see [Backup and restore](backup.md).

## Know that a version exists

The page **Updates**, for the admins, compares the installed version with the published ones. The check asks `api.github.com` for the tags of the official repository, without any account: nothing about your installation, its
version or its servers is sent. It is disabled at first: **Check now**, or enable **Version check** in **Schedules**. After 3 days without an answer, the state is *Unknown*, never "up to date".
