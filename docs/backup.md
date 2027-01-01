# Backup and restore

Two things are needed to restore an installation, and must be kept in two different places:

1. the **database**: a file made by `deploy/backup.sh`;
2. **`ENCRYPTION_KEY`**, in `.env`: without it, the SSH keys and passwords, and the secrets of the proxy and of the webhooks, cannot be read.

Keep the other values of `.env`, `certificates/` and `private/` too, if you use them.

## Back up

```sh
deploy/backup.sh                  # in backups/
deploy/backup.sh /srv/backups     # somewhere else
```

Only the database has to run, and nothing is stopped. When the application does not run, the backup is good and a warning says that it is not recorded. The file is read again completely before it gets its name: a file that ends with `.partial` is not a backup. It is only readable
by you, and contains the names, the addresses and the vulnerabilities of your servers: copy it to another machine, encrypted.

The application records it: the page **Backups**, in the administration area, lists it, and the home page warns the admins when it knows none, or
after 7 days without any. The settings of this page change this number of days, or disable the warning.

Every night at 03:15, with `crontab -e`. The files older than 30 days are only deleted after a backup that succeeded:

```text
15 3 * * * cd /opt/lifecycleguard && deploy/backup.sh /srv/backups && find /srv/backups -name 'lifecycleguard-*.dump' -mtime +30 -delete
```

## Back up from the application

The page **Backups** can also make them, at once or on a schedule. An administrator of the machine first chooses the folder:

```sh
sudo install -d -m 700 -o 10001 -g 10001 /srv/lifecycleguard-backups    # 10001: the account of the containers
echo 'BACKUP_DIR=/srv/lifecycleguard-backups' >> .env
docker compose up -d --wait proxy
```

- `BACKUP_DIR` is a complete path. If it is on another disk, mount the disk before you give the folder to 10001: when the disk is missing, the backup then fails, instead of filling the disk of the machine.
- Then in the application: **Backups**, **Settings of the backups** for a folder inside it and the number of backups to keep, and **Schedules**, **Backup** for the time. Nothing is scheduled at first.
- Only `worker` has this folder. The interface neither chooses another place, nor deletes, downloads or restores a file.
- Each file can only be read by 10001 and by `root`. It is read again completely before it gets its name.
- After a backup that succeeded, the older ones **of the application** are deleted beyond the chosen number. Never those of `deploy/backup.sh`, nor another file.
- It connects to the database with an account that only reads, whose password is `BACKUP_DB_PASSWORD` in `.env`.
- To stop, disable the schedule, then remove `BACKUP_DIR` and start again. The files stay.

**`ENCRYPTION_KEY` is not in these files either, and they are on the same machine as the application**: copy them somewhere else too.

## Restore

```sh
deploy/restore.sh /srv/backups/lifecycleguard-20260101-031500.dump
```

The page **Backups** gives this command for each file, with what would be lost: **everything saved since the backup**, such as the servers, the accounts, their passwords, the decisions and the collections. The script:

1. reads the file in a separate database, beside the current one, **with an account that has no right on anything else**: a file that was changed cannot run a program, nor read your current data. It refuses a file that has something the application never creates, such as a function or a trigger (`not made by LifecycleGuard, or was changed`), one that is not complete, one of a **more recent version**, and one whose secrets cannot be read with the `ENCRYPTION_KEY` of `.env`;
2. displays what it contains and what is there now, with **the accesses that would come back**, then asks you to type `yes`. **Until then, nothing changed**;
3. stops the application, **backs up the current data** in `backups/`, and exchanges the two databases. The former one is kept under another name;
4. starts the application, and reads every stored secret again.

- **Accesses that come back**: an API token that was revoked since, an account that was disabled, or got other rights or another password, become again what they were in the backup. So does what an account or a token sees, through its tags and those of the servers. The script lists them before the question, by name: revoke or disable at once those that must not work. Everybody has to log in again.
- It needs free disk space for a second database. After a failure, `lifecycleguard_restored` stays until the next restore.
- The command that deletes the former database is displayed: use it once everything is right.
- `--no-backup`: when the current data cannot be backed up any more. Its database is still kept under another name.
- `--lost-key`: when the `ENCRYPTION_KEY` of the backup is lost for ever. The secrets of the SSH profiles, of the proxy and of the webhooks must then be entered again. The rest is complete.
- A restored backup also brings back the names of the accounts that were deleted or made anonymous since: see [Personal data](privacy.md).

### On a new machine

You need two things: **a backup, and the `ENCRYPTION_KEY` of the former machine**.

1. Follow the [installation](installation.md) up to step 4. The version must be the one of the backup, or a later one.
2. In `.env`, replace the new `ENCRYPTION_KEY` by the **former** one. Leave the other passwords: they are those of this machine.
3. Copy `certificates/` and `private/` too, if you used them.
4. Restore, without starting the application before:

   ```sh
   deploy/restore.sh /path/to/lifecycleguard-20260101-031500.dump
   ```

5. Log in with an account of the former machine, and test the connection of a server.

The script starts the application by itself. A wrong key is refused before anything changes: the names of what it cannot read are displayed.

**Try a restore before you need it**, on another machine. The schedules are restored too: as soon as it starts, the worker does the runs that were
missed, and contacts your servers with their real accounts. The messages of the webhooks that waited, for less than one day, are sent too. To avoid it, run the trial on a machine that cannot reach them.
