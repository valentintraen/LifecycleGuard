# Personal data

What LifecycleGuard knows about people, where, for how long, and what is left to you. This document describes the application. It is not legal advice:
the law that applies, and how to follow it, depend on your organization.

## Who

- **The users**: the persons who have an account.
- **The persons named in a text**: a note, a reason, the name of a server or of an account on it. The application cannot recognize them.

LifecycleGuard sends no personal data to its authors, nor any statistics. The public files that it downloads say nothing about your users.

## In the database

| Data | Content | Kept |
|---|---|---|
| Accounts | Username, role, tags, language, hash of the password, dates of creation and of the last login, failed logins, end of a lock | Until an admin deletes the account |
| Sessions | Key of the account, language, and the server that is being added: address, port, SSH profile, host key. Neither the address nor the browser of the person | 12 hours, or until the logout. The worker then deletes them, within a few minutes |
| Audit log | Name of the author, action, object, date, and **the details of the change**: the values before and after, such as notes, reasons, names and the account of an SSH profile. Also the accounts that a deleted tag limited | No limit at first. An admin chooses one, 90 days at least, on the page **Audit log** |
| Marks "not concerned" | Name of the author, reason, dates, and who undid it | Until their component is deleted. Their entries in the audit log, with the reason: always, they explain why a CVE is not displayed |
| Software seen by a discovery | Names of services, packages and images, versions and ports. What follows an `@` in the name of a service, often the name of a person or a customer, is never kept. The rest of the name was chosen on your servers | Until another discovery no longer sees it, or its server is deleted. The name alone: always, with the choice to ignore it |
| Jobs | Link to the account that asked for it | The job: until its server is deleted. The link: also until the account is deleted |
| API tokens | Name of the admin who created it, dates | Always, also when they are revoked |
| Decommissioned servers | Name of the admin who decommissioned it, date | Until the server returns to service or is deleted, then in the audit log |
| Dates entered by hand | Name of the person who entered them, origin | Until the date is deleted |
| SSH profiles, outbound proxy | Name of the account that is used, which can be the one of a person | Until an admin changes or deletes them, then in the details of the audit log |
| Names, notes, reasons, tags | What a person wrote, also when an installation is closed by hand | As long as the object, then in the details of the audit log |
| Messages of the webhooks | Text that was sent: servers, software and CVEs, without the name of a user | 90 days |

The names are copied in the audit log, the marks, the tokens, the dates and the decommissioned servers: an action must stay readable when its account is deleted.

## Outside the database

| Data | Content | Kept |
|---|---|---|
| Logs of the containers | Technical messages. A request that succeeds is not logged. The address of a page that was refused or not found is, without who asked for it (`web`). An error can have the address of a browser (`proxy`), or a value of the database such as a username (`db`) | 5 files of 10 MB for each container, whatever the setting of the host |
| Backups | The whole database | What you choose: see [Backup and restore](backup.md) |
| Cookies of the browser | `sessionid`: the key of the session. `csrftoken`: protects the forms. `language` and `theme`: the choice made in the header, nothing about the person. `messages`: the result of the last action, which can name a server, until a page displays it. None is for a statistic or for another site | `sessionid`: 12 hours. `messages`: until the browser is closed. The others: one year |
| Files that were exported | Audit log, data of an account: with names. Lists of the dashboards: the texts written by persons, such as the reasons | Out of reach of the application |
| Messages in your chat tools | See above | What each tool decides |

## What an admin can do

- **Export the data of an account**: **Users**, the account, **Export the data of this account**. A JSON file with the account, its actions, what others did on
  it, its marks, jobs, tokens, dates and the servers that it decommissioned. Neither the hash of the password nor the sessions. Each export is in the audit log.
- **Delete an account**: its password, its rights and its links disappear at once. Its name stays where it was copied.
- **Make a deleted account anonymous**: **Users**, **Names of the deleted accounts**. The name is replaced with "Deleted account no. 3" in the audit log, the marks, the tokens,
  the dates and the decommissioned servers. The number is the same everywhere: the actions stay linked together. The number of entries is confirmed first, and **nothing gives the name back**.
  An account that has the same name today keeps its own actions. Two former accounts that had the same name get the same number, when they are treated together.
- **Limit the audit log**, and download it first if it must be kept elsewhere.

To correct a username, create another account: an account cannot be renamed.

## What is left to you

- **The legal basis**, the information of the persons, your register, and the answers to their requests.
- **The durations**: the retention of the audit log, the age of the backups, the accounts of those who left.
- **The older backups and the exported files**, which keep the names. After the restore of a backup, the deleted or anonymous accounts come back as they
  were: **delete them and make them anonymous again**. Keep a list of what was done, outside the application.
- **The names in the texts**: they are neither searched nor replaced. Avoid them in the notes and reasons, and look for them after a departure.
- **The chat tools** that receive the messages, and who can read them.
- **The access to the host**: who can read the volumes, the logs, the backups and `.env`.

An anonymous account can sometimes still be recognized, from its dates and its actions, by somebody who knows the team.
