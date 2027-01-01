# Features

What LifecycleGuard does, what each feature brings, how to use it, who can use it, and what it does not do. Each part has the same lines: **Role**, **Why**, **Use**, **Limits**.

The pictures come from the [demonstration](../demo/README.md): 50 servers that do not exist, with the real CVEs and the real dates of real software. You can start the same one.

LifecycleGuard shows which software runs on each server, and whether it is at its end of life or affected by known vulnerabilities (CVEs). It connects over SSH,
reads versions, and compares them with public data that it has downloaded. It never updates, repairs or installs anything on a server.

One rule holds everywhere: **a failure means unknown**. What could not be read, downloaded or compared is displayed as such, never as "absent", "0 CVE" or
"up to date".

## Roles

| | Viewer | Manager | Admin |
|---|---|---|---|
| Read the dashboards, and export their lists | servers of their tags | servers of their tags | everything |
| Test a connection, collect, follow the job runs | | servers of their tags | everything |
| Mark a CVE as not concerned | | if they see every server concerned | yes |
| Everything else in the administration area | | | yes |

- Each role has the rights of the former one.
- **A viewer or a manager without any tag sees no server.** The pages then say it, and display no number. An admin gives the tags in **Users**.
- Only an admin can enter a command that runs on the servers.
- The dashboards are in the panel on the left. The **Administration** area is opened from the account name. A viewer has no link to it, and a manager only finds
  **Job runs** there.

## Dashboards

### Home
**Role**: viewer.
**Why**: One page to know what to do first, without opening the others.
**Use**: the page after the login. Servers and versions by state, open CVEs by priority and by severity, the most affected software and servers, the next ends of
life, the servers to look at first, and the changes of the last 24 hours. A number opens the list that it counts. **Waiting for your decision** lists what a person has to do.
**Limits**: a server takes its worst state, in this order: end of life, ending soon, unknown, supported. One that is at its end of life can
also have software that is unknown: it is counted apart. The numbers of CVEs leave out those marked as not concerned and those that the distribution judges *unimportant*, unless they are known to be exploited. The numbers only speak of the servers that you can see.

![Home page: servers and versions by state](images/home.png)

![Home page: open CVEs by priority, by severity, by software and by server](images/home-cves.png)

![Home page of an admin: what waits for a decision, and what does not work](images/warnings.png)

### End of life by software
**Role**: viewer. **Page**: *By software*.
**Why**: To plan the replacement of what is no longer corrected, and to know which version to go to.
**Use**: each version in use, with its state, its date, the last version published in its cycle, and its servers. Filter by component, version, state and tag, and display the decommissioned servers or not. With one component chosen, the page
also lists the cycles that are still supported: where to go.
**Limits**: *ending soon* means less than 6 months. *Supported* needs a date in the future, and data of less than 30 days. For a
package that certainly comes from Debian, Ubuntu `main` or Fedora, the end of life is the one of the system. On Red Hat Enterprise Linux, Rocky Linux and AlmaLinux, nothing proves it: except the
kernel, a package follows the dates of its project, then is *unknown*. For a package of a distribution, whether it is the last version of its cycle is not told.

![Ends of life by software](images/eol.png)

### Calendar
**Role**: viewer.
**Why**: To see the next ends of life in time to prepare them.
**Use**: the ends of life over 6 months, 1 year, 2 years or all, as a timeline and a table. What is already at its end of life can be added.
**Limits**: a version without a known date is not in the timeline.

![Timeline of the ends of life](images/calendar.png)

### CVEs
**Role**: viewer.
**Why**: Thousands of CVEs are published each month. This list only has those that concern your versions, with the ones that attackers use first.
**Use**: every open CVE, once, with the number of its servers. Filter by priority, severity, component, version, tag, number, known to be exploited, or first seen in the last 24 hours.
The page of a CVE lists its servers, what to do, where nothing is known, and has a link to its public page at the NVD.
**Limits**:
- The CVEs marked as not concerned, and those that the distribution judges *unimportant*, are not in this list: read them on the page of the CVEs of a version. One that is known to be exploited stays in this list, whatever the distribution says.
- The CVEs of a kernel without a known package, such as those of Ubuntu, are **counted apart**: the distribution may have fixed them. The page gives their number, and **Counted** lists them. Those known to be exploited, of P1 or without a recent EPSS score stay in the numbers.
- The priority goes from P1 to P4 and comes from the known exploitation, then EPSS, then CVSS: **How is the priority computed?**, on the page, gives the rule. A CVE without any score is *not scored*, never *low*.
- **Some CVEs can be missing from this list**, on the page, names what was not compared, and the servers that were not asked for a new component yet. When it is not known if a CVE that the distribution judges *unimportant* is exploited, the page gives their number, and the CVEs of the version are *not complete*.
- For Red Hat Enterprise Linux, Rocky Linux and AlmaLinux, the public data does not contain the CVEs without a fix, and some others are missing, above all for Rocky Linux. The packages of modules are not checked.
- The libraries and the code inside a software are not detected: see [Components](#components-and-detectors), *Contains code of*.

![CVEs of priority P1](images/cves-urgent.png)

![Page of a CVE](images/cve.png)

### Versions in use
**Role**: viewer.
**Why**: To answer "which versions of this software do we have?", and to see the ones that are left behind.
**Use**: each software with its versions, their end of life and their CVEs. The page of a software gives its servers, and those where it is unknown.
**Limits**: only the software of the catalog is searched for. Nothing says that a software that is not in this list is absent from your servers: see
[Discovery](#discovery-of-software).

![Versions in use](images/software.png)

### Where it is installed
**Role**: viewer.
**Why**: To answer "which servers have this version?" on the day when it matters.
**Use**: a software, its version, and the servers that have it or had it. **No longer installed** and **Detected** (last 2, 6 or 24 hours, or 7 days) answer "what
changed, and where?". `8.4` selects every 8.4.x, and `=8.4` only 8.4.
**Limits**: the dates are those of the collections, not of the installation on the server.

![Servers where a software is installed](images/places.png)

### All servers, and the page of a server
**Role**: viewer. A manager can also test and collect.
**Why**: To find a server, and to know if what is displayed about it is recent.
**Use**: search by name or address, filter by tag, status, state and date of the last collection. The page of a server gives its components, its CVEs, its
connection, its history, and what the last collection could not determine, with the reason.
**Limits**: after 3 days without a successful collection, a server is flagged: its versions may have changed. A suspended one is not.

### Software of a server
**Role**: viewer.
**Why**: Everything about one server on one page, for the person who maintains it.
**Use**: for one server, each software with its state, its CVEs, the last version of its cycle, and the APT pin that each package follows or not.
**Limits**: the same as those of the lists above.

![Software of a server](images/server.png)

### APT pins
**Role**: viewer.
**Why**: A package held at a version may no longer get its corrections, and people forget it.
**Use**: the packages held at a version by the files of `/etc/apt/preferences` and `/etc/apt/preferences.d`, and the installed version that follows each one or not.
**Limits**: Debian, Ubuntu and their derivatives only. If the files could not be read, the former pins stay displayed with their date.

### History
**Role**: viewer.
**Why**: To know when a version came, and what it replaced, when a problem starts.
**Use**: the versions of one server over 30 days, 90 days or 1 year, as a timeline. The table below and its export have everything, whatever the period. **Last changes**, from the home page, lists what changed on all the servers in the last 24 hours, 7 days or 30 days.
**Limits**: it starts at the first collection.

![Versions of a server over time](images/history.png)

### Export a list
**Role**: viewer, for what the page shows them.
**Why**: To work on a list in a spreadsheet, or to join it to a report.
**Use**: **Excel** or **CSV**, on the ten lists of the dashboards. The file has the whole filtered list, its date, its filters, the age of the data, and what can be missing.
A list sorted by a column is exported in the same order.
**Limits**: each export is in the audit log. Once downloaded, the file no longer follows any right.

## Collection

### Collect the servers
**Role**: manager for the servers of their tags, admin for all of them.
**Why**: The versions are read on the servers themselves: nobody has to keep a list up to date.
**Use**: **Collect now** on the page of a server, **Collect the selected servers** or **Collect all** on the list, or a [schedule](#schedules). The result is in
**Job runs**.
**Limits**:
- A collection stops after 2 minutes, and one command after 15 seconds. What was not read is *unknown*.
- 8 jobs run together. `WORKER_THREADS` in `.env` changes it, up to 50.
- *Unknown* never removes a software: the former version stays, with its date.
- A component that was never seen on a server, and that nothing suggests, is *set aside*: displayed and counted as not verified, never as absent.

### Close an installation that stays unknown
**Role**: admin.
**Why**: A software that was removed with its package manager can stay *unknown*. You are the only one who can tell that it is gone.
**Use**: on the page of the server, for a software that the last collection could not determine, once you have checked on the server that it is no longer there. A reason
is mandatory.
**Limits**: its CVEs are no longer counted there. If a collection finds it again, it opens again by itself.

### Mark a CVE as not concerned
**Role**: manager or admin.
**Why**: To leave out what you have studied, with the reason, so that the others stay visible.
**Use**: on the CVEs of a version, select them, then **Mark the selected CVEs as not concerned**. A reason of 10 to 500 characters is mandatory, and every user can read it. **Undo** opens the CVE again.
**Limits**:
- The mark is valid for this version, on every server that has it. A manager must see all of these servers, and their mark is not valid on a server without any of their tags,
  even if it gets this version later.
- The CVE is open again with another version, if the result changes, or if it becomes known to be exploited or P1.
- A CVE that changes from P4 to P2 or P3 stays marked.
- Each list has pages of 100 CVEs. A selection only concerns the displayed page: mark its CVEs before you open another one.
- A CVE known to be exploited is marked alone, and at most 50 can be marked at once.

## Inventory

### Servers
**Role**: admin.
**Why**: The list of what LifecycleGuard follows.
**Use**: **Add a server**, or paste a list with one server per line: `name, address, port`. **Save and collect** saves and reads it at once. Changing the address or the port
asks for a new check of the host key.
**Limits**: the application reaches each server directly, without a jump host. A server without an SSH profile is not contacted. One wrong line refuses the whole list. Deleting a server deletes its history: to keep it, decommission it.

### Suspend or decommission a server
**Role**: admin.
**Why**: A server that stops must neither give alerts nor lose its history.

| | Suspended | Decommissioned |
|---|---|---|
| For | A server not to contact for now | A server that no longer runs |
| Contacted | No | No |
| Counted in the numbers, the CVEs and the calendar | Yes | No |
| History | Kept | Kept, read with the filter **Decommissioned servers** |

**Use**: suspend it in the form of the server. **Decommission** is a page of its own, with a confirmation; **Return to service** cancels it.
**Limits**: decommissioning fixes nothing. The page of a CVE still says how many decommissioned servers have it, or may have it. The date and the author are displayed
beside the name.

### Tags
**Role**: admin.
**Why**: To sort the servers as you speak of them, and to give each person only theirs.
**Use**: a tag has a name and a color, and a server can have several. Give them by hand, or with an expression on the name of the servers. The servers that
gain or lose the tag are displayed before you save. A server created or renamed later gets the tag of an expression by itself.
**Limits**: **the tags are rights**: they decide what the viewers, the managers and the API tokens see. An expression has 100 characters at most.

![Tags, with their expressions](images/tags.png)

### SSH profiles and host keys
**Role**: admin.
**Why**: One account for many servers, without `root`, and no password sent to a machine that nobody recognized.
**Use**: the account that the application uses on the servers, with a private key or a password. See the [guide of the account](ssh-account.md). The host keys that wait
are in **Host keys to approve**: compare the fingerprint with the one of the server.
**Limits**: a secret is never displayed again. With a password, nothing is sent before an admin approves the host key. With a key, the first host key is accepted
alone. A changed host key always blocks the connection.

## Catalog

### Components and detectors
**Role**: admin.
**Why**: To follow any software, yours too, as long as something tells its version.
**Use**: a component is a software to look for, with one or more detectors. **Try** shows what a server answers, without saving anything. A component can be made inactive: it is no longer looked for.

| Detector | Reads | Good to know |
|---|---|---|
| Package | The packages of the distribution | Debian, Ubuntu, Red Hat Enterprise Linux, Rocky Linux, AlmaLinux and their derivatives. The most precise one |
| Command | The version that a command prints | It runs on the servers, with the rights of the SSH account |
| Docker image | The tag or the version label of the image | Needs the right to talk to Docker. Only a running container gives a version. A command can read it in the container, with one more right |
| HTTP request | The version in a page, asked from the server itself | Needs `curl` on the server, and a version pattern |

*Ignored if present* hides a component when another one is there, such as MySQL when MariaDB is installed. *Contains code of* names what a software includes: these CVEs are then *to review*.
A catalog of public software is supplied. Yours can also be in a file: see [private/README.md](../private/README.md).
**Limits**: elsewhere than on these systems, the packages are *unknown*. The versions and the dependencies of the applications that you develop are out of scope.

### Discovery of software
**Role**: admin.
**Why**: To find what runs on the servers and that nobody follows.
**Use**: in **Suggestions**, **Look for software on servers**, then choose the servers. The page lists what no component watches: active services with their package and ports, and the images of
the containers. For each one, **Declare** opens the form of a component, already filled in, that you can try; **Ignore** removes it from the list, and can be undone.
**Limits**:
- It only runs when an admin asks for it, never on a schedule, and nobody is told of new software that is not watched.
- It never reads a command line, an environment variable or the content of a file. It needs `systemd` and its system bus (the package `dbus`, that a minimal Debian or Ubuntu can lack: without it, the services are *not known*), and for the containers the right to talk to Docker, or the script of the [guide of the account](ssh-account.md#4-containers).
- Only the containers of Docker are read, not those of Podman or containerd.
- A program started by hand or by `cron` is not named. If it listens, its port is in **Ports that no service displayed here explains**.
- What could not be read is listed in **Some software can be missing from this list**. An empty list is not a proof.

![Software that no component watches](images/suggestions.png)

### Products of the ends of life
**Role**: admin. **Page**: *End of life*, in the administration area.
**Why**: The same software has different names on different sites. This page says which dates are used, and why.
**Use**: which product of endoflife.date gives the dates of each component. Those without doubt are chosen alone, with the reason. **To decide** waits for you. *Date that counts* chooses
between the standard, main and extended support. Without any product, enter the versions and their dates yourself.
**Limits**: what a person chose is never changed by the application.

### CVE products
**Role**: admin.
**Why**: The CVEs are published under names that vary. A wrong one hides CVEs, or adds false ones.
**Use**: which names of the NVD describe each component. The same principle: automatic when there is no doubt, **To decide** otherwise.
The components that wait for a decision come first. Those that a person chose are apart: they can be returned to automatic together.
**Limits**: a component to decide is *not checked*, or *not complete* when other products of it were compared: some of its CVEs are missing, and the pages say it. The packages of the compared distributions do not need it.

![Products of the NVD that wait for a decision](images/cve-products.png)

## Public data

**Role**: admin.
**Why**: Results are only as good as this data: its age is always displayed.
**Use**: **CVE data** (Debian, Red Hat Enterprise Linux, Rocky Linux, AlmaLinux), **NVD data** (other software; the first download, about 265 MB, is confirmed by an admin), **CVE scores**
(EPSS), and **End of life**. Each page has its state and **Import now**; the one of the NVD starts the complete import, starts it again, or tries the missing files.
**Limits**: the comparison is done here: no name of server, software or version is sent. A failed import keeps the former data, with its date. Data older than 7 days, or 1 day
for the NVD, gives a warning. The sources and their licenses are in [THIRD_PARTY.md](../THIRD_PARTY.md).

Only the packages of Debian, Red Hat Enterprise Linux, Rocky Linux and AlmaLinux are compared with the data of their distribution. Those that come from Ubuntu and Fedora are read, but not compared: their CVEs
are *not checked*. On another derivative, such as Linux Mint, the packages are compared with the NVD, which does not know the fixes that a distribution adds to an old version: a CVE can be displayed
although it is fixed. The other software is compared with the NVD everywhere. See also the known limits of the [README](../README.md#known-limits).

## System

### System state
**Role**: admin.
**Why**: To see at once if something stopped, before trusting the numbers.
**Use**: version, worker, job queue, last backup, collections and public data, each with its last success and its last failure. The names lead to the page of each one.
**Limits**: it reads what the other pages already know, and contacts nothing.

![State of the system](images/system.png)

### Backups
**Role**: admin.
**Why**: The choices, the marks and the history exist nowhere else.
**Use**: **Back up now**, or a schedule, once an administrator of the machine has chosen the folder in `.env` ([guide](backup.md)). **Settings of the backups**: a folder inside it, the number of backups to keep, and the number of days
before a warning. The list gives the date, the size, the version and the result of each backup, with the command that restores it on the machine, and how much would be lost. A failure, a full disk or a folder that is not there
is told here, on the home page of the admins, by a notification, and to the supervision when the backups are scheduled.
**Limits**: neither a restore nor a download from the interface. `ENCRYPTION_KEY` is not in the backup. A file that the application only found in the folder is *not checked*. Those of `deploy/backup.sh` are known, but nobody can tell from here if
they are still there, unless they are in the same folder. A backup of more than 4 minutes is stopped: use `deploy/backup.sh`.

![Backups, with one that failed](images/backups.png)

### Updates
**Role**: admin.
**Why**: An application that speaks of old versions must not become one.
**Use**: the installed version, and **Check now**, or the schedule, to know if a new one is published at the official address, which is not a setting. Disabled at first, and nothing about your installation is sent.
**Limits**: the application never installs a version: `deploy/update.sh` does it, on the machine, and only if the version is signed with the key of the project. See [Update](update.md).

### Job runs
**Role**: manager for the servers of their tags, admin for all of them.
**Why**: To see why a collection or an import failed, and to start it again.
**Use**: collections, imports and discoveries, with their state, duration and error. **Restart**, for one that failed or was interrupted, asks for it again.
**Limits**: the finished jobs are never deleted, except those of a deleted server.

### Schedules
**Role**: admin.
**Why**: To have recent data without thinking of it.
**Use**: frequency, time and time zone of the imports and of the collections, all or by tags. **Run now** does it at once.
**Limits**: **nothing is enabled at first.** The updates of the NVD are refused before its complete download. A discovery cannot be scheduled.

![Schedules](images/schedules.png)

### Internet access
**Role**: admin.
**Why**: Many servers only reach the Internet through a proxy.
**Use**: the outbound proxy of the imports, of the search for new versions and of the webhooks that choose it: address, port, username and password.
**Limits**: only one proxy, with an `http://` address: its password then travels in clear text to it. The variables of the machine, such as `HTTPS_PROXY`, are ignored. The password is never displayed again. The SSH connections to the servers do not use it.

### Webhooks
**Role**: admin.
**Why**: To be told in the tool that you already read, instead of opening one more page.
**Use**: a **contact point** is an address to write to, with **Test**. A **notification** is what it is told: software installed, removed or updated, new CVEs, end of life, servers not
collected, decisions to make, data not up to date, backups that failed or are too old. Choose the threshold, the tags, the grouping and the frequency. **Messages sent** shows them. The address that the links of the messages use can be changed.
**Limits**:
- `https://` only, in JSON or plain text. There is no e-mail. For a site with a private certificate, paste its authority in the contact point.
- The CVEs that are counted apart are not told one by one: a line gives their number. One that becomes P1 or known to be exploited is told.
- An address that leads to the machine itself or to the containers of LifecycleGuard is refused, when it is saved and at each sending. The private networks are accepted.
- With an outbound proxy, the proxy decides where a name leads: only an address written in place of the name is checked here.
- What already exists when a notification is created is not sent. A message that did not leave is tried again for 9 hours at most. One that was perhaps received is not: **Messages sent** says it, and an admin can send it again.
- A notification without a limit by tag speaks of every server to whoever reads it.

![Notifications and contact points](images/notifications.png)

![Messages sent](images/messages.png)

### API access
**Role**: admin, to create a token.
**Why**: To put these answers in your own tools, with the least rights.
**Use**: one token for each application, with its rights (read; read and collect; supervision only), its tags and its last day, at most two years later. **Revoke** stops it at once. See the [API](api.md).
**Limits**: the token is displayed once. Its tags can change; its rights and its last day cannot. The API changes nothing except by asking for a collection.

![API tokens](images/api.png)

### Users
**Role**: admin.
**Why**: Each person has their own account, and only sees what concerns them.
**Use**: create an account with a temporary password, to be changed at the first login. Give a role and tags. Unlock, disable, delete, export the data of an account, or make a deleted
one anonymous: see [Personal data](privacy.md).
**Limits**: local accounts only, without single sign-on or a second factor. Five failed logins lock an account for 15 minutes. A password has at least 12 characters. A session lasts 12 hours. The last
active admin cannot be deleted. An account cannot be renamed.

![Users, their roles and their tags](images/users.png)

### Audit log
**Role**: admin.
**Why**: To know who changed what, and when.
**Use**: every change, with its author, its date and its fields. Download a period in CSV or JSON. Choose how long the entries are kept.
**Limits**: no limit at first, 90 days at least. The secrets are never in it. The entries about the marks "not concerned" are always kept.

## Every page

**Role**: everyone.
**Why**: To read in your language, and in the light that you prefer.
**Use**: English, French or Spanish, with one click at the top, except on a page that answers a form. Light or dark, as your system asks, or with the button beside the languages: the browser keeps this choice for one year. The password is changed from the account name.
A filter in the address that the page does not know, such as a name with a typing error, is not applied: a warning at the top gives its name, because the list is then wider than what was asked for. It is the same for a value that is not valid, when the list is then wider. An export and the API refuse them.
**Limits**: a filter that is written twice is not told, and the last one counts. The API, the messages, the documentation and the details of the audit log stay in English. The times are in UTC, except those of the schedules and of the notifications, whose time zone is chosen.

![The same page as in Calendar, in the light theme](images/calendar-light.png)

### Sort a list
**Role**: viewer, for what the page shows them.
**Why**: To see first what is the most urgent, the oldest or the most used.
**Use**: click on the title of a column, and again for the other direction. In **Servers**, **Software**, **CVEs**, **Where it is installed**, **End of life by software** and **Software of a server**. The whole list is sorted, not only the page, and the filters stay. **Usual order** goes back.
The lines whose value is not known are always first, in both directions, and the page says how many and why: among the others, they would look like zero or like something without risk.
**Limits**: one column at a time. The other lists are not sorted this way. The CVEs of what is no longer installed are not counted, so they give no order.

## On the host

Installation, update and restore are commands for the administrator of the machine: the application cannot do them. A backup can be made in both places.
See [Installation](installation.md), [Update](update.md) and [Backup and restore](backup.md).

What is known to be wrong is in [Known defects](known-defects.md).
