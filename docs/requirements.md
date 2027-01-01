# LifecycleGuard: requirements

What the application does, and the choices behind it. What comes next is in the [roadmap](roadmap.md).

## 1. Purpose

LifecycleGuard gives system administrators and security teams a clear view of the software
installed on each server and its state: supported, close to end of life, end of life, or vulnerable.

It is a self-hosted web application, configured entirely from its interface.

## 2. Scope

| Included | Later | Out of scope |
|---|---|---|
| Server inventory, SSH profiles, webhooks | | Patching or updating servers |
| Component catalog, detection and discovery | | Application-level dependency scanning |
| End of life (EOL) and CVE tracking, HTTP API | | Agents installed on servers |
| Dashboards, schedules, APT pins | SSO | Applications developed by the organization: their versions, their dependencies and the CVEs of these |

The catalog tracks software that administrators can update and that is exposed to CVEs.
It is not a full package inventory.

The code, the dependencies and the CVEs of the applications that an organization develops for itself are not managed, and this is
not planned. The dates of their versions can be entered by hand, like those of any component (EOL-11).

The code and the documentation are in English. The interface is in English, French or Spanish (UX-6).

The project is released under the Apache-2.0 license.

## 3. Users and permissions

Local accounts with three hierarchical roles.

- The first admin is created from the command line.
- An admin gives each new user a temporary password, to be changed at the first login. A forgotten
  password is replaced the same way.

| Permission | Viewer | Manager | Admin |
|---|---|---|---|
| View the servers, the dashboards and the CVEs | those of their tags | those of their tags | all |
| Test a connection, start a collection, follow it in the job runs | | those of their tags | all |
| Mark a CVE as not concerned, undo a mark | | when they see every server concerned | yes |
| Open the other pages of the administration area, even to read them | | | yes |
| Add, change and delete the servers (name, address, port, profile, tags, notes) and the tags | | | yes |
| Imports, schedules, EOL and CVE product matches, versions entered by hand | | | yes |
| Manage components and detectors | | | yes |
| Close by hand an installation that stays unknown | | | yes |
| Decommission a server and return it to service; discover components, declare or ignore them | | | yes |
| Manage SSH profiles, host keys, webhooks, API tokens, users and settings; read the audit log | | | yes |

**Rights by tag**
- **ACC-1** An admin chooses the tags of each viewer and manager. They see a server when it has at least one of these tags. An admin sees everything.
- **ACC-2** Without any tag, or when no server has one of them, every page says that no server is visible, and displays no number: never "0 CVE" or "up to
  date". A server without tag is only seen by the admins. The home page tells them which accounts and tokens see nothing.
- **ACC-3** The rule holds everywhere: pages, numbers, charts, searches, choices of the filters, calendar, pins, history, job runs, API. A server, a software or
  a CVE that is only on hidden servers is not listed. Its address gives the same answer as one that does not exist.
- **ACC-4** Each API token has its own tags, none by default: it then sees nothing.
- **ACC-5** A change of tags is followed at the next page. The deletion of a tag removes rights, and never gives any.
- **ACC-6** A manager marks a CVE only when they see every server that has this version. Otherwise, the page says to ask an admin, without a name or a number: it
  does tell that a hidden server is concerned. Their mark is only valid for the servers that have one of the tags that they had that day: a hidden server that
  gets the same version later keeps the CVE open. The mark of an admin is valid everywhere.

Only admins can edit detectors, because detectors run commands on servers.

## 4. Functional requirements

### Inventory (INV)
- **INV-1** Create, edit, suspend and delete a server: name, address, port, profile, tags, notes.
- **INV-2** Add several servers by pasting a list, one per line: name, address and optional port.
  One invalid line rejects the whole list.
- **INV-3** Search servers, and filter them by tag and status.
- **INV-4** Manage SSH profiles using a key or a password. A stored secret is never displayed again.
- **INV-5** Test a connection. A changed host key blocks the connection until an admin approves
  it. At first contact, the host key is accepted automatically if the profile uses a private key,
  which is never sent; with a password, an admin approves it first, for several servers at once if
  needed.
  A test can be run from the server list, the server page, or before saving a new server.
  The application reaches every server directly, without a jump host. A server without an SSH profile is not contacted at all.
- **INV-7** Servers are added, changed and deleted in the administration area only. The dashboards display them, and can collect or test them. The page of a server has links to the pages that change it.
- **INV-6** Changing the address or port revokes the host key approval.
- **INV-9** Tags of the servers, in place of the groups: several for each server, each one with its color, and its name always written.
  They are given by a person or by a regular expression on the name of the server: the new servers get them too, and lose them when their name no longer matches.
  - What a person gave is never removed by an expression.
  - The servers that would gain or lose the tag are displayed before an expression is saved, with what the tag limits.
  - An expression has at most 100 characters and one second. If it can no longer be evaluated, the servers are not saved, and the page says which tag to correct.
  - A server that loses a tag with its former name is told to the person who changes it, with what the tag limits.
  - The audit log names at most 50 of the servers that gain or lose a tag, then their number.
  - They are displayed as labels where a server has its own line: lists of the servers, place, pins, and pages of one server. Elsewhere, only the names of the servers.
  - The color proposed is the least used of ten: from the eleventh tag, two of them have the same.
- **INV-10** *Decommissioned* server: an admin says that it no longer runs, after a confirmation. It can be returned to service.
  - It is never contacted, and its history can still be read. A suspended server is another state: not contacted for now, but still counted.
  - It is left out of the numbers, charts, open CVEs, calendar and notifications. A filter displays only these servers, in the lists, their files and the API.
  - It is written beside its name wherever it appears, with the date and the author. The rights by tag apply to it.
  - Nothing is told as fixed or removed because of it: its installations and the marks of CVE-13 stay open, and the page of a CVE says on how many
    decommissioned servers it is, and on how many it cannot be excluded.
  - From it, nobody can mark a CVE nor close an installation by hand: a decision is made on a server that runs. A mark can still be cancelled.
  - An account whose tags only have decommissioned servers still sees servers: it reads their history, and its pages say how many are counted nowhere.

### Catalog (CAT)
- **CAT-1** Declare a component with one or more detectors.
- **CAT-2** Support four detector types: distribution package, command with a regular expression,
  Docker image, and HTTP request made from the server itself.
  Packages are read on Debian, Ubuntu, Red Hat Enterprise Linux and their derivatives; elsewhere,
  package detection returns *unknown*.
- **CAT-3** Try a component on a server and see the result without saving anything: the versions that would be kept, their end of life, the products of
  their CVEs, and what the server answered when no version is read. Only an admin can, and the trial is in the audit log.
- **CAT-4** Declare that a component is ignored when another one is present
  (for example, MySQL server when MariaDB is installed).
- **CAT-5** Load a catalog from a file, at each deployment. Loading it again never changes existing
  components, nor adds back those that were deleted. The names of the products (EOL-2, CVE-2) follow the file. For the default products
  (CAT-7), only those of the CVEs and the included code do, and never for a component that a person or a private file declared.
- **CAT-6** Ship a starter catalog of publicly available software only. Organization-specific
  components go in a private file, kept out of the repository.
- **CAT-7** Offer the products of endoflife.date as default components, in addition
  to the existing ones, which are never changed. A product without a detector is not reported as absent.
  - Only those that a package, an image or the name of the system finds with the right version: 74 of them. This is less than "every product": the others are in the list of the products, for the components that an admin declares.
- **CAT-8** Everything that a catalog file can set can also be set in the interface, with the same effect.
- **CAT-9** Discovery: an admin asks chosen servers for their active services, those that listen, the packages that they come from and the images of their containers.
  The software that no component watches is suggested, with its servers.
  - Never a command line, an environment variable or the content of a file. No other right than those of a collection. Never scheduled.
  - What cannot be read, or is cut, is *unknown*, never "nothing found".
  - "Watched" also means: another package of the same source is found on this server, since their CVEs are the same.
  - For each suggestion: declare it, with a trial, or ignore it. An ignored one can be suggested again.
  - A name read on a server is untrusted: it only fills a form after a check against a list of accepted characters, and nothing runs before the admin asks for it.

### Collection (COL)
- **COL-1** Collect one server or a selection on demand. "Save and collect" does it when a server is created or edited.
- **COL-2** Each detection returns *present*, *absent* or *unknown*. A failure returns *unknown*: a broken program, a stopped service that is asked over HTTP and a page without a version too.
  The version of a Docker image is only read in a running container. A stopped one is *unknown*, *absent* means that no container has this image, even stopped, and a
  failure of Docker is *unknown*.
- **COL-3** An *unknown* result never closes an installation. The former version of a software is closed when another one is found in the same way, and every detector of
  this type answered.
- **COL-8** An admin closes by hand an installation that the last successful collection could not determine, with a reason kept in the history and in the audit log.
  A collection that finds it opens it again. What the last collection found cannot be closed.
- **COL-9** A component that was never seen on a server, and that nothing suggests, is *set aside*: still not determined and never shown as absent, but it does not change
  the state of the server.
  - **Never seen**: no installation, even ended, and never found while another component hid it. Exception: the last one was closed by an admin (COL-8).
  - **Clues that keep it among the unknown ones**: a program, a file or a folder that is found, a stopped container, a service that answers without a version or refuses, a
    command that fails or is not allowed, a container list that cannot be read. Only a refused connection, a missing `curl` or a silent command are not clues, and only when no
    clue was seen before by the same detector. A silent command is only read in simple forms: any other one is a clue.
  - **Always visible**: the number is on the page of the server, the pages of CVEs, the exports and the API. A missing `curl` is a warning on the page of the server.
  - **A collection that is not normal sets nothing aside**: the packages could not be read, or many commands or known components failed at once.
- **COL-4** Keep history: first seen, last seen, ended.
- **COL-5** Allow several versions of a component on the same server.
- **COL-7** Read the APT pins of each server, without `sudo`. Servers without APT and servers whose pins are not known are told apart, and a failure
  keeps the former pins with their date.
- **COL-6** For packages, keep the full version and the source package, both needed for CVE matching.

### End of life (EOL)
- **EOL-1** Import release cycles from endoflife.date.
- **EOL-2** Choose the product automatically when there is no doubt: named by the catalog, or the same name without any other
  possible product. Otherwise, suggest similar products: a person decides. What a person decided is never changed, and can be
  returned to automatic. A component follows one
  product at most, and dates always name the product they come from. Percona Server, XtraBackup and
  MySQL Shell use the dates of MySQL.
- **EOL-3** Attach a version to the right cycle: `3.11.2` belongs to `3.11`, never to `3.1`.
- **EOL-4** States: supported, ending soon (within 6 months), end of life, unknown.
- **EOL-5** Recompute the state when the version or the cycles change.
- **EOL-6** Allow a manual date for products missing from endoflife.date, with its author
  and the day it was entered.
- **EOL-7** The date that counts can be chosen for each component: end of the standard (or active) support,
  main end of life, or end of the extended support. By default it is the main one, which is LTS for Debian.
  The page always tells when the standard support has ended, and its date.
- **EOL-8** A package maintained by the distribution follows the state of its system, not of its project.
  When it is not certain who maintains a software whose project has ended, the state is *unknown*.
- **EOL-9** *Supported* needs a date in the future. Data older than 7 days, by its import or its
  publication, shows a warning. After 30 days, *supported* becomes *unknown*.
- **EOL-10** Show the last version published in the cycle of each version, and its date. The question *last of its
  cycle?* is only answered when nobody else can have applied the corrections: never for a package of a distribution, nor for one whose provider is
  not certain.
- **EOL-11** When no product of endoflife.date is chosen for a component, a person can enter its versions, each with the dates of
  the start and of the end of its life, and where they come from: a software made in-house, or one whose dates are on another site.
  With a product, nothing changes: its dates are used.
  - A version can be entered before it is seen on a server. The list is on the page of the software.
  - Without the date of the end, the state is *unknown*, with this reason. The source is displayed, and is a link when it is an address.

### Vulnerabilities (CVE)
- **CVE-1** For distribution packages, take backported fixes into account.
- **CVE-2** For other installations (Docker, third-party repositories, binaries), compare vendor,
  product and upstream version.
  - **Without any manual action**, the products without doubt are chosen: those named by the catalog, those of the identifiers
    of its product of endoflife.date, the same name when no other product has it, then the other names of these products,
    and the name that only the authors of the CVEs use when the NVD gives almost all of them to the product (`nodejs / node`).
  - **Editions**: `nginx open source`, `portainer community edition` or `powershell 7.4` is the product itself. An
    *enterprise* or *pro* edition is never chosen alone: it is signaled when it has a CVE that the product does not have and that
    can concern the installed version. The lists made by a person before this rule are signaled too, once.
  - **Evaluated again** when a version, a product, a detector, the catalog or the criteria change.
  - **A person can leave out a product**: it never comes back alone, and is signaled when it can concern a new version.
  - **Each choice says** if it is automatic or not, and why. The automatic ones are in the audit log.
  - **To decide**: no certain product, or another product with the same name that can concern the installed version. For the list
    of a person: any new product with this name. It is displayed on the page of the server, never as "none found".
  - A product gives its dates to another one, not its CVEs: XtraBackup and MySQL Shell only have the dates of MySQL.
  - **Included code**: an optional field of each component, in the interface and in the catalog, says that it contains code of
    another component or product. The CVEs of this one are then *to review*, with the reason, and nothing is "none found". Words
    can limit them to the code that is used.
  - **Limit**: the libraries and the code that a software contains are not detected. Without this field, the pages say it.
- **CVE-3** Show CVSS and EPSS scores.
- **CVE-4** Compute a priority, using the first matching row:

| Priority | With EPSS | Without EPSS |
|---|---|---|
| P1 urgent | known to be exploited, or EPSS ≥ 10% | known to be exploited |
| P2 high | percentile ≥ 95% | CVSS ≥ 9 |
| P3 medium | percentile ≥ 80% | CVSS ≥ 7 |
| P4 low | anything else | anything else |

  - A CVE known to be exploited is P1 whatever its scores. When it is not known, nothing changes, and the pages say it.

  Choices:
  - CVSS is the highest score of the versions 3 and 4 that the NVD gives, or that of the author of the CVE without it. CVSS 2 only counts without any other, whoever gives it, and the pages then say it.
  - After 30 days without a new file, EPSS can only raise the priority that CVSS gives.

- **CVE-5** Close a finding that no longer applies.
- **CVE-6** Report an unavailable source. Never present it as "no CVE". What is not compared is *not
  checked*, with the reason.
- **CVE-7** Withdrawn: the public files of the NVD need no API key.
- **CVE-8** Download complete public databases and compare them locally. Never ask a third party about a
  package, a product or a version.
- **CVE-9** Count separately what an update fixes, what has no fix, and what the distribution considers
  unimportant. The numbers are always visible, even when the lists are folded.
  A CVE known to be exploited is never unimportant: it stays open, P1 and told, with the opinion of the distribution beside it.
- **CVE-10** At the first start, an admin confirms the download of the complete NVD files, for all the years
  they contain. It can be started again on demand. Then only the file of the modified CVEs is
  downloaded, by a job every two hours.
- **CVE-11** The NVD no longer analyzes every CVE. Use what the author of the CVE published when the NVD gives
  no product or score. A CVE without any score is *not scored*, never *low*. A version that cannot be
  compared is *to review*.
  - The correction of a false alert never hides a CVE: only the publisher or the NVD can say that a version is not affected. In doubt, it is *to review*.
  - In each priority, the CVEs for which nothing published speaks of the installed version come last.
- **CVE-12** An incomplete version, such as the tag `8.4` of an image, is *to review* when only a part of it is affected.
  When the supplier of a package is not certain, say that it may have ported the fix, without hiding the CVE.
- **CVE-13** A manager or an admin can mark a CVE as *not concerned* for a component. A reason of 10 to 500 characters is
  mandatory. Every user sees it, with the author and the date. It can be undone. Each mark, each undo and each automatic
  end is in the audit log, and nothing is erased. With a deleted component, the marks are only in the audit log.
  - **Valid for** the complete version, revision of the package included, from one source: a distribution and its
    release, or the NVD. It applies to every server with this version, or to those of the tags of a manager (ACC-6). The list is displayed before the confirmation.
  - **Version that changes**: the CVE is open again on the new version, with a reminder of the decision. The mark ends when no
    server has the version. A failed collection is not a change of version.
  - **Server that receives the version later**: it inherits the mark, and is displayed as *not verified*, in a list.
  - **Mark in question**: the result changed, for example from *to review* to *affected*, or the CVE became known to be
    exploited since the decision. The mark hides nothing any more: the CVE is open and counted until a new decision.
    A CVE that becomes P1 since the decision puts the mark in question too. No other change of priority
    does, and it does not when the person already knew that the CVE is exploited.
  - **New rules** that give the same result change nothing.
  - **Limit**: a new score, a new description or other affected versions that give the same result do not put the
    mark in question, except a CVE that becomes P1. For example, one that goes from 5.0 to 9.8, without a high EPSS, and
    stays *affected* keeps its mark. The page of
    confirmation says it.
  - **Several at once**: with the same reason, and without "select all". The confirmation lists the CVEs. A CVE known to be
    exploited is marked alone, and the alert stays visible after it.
  - **Numbers**: the marked CVEs are counted apart, and never give "none found" or "no known CVE".
- **CVE-15** The CVEs of a kernel that is not linked to its package have their own number, on the pages, in the files, the API and the
  messages. In doubt, a CVE stays in the numbers and the alerts: known to be exploited or not known if it is, P1, without an EPSS
  score of the last 30 days, or with a score that could not be read. A server that only has CVEs counted apart never displays that
  it has none, and a CVE that is open on a server gives the number of the others where it is counted apart.

- **CVE-14** Each CVE has a link to its public page at the NVD, `https://nvd.nist.gov/vuln/detail/<CVE>`, the source of the
  data that is compared.
  - The link does not send the address of the application (`rel="noreferrer"`), and only contains the number of the CVE.
  - The application itself contacts nothing: the browser opens the page when the person follows the link. The site then
    knows the public address of this person and the CVE that is read.

### Dashboards (DSH)
- **DSH-1** Home: servers and versions by state, CVEs by priority and severity, most affected software and servers, next end-of-life dates, servers to
  look at first, changes in the last 24 hours. Each total of servers, versions and changes opens
  the matching list. Those of the CVEs open the list of DSH-4.
- **DSH-2** Server page: components, versions, EOL, CVEs, history.
- **DSH-3** Component page: versions in use and the servers concerned.
- **DSH-4** CVE list, filtered by priority, severity (band of CVSS 3 and 4, also for a score of CVSS 2), component, version, tag, number, known to
  be exploited, and first seen in the last 24 hours.
- **DSH-5** Calendar of the end-of-life dates over a chosen period, as a timeline and a table, filtered by component and tag. What is already at
  end of life can be added.
- **DSH-6** A server is end of life as soon as one component is; unknown states are counted
  separately. The order is: end of life, ending soon, unknown, supported.
- **DSH-7** Flag servers not seen for more than 3 days: without a successful collection, whatever the reason. A suspended
  server is not flagged. A list also tells the servers that were not asked for a component, because it was added or changed after their last
  collection: 0 is only displayed alone when it is an answer.
- **DSH-8** End of life by software: version, state, date, last version published in its cycle, servers. For one component, the cycles of its
  product that are not at their end, even if nothing uses them: where to go.
- **DSH-9** Software of a server: state, CVEs, last version of the cycle, APT pin that each package follows or not.
- **DSH-14** The list of the CVEs explains how a priority is computed.
- **DSH-15** The ten lists of the dashboards are exported in XLSX and CSV (software, where it is installed, end of life, calendar, CVEs, servers, software of a server,
  APT pins, history of a server, last changes): the whole filtered list, not only the displayed page, with the same rights as this page.
  The file has its date, the filters, the age of the data and what can be missing. What is not known is written in words: no cell is empty, and what is not known is never 0.
  Each export is in the audit log.
- **DSH-10** Where a software is installed, or was: version, date of the detection or of the removal, over a chosen period.
- **DSH-11** History of a server: a timeline of its versions, and the dates.
- **DSH-12** APT pins of the servers, with the installed version that follows each one or not.
- **DSH-13** The charts need no script. A color has the same meaning on every page, is always beside a word, and stays sober. Each chart has its
  numbers in text.
- **DSH-16** On the page of the places, where they are repeated on each line, the tags are smaller than elsewhere, and still readable: the column of the
  servers is wide enough for a usual name of tag.
- **DSH-17** A filter in the address that a page does not know, such as a name with a typing error, is not applied, and the page says so with this name: a list that is wider than what was asked for never looks like the answer. A name that is not a simple word, or has more than 30 characters, is displayed as `?`, and five names at most are given: a link cannot write a text on the page. A value that is not valid is told in the same way, with the title of the filter and never the value, except for a field that displays nothing when it is wrong: the list is then not wider. The files and the API refuse both.
- **DSH-18** Six lists are sorted by a click on the title of a column, on the server and on the whole list: servers, versions in use, where a software is installed, CVEs, end of life by software, and software of a server.
  The filters stay, the pages follow the order, and the file has the order of the page. **What is not known is always first, in both directions**, and the page says how many lines, and why: among the others, it would look like zero or like something without risk.
  "0 CVE" is not known when something was not checked, when some are counted apart, or when no server that has it was collected for 3 days. The versions follow their own order, software by software: 1.9 is before 1.10.
- **DSH-19** When a ranking of the home page, limited to 8 lines, leaves out servers or software that have CVEs counted apart, the page gives their number.

### Schedules (SCH)
- **SCH-1** Set the frequency of collections and of EOL, CVE and EPSS updates in the interface. Only an admin
  enables, disables or changes a schedule. They can run its task at once, like any other import.
- **SCH-2** Limit a scheduled collection to selected tags.
- **SCH-5** Choose the time of a daily run, in a time zone. It keeps the same local time when the clocks change.
- **SCH-3** Review job runs, their duration and their errors.
- **SCH-4** Never run the same job twice at the same time.

### Notifications (NOT)
- **NOT-1** Configure contact points of any kind: URL, method, headers, message format, and send a test message. A contact point serves several
  notifications.
  - Only an admin sees and changes them. The address, the headers and the secret are encrypted, and never displayed again: only the name of the site is.
  - Only `https://`, with a certificate that is checked. A site signed by an internal authority needs the certificate of this authority.
  - An address that leads to the machine itself (`127.0.0.0/8`, `::1`, `0.0.0.0/8`), to a link-local or multicast one, or to the containers of the stack is refused, when it
    is saved and at each sending. Each time, the service that checks knows its own networks: those of `web`, then those of `worker`. The private networks are accepted, for an internal site. With an outbound proxy, the proxy decides where a name leads.
  - What was made for a site is never sent to another one: when the site changes, the headers and the secret are entered again, or removed.
  - The content type is `application/json` or `text/plain`: a site that only reads the fields of a web form cannot be used.
  - A new certificate authority asks for the address, the headers and the secret again. The audit log says that the message was changed, never its content.
  - A message that was not taken is sent again, for 9 hours at most. One that was perhaps received is not: it would arrive twice.
  - A message that waited for more than one day is not sent: its contact point was disabled, or the worker stopped.
  - The address in the links is chosen by an admin. Without it, it is the one of the installation (`SITE_HOST`). It never comes from a request.
- **NOT-2** Notifications: what a contact point is told, and when.
  - Ready templates: software installed, software removed, software updated, new CVEs, end of life in less than a chosen number of days. And servers
    not collected for more than 3 days, decisions that wait for a person, data that is no longer up to date, backups that failed or are too old. The same one can be used several times:
    P1 at once and P2 every day.
  - For each notification: threshold of the CVEs, tags, software that is not told, grouping, frequency, title and text. A preview and an example show it.
  - One message for everything, for each software, or for each CVE, with the number of servers and a link to the page that lists them. The page applies
    the rights of the person who opens it. Beyond 20 messages at once, the rest is in a last one, with 30 lines at most.
  - A few minutes after a collection or an import, every hour, or every day or week at a chosen time.
  - A CVE known to be exploited is told whatever the threshold.
  - What exists when the rules are saved, or when a notification or a contact point is enabled again, is not sent. What was new just before a change of the
    rules is told with the former ones, even before its time.
  - A server that was never collected is told 3 days after its first request.
  - *Removed* is only told after a successful collection that proves it. A collection that failed, a server that is deleted or suspended, and a component
    or a detector that is added, changed, renamed or deleted, and a software that another one hides or shows again, never give an "installed", a "removed" or an "updated".
  - A notification without a limit speaks of every server, to people who perhaps do not see them all in the application: its page says so.
- **NOT-3** Never notify twice; still notify a CVE whose score arrives late.
  - The same CVE in the next version of a software is not new. On another server, it is. A CVE that becomes P1 is told once more, and again when it becomes known to be exploited, at the frequency of the notification.
  - A CVE that was certainly fixed on a server, then comes back, is told again. After a failed collection, nothing says that it was fixed.
  - An end of life is told once when it is close enough, and once when it is reached, for each software, date and server: the next version of the same cycle is not new, another date is.
  - A message that was not sent is displayed on the home page of the admins for 7 days, and can be sent again. The messages are kept for 90 days.
- **NOT-4** The elements that wait for a validation (UX-4) are one of the templates.

### API
- **API-1** Read the servers, and the components of a server with their versions and EOL state.
- **API-2** Read the CVEs of a server, with their priority. As in the interface, *unknown* and "not
  checked" are explicit, never presented as an empty list.
- **API-3** Start the collection of a server or a selection, and follow the job.
- **API-4** Apply the same permissions, audit log and limits as the interface. An API token is
  displayed once, stored as a hash, and can be revoked. It belongs to an application, with a role (viewer or manager, or supervision only: OPS-5), a last day and its tags (ACC-4).
- **API-5** Search the servers by CVE and by software, for reading only. What only a hidden server has gets the same answer as what does not exist,
  and what is not known is in each answer.

## 5. Non-functional requirements
- **SEC-1** Encrypt secrets in the database and keep the key outside it. No secret in the repository or logs.
- **SEC-2** Log every change: author, date, object, fields, without secret values.
- **SEC-3** Never let a shell or SQL interpret a collected value.
- **SEC-4** Use a non-root SSH account with `sudo` limited to an explicit list. For Docker, only a fixed script: no right may give an environment variable of a container. The only exception is `docker exec`, that an admin adds knowingly on a server where a version can be read in no other way.
- **SEC-5** Lock an account for 15 minutes after five login failures; an admin can unlock it sooner.
- **SEC-6** Serve the application over HTTPS only, through the bundled proxy.
- **SEC-7** Keep personal data, real host names, internal addresses and organization names out of
  the repository, including tests, screenshots and examples. One exception, chosen by its owner: the official address of the project.
- **SEC-8** Only the worker contacts the Internet, directly or through an optional outbound proxy. TLS is
  always checked, and nothing about the servers or components is sent, except by the webhooks that an admin adds (NOT-1). `web` only asks the name server where the address of a webhook leads, when it is saved.
- **SEC-9** Downloaded data is untrusted and validated. A failed or partial import keeps the former data and
  shows its age, with a warning after 7 days, or one day for the NVD. Never show *supported* by default.
- **SEC-10** Let an admin download a period of the audit log, in CSV or JSON, and choose how long its entries are kept: no limit at first, 90 days at
  least. The number of entries to delete is confirmed first. It never deletes the marks "not concerned", nor the entries about them.
- **SEC-11** Document the personal data, where it is and how long it is kept. Delete the expired sessions and limit the logs of the containers. Let an admin
  export the data of an account, and replace the name of a deleted one with a number, the same one everywhere, after a confirmation.
- **SEC-12** `web` and `worker` connect to the database with a role that only reads and writes rows, and do not have the password of the administration.
- **PERF-1** Collect 1,000 servers in under an hour.
- **OPS-1** Deploy with Docker Compose; document backup and restore.
- **OPS-2** Check every change automatically with GitHub Actions, before its merge, and each version completely before its tag.
- **OPS-3** Show the admins the state of the system: last collection, last imports, worker, queue, last backup and version. What is not known is
  *unknown*. The home page warns them when no backup is known, or when the last one is older than a chosen number of days: 7 at first, 0 for no warning.
- **OPS-4** Tell the admins when a new version is published on GitHub, without sending anything about the installation. The application never installs it:
  a script to run on the host does it, with a backup, a control and a way back. The address of the versions is fixed in the code. The script only installs a version signed with the key of the project, and refuses an older one, except to go back.
- **OPS-5** Tell a supervision tool if the worker, the imports, the age of the data and the scheduled backups are good: `ok`, `problem` or `unknown`, and a code 200 only when
  everything is `ok`. It needs its own kind of token, which opens nothing else. No name of server and no detail is told.
- **OPS-6** Back up the database from the application, on request or on a schedule, for the admins only. The folder is chosen on the host; the interface only chooses a folder inside
  it, and never gives the file. The key that encrypts the secrets is not in the backup. A failure is told, a partial file is never a backup, and the last good one is never deleted.
  The page gives the command that restores each one, and what would be lost: the restore itself is only done on the machine, after a confirmation and a backup of the current data.
- **UX-1** Full keyboard support, light and dark themes. The system chooses at first; one click beside the languages changes it, and the browser keeps it. On a small screen, each row of a table is a card.
- **UX-2** The dashboards and the list of the servers are in a panel on the left of every page, by category, with an icon, except in the administration area. On a small screen, a button
  opens it.
- **UX-3** Management pages are in a separate administration area, opened from the account name, with
  its categories listed on the left: behind the same button as the dashboards on a phone. The dashboards are not in this list: a link goes back to them. Each role sees the categories that it can open: a manager only has the job runs. A viewer opens
  none of them, even to read: no link leads there.
- **UX-4** When something waits for the validation of a person (products of endoflife.date, vendors and
  products of the CVEs that are not certain, host keys, first download of the NVD…), the people who can validate it are told so.
  The number is displayed inside the application, with a link to the list. A message sent outside is
  optional. Inside the application, it is a list on the home page.
- **UX-5** Every table where several rows can be selected has "Select all" and "Select none". They select
  the rows of the page that is displayed, and save nothing. What needs a decision of its own is left to check by hand: a
  changed host key, a whole vendor, a product whose versions do not look like the installed one, when none of its CVEs can
  concern it. The products of the CVEs without doubt are already selected (CVE-2). No host key is selected in advance. The marks of CVE-13 have no "Select all".
- **UX-6** Change the language of the interface from any page, the page of the login too, in one click: English by default, French or
  Spanish. The choice is kept in the account. The language of the browser is not followed.
  - What a person or a server wrote is never translated. The API, the messages of the webhooks, the documentation and what is
    stored, such as the audit log, stay in English. The actions of the audit log and the messages of the jobs are translated when they are displayed; their details are not.
  - Dates and numbers are written in the same way in every language. Only the names of the months are translated.
  - A choice made on the page of the login is kept in the account that logs in, if it has none.
  - The choice is not on a page that answers a form: what was typed, or a token displayed once, would be lost.
- **DOC-1** Name every source of data, software and tool that is used, with its role, link, license and required notices, checked at the source: a summary in the README,
  the details in `THIRD_PARTY.md`. None of these projects endorses LifecycleGuard, and both say it.
- **DOC-2** Describe each feature in `docs/features.md`: what it brings, how to use it, the role that it needs, its limits, with pictures made by a script from fictional servers.
