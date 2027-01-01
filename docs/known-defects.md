# Known defects

What is known to be wrong in this version. What the application does not do by design is in the [known limits](../README.md#known-limits), and what comes next in the
[roadmap](roadmap.md).

**Rule**: a defect that can hide a CVE, expose a secret, go around the rights or lose data is never *minor*, however rare it is. No known defect exposes a secret or goes
around the rights. If you find one, report it [in private](../SECURITY.md).

## Important: false alerts
- Packages of a distribution that is not compared (modules, CentOS, Oracle Linux, kernel without a package) are compared with the NVD: a fix that was ported gives a false alert. For
  a kernel, there are thousands. Those of a kernel without a known package, which is always the case on Ubuntu, are counted apart, except those that are known to be exploited, P1, or
  without a recent EPSS score.

## Minor: hides nothing, exposes nothing, loses nothing
- Demonstration: when the first download is interrupted, `demo/demo.sh down` leaves the network `lifecycleguard-demo_demo-import`. Until `down`, the worker keeps its way to the
  Internet. Remove it with `docker network rm`, else the next download stops.
- Demonstration: `python -m demo.seed finish`, run by hand, does not check that the database is the one of the demonstration. `demo.sh` always does before.
- Schedules: "and" between two sites is not translated.
- "Decommissioned servers, not in this list" gives the number of all of them, whatever the other filters, and its link removes these filters.
- Adding a server with the name of a decommissioned one says that the name exists, not that this server is decommissioned.
- The page that confirms the deletion of a server does not say that it is decommissioned. The page before it does.
- The CVEs of `curl` in the image of Caddy share one reason for their exception: they were not studied one by one.
- Suggestions: the names refused for their characters are only counted when no other reason is displayed for the same source.
- Suggestions: a discovery that lasts more than 2 minutes fails completely, and what it had read is lost. The former reading stays.
- Suggestions: the page takes a few seconds with 300 servers of 80 services each.
- Suggestions: a tag that is not a version, such as `latest`, is displayed in the column of the versions.
- Webhooks: `web` waits for the name server when an address is saved, without a limit of its own: the page is slow when it does not answer.
- A package named `http` would make its CVE to review for `http_server`, because the last word is not compared. No published CVE had such a package when it was checked.
- CVEs that stay *to review* without need: some old texts of Apache (`Fixed in Apache HTTP Server 2.4.34 (Affected …)`);
  `from 9.0.0 to 9.0.30`, `until`, `earlier than` and `… inclusive` in the sentences of the authors; about 950 limits of the NVD
  with an escaped sign, such as `1.24.17\+rc1`.
- "The NVD did not analyze these CVEs" is also displayed when it describes them under another name.
- The identifier of an unreadable CVE is not displayed, and it can be counted twice, in "to review" too.
- The page of the NVD data does not count the CVEs of which only a CPE is unreadable. The pages of the components do.
- For a version that is not listed, the reason says "according to the author", who said nothing. Corrected for the
  sentences and the versions that the author says are *unknown*.
- With "Choose automatically", the product of endoflife.date and the "Date that counts" chosen beside it are ignored, and the page says "Choice saved".
- The page of the products of a component is slow when a product with thousands of CVEs looks different: 8 seconds for the 15,681 of the Linux kernel.
- The page of the products of XtraBackup still proposes the products of MySQL, which its *Contains code of* already covers.
- "Last published" is "Not known" in the list of the ends of life, and "Follows the distribution" in the two other files.
- An old reading "No APT" is told for one server, not for the whole list of the pins.
- Audit log in CSV: a note with tens of thousands of line breaks takes many seconds. The notes have no maximum length.
- Audit log: two admins who choose the first retention at the same time are both noted as "created".
- A failure of the database during "Make anonymous" is told as "the application is being used".
- The finished jobs are never deleted, and a collection asked by a person waits behind the scheduled ones.
- Spanish: two sentences about EPSS are in the wrong order.
- Two exceptions are only explained in the code: the letter at the end of a version, a rule that comes from OpenSSL
  (`matching/versions.py`), and the list of the other systems (`matching/verdict.py`).
- Some names of packages are only known by the code (`catalog/packages.py`), and no page changes it. The version 2.4.7.4 of the package `loki` and the version
  2.02-5 of `pdftk` are another software in Debian and Ubuntu: a package detector answers *not determined* for them, even for an admin who wants to follow this other
  software. The number of the SDK in some .NET packages of Ubuntu 22.04 is replaced by the one of the runtime, and on Red Hat systems `perl-libs` is read instead of `perl-base`.
  Another package with the same problem cannot be declared: its version is compared as it is, so the CVEs of its component can be wrong. Use a command detector for it.
- Set aside (COL-9): a `curl` that is installed but fails with a "symbol lookup error" is told as not installed. Only missing libraries are recognized.
- Set aside: a component that was once found but hidden by another one stays *not determined* after an admin closes its installation. It is the careful side.
- Set aside: a recent `curl` does not write "Connection refused". For an address that is not local, a refusal then stays a clue, and the component is not set aside.
- Set aside: a single failure, such as a timeout on a busy server, is a clue that never ends for a component that only has an HTTP detector or a silent command: it stays
  *not determined* on this server until its detector is changed. It is the careful side.
- Set aside, no test for: `PATH=bin tool` and other variables without `/`, an escaped sign, and a filter after another operator than `|`, which are refused.
- Set aside, no test for: the number in the export of a single component, and `set_aside_servers` of each software in the API.
- No test for: the product of the real `apache` component, the warnings of the lists in a file, the order of the rows between two pages of
  the API, usernames with a `+`.
- The CVEs of `gosu`, in the image of PostgreSQL, are not known: Grype does not recognize it. It does not use the network, and each run of the CI says that it is not analyzed.
- A very long name without a space can still make a table scroll sideways.
- A notification or an API token with ", User x" in its name looked like an account in the entry of a deleted tag, before 1.0.0. The entries written then stay as they are.

## Not verified
A screen reader, a real phone, browsers other than Chromium and Firefox, the automatic certificate of a public domain, and the deletion of a row while a sorted file is written.
