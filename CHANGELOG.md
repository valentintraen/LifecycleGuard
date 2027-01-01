# Changes

What changes for the people who install and use LifecycleGuard, from version 1.0.0. The most recent version is first. How to install one: [Update](docs/update.md).

- **Security**: a vulnerability that is corrected.
- **To do**: what a person has to do after the update.
- The versions follow `major.minor.patch`: a new major version can need a manual step.

## 1.0.0, not published yet

The first published version.

### What it does

- **Collection** over SSH, without an agent: packages, commands, Docker images and HTTP requests, on demand or on a schedule. Suspended and decommissioned servers.
- **Catalog** of 128 components, 74 more products of endoflife.date, and your own. Discovery of the software that no component watches.
- **Ends of life** from endoflife.date, with the support of the distributions, a calendar, and the dates that you enter.
- **CVEs** from the data of Debian, Red Hat, Rocky Linux and AlmaLinux, and from the NVD for the other software, with a priority from P1 to P4 (known exploitation, EPSS, CVSS).
- **Marks** "not concerned", with a reason, that end when the version or the result changes.
- **Kernels without a known package**, such as those of Ubuntu: their CVEs are counted apart, because the distribution may have fixed them. Those known to be exploited, of
  P1, or without a recent EPSS score stay in the numbers. No number leaves them out without saying it.
- **Dashboards**, sorted by column and exported in Excel and CSV; notifications by webhook; HTTP API; address for a supervision tool.
- **Rights** by role and by tag, audit log, encrypted secrets, personal data.
- **Backups** from the application, and updates that only install signed versions, with a return to the former one after a failure.
- English, French and Spanish, with a light and a dark theme.
- A [demonstration](demo/README.md) with 50 fictional servers.

What is known to be wrong: [Known defects](docs/known-defects.md).
