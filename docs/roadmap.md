# Roadmap

What is planned or studied. Nothing here is a promise, and the order can change. Open an issue to say what you need.

## Planned
- **Sort the other lists by column** (DSH-18): APT pins, last changes, calendar, job runs, messages, accounts, and the CVEs of a version.
- **A notification when a discovery finds a software that no component watches** (1.1.0).
- **Programs installed by hand**, that no package and no service names (1.1.0). The commands, and what they read, are to be studied first: the account must not need new rights.

## Studied
- **CVEs of the Ubuntu packages.** Until then, they are *not checked*, and the CVEs of the kernels are counted apart.
  - Source: the OSV file of Canonical, `https://security-metadata.canonical.com/osv/osv-all.tar.xz`. It has the CVEs without a fix, a state for each source package and release, and
    says when a fix needs Ubuntu Pro. The same data exists in OpenVEX and at osv.dev. The OVAL files are XML.
  - License: CC BY-SA 4.0, so a credit in the README and in the interface. The tests need a fictional extract, not a recorded one.
  - Volume, on 2026-12-30: 77 MB to download, 15.7 GB in 83,240 files once open, 4.2 million rows. It is always published complete. Only the releases and the packages in use can be
    kept, and the limits of `vulns/archive.py` raised for it only.
  - Flow to declare: `security-metadata.canonical.com`, port 443, from the worker. Nothing about the servers would be sent.
  - Kernel: `uname -v` only has the end of the version, and `uname -r` the start. Together they give the version of the package, to be found again in the installed `linux-image-*`,
    whose source is `linux-signed`: it must be read as `linux`. The same work is needed for `linux-hwe-*`, `linux-aws` and the others. A fix by Livepatch is not visible.
  - Many more CVEs would be displayed, among them those that are only fixed with Ubuntu Pro: how to say it is to be decided.
- **SSO.**
- **An optional presence test for each detector**, such as a path, that lets a component found by HTTP be *absent* instead of set aside (COL-9).
