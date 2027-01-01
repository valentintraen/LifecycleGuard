# Security

LifecycleGuard connects to servers and knows which of their software is vulnerable: a defect here can
matter a lot. Thank you for reporting it in private.

## Report a vulnerability

**Never in a public issue, a pull request or a discussion.**

1. Open the [security page](https://github.com/valentintraen/LifecycleGuard/security) of the repository, then
   **Report a vulnerability**. Only the maintainer reads it.
2. If this button is not there, send the [Private contact](https://github.com/valentintraen/LifecycleGuard/issues/new?template=private_contact.yml) form.
   It is public, and only has a box to tick: **write no detail in it**. The maintainer then opens a private
   [draft advisory](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/create-repository-advisory),
   and invites your GitHub account to it. That is where you write.
3. If nobody answers, write a comment in this issue, still without any detail. Do not publish the vulnerability there.

What helps: the version (**System state**, or the README of your copy), the role of the account that is needed, the steps, what an attacker gets, and a
correction if you have one. Use a test installation, such as the [demonstration](demo/README.md), and fictional names.

**Leave out** passwords, keys, tokens, the content of `.env`, a backup, and the names and addresses of your servers, even in private: they are not needed.
If one of them is exposed, change it first.

One person maintains this project in their free time: no delay is promised. You are told when the report is read, whether it is confirmed, and when a
corrected version is published. The advisory names you if you want it.

## Versions that receive corrections

| Version | Corrections |
|---|---|
| The last one published | Yes |
| The former ones, and the release candidates once the next version is published | No: [update](docs/update.md) |

There is no parallel branch: a correction is in the next version. **System > Updates** tells when one is published, if you enable this check.

## What is a vulnerability here

For example:

- a secret that is displayed, logged, or sent to somebody;
- a page or an answer of the API that shows a server to an account whose tags do not give it;
- a password sent to a server whose host key nobody approved, or a changed host key that is accepted;
- a value collected on a server that is executed, by the application or by the browser;
- a version installed by `deploy/update.sh` without a valid signature;
- **a CVE that is hidden**: a failure told as "absent", "0 CVE" or "up to date".

A CVE that is missing or wrong because of the public data, or of the products chosen for a component, is a defect to report in a normal issue.
So are the [known limits](README.md#known-limits) and the [known defects](docs/known-defects.md).

A vulnerability of a dependency: say how LifecycleGuard is concerned. The CI looks every week for those that are already published.

## Try to break it

On an installation of your own, yes. Never on the one of somebody else, nor on the public sites that give the data.
How it is protected: [Architecture](docs/architecture.md).
