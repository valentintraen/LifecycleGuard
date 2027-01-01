# Contribute

Reports, ideas, translations and code are welcome. The code, the comments, the documents and the commits are in English.

**Never publish a secret, the name of a real server, an internal address or the name of an organization**, in an issue, a pull request, a commit, a
log or a picture. Use `example.com` and `192.0.2.0/24`. A vulnerability is reported [in private](SECURITY.md).

## Before you start

- Look at the [known defects](docs/known-defects.md) and at the open issues.
- For more than a small correction, open an issue first: what you need, and why. [Requirements](docs/requirements.md) say what is in and out of scope.
- A software that is missing from the catalog: see the format in [private/README.md](private/README.md), and add it to `catalog/starter.toml`. Give
  the real output of its detector, on a named version, in the pull request.

## Install

You need Git and [uv](https://docs.astral.sh/uv/). Docker is not needed: a local PostgreSQL server is started in `.devdb/`.

```sh
uv sync
uv run python manage.py migrate
uv run python manage.py load_catalog
uv run python manage.py createsuperuser
uv run python manage.py runserver     # http://localhost:8000/
uv run python manage.py run_worker    # in another terminal: runs the collections
```

To see it full of data, without any server: the [demonstration](demo/README.md), which needs Docker.

## Test

```sh
uv run pytest                                    # all, except those that need a browser
uv run pytest tests/test_x.py -k name            # one
uv run playwright install chromium               # once
uv run pytest tests/browser
uv run ruff check . && uv run ruff format .
uv run python manage.py makemigrations --check
```

The tests never use the Internet: record the answers of the sites. A correction comes with a test that fails without it.

A new text of the interface is translated in French and in Spanish, in `locale/*/LC_MESSAGES/django.po`, then
`uv run pybabel compile -d locale -D django`. If you do not speak one of them, say it in the pull request.

## Rules that are never broken

A pull request that breaks one of them is not merged, whatever it brings.

1. **A failure means *unknown***: never "absent", "0 CVE" or "up to date".
2. No SSH password is sent before an admin approves the host key. A changed host key always blocks.
3. What is collected on a server is untrusted text: never passed to a shell, never used to build SQL.
4. The secrets are encrypted, never displayed again, and absent from the logs, the URLs, the audit log and the tests.
5. Every new page declares the role that it needs, and is in the tests of the permissions.
6. No personal data, real host name, internal address or organization name in the repository.

Also:

- The business rules are pure functions with their own tests, not in the views or in the templates.
- A dependency is only added when neither Python nor Django does the job. Its license must be compatible with Apache-2.0, and is written in
  [THIRD_PARTY.md](THIRD_PARTY.md).
- A new site to contact is a decision of the maintainer, and is written in the network flows of the README.
- The documents change with the code.

## Review agents

Four agents for [Claude Code](https://code.claude.com/docs/en/sub-agents) are in `.claude/agents/`. They are optional for a contributor. They
report what they find and change no file of the repository. **They replace neither the CI nor the review of the maintainer.**

| Agent | When | How: ask Claude Code, from the repository |
| --- | --- | --- |
| `securite-architecture` | Before each pull request | "Run the agent securite-architecture on the branch `my-branch`" |
| `docs-consistency` | Before a pull request that changes the behavior, and before a release | "Run the agent docs-consistency" |
| `product-qa` | Before a release | "Run the agent product-qa". It needs Docker, for the [demonstration](demo/README.md) |
| `cve-accuracy` | Only when somebody asks for it | "Run the agent cve-accuracy". It reads the sites of the publishers |

Do not give them a summary of your work: they look for themselves. Write in the pull request what they found and what you did not correct.
If one of them could not run, say it.

## Propose a pull request

1. Fork the repository, and create a branch from `main`.
2. Make small commits, named `type: summary` with `feat`, `fix`, `docs`, `test` or `chore`.
3. Optional, but useful: the hook that [stops a push](README.md#before-pushing) with an internal name or a private address.
4. If you use Claude Code, run the [review agents](#review-agents).
5. Open the pull request and fill in its form. Say what you did not verify.

The CI has no secret and only reads the code: it runs in the same way for a fork. For a first contribution, the maintainer may have to start it.
A draft only runs the short checks.

Your contribution is published under the [Apache-2.0 license](LICENSE) of the project (section 5 of the license). There is nothing else to sign. If you use a tool that
writes code, you answer for what it wrote, as for your own.
