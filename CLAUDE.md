# LifecycleGuard

Self-hosted web application showing which software runs on each server, and whether it is
end of life or affected by CVEs.

Read before working:
- [docs/requirements.md](docs/requirements.md): what the application does
- [docs/architecture.md](docs/architecture.md): how, and why
- [docs/known-defects.md](docs/known-defects.md) and [docs/roadmap.md](docs/roadmap.md): what is wrong, and what comes next
- [CONTRIBUTING.md](CONTRIBUTING.md): how to propose a change

## Commands

Without `DB_HOST`, development and tests start a local PostgreSQL server in `.devdb/`.

```sh
uv sync                                          # install dependencies
uv run python manage.py runserver                # run locally
uv run pytest                                    # all tests, except uv run pytest tests/browser
uv run pytest tests/test_x.py -k name            # one test
uv run ruff check . && uv run ruff format .      # lint and format
uv run python manage.py makemigrations --check   # missing migrations
docker compose up -d --build --wait proxy        # full stack
deploy/smoke-test.sh                             # check the running stack
```

## Conventions

- English for the code, comments, documentation and commits. The texts of the interface are written in English, and
  translated into French and Spanish.
- Commit messages: `type: summary` (`feat`, `fix`, `docs`, `test`, `chore`).
- Business rules are pure functions with their own tests, never written in views or templates.
- Add a dependency only when the standard library or Django does not do the job.
- Tests never use the Internet. Record API responses.
- When the code must differ from `docs/`, update the document in the same change.
- Report what was not verified. Never present an untested part as working.

## Review agents

They are in `.claude/agents/`, and [CONTRIBUTING.md](CONTRIBUTING.md#review-agents) says when to use each one.

- Before a pull request, run `securite-architecture`, and `docs-consistency` too if the behavior changes.
- Give an agent only what it asks for: never a summary of the work, nor its conclusions.
- If an agent is missing, say it: never replace its report, nor present the review as done.
- They replace neither the CI nor the review of the maintainer.

## Rules that must never be broken

- A failure means *unknown*: never "absent", "0 CVE" or "up to date".
- No SSH password is sent before an admin approves the host key. With a private key, which is never
  sent, the first host key is accepted automatically. A changed host key always blocks.
- Collected values are untrusted text: never pass them to a shell or build SQL with them.
- Secrets are encrypted, write-only, and absent from logs, URLs, the audit log and test data.
- Every new page declares its required role and is covered by the permission tests.
- No personal data, real host name, internal address or organization name in the repository.
  Use `example.com` and `192.0.2.0/24`.
