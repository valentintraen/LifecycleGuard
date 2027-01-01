<!-- Public: no secret, no name of a real server, no internal address, no name of an organization.
     Use example.com and 192.0.2.0/24. Check the logs and the pictures too.
     A vulnerability is reported in private: see SECURITY.md. -->

## What changes, and why


## How it was tested


## Not verified


## Checks

- [ ] No secret, real server name, internal address or organization name in the code, the commits, the logs and the pictures.
- [ ] A test fails without this change.
- [ ] `uv run pytest`, `uv run ruff check .` and `uv run ruff format --check .` pass.
- [ ] A failure is still told as *unknown*.
- [ ] The new texts are translated, or this is said above.
- [ ] The documents say the same thing as the code.
