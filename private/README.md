# Private catalog

Put here the components that do not belong in a public repository, in files named `*.toml`. Git ignores
everything in this directory except this page. The files must be readable by every user (`chmod 644`),
because the container does not run with your account.

```toml
[my-application]
detectors = [{ command = "/opt/my-application/bin/run --version" }]

[my-service]
eol = "nodejs"        # optional: product on https://endoflife.date
cve = ["example / my-service"]         # optional: vendor and product in the CVEs, as "CVE products" shows them; "example / *" for all its products
# optional: code of another component, or of a `vendor / product`. Its CVEs are to review; with words, only
# those that contain one of them.
includes = ["my-application", "example / library: parser, decoder"]
ignored_if_present = "my-application"   # optional: not reported where this one is found
detectors = [
  { package = "my-service" },
  { docker = "registry.example.com/my-service", container_command = "my-service --version" },
  { http = "http://localhost:8080/version", pattern = '^(\d+\.\d+)$' },
]
```

The files are read by `docker compose up`. A component is added once: later, change it in the interface. If a component with the same name exists already (a default one, for example), its detectors are kept.
`eol` and `cve` are read each time, and `includes` until it is changed in the interface. A name of `cve` that no CVE uses is ignored, and the page of the products says it.
If a file is invalid, the application does not start; `docker compose logs migrate` explains why.
