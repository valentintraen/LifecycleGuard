# Certificate files

Only used with `CERTIFICATE=files` in `.env`. Put here, in the PEM format:

- `server.crt`: the certificate of the server, followed by the intermediate ones;
- `server.key`: its private key, without a passphrase. Protect it with `chmod 600 server.key`.

Git ignores everything in this directory except this page. After a renewal, read them again without any interruption:

```sh
docker compose exec -w /etc/caddy proxy caddy reload --force
```
