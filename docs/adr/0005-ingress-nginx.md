# 5. Public application ingress is host nginx

Status: accepted for the services on `server-1`; the fleet-wide single-ingress assumption is superseded by [ADR 7](0007-direct-node-ingress.md)

Application HTTP on `server-1` ports 80/443 is nginx (Debian package, systemd), not Traefik and not Caddy. It is the same reverse-proxy choice as Headscale ([ADR 4](0004-headscale-nginx.md)). Traefik as a Nomad job was the original plan; the operator rejected it.

## Consequences

- nginx is a host unit, not a Nomad allocation, so 80/443 stay claimed if the scheduler restarts.
- Backends are explicit files under `/etc/nginx/backends.d/`. Unlisted Nomad services stay private: the catch-all server answers `444` (close without a response).
- Certificates: Certbot HTTP-01 with a webroot once a hostname exists. The snakeoil certificate occupies 443 until then.
- Do not use `python3-certbot-nginx` for ingress; it rewrites vhosts. Use `certonly --webroot`.

This remains the deployed ingress for the services on `server-1`, including `echo.example.com`. The assumption that all application traffic must enter at `server-1` is superseded by ADR 7. The separate node-local canary on `edge-1` does not move the production name or add `edge-1` to `public_edges`: that inventory group selects `ingress-nginx.yml` and must not silently install a production vhost on another host.
