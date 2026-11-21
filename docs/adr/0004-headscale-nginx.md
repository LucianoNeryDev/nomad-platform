# 4. Terminate Headscale TLS with nginx

Status: accepted

Headscale on `headscale-1` sits behind nginx, not Caddy. nginx terminates HTTPS, proxies the Tailscale control protocol to Headscale on loopback, and obtains certificates with Certbot (HTTP-01). Headscale's own ACME/TLS settings stay empty.

Caddy was the original plan because it provisions certificates automatically. The operator prefers nginx, Headscale documents a working nginx example (HTTP/1.1, `Upgrade`/`Connection` passthrough, `proxy_buffering off`), and Certbot on Debian covers ACME.

## Consequences

- Certbot + nginx must be tested for the POST `Upgrade: tailscale-control-protocol` path; the reverse-proxy page is community-maintained.
- Do not enable HTTP/2 on the Headscale vhost. The control protocol is an HTTP/1.1 POST upgrade; HTTP/2 plus `Connection: keep-alive` made `tailscale up` hang until nginx's 60 s `proxy_read_timeout`. Use `Connection: upgrade`, `proxy_buffering off`, and a long read/send timeout.
- The Headscale hostname must have DNS-only (not proxied) A/AAAA records pointing at `headscale-1` before the first certificate can be issued. The role checks this and stops otherwise.
- Unattended upgrades may update Debian's nginx; Headscale itself is version-pinned, checksum-verified and held.
