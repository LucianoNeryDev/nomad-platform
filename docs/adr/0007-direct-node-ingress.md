# 7. Public application traffic enters at its hosting node

Status: accepted (node-local ingress policy); production multi-node routing is gated

The operator chose direct, node-local delivery rather than routing all public applications through `server-1`. A canary on `edge-1` is deployed and measured. This policy does not enable a load balancer or move `echo.example.com`; its production routing stays on `server-1` until the gates below pass.

## Context

Client traffic should reach the node that runs the workload. TLS may terminate on host nginx there.

`echo.example.com` has DNS-only A and AAAA records pointing at `server-1`. nginx there serves the production name and proxies to the echo replicas on the private network (`100.64.100.11:8088` and `100.64.100.13:8088` in the example inventory). `edge-1` has public IPv4 only. It serves a separate canary name, `echo-edge.example.com`, on IPv4 80/443, with a host nginx default-deny site and a vhost that proxies only to its own local replica (`100.64.100.13:8088`). The canary has its own HTTP-01 certificate; it has no certificate for the production name. The Nomad echo job is unchanged.

Ordinary DNS pointing a hostname at its workload node is sufficient for direct ingress; a load balancer is not a prerequisite. If balancing becomes necessary, it is self-hosted by default. A managed edge load balancer is an exception that needs a demonstrated requirement and a separate decision. No balancing or automatic failover is deployed by the canary.

## Decision

A public-facing workload accepts client traffic at the node hosting it. A host-local TLS terminator (nginx here) is acceptable; forwarding a request to a different fleet node is not the default. Each public endpoint must be explicitly named, secured, and monitored. A public IPv4 makes a fleet node *capable* of serving public traffic, not authorized to expose all allocations or the Nomad control plane. Do not open 80/443 merely because a machine is in the fleet. `headscale-1` remains reserved for Headscale and off the tailnet; this ADR does not make it a Nomad workload host.

Gates that remain in force:

1. Keep production `echo.example.com` on `server-1`. Do not publish `edge-1` in the production answer and do not call the deployment active-active.
2. Keep `echo-edge.example.com` as a separate direct-node canary: DNS-only A to `edge-1`, no AAAA, default-deny nginx, a canary-only vhost, and a local upstream only.
3. For one hostname on one workload node, use ordinary DNS and node-local nginx without a load balancer.
4. Any production move needs a deliberate routing decision, a tested certificate lifecycle, and resolved IPv6 implications. If several nodes serve one hostname, design and test health-aware routing first: each endpoint's production Host/body checks must pass and an unhealthy endpoint must be excluded. Static multi-A records alone are not health-aware failover, and DNS-based withdrawal cannot be instant because of cached answers.
5. Before a production-name service runs on `edge-1`, it needs its own certificate and renewal path for that name; the canary certificate is not sufficient. A split DNS answer can make HTTP-01 validation fail on either host, so prefer a scoped DNS-01 credential or a shared challenge design, and prove renewal on both hosts before cutover.
6. `edge-1` has no public IPv6 and the canary has no AAAA, so IPv6-only clients keep depending on `server-1`. Do not publish an AAAA for `edge-1` until public IPv6 is provisioned and tested.
7. Keep `edge-1` `nomad_meta_public_ingress: "false"`, Nomad 4646-4648 closed, and 80/443 out of its `fleet_ufw_allow`. The canary play owns the guarded IPv4 allows; the baseline must not bypass the gates or undo a rollback.

`playbooks/ingress-echo-canary.yml` is the only play that installs the canary. It fails closed, and installs nothing public, unless the local replica returns the expected body, DNS has exactly the expected A and no AAAA (queried explicitly per resolver, not through `getent`), UFW is in a provably canonical state, and the effective nginx configuration contains only the default-deny and canary server blocks.

## Evidence from the reference deployment

- Deploy: the canary play applied cleanly; an immediate rerun reported `changed=0`. External checks found 4646-4648 filtered.
- Renewal: a staging renewal with the deploy hook succeeded and the local nginx reload was verified without replacing the live certificate.
- Failure drill: a bounded nginx-only outage on `edge-1` made the canary fail while production echo stayed healthy over IPv4 and IPv6; restoring nginx restored the canary with the same allocations and DNS answers. This is a service failure/recovery drill, not a whole-node or failover proof.
- Latency, 35 alternating IPv4 HTTPS requests from one workstation vantage:

| Path | Median | p95 |
|---|---:|---:|
| Production endpoint on `server-1` | 561.36 ms | 877.18 ms |
| Direct canary on `edge-1` | 107.14 ms | 112.02 ms |
| `server-1` to `edge-1` over the private network | 324.64 ms | 324.97 ms |
| `server-1` local private-network backend | 1.06 ms | n/a |

These numbers are specific to one vantage, time and test; they do not establish general latency, capacity or availability.

## Rollback

The canary play does not automate rollback.

1. Delete the A record for `echo-edge.example.com`.
2. On `edge-1`, remove `/etc/nginx/backends.d/echo.conf`, reload nginx, and delete the named UFW 80/tcp and 443/tcp rules. Keep SSH and Tailscale. The baseline does not list 80/443 for `edge-1`, so the delete is not undone.
3. Leave `server-1`'s `echo.conf`, its certificate and `echo.example.com` as they are.
4. Do not start, stop or resubmit the Nomad echo job.

A run that fails before the firewall task leaves public 80/443 closed. A run that fails after it still default-denies every name except the canary, and the production name remains only on `server-1`.

## Consequences

- `playbooks/ingress-nginx.yml` keeps targeting `public_edges`, which stays `server-1` only.
- `edge-1`'s `fleet_ufw_allow` stays SSH and Tailscale only.
- `edge-1` is metered and class `small`. The canary is one static response, not permission to move other hostnames.
