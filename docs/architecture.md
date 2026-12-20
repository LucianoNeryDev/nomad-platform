# Architecture

Three small management layers, each recoverable without the others
([ADR 1](adr/0001-management-stack.md)):

- **Headscale** gives every node an identity on a private WireGuard network.
- **Ansible** configures hosts: baseline, hardening, agents, ingress, backups,
  watchdog.
- **Nomad** schedules workloads: services, CI runners, batch jobs.

```mermaid
flowchart LR
  subgraph A["Provider A"]
    S1["server-1<br/>Nomad server + client<br/>host nginx ingress<br/>watchdog"]
  end
  subgraph B["Provider B"]
    C1["client-1<br/>Nomad client<br/>apps, Forgejo runners"]
    E1["edge-1<br/>Nomad client<br/>node-local canary ingress<br/>snapshot store, watchdog"]
  end
  subgraph C["Provider C"]
    HS["headscale-1<br/>Headscale behind nginx<br/>off its own tailnet<br/>watchdog"]
  end
  subgraph H["Home"]
    G1["gpu-1<br/>Nomad client (GPU)<br/>watchdog"]
  end
  Users(("Clients")) -- "HTTPS 443" --> S1
  Users -- "HTTPS 443 (canary)" --> E1
  S1 & C1 & E1 & G1 -. "control protocol, HTTPS" .-> HS
  C1 & E1 & G1 -- "RPC 4647, mTLS over tailnet" --> S1
  S1 -- "proxy to replicas over tailnet" --> E1
  HS -- "age ciphertext, forced-command SSH" --> S1
  S1 -- "age ciphertext (Raft snapshot)" --> E1
  S1 & HS & E1 & G1 -- "alerts" --> N[["ntfy"]]
```

## Node roles

| Host | Groups | Role |
|---|---|---|
| `server-1` | `nomad_servers`, `nomad_clients`, `public_edges`, `headscale_backup_stores`, `watchdogs`, `canary` | Single Nomad server in mixed mode ([ADR 3](adr/0003-nomad-mixed-server.md)), primary public ingress, stores Headscale ciphertext |
| `client-1` | `nomad_clients`, `ci_runner_hosts` | General workloads (the `app-*` jobs) and Forgejo Actions runners |
| `edge-1` | `nomad_clients`, `ingress_canaries`, `nomad_snapshot_stores`, `watchdogs` | Small metered client, node-local HTTPS canary ([ADR 7](adr/0007-direct-node-ingress.md)), stores Nomad snapshots |
| `gpu-1` | `nomad_clients`, `gpu_nodes`, `watchdogs` | Home GPU node behind NAT, joins ineligible |
| `headscale-1` | `headscale_servers`, `watchdogs` | Headscale only; stays off its own tailnet and out of Nomad ([ADR 2](adr/0002-split-bootstrap-services.md)) |

Control services sit at different providers, and each backup lands at a
provider other than the one it protects.

## Private network

- Headscale runs as a pinned, checksum-verified, held Debian package behind
  host nginx with Certbot HTTP-01 ([ADR 4](adr/0004-headscale-nginx.md)). The
  role refuses to request a certificate until DNS points at the host. With
  `headscale_tls_provider: provided` it installs a certificate and key from
  Ansible Vault instead (a private CA, or a certificate issued elsewhere) and
  skips the DNS check and ACME.
- `headscale/policy.hujson` is **deny by default**: it always carries an
  explicit `grants` list, so Headscale never falls back to its implicit
  allow-all. Admins reach SSH and the Nomad API; clients reach the server's RPC
  port; ingress nodes reach only published workload ports.
  `playbooks/headscale-policy.yml` installs it only after
  `headscale policy check` accepts it.
- Nodes join with `playbooks/enroll-node.yml`: it mints a one-use, one-hour,
  tagged pre-auth key on the Headscale server and enrolls the target with it in
  the same run. The key never touches disk on the controller, inventory or git.
  Tailscale is version-pinned and held.

## Host baseline

`playbooks/site.yml` (roles `common`, `hardening`) runs on the `canary` group
first, then wider with `-e target=all`:

- Unattended upgrades, timezone, hostname.
- SSH: key-only, no root, no keyboard-interactive, `AllowUsers`, three auth
  tries, a short login grace time; the drop-in is validated with `sshd -t`
  before it is installed.
- fail2ban on the SSH port; kernel hardening via sysctl (no redirects, no
  source routing, SYN cookies, martian logging).
- UFW: default deny incoming, an explicit per-host allow-list. The role
  refuses an allow-list that would lock out SSH or expose the Nomad ports
  4646-4648.

## Nomad: ACLs, mutual TLS and client introduction

- Agents bind every listener to their private-network address. A small
  `ExecStartPre` gate waits for the Tailscale address before Nomad starts.
- TLS on RPC and HTTP with `verify_server_hostname`; the server requires client
  certificates on the HTTP API too (`nomad_verify_https_client: true`).
  Gossip is encrypted. The CA, agent certificates and gossip key come from
  Ansible Vault.
- **Strict client introduction**: a new client must present a one-use,
  short-lived introduction JWT. `playbooks/nomad-client.yml` mints it on the
  server with the operator token, installs it on the target and applies the
  client role. Clients join **ineligible** by default; scheduling is enabled
  deliberately.
- **ACLs**: `nomad-acl-bootstrap.yml` bootstraps once and escrows the
  management token on the controller only. `nomad-acl-tokens.yml` applies four
  scoped policies (`nomad/policies/`) and mints one token per policy:

  | Policy | Can |
  |---|---|
  | `operator` | Day-to-day cluster operation |
  | `deployer` | Submit, dispatch and read jobs and logs; no drains, snapshots or exec |
  | `observer` | Read-only jobs, nodes, agent and Raft view |
  | `snapshot` | Raft snapshot save/restore only |

- `nomad-acl-prove.yml` checks the negative paths: plain HTTP fails, HTTPS
  without a client certificate fails, and a valid certificate without a token
  gets 401/403.
- Nomad is a pinned, checksum-verified release. Raw exec is disabled.

## Deploy flow

```mermaid
sequenceDiagram
  participant Dev as Merge
  participant CI as Forgejo Actions (runner on Nomad)
  participant Reg as Registry
  participant N as Nomad
  Dev->>CI: merge into the integration branch
  CI->>Reg: build, push, image@sha256:digest
  CI->>N: nomad job run app-staging (deployer token, digest, commit SHA)
  N->>N: rolling update, checks must pass, else auto_revert
  Dev->>CI: release merge
  CI->>N: nomad job run app-production (the same digest)
  N->>N: rolling update, checks must pass, else auto_revert
```

- `nomad/jobs/app-staging.nomad.hcl` and `app-production.nomad.hcl` are
  separate jobs: different names, ports, service names and Nomad Variables, so
  a staging deploy cannot touch production.
- The image must be pinned by digest; the job refuses a tag. Production gets
  the digest staging ran. The commit SHA is recorded in the job meta.
- `update { health_check = "checks", min_healthy_time, healthy_deadline,
  progress_deadline, auto_revert = true }`: a deployment whose readiness check
  does not pass in time rolls back to the last stable version on its own. A
  separate liveness check restarts a hung process.
- Secrets reach the task from a Nomad Variable through a `template` into a
  0600 file, never as job variables. The container runs with a read-only root
  filesystem, all capabilities dropped and `no-new-privileges`.
- The app binds a static loopback port with one allocation, so the update is
  stop-then-start. With dynamic ports and `count > 1`, add `canary` and
  `auto_promote` to get blue/green promotion.

## CI runners on Nomad

`nomad/jobs/forgejo-runner.nomad.hcl` runs the Forgejo runner (pinned by
digest) as a Nomad service. `playbooks/ci-runner-host.yml` prepares the host:
one unprivileged user per runner with its own subordinate ID range and a
rootless Docker daemon, a weekly prune timer, and a Nomad host volume exposing
only that daemon's socket. CI containers never touch the host Docker daemon
and are never privileged; each gets CPU, memory and PID limits. The install
step refuses anything other than a fresh install of the expected packages.

## Public ingress

- Host nginx, not a Nomad job ([ADR 5](adr/0005-ingress-nginx.md)): a
  default-deny catch-all answers `444` for any unknown name or bare IP, and
  each public name is one explicit file under `/etc/nginx/backends.d/`.
- HTTP-01 runs only after a DNS preflight that queries A and AAAA explicitly
  from each configured resolver (`getent` can hide an AAAA on an IPv4-only
  host) and fails closed on any mismatch, error or truncation.
- The node-local canary path (`ingress-echo-canary.yml`) opens 80/443 itself,
  only after a UFW gate proves the firewall is in a canonical state and an
  nginx gate proves the effective configuration contains only the allowed
  server blocks. Both gates and the DNS preflight are unit-tested
  (`tests/test_ingress_gates.py`).
- Certificates renew on each host independently with a deploy hook that
  reloads nginx.

## Backups and restore drills

All backup ciphertext uses [age](https://age-encryption.org). Fleet hosts only
ever hold the **recipient** (public key); the identity stays on the operator
workstation, so neither the source host nor the store can decrypt.

One-shot playbooks:

- `headscale-backup.yml`: SQLite online backup plus the noise key, tarred,
  encrypted on the Headscale host, plaintext shredded, ciphertext fetched to
  the controller and copied to a host at another provider.
- `nomad-snapshot.yml`: Raft snapshot with the scoped `snapshot` token,
  encrypted on the server, plaintext shredded in an `always` block, ciphertext
  stored at another provider.
- `headscale-backup-inspect.yml` is the **restore drill**: on the workstation
  it decrypts the newest ciphertext, requires `PRAGMA integrity_check` = `ok`,
  at least one node row and a non-empty noise key, then shreds the plaintext.
  It never restores onto the live host.

Recurring Headscale backup (`scripts/headscale_backup/`,
`roles/headscale_recurring_backup`):

- **Producer** (on the Headscale host, root, no network, private no-swap
  tmpfs): SQLite online backup, a noise-key consistency check before and
  after, a tar with fixed headers, age encryption, and a manifest with sizes
  and SHA-256 digests.
- **Reader**: a forced-command SSH entry (`restrict,from=<collector>`) that
  only serves `LIST` and `GET` of ciphertext generations.
- **Collector** (off-provider, dedicated non-login user): pulls over SSH with
  one pinned ed25519 host key, verifies every digest, rejects replayed or
  out-of-order generations, and records a receipt.
- **Freshness**: alerts when the newest accepted capture is older than 36 h.
- **Retention**: keeps the newest generation per day for 14 days, per ISO
  week for 8 weeks and per month for 12 months, plus the latest and every
  anchored or held generation. It is plan-then-apply: the plan is journaled,
  and applying requires the plan's digest, revalidates every kept file, and is
  refused while no **anchor** exists. An anchor records a generation that was
  decrypted end to end with the real identity, inspected (SQLite integrity,
  node query, noise key) and copied to an independent recovery location, so
  pruning can never remove the last proven restore point.
- Every timer is installed **disabled**. The role never writes the activation
  artifacts, never generates keys and never installs packages; activation is
  a separate, reviewed step with its own evidence gates
  (`headscale_recurring_admission`).
- The package runs only from root-owned, non-writable paths under an
  isolated interpreter, and systemd confines each service
  (`ProtectSystem=strict`, no capabilities, address-family and IP allow-lists,
  `MemorySwapMax=0`).

The watchdog alerts when a stored ciphertext is older than its `max_days`.

## Watchdog

`roles/watchdog` installs `fleet-watchdog`, a bash script on a 5-minute
systemd timer, on hosts at different providers
([ADR 6](adr/0006-cross-provider-watchdog.md)). Per host it checks:

- systemd units (`nomad`, `nginx`, `headscale`, `tailscaled`);
- public URLs by status or body, plus certificate expiry;
- disk usage, backup file age, optionally the GPU model and driver;
- that exactly one healthy container of a given Nomad job runs.

It alerts through ntfy on the first failure, every sixth consecutive failure,
and on recovery. Because it is a host timer and not a Nomad job, it keeps
working when the scheduler or a whole provider is down.

## Secrets

| Variable (Ansible Vault) | Used by |
|---|---|
| `vault_nomad_gossip_key` | `nomad_server` |
| `vault_nomad_tls_ca_pem` | `nomad_server`, `nomad_client` |
| `vault_nomad_tls_agents[host].cert_pem` / `.key_pem` | `nomad_server`, `nomad_client` |
| `vault_headscale_tls_cert_pem` / `vault_headscale_tls_key_pem` | `headscale_server`, only with `headscale_tls_provider: provided` |
| `vault_watchdog_ntfy_topic` | `watchdog` |
| `vault_forgejo_runner_tokens[name]` | `ci-runner-host.yml` |

Material the plays *produce* (the ACL bootstrap token, scoped tokens, backup
ciphertext) is escrowed on the controller under `fleet_secrets_local`
(default `~/.fleet-secrets`, override with `FLEET_SECRETS_DIR`), never on a
fleet host. Tailscale pre-auth keys and Nomad introduction tokens exist only
in memory for one run. See `inventories/example/group_vars/all/vault.yml.example`.
