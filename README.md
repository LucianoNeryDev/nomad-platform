# nomad-platform

**What it is:** Ansible, Headscale and Nomad for a small multi-provider fleet
with a home node — health-gated deploys, mTLS and ACLs, private network,
age-encrypted backups.
**Try it:** see [Architecture](#architecture) and the playbooks in `playbooks/`
(the real fleet config is private; values are variables here).
**Status:** maintained, curated from the production repository; CI runs
yamllint, ansible-lint, syntax checks, unit tests and gitleaks.

Ansible, Headscale and Nomad for a small fleet spread across several providers
and a home node. It is curated from the private repository that runs a real
fleet: the roles, playbooks, jobs, policies, tests and decisions carry over,
fleet-specific values became variables, and the inventory, names, addresses
and secrets are replaced with examples.

What it does:

- **Nomad 2.0 cluster** with ACLs, mutual TLS on RPC and HTTP, gossip
  encryption and strict client introduction. Scoped tokens for operators,
  deployers, observers and snapshots.
- **Health-gated deploys**: separate staging and production jobs, images
  pinned by digest, rolling updates that roll back automatically when checks
  fail.
- **Private network on self-hosted Headscale** with a deny-by-default policy.
  Nodes join through Ansible with one-use tagged keys, and get an SSH and host
  hardening baseline.
- **Forgejo Actions runners scheduled on Nomad**, each with its own rootless
  Docker daemon.
- **Age-encrypted, off-host backups** of Headscale and the Nomad Raft state,
  restore drills, and a recurring backup pipeline with daily, weekly and monthly
  retention that never prunes the last proven restore point.
- **A cross-provider watchdog** that sends push alerts when a node, service,
  certificate or backup fails, and keeps working when the cluster is down.
- **CI** with yamllint, ansible-lint, playbook syntax checks, unit tests and a
  gitleaks scan with a checksum-verified binary.

## Architecture

```mermaid
flowchart LR
  HS["headscale-1<br/>Headscale (provider C)"]
  S1["server-1<br/>Nomad server + client, ingress (provider A)"]
  C1["client-1<br/>apps, CI runners (provider B)"]
  E1["edge-1<br/>canary ingress, snapshot store (provider B)"]
  G1["gpu-1<br/>GPU client (home)"]
  S1 & C1 & E1 & G1 -. tailnet .-> HS
  C1 & E1 & G1 -- "mTLS RPC" --> S1
```

Headscale, Ansible and Nomad are separate layers so each can be recovered
without the others. Control services and backups sit at different providers.
Public traffic enters through host nginx with a default-deny catch-all. The
details, including the deploy flow and the backup pipeline, are in
[docs/architecture.md](docs/architecture.md); the reasons are in
[docs/adr/](docs/adr/).

## Layout

```text
ansible.cfg, requirements.yml   Ansible settings and collections
inventories/example/            example hosts, group_vars, host_vars, vault template
roles/                          common, hardening, container_runtime, private_network_client,
                                headscale_server, nomad_server, nomad_client, ingress_nginx,
                                watchdog, headscale_recurring_backup
playbooks/                      one play per operation (see below)
headscale/policy.hujson         deny-by-default grants
nomad/policies/                 operator, deployer, observer, snapshot
nomad/jobs/                     echo, forgejo-runner, app-staging, app-production
scripts/headscale_backup/       recurring backup package (producer, reader, collector, retention)
tests/                          offline unit tests
docs/                           architecture and ADRs
```

| Area | Playbooks |
|---|---|
| Baseline | `bootstrap.yml`, `site.yml` |
| Private network | `headscale.yml`, `headscale-policy.yml`, `enroll-node.yml`, `private-network.yml` |
| Nomad | `nomad.yml`, `nomad-client.yml`, `nomad-acl-bootstrap.yml`, `nomad-acl-tokens.yml`, `nomad-acl-prove.yml`, `nomad-strict-intro.yml`, `nomad-check.yml`, `nomad-echo.yml` |
| Ingress | `ingress-nginx.yml`, `ingress-echo-canary.yml` |
| CI | `ci-runner-host.yml` |
| Backups | `headscale-backup.yml`, `headscale-backup-inspect.yml`, `nomad-snapshot.yml`, `headscale-recurring-source.yml`, `headscale-recurring-collector.yml` |
| Alerts | `watchdog.yml`, `watchdog-run.yml`, `recovery-check.yml` |

## Adapting it

1. **Inventory.** Copy `inventories/example` to `inventories/<name>`, replace
   every host, address and hostname, and point `ansible.cfg` (or `-i`) at it.
   Group membership decides what runs where.
2. **Collections.** `ansible-galaxy collection install -r requirements.yml -p ./collections`
3. **Vault.** Copy `group_vars/all/vault.yml.example` to `vault.yml`, fill it
   in and `ansible-vault encrypt` it. Generate the Nomad CA, agent certificates
   (`nomad tls ca create`, `nomad tls cert create`) and gossip key
   (`nomad operator gossip keyring generate`) for it. Set
   `fleet_backup_age_recipient` from `age-keygen` and keep the identity on
   your workstation only.
4. **Bootstrap order**, one step at a time:

   ```bash
   ansible-playbook playbooks/bootstrap.yml                    # SSH, sudo, Python
   ansible-playbook playbooks/site.yml                         # baseline on the canary group
   ansible-playbook playbooks/site.yml -e target=all           # then everywhere
   ansible-playbook playbooks/headscale.yml                    # needs DNS for the Headscale name
   ansible-playbook playbooks/headscale-policy.yml
   ansible-playbook playbooks/enroll-node.yml -e target=server-1   # repeat per node; record each
                                                               # node's tailnet address as nomad_bind_addr
   ansible-playbook playbooks/nomad.yml
   ansible-playbook playbooks/nomad-acl-bootstrap.yml
   ansible-playbook playbooks/nomad-acl-tokens.yml
   ansible-playbook playbooks/nomad-acl-prove.yml
   ansible-playbook playbooks/nomad-client.yml -e target=client-1  # repeat per client
   ansible-playbook playbooks/ingress-nginx.yml
   ansible-playbook playbooks/watchdog.yml
   ```

   Then the backups (`headscale-backup.yml`, `nomad-snapshot.yml`) and their
   drill (`headscale-backup-inspect.yml`). Use `--check --diff` first where it
   applies.
5. **Jobs.** Run `nomad/jobs/*.nomad.hcl` with the deployer token; the app
   jobs need `-var app_image=<registry>/<name>@sha256:<digest>`.

The roles target Debian-family amd64 hosts with systemd.

## Security model

- Nothing public by default: UFW denies inbound except SSH and Tailscale;
  nginx answers unknown names with `444`; Nomad listens on the tailnet only and
  its ports are refused in any public allow-list.
- Identity everywhere: Headscale tags and grants decide reachability, Nomad
  needs a client certificate plus an ACL token, new Nomad clients need a
  one-use introduction token, and backup collection uses one pinned host key
  and a forced command.
- Least privilege: four scoped Nomad tokens instead of the management token;
  rootless Docker for CI; read-only, capability-free app containers; systemd
  sandboxing for the backup services.
- Supply chain: Nomad, Headscale, CNI plugins and the gitleaks and uv binaries
  in CI are version-pinned and SHA-256 verified; container images are pinned by
  digest; Headscale and Tailscale packages are held.
- Secrets stay out of the tree: Ansible Vault for inputs, controller-side
  escrow for generated tokens and ciphertext, age recipients (never
  identities) on fleet hosts, and a gitleaks scan on every push.

## Deliberately not included

- The real inventory, hostnames, addresses, certificates, tokens and keys.
- Client and product workloads, their ingress vhosts, databases and backups.
- One-shot migrations, cutovers and incident labs from the private repository.
- GPU driver installation and the Nomad NVIDIA device plugin.
- The recurring backup's activation artifacts: the role installs everything
  disabled by design, and enabling it is a reviewed step for each fleet.

## Status

CI runs yamllint, ansible-lint, a syntax check of every playbook, 150 unit
tests and gitleaks on each push. The plays come from ones that run the real
fleet, but in this generalised form they have not been applied to a host. A
few defaults are stricter than in the fleet they came from: client
certificates on the Nomad HTTP API, and age instead of a passphrase for the
one-shot backups. Treat it as a reference to adapt, not a turnkey installer.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for the local checks and repository
rules, and [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[MIT](LICENSE). If you reuse this work, please credit Luciano Nery.
