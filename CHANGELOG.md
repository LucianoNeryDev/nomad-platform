# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- Unit tests for the watchdog's alert schedule and delivery.
- `headscale_tls_provider: provided` lets the Headscale role use a
  certificate and key from Ansible Vault instead of Certbot HTTP-01, for a
  private CA or a certificate issued elsewhere.

### Fixed

- The watchdog no longer loses an alert or a recovery notice when ntfy is
  unreachable: undelivered messages are kept and sent with the next run.
- The watchdog no longer skips the last check of a config file that has no
  trailing newline.
- The echo job pins its image by digest, as the README states every
  container image is.
- The echo job keeps its replicas on distinct nodes. Its soft spread let a
  replacement land on the surviving node's IPv6 tailnet address after a node
  failure, and both replicas stayed on one node after the failed node came
  back.
- `headscale-backup.yml` shreds the plaintext database copy, Noise private
  key and archive even when a step fails, as `nomad-snapshot.yml` already
  did; before, a failed encryption left them in the work directory.
- The restore drill (`headscale-backup-inspect.yml`) ignores the operator's
  `~/.sqliterc`; one that turned on headers or column mode made a good backup
  fail the integrity check.

## 0.1.0 - 2026-11-21

First public release, curated from a private multi-provider fleet.

### Added

- Roles: `common`, `hardening`, `container_runtime`, `private_network_client`,
  `headscale_server`, `nomad_server`, `nomad_client`, `ingress_nginx`,
  `watchdog`, `headscale_recurring_backup`.
- Playbooks for the host baseline, Headscale (server, policy, enrollment,
  backups), Nomad (server, client join with strict introduction, ACL
  bootstrap, scoped tokens, ACL/TLS proofs, snapshots, checks), ingress,
  watchdog, recovery checks and Forgejo runner hosts.
- Deny-by-default Headscale policy example.
- Nomad ACL policies (`operator`, `deployer`, `observer`, `snapshot`) and jobs:
  echo, a Forgejo Actions runner, and a staging/production application pair
  with health-gated rolling updates and automatic rollback.
- Recurring, age-encrypted Headscale backup package with retention and
  restore-proof anchors, shipped disabled, with offline tests.
- Unit tests for the ingress DNS, firewall and nginx gate scripts.
- Example inventory using documentation address ranges.
- CI for Forgejo Actions and GitHub Actions: yamllint, ansible-lint
  (production profile), playbook syntax checks, unit tests, and a gitleaks
  scan with a version-pinned, checksum-verified binary.
- Architecture overview and ADRs 1-7.
