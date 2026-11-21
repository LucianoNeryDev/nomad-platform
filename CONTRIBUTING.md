# Contributing

Issues and pull requests are welcome. This file holds the repository's rules.

## Before you open a pull request

Run the same checks CI runs. They need only [uv](https://docs.astral.sh/uv/)
and, for the real-age test, the `age` binary:

```bash
uvx yamllint==1.38.0 --strict .
uvx --from ansible-lint==26.11.0 --with ansible-core==2.21.6 ansible-lint
uvx --from ansible-core==2.21.6 ansible-galaxy collection install -r requirements.yml -p ./collections
for p in playbooks/*.yml; do
  uvx --from ansible-core==2.21.6 ansible-playbook -i inventories/example/hosts.yml --syntax-check "$p"
done
python3 -m unittest discover -s tests
gitleaks dir . --redact --no-banner
```

## Rules

- **No real infrastructure data.** Addresses come from RFC 5737
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849
  (`2001:db8::/32`), or clearly marked examples inside `100.64.0.0/10`. Names
  use `example.com` / `example.net`.
- **No secrets.** Credentials, keys, certificates, tokens and age identities
  belong in Ansible Vault (`vault_*` variables) or the controller escrow
  directory, never in the tree, not even encrypted. CI scans every push.
- **Pin and verify.** Every downloaded binary or package has a pinned version
  and a SHA-256 check (or an apt pin and hold). Container images are pinned by
  digest.
- **Fail closed.** A play that changes exposure (firewall, ingress, DNS-backed
  certificates, ACLs, backups) proves its preconditions first and stops when it
  cannot.
- **Idempotent.** A second run of any play reports no changes.
- **Keep the workflows in step.** `.forgejo/workflows/ci.yml` and
  `.github/workflows/ci.yml` run the same jobs.
- **Record decisions.** A change in direction gets an ADR in `docs/adr/`;
  user-visible changes get a line in `CHANGELOG.md`.
- Commit messages are imperative and explain why the change is needed.
