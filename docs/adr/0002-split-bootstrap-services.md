# 2. Split Headscale and Nomad across providers

Status: accepted

Headscale runs as an Ansible-managed systemd service on `headscale-1` (provider C). The initial Nomad server runs on `server-1` (provider A) in mixed server+client mode (see [ADR 3](0003-nomad-mixed-server.md)). Headscale must exist before private Nomad communication can start, so it is not deployed through Nomad. A 2 vCPU / 4 GB VPS is enough for coordination when it is not used as a relay or workload host. Public application ports 80/443 stay on provider A; Headscale's 443 stays on provider C. Control services remain on different providers.

## Consequences

- Both control hosts require independent backup and recovery procedures.
- Loss of one provider degrades one management layer rather than both.
- The Headscale endpoint and application ingress do not compete for public TCP 443.
- A provider A outage degrades Nomad and primary ingress together; a provider B outage takes neither control service.
- `headscale-1` stays outside its own tailnet and outside Nomad while it hosts Headscale; adding workload eligibility requires moving Headscale or designing a separate supported management network.
- An administrator needs provider-console or tightly restricted fallback access for recovery when the private network is unavailable.
