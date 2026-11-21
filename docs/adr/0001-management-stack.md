# 1. Use Headscale, Ansible, and Nomad as separate management layers

Status: accepted

The fleet uses Headscale for private connectivity, Ansible for agentless and repeatable host configuration, and Nomad for continuous workload scheduling. This is deliberately not Kubernetes: the fleet needs declarative workload control with lower node overhead, while host configuration and network identity remain independent so each layer can be recovered without depending on the workload scheduler it is meant to restore.

## Consequences

- Operators must understand three small, explicit layers rather than one large platform.
- Headscale and the initial Nomad server are bootstrap infrastructure and must not depend solely on Nomad for their own availability.
- Applications must not assume Kubernetes APIs, storage semantics, or container networking.
- A GUI may be added later, but it cannot become the source of truth.
