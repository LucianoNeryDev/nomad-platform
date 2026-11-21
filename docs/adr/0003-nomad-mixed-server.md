# 3. Run the initial Nomad server as a mixed agent

Status: accepted

The largest existing host (`client-1`, 4 vCPU / 8 GB) matches HashiCorp's small dedicated-server size, but it already runs a public reverse proxy, PostgreSQL, Docker, and application units. Emptying it solely to host Nomad would be a large stateful migration for a process that needs a couple of gigabytes. `server-1` is clean, 6 vCPU / 12 GiB, and is already the primary ingress host. The single Nomad server therefore runs on `server-1` in mixed server+client mode, with CPU and memory reserved for the scheduler and OS. Headscale stays on another provider, so public TCP 443 is still split across providers.

## Consequences

- One Nomad agent on `server-1` enables both `server` and `client` (`roles/nomad_server`, `nomad_server_client_enabled: true`). That agent runs privileged because the Linux client requires it.
- A provider A outage removes both the scheduler and primary ingress. Headscale remains up. Existing allocations on other clients generally continue.
- `client-1` is not a dedicated Nomad server. It stays a workload host and became a Nomad client after its services were inventoried, with their ports and resources reserved.
- HashiCorp's dedicated-server recommendation is an accepted deviation for this fleet size. Setting `nomad_server_client_enabled: false` turns the role into a dedicated server.
