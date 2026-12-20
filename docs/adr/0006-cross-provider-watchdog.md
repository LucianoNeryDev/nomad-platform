# 6. Cross-provider watchdog for public-plane alerts

Status: accepted

Alerts must still reach an operator when the fleet is down. Prometheus and Alertmanager running on Nomad fail that test: they die with the Nomad server's provider.

Public HTTPS for Headscale and application ingress is checked from hosts at three providers (including the home node) by a host systemd timer (`fleet-watchdog`), not a Nomad job. Each host also checks its own units, disk, certificate expiry and backup freshness. Failures notify through ntfy. The topic is a bearer secret: it lives in Ansible Vault (`vault_watchdog_ntfy_topic`) and in `/etc/fleet-watchdog/ntfy.topic` (mode 0600) on watchdog hosts.

Not in this slice: Nomad-internal metrics, provider transfer APIs, DERP-path telemetry, a GUI.

## Consequences

- The operator device must subscribe to the ntfy topic; otherwise the alerts are sent but unread.
- If ntfy itself is down, alerts are kept on each host and sent on the first run after ntfy accepts them again; nothing pages during the ntfy outage. Acceptable for v1.
- If all three providers fail together, nothing pages. That is outside the design.
- Repeated failures alert on the first failure and then every sixth run (every 30 minutes at the 5-minute interval), and recoveries alert once.
