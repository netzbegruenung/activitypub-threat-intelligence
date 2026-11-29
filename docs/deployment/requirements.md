# Requirements

## System

- Debian 12 (bookworm) or 13 (trixie), **amd64**. The packages are built for
  amd64 only and need glibc ≥ 2.34.
- systemd. All services ship as systemd units.
- Very little memory and CPU. `pubsecd` keeps its state in one SQLite file
  under `/var/lib/pubsecd`. Tens of thousands of evidence objects are no
  problem; see [Limitations](../development/limitations.md) for large
  aggregators.
- Correct time. HTTP signatures older than
  `federation.signature_max_age_secs` (12 hours by default) or from the
  future are rejected, and expiry is computed from timestamps. Keep
  `systemd-timesyncd` or chrony running:

    ```sh
    timedatectl status | grep synchronized
    ```

## DNS name

`pubsecd` needs a public HTTPS name that serves nothing else, for example
`ti.example.net`. This becomes `instance.base_url`, and your node's handle
becomes `<username>@ti.example.net`, e.g. `feed@ti.example.net`.

- Use a dedicated host name, not a path below an existing site. WebFinger
  must be reachable at `https://<host>/.well-known/webfinger`.
- The host name is part of your identity. Peers store your actor URL and key;
  changing the name later means starting over as a new node.
- Operators are identified by a verified `operator` link or, failing that,
  by the registrable domain. If you run several nodes, put them under your
  organisation's domain so peers see them as one operator.

## Network

| Direction | Port | Purpose |
|---|---|---|
| Inbound, public | 443/tcp | Reverse proxy → ActivityPub listener (`[public].bind`, default `127.0.0.1:8080`) |
| Inbound, public | 80/tcp | Only for ACME HTTP-01 certificate issuance, if you use it |
| Inbound, **internal only** | 8081/tcp | REST API for connectors (`[api].bind`, default `127.0.0.1:8081`) |
| Outbound | 443/tcp | Deliveries to peers' inboxes, fetching actors, keys and `activeObjects` |
| Outbound | 53 | DNS |

!!! danger "Never expose the REST API"
    The REST API on port 8081 hands out the active list, accepts
    observations and manages the allowlist. Keep it on loopback, or bind it
    to a private or VPN address and firewall it. Do not route it through the
    public reverse proxy.

`pubsecd` refuses to contact peers on private or special-purpose addresses
(`federation.allow_private_addresses = false`). If you need an outbound HTTP
proxy, set `HTTPS_PROXY` in a systemd drop-in; the proxy itself must also
have a public address.

### Firewall example (nftables)

A minimal ruleset for a single-server layout:

```nft title="/etc/nftables.conf (excerpt)"
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        iif lo accept
        meta l4proto { icmp, ipv6-icmp } accept
        tcp dport 22 accept
        tcp dport { 80, 443 } accept
        # Central node only: connectors on other servers reach the API.
        # ip saddr 10.0.0.0/24 tcp dport 8081 accept
    }
}
```

If you also install `pubsec-fail2ban`, fail2ban adds its own chains next to
these rules.

## Software you may already have

| Connector | Needs |
|---|---|
| `pubsec-fail2ban` | `fail2ban` ≥ 0.10 (pulled in as a dependency), logging to a file |
| `pubsec-rspamd` | `rspamd` (pulled in as a dependency) |
| `pubsec-dashboard` | A web server for the generated page, a MaxMind-format country database |
| `pubsec-statsd` | A web server for the generated page |
