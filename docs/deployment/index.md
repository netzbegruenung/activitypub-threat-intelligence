# Deployment on Debian

This guide takes a Debian server from nothing to a production pubsec node.
It starts where the quick install on [pubsec.net](https://pubsec.net) (also
in [Getting started](../getting-started.md)) ends. It covers TLS, API
tokens, trust settings, every connector, several servers, a public hub,
upgrades, backups and hardening.

All commands assume Debian 12 (bookworm) or 13 (trixie) on amd64 and are run
as root, or with `sudo`.

## Choose a layout

Before installing anything, decide which of these layouts you need. You can
grow from one to the next later without reinstalling.

=== "Single server"

    Everything on one host: `pubsecd`, the reverse proxy and the connectors.
    Fits a small organisation with one mail or web server.

    ```mermaid
    flowchart LR
        Internet((Internet)) -- 443 --> proxy[Reverse proxy]
        proxy -- 127.0.0.1:8080 --> d[(pubsecd)]
        f2b[pubsec-fail2ban] -- 127.0.0.1:8081 --> d
        rsp[pubsec-rspamd] -- 127.0.0.1:8081 --> d
    ```

=== "Central node, many sensors"

    One `pubsecd` for the organisation. Every other server runs only the
    connectors and talks to the internal REST API over a private network or
    VPN. Each server gets its own API tokens. See
    [Several servers](multi-server.md).

    ```mermaid
    flowchart LR
        Internet((Internet)) -- 443 --> proxy[Reverse proxy]
        proxy -- 127.0.0.1:8080 --> d[(pubsecd)]
        subgraph private["Private network / VPN"]
            web1[web1: pubsec-fail2ban] -- 10.0.0.10:8081 --> d
            mail1[mail1: pubsec-fail2ban + pubsec-rspamd] -- 10.0.0.10:8081 --> d
            web2[web2: pubsec-fail2ban] -- 10.0.0.10:8081 --> d
        end
    ```

=== "Hub"

    A public `pubsecd` that follows back every node, ingests only TLP:CLEAR
    and publishes aggregate statistics with `pubsec-statsd`. Most operators
    do not need this; they connect to the existing hub at
    `stats.pubsec.net`. See [Running a hub](hub.md).

## Steps

| # | Step | Page |
|---|---|---|
| 1 | Check DNS, ports and firewall | [Requirements](requirements.md) |
| 2 | Add the APT repository and install `pubsecd` | [Package repository](repository.md) |
| 3 | Put a TLS reverse proxy in front of the ActivityPub listener | [Reverse proxy and TLS](reverse-proxy.md) |
| 4 | Configure and start `pubsecd`, create API tokens | [Configure pubsecd](pubsecd.md) |
| 5 | Follow peers, set trust, quorum and TLP | [Federation and trust](federation.md) |
| 6 | Install connectors (fail2ban, Rspamd, allowlist, dashboard) | [Connectors](connectors.md) |
| 7 | Optionally connect further servers | [Several servers](multi-server.md) |
| 8 | Set up backups, monitoring and upgrades | [Operations](operations.md) |
| 9 | Review the hardening checklist | [Hardening](hardening.md) |

Prefer containers? See [Docker](docker.md).
