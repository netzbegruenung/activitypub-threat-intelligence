# Several servers

An organisation needs only one `pubsecd`. Every other server runs just the
connectors and talks to the central node's internal REST API. All your
servers then publish as one operator, and each of them enforces the same
active list.

```mermaid
flowchart LR
    subgraph central["ti.example.net"]
        d[(pubsecd)]
    end
    subgraph web1
        f1[pubsec-fail2ban]
    end
    subgraph mail1
        f2[pubsec-fail2ban]
        r2[pubsec-rspamd]
    end
    f1 -- "push / read, 10.0.0.10:8081" --> d
    f2 --> d
    r2 --> d
```

## 1. Expose the API on a private address

On the central node, bind the API to an address that the other servers can
reach over a private network or VPN (WireGuard, for example):

```toml title="/etc/pubsecd/config.toml"
[api]
bind = "10.0.0.10:8081"
```

Allow only your servers in the firewall:

```nft
ip saddr { 10.0.0.21, 10.0.0.22 } tcp dport 8081 accept
tcp dport 8081 drop
```

Restart and test from another server:

```sh
systemctl restart pubsecd
curl -s http://10.0.0.10:8081/api/v1/health   # run on web1
```

!!! warning "Tokens travel in plain HTTP"
    The REST API doesn't terminate TLS itself. Use it only over a network
    you trust, such as a WireGuard tunnel. If the path isn't private, put a
    TLS proxy on the central node in front of the API, on a separate port
    that is firewalled to your servers, and use an `https://` URL in the
    connectors.

## 2. One token pair per server

Create separate tokens for each server, named after it, e.g.
`web1-push`, `web1-read`, `mail1-push`, `mail1-read`. Then:

- the audit log and the **Lookup** tab show which server reported what
  (`by="api:web1-push"`);
- a compromised server can be cut off by deleting its tokens, without
  touching the others.

## 3. Install the connectors

On each server, add the [package repository](repository.md) and install the
connectors. Answer the API URL question with the private address:

```sh
apt install -y pubsec-fail2ban
# URL of the pubsecd REST API: http://10.0.0.10:8081
```

## Things to keep in mind

- **Allowlist the servers themselves.** A misbehaving internal host can show
  up in another host's fail2ban log. Put your own address ranges into the
  pubsecd allowlist and into `ignoreip` of every `pubsecd-ban` jail.
- **Weight.** All servers count as *one* operator (your own, with
  `local_weight`). A second server reporting the same address doesn't
  satisfy the quorum on its own.
- **Outages.** If the central node is unreachable, connectors queue their
  reports and retry with backoff. Bans that are already in place run out
  after their `bantime`; nothing new is added.
