# Components

The reference implementation is a Rust workspace in
[`reference-daemon/`](https://github.com/netzbegruenung/activitypub-threat-intelligence/tree/main/reference-daemon).
It follows the deployment model of Appendix D of the
[specification](../reference/protocol.md).

| Component | Kind | Package | What it does |
|---|---|---|---|
| [`pubsecd`](pubsecd.md) | daemon | `pubsecd` | ActivityPub federation, SQLite storage, internal REST API, control socket |
| [`pubsec-tui`](pubsec-tui.md) | TUI | `pubsecd` | Management client that talks to the daemon over the control socket |
| [`pubsec-fail2ban`](pubsec-fail2ban.md) | connector | `pubsec-fail2ban` | Pushes fail2ban bans to pubsecd and writes pubsecd's active list to files that fail2ban bans from |
| [`pubsec-rspamd`](pubsec-rspamd.md) | connector | `pubsec-rspamd` | Reports IPs and SPF-authenticated envelope-from domains that keep sending spam according to Rspamd, and serves the active list to Rspamd as multimap files |
| [`pubsec-allowlist`](pubsec-allowlist.md) | connector | `pubsec-allowlist` | Keeps pubsecd's allowlist in sync with a text file |
| [`pubsec-dashboard`](pubsec-dashboard.md) | tool | `pubsec-dashboard` | Renders a static HTML world map of findings per country, with a time slider and filters |
| [`pubsec-statsd`](pubsec-statsd.md) | connector | `pubsec-statsd` | Publishes aggregate statistics over a hub's dataset and a JSON directory of its connected nodes |
| `pubsec-core` | library | — | Data model, normalisation, policy and effective-expiry engine, control-socket protocol. No I/O. |

All connectors talk to `pubsecd` only through its
[REST API](../reference/rest-api.md), using bearer tokens created in
`pubsec-tui`. None of them speak ActivityPub.

```mermaid
flowchart TB
    subgraph sensors["Sensors (push)"]
        f2bp[pubsec-fail2ban push]
        rspi[pubsec-rspamd ingest]
    end
    subgraph enforce["Enforcement and display (read)"]
        f2bl[pubsec-fail2ban pull]
        rspm[pubsec-rspamd maps]
        dash[pubsec-dashboard]
        stats[pubsec-statsd]
    end
    al[pubsec-allowlist] -- allowlist --> api
    sensors -- POST /api/v1/observations --> api[REST API]
    api -- GET /api/v1/active, /timeline, /nodes --> enforce
    api --- d[(pubsecd)]
    tui[pubsec-tui] -- control socket --> d
    d <-- ActivityPub --> peers((Peers))
```
