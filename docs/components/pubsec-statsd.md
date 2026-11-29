# pubsec-statsd

`pubsec-statsd` publishes aggregate statistics over a [hub](../deployment/hub.md)'s
dataset. It polls the hub's internal REST API (`GET /api/v1/active`,
`/api/v1/timeline`, `/api/v1/nodes`) every `poll.interval_secs` with a `read`
token, reduces the active list and timeline to counts, and publishes:

| File / path | Content |
|---|---|
| `index.html`, `GET /` | A self-contained aggregate statistics page: connected-node count, evidence ingested, and active-observable and finding counts and distributions, by observable type and behaviour. **No individual IP, prefix or domain is shown** (personal data even at TLP:CLEAR, spec Section 11). |
| `nodes.json`, `GET /api/v1/nodes` | The hub's connected nodes, as JSON (see [Connected nodes](../reference/rest-api.md#connected-nodes-scope-read)). Only nodes whose follow of the hub is `accepted` are published. |
| `GET /health` | `{"status":"ok"}`. Server mode only. |

| Subcommand | Effect |
|---|---|
| `run` | Polls the hub and publishes the page and node directory. |
| `summary` | Fetches the hub once and prints the aggregate statistics. |
| `check` | Validates the config. |

```sh
pubsec-statsd -c /etc/pubsec-statsd/config.toml check
pubsec-statsd -c /etc/pubsec-statsd/config.toml summary
pubsec-statsd -c /etc/pubsec-statsd/config.toml run
```

The configuration format is in the
[configuration reference](../reference/configuration.md#pubsec-statsd).

!!! note "TLP and personal data"
    The poller's token `max_tlp` caps every figure on the page consistently:
    active observables, findings and the per-node evidence counts alike.
    `green` is recommended: it covers the whole community-shareable dataset,
    and on a hub it changes nothing anyway, since a hub ingests TLP:CLEAR
    evidence only. Capping above `green` publishes figures derived from
    limited-disclosure data; prefer not to.

    Independently of the cap, individual IPs, prefixes and domains are
    personal data even at TLP:CLEAR, so they are never served: the active
    list and timeline are not republished, and the page shows counts and
    distributions only.

## Static output (default)

By default `pubsec-statsd` opens no listening socket. The page is a static
document (inline CSS, no JavaScript, no external resources), so after every
poll it writes `index.html` and `nodes.json` into `server.output_dir`
(default `/var/lib/pubsec-statsd/public`) and nginx, Apache or Caddy serves
that directory. Each file is written under a temporary name and renamed into
place, so a request never reads a half-written page. Nothing of
`pubsec-statsd` is reachable from the network, and caching, compression and
rate limiting are the web server's.

Point the web server's document root at that directory and let it revalidate
on every request, since the files are rewritten each `poll.interval_secs`.
Examples for nginx, Caddy and Apache are in
[Running a hub](../deployment/hub.md#3-serve-the-statistics-page).

## Server mode

Setting `server.bind` makes `pubsec-statsd` serve the page itself instead,
behind a TLS-terminating reverse proxy on its own host or subdomain (e.g.
`stats.example.net`). In that mode:

- **Caching:** responses carry `ETag`, `Last-Modified` and `Expires`;
  unchanged bodies are answered with `304`.
- **Rate limiting:** requests are limited per client
  (`server.rate_limit_per_min`, default 120/min, fixed one-minute window);
  excess gets `429`. A client is an IPv4 address or an IPv6 /64. By default
  the client is the peer socket address. Behind a reverse proxy set
  `server.trust_forwarded_for = true`: the client is then the **last**
  `X-Forwarded-For` entry, which the proxy sets or appends (Caddy, nginx
  `proxy_add_x_forwarded_for`, HAProxy `option forwardfor`). Earlier entries
  come from the client and are ignored. Enable it only if `pubsec-statsd` is
  reachable through the proxy alone, or clients can pick their own address.
  At most 65,536 clients are tracked; when the table is full the oldest
  windows are evicted, so the table stays bounded without locking out
  clients that have not been seen.
- **Startup:** before the first successful fetch the page and node directory
  return `503`.

## Outages

If the hub is unreachable the last fetched snapshot keeps being published,
and the page shows a "hub unreachable" notice once the snapshot is older than
twice the poll interval. In static output mode the files are rewritten on
every poll attempt, so that notice appears without a successful fetch; before
the first successful fetch nothing is written, leaving an earlier run's
output in place.
