# pubsecd

`pubsecd` is the daemon. It federates evidence over ActivityPub, stores it in
SQLite, computes the active list and offers it to connectors over an
internal REST API.

```sh
pubsecd --config /etc/pubsecd/config.toml --check   # validate and exit
pubsecd --config /etc/pubsecd/config.toml           # run
```

Logging uses `RUST_LOG`, e.g. `RUST_LOG=pubsecd=debug`.

## Endpoints

The daemon opens three endpoints:

- **Public listener** (`[public].bind`): the
  [ActivityPub endpoints](../reference/activitypub.md). Run it behind a
  TLS-terminating reverse proxy that passes the `Host` header through
  unchanged, because HTTP signatures cover it. Signed requests whose `Host`
  is not the host of `instance.base_url` are rejected with `401`, so a
  request signed for another server can't be replayed here. See
  [Reverse proxy and TLS](../deployment/reverse-proxy.md).
- **Internal REST API** (`[api].bind`): bearer tokens managed in
  `pubsec-tui`. Bind it to an internal address only. See
  [REST API](../reference/rest-api.md).
- **Control socket** (`[control].socket`): a unix socket for
  [`pubsec-tui`](pubsec-tui.md), created with the configured mode. Each peer
  is checked with `SO_PEERCRED`: the daemon's own uid and root are always
  allowed, plus `allowed_uids` / `allowed_gids`.

The SQLite database and the actor key are created with mode 0600.

## Configuration

The TOML file holds:

- bootstrap settings: URLs, listeners, intervals;
- policy defaults: `k`, local weight, T/M/TLP per behaviour, bootstrap trust
  per operator, and a static allowlist of high-impact infrastructure.

Settings the spec bounds are checked at startup:

- `publish.tombstone_days` must be at least 180;
- `federation.full_resync_interval_secs` at most a week;
- `policy.recompute_interval_secs` at most an hour;
- `policy.reject_special_purpose` must stay `true`.

Anything you change in the TUI is stored in the database and **overrides**
the file.

The daemon's own organisation is always trusted, with weight
`policy.local_weight` (default 2, which equals the default `k = 2`). With the
defaults, your own sensors can activate an observable on their own. Set
`local_weight` below `k` if you want to require confirmation from peers.

The full annotated file is in the
[configuration reference](../reference/configuration.md#pubsecd).

## What happens to an observation

1. A sensor pushes an observation (`POST /api/v1/observations`). The daemon
   normalises the value and rejects special-purpose addresses, prefixes
   shorter than /24 or /48, and allowlisted values.
2. Accepted observations are merged per observable and behaviour and
   published every `publish.batch_interval_secs` as one `Create` or `Update`
   of a Sighting.
3. Every `policy.recompute_interval_secs`, and after every relevant change,
   the engine combines own and trusted peer evidence into the active list,
   following the rules in [Concepts](../concepts.md#quorum).
4. Connectors read the active list and enforce it.

Each step can be traced in the [audit log](../reference/audit-log.md).

## Public block lists

With `[[feed]]` entries, the daemon downloads public block lists and counts
each one as a trusted operator. They are used only locally and never
published. See [Public block lists](../deployment/feeds.md).

## Hub mode

With `auto_follow_back`, `max_ingest_tlp = "clear"` and
`auto_trust_followers`, the daemon acts as a public hub. See
[Running a hub](../deployment/hub.md).
