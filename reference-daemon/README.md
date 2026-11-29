# pubsec reference daemon

Rust reference implementation of the *ActivityPub Threat Intelligence
Profile* ([`../docs/reference/protocol.md`](../docs/reference/protocol.md),
draft-activitypub-threatintel-00).

| Crate | Kind | Contents |
|---|---|---|
| `pubsec-core` | library | Data model, normalisation, policy and effective-expiry engine, control-socket protocol. No I/O. |
| `pubsecd` | daemon | ActivityPub federation, SQLite storage, internal REST API, control socket. |
| `pubsec-tui` | TUI | Management client that talks to the daemon over the control socket. |
| `pubsec-fail2ban` | connector | Pushes fail2ban bans to pubsecd and writes the active list to files that fail2ban bans from. |
| `pubsec-allowlist` | connector | Keeps pubsecd's allowlist in sync with a text file. |
| `pubsec-rspamd` | connector | Reports spam sources from Rspamd and serves the active list to Rspamd as multimap files. |
| `pubsec-dashboard` | tool | Renders a static HTML world map of findings per country. |
| `pubsec-statsd` | connector | Publishes aggregate statistics over a hub's dataset. |

## Build and test

Requires Rust ≥ 1.85.

```sh
cargo build --release
cargo test --workspace
```

## Documentation

Configuration, deployment on Debian, the REST API, the connectors and the TUI
are documented at
**<https://netzbegruenung.github.io/activitypub-threat-intelligence/>**.
The sources are in [`../docs/`](../docs/).

- [Building and releases](https://netzbegruenung.github.io/activitypub-threat-intelligence/development/building/)
- [Tests](https://netzbegruenung.github.io/activitypub-threat-intelligence/development/testing/)
- [Spec to code](https://netzbegruenung.github.io/activitypub-threat-intelligence/development/architecture/)
- [Limitations](https://netzbegruenung.github.io/activitypub-threat-intelligence/development/limitations/)
- [Docker](https://netzbegruenung.github.io/activitypub-threat-intelligence/deployment/docker/)
