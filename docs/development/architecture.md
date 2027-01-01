# Spec to code

Where each part of the [specification](../reference/protocol.md) is
implemented. Paths are relative to `reference-daemon/crates/`.

| Spec | Where |
|---|---|
| 4.1 Normalisation, 10 special-purpose rejection | `pubsec-core/src/normalize.rs` |
| 4.3–4.5 Evidence objects and validation | `pubsec-core/src/model.rs` |
| 7 Effective expiry, quorum, suspension, allowlist | `pubsec-core/src/expiry.rs`, `policy.rs` (Table 1 defaults) |
| 3.2 Operator resolution (verified link, else PSL) | `pubsecd/src/client.rs` |
| 5.1 Activities, 8 origin, replay and newer-`updated` rules | `pubsecd/src/inbox.rs`, `db.rs` (`upsert_evidence`) |
| 5.2 Addressing, 5.3 batching | `pubsecd/src/publish.rs` |
| 5.3 `activeObjects` and pull sync | `pubsecd/src/ap.rs`, `pubsecd/src/sync.rs` |
| 8 HTTP signatures | `pubsecd/src/httpsig.rs` |
| 9 Aggregation, 11 retention | `pubsecd/src/engine.rs`, `pubsecd/src/api.rs` |
| Appendix D control socket | `pubsecd/src/control.rs`, `pubsec-tui` |
| Appendix D internal API: sensors and enforcement | `pubsecd/src/api.rs`, `pubsecd/src/allowlist.rs`, `pubsec-fail2ban`, `pubsec-rspamd` |
| Local block lists (not part of the spec) | `pubsecd/src/feeds.rs`, `pubsecd/src/engine.rs` (`feed_evidence`) |
| Hub mode: auto follow-back, TLP ingest cap, auto-trust, node directory | `pubsecd/src/hub.rs`, `pubsecd/src/inbox.rs`, `pubsecd/src/api.rs` (`/api/v1/nodes`), `pubsec-statsd` |
