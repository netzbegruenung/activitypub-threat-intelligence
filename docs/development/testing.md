# Tests

```sh
cd reference-daemon
cargo fmt --all --check
cargo test --workspace --locked
```

CI runs both for every pull request and every push to `main`.

## Unit tests

Normalisation edge cases and the expiry scenarios (quorum with weights,
`w = k`, `k = off`, the M cap, revoked or future-dated evidence, D ≥ S
suspension, prefix allowlist, opinions via `indicatorRefs`). Also HTTP
signature round trip and tampering, the database upsert rules (withdrawn
objects cannot be revived, foreign publishers are ignored), and
`activeObjects` paging.

## pubsecd

`crates/pubsecd/tests/feeds.rs`: downloaded block lists count towards the
quorum with their weight, never become evidence, are replaced on every
download, survive failed downloads until the Sighting TTL, give way to the
allowlist, and report their state over the control socket.

`crates/pubsecd/tests/integration.rs`:

- **Local pipeline:** the full path through the REST API, the batcher, the
  engine and the control socket.
- **Observation TLP:** requested TLPs replace the behaviour default, RED is
  rejected, the most restrictive request in a batch wins, and a stricter
  request starts a new Sighting.
- **Two daemons:** they federate over localhost: WebFinger follow, manual
  approval, Accept, a pull sync that reveals GREEN content after acceptance,
  inbox `Create` and `Update`, verified operator mapping, the untrusted
  review queue, trust activation, a published allowlist that suspends
  remotely, `Delete` re-activating the entry, and `Undo`.
- **REST allowlist:** scopes, validation, idempotent POST, extension of
  published entries with `Update`, TLP as part of a published entry, the
  unpublished `source`, batching of Opinion activities (grouping, collapsing
  a `Create` and `Delete` within one interval), suspension, and withdrawal of
  published entries.
- **API tokens:** creation, scope changes, rotation and deletion over the
  control socket; only the SHA-512 hash is stored.
- **REST timeline:** scopes, parameter validation, local and federated
  entries (one per behaviour, sorted by start), publishing actors and their
  display details, unpublished observations and revoked indicators left out,
  TLP, window and filters, local allowlist.
- **Hub mode** (`hub_mode`, `hub_mode_manual_approval`,
  `nodes_without_accepted_follow_back`): a node follows the hub and the hub
  follows it back and trusts it; the hub ingests only TLP:CLEAR (a TLP:GREEN
  sighting is dropped); a single node does not reach the `k = 2` quorum and a
  second corroborating node activates the observable; the connected-node
  directory lists the connected nodes; an operator distrusted by the
  administrator stays distrusted when its node connects; when a node
  unfollows, the hub unfollows it, withdraws the auto-trust and the
  observable drops below the quorum; and with manual approval a pending
  follower is neither followed back nor trusted until approved. A node that
  never accepts the hub's follow back is still listed as connected.

`crates/pubsecd/tests/audit.rs` covers the audit log: nothing is logged when
disabled; a push, the published Sighting, activation, an allowlist entry from
the control socket, suspension, removal over the REST API and re-activation
are logged with their origin; a newline in a summary is escaped; a recompute
without changes logs nothing. Unit tests in `pubsecd/src/audit.rs` cover the
active-list diff.

## pubsec-fail2ban

- **Unit tests:** fail2ban log parsing and jail mapping, the log tailer
  (rotation, truncation, resume), and the pull re-emit logic.
- **End-to-end test** against an in-process pubsecd: fail2ban log → push →
  Sighting → pull → ban file, including a dynamic allowlist and an outage
  followed by a restart.
- **Manual check:** the shipped filter was verified with `fail2ban-regex`
  (fail2ban 1.1.0).

## pubsec-allowlist

- **Unit tests:** config validation, file parsing and the reconcile plan
  (restricted and expired entries, ownership, `prune_all`, TLP and renewal of
  published entries).
- **End-to-end tests** against an in-process pubsecd: import, edits,
  restoring removed entries, the removal guards, append mode, waiting for a
  stable file, an outage, and published entries (TLP, summary published but
  source not, one batched `Create`, rejected values, renewal, TLP change,
  missing `publish` scope).

## pubsec-rspamd

- **Unit tests:** config validation, report parsing, the reputation window
  (ignored symbols, cooldown, IPv6 prefixes, skipped senders, bounded
  state), the envelope-from rule (SPF required, zero-score skip symbols,
  ignored and invalid domains, distinct senders, TLP per rule), map rendering
  and conditional requests.
- **End-to-end test** against an in-process pubsecd: reports → push →
  Sighting → map file, including the shared secret, the feedback-loop guard,
  a forged and an authenticated envelope sender, separate TLPs for IPs and
  domains, an allowlist that removes the IP from the map, `304` responses
  and an outage.
- **Manual check:** the Lua plugin and the multimap rules were verified with
  Rspamd 4.2.1: all four symbols match, a message that is bad only because of
  `PUBSEC_*` symbols is not reported, and repeated spam is. With real SPF
  records: an SPF-authenticated envelope-from domain is reported with its own
  TLP, a forged one is skipped, and `gmail.com` is skipped via the zero-score
  `FREEMAIL_ENVFROM`.

## pubsec-dashboard

- **Unit tests:** config validation, window boundaries, distinct counting per
  behaviour, origin and country, colour classes and legend, prefix and domain
  lookup, the vendored map, HTML and `</script>` escaping, the CSP hashes,
  round trip of the embedded data, the country details (observables,
  countries, actor labels, findings), and that no IP or domain ends up in the
  page with `show_observables = false`.
- **End-to-end test** against an in-process pubsecd and a generated MaxMind
  DB (IPv4 and IPv6): push → Sighting plus federated evidence → timeline →
  page, including a token without `read` scope, TLP filtering, earlier
  windows, skipped domains, the country details with local and remote
  actors, and counts-only mode.
- **Manual check:** the page was rendered in headless Chromium with and
  without JavaScript, and with filters and slider changed. For 48
  combinations of country, behaviour, origin and frame, the number of
  observables in the details table matched the country's count.

## pubsec-statsd

- **Unit tests:** config validation, aggregate computation, the page (no raw
  observable is rendered, the CSP matches the inline style, the stale
  banner), the rate limiter (window reset, IPv6 /64 buckets, bounded client
  table), the client address (`X-Forwarded-For` ignored unless trusted, last
  entry used when trusted) and conditional requests.
- **End-to-end test** against an in-process pubsecd: the poller fetches with
  a `max_tlp = "clear"` token, so only the TLP:CLEAR active entry is counted;
  the hub's active list and timeline are not served (`404`); the page shows
  aggregates with no raw observable; `ETag` / `304`; per-client rate limiting
  returning `429`; stale-serve after the hub stops; and `503` before the
  first fetch.
