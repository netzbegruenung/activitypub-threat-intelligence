# REST API

The internal REST API (`[api].bind`, default `127.0.0.1:8081`) is how sensors
and enforcement tools talk to `pubsecd`. Keep it on an internal address; see
[Requirements](../deployment/requirements.md#network).

| Method and path | Scope | Purpose |
|---|---|---|
| `GET /api/v1/health` | none | Liveness: `{"status":"ok"}` |
| `POST /api/v1/observations` | `push` | Report observations |
| `GET /api/v1/active` | `read` | The active list |
| `GET /api/v1/timeline` | `read` | Observation periods of stored evidence |
| `GET /api/v1/nodes` | `read` | Nodes that follow this node |
| `GET /api/v1/allowlist`, `GET /api/v1/allowlist/{id}` | `read` or `allowlist` | List allowlist entries |
| `POST /api/v1/allowlist` | `allowlist` (+ `publish`) | Add an entry |
| `DELETE /api/v1/allowlist/{id}` | `allowlist` (+ `publish`) | Remove an entry |

## API tokens

Create tokens in the TUI's **Tokens** tab (++a++). The daemon generates a
random 256-bit secret (`pubsec_…`), shows it **once** and stores only its
SHA-512 hash in the database. Each token has:

- a unique name (shown in logs);
- one or more scopes: `push`, `read`, `allowlist`, `publish` (see below);
- `max_tlp`, the most restrictive TLP the client may read from the active
  list and the timeline.

Scope and TLP changes (++e++) take effect immediately. ++n++ replaces the secret
(the old one stops working at once) and ++d++ deletes the token. The Tokens tab
also shows when each token was last used.

Send the token as a bearer token:

```sh
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8081/api/v1/active
```

!!! note "Tokens are no longer read from the config file"
    A config that still contains `[[api.tokens]]` is rejected at startup.
    Recreate those tokens in the TUI and give the new secrets to the
    clients.

## Push observations (scope `push`)

```sh
curl -X POST https://ti-internal:8081/api/v1/observations \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '[{"value": "45.13.7.9", "behavior": "ssh-bruteforce", "port": 22, "service": "ssh", "count": 12},
       {"value": "Evil-Domain.example.", "behavior": "phishing"}]'
# {"accepted":2,"rejected":[]}
```

Fields: `value` (required), `behavior` (required), `observableType`, `port`,
`service`, `seenAt` (RFC 3339, defaults to now), `count` (defaults to 1) and
`tlp`. The request body can be a single object or an array of up to 1000.

`tlp` sets the TLP of the Sighting and replaces the behaviour's publish TLP
(`red` is rejected). It lets a sensor share different kinds of values with
different audiences, e.g. sending IPs as `green` and spam domains as
`clear`:

- Within one batch, the most restrictive requested TLP of an observable wins.
- A published Sighting keeps its TLP. A request for a less restrictive TLP
  updates it without changing the TLP. A request for a more restrictive TLP
  starts a new Sighting with that TLP, so the observation never reaches a
  wider audience than requested; the old Sighting ages out.
- Any `push` token can set any shareable TLP, so give push tokens only to
  sensors you trust with the publish policy.

The daemon normalises each value (IDNA A-labels, RFC 5952, CIDR). It rejects:

- special-purpose addresses and names (RFC 6890);
- prefixes shorter than /24 (IPv4) or /48 (IPv6);
- allowlisted values.

Each rejection is reported per item. Accepted observations are merged per
observable and behaviour, then published every `publish.batch_interval_secs`
as one `Create` or `Update` of a Sighting (spec Sections 4.4, 5.3).

## Read the active list (scope `read`)

```sh
curl -H "Authorization: Bearer $TOKEN" \
  'https://ti-internal:8081/api/v1/active?type=ipv4-addr&behavior=ssh-bruteforce&port=22'
```

```json
{"generated": "...", "lastRecompute": "...", "entries": [
  {"observableType": "ipv4-addr", "observableValue": "45.13.7.9", "behavior": "ssh-bruteforce",
   "includeSubdomains": false, "effectiveExpiry": "2026-10-04T13:38:59.324Z", "ttl": 86395,
   "tlp": "green", "flagged": false, "ports": [22], "services": ["ssh"]}]}
```

`ttl` is the number of seconds left until the effective expiry. You can use it
directly as an nftables or ipset element timeout. Filters: `type`, `behavior`,
`port`, `service`.

Each entry carries the most restrictive TLP of the evidence that supports it
(indicators in effect, Sightings within T and `agree` Opinions).
Entries above the token's `max_tlp` are left out, which keeps the TLP intact
(spec Section 9).

??? example "Feeding an nftables set from the active list"
    ```sh
    curl -fs -H "Authorization: Bearer $TOKEN" \
      'http://127.0.0.1:8081/api/v1/active?type=ipv4-addr' \
      | jq -r '.entries[] | select(.flagged | not)
               | "add element inet filter pubsec4 { \(.observableValue) timeout \(.ttl)s }"' \
      | nft -f -
    ```

    The set needs `flags interval, timeout` to accept prefixes and timeouts.

## Read the timeline (scope `read`)

```sh
curl -H "Authorization: Bearer $TOKEN" \
  'https://ti-internal:8081/api/v1/timeline?since=2026-09-01T00:00:00Z&behavior=scan'
```

```json
{"generated": "...", "since": "2026-09-01T00:00:00Z", "until": "...", "entries": [
  {"observableType": "ipv4-addr", "observableValue": "45.13.7.9", "behavior": "scan",
   "kind": "Sighting", "origin": "local", "actor": "https://ti.example.org/actor",
   "start": "2026-10-03T08:12:40.120Z", "end": "2026-10-04T13:38:59.324Z",
   "count": 12, "tlp": "green"}],
 "actors": {"https://ti.example.org/actor": {"handle": "feed@ti.example.org", "name": "Example Org"}}}
```

The observation periods of stored evidence, for statistics such as
`pubsec-dashboard`. Unlike the active list, this is what was seen, not what is
enforced: trust, quorum and expiry play no part.

- **Entries:** one per Sighting or ThreatIndicator and behaviour.
  `start`/`end` are `firstSeen`/`lastSeen` of a Sighting and
  `validFrom`/`validUntil` of an indicator. Revoked indicators, withdrawn
  objects and Opinions are left out.
- **`origin`:** `local` for our own Sightings (observations appear once the
  next publish batch has turned them into Sightings), `federated` for
  evidence received from peers.
- **`actor`** is the publishing actor (`attributedTo`). `actors` holds the
  `handle` and display `name` of each, if known: our own from the config,
  remote ones from the cached actor document (control characters removed).
- **Window:** entries overlapping `[since, until]`. `until` defaults to now,
  `since` to 30 days before `until`. Older evidence is only there until
  retention removes it (`policy.retention_days`).
- **Filters:** `type`, `behavior`.
- **TLP and allowlist:** entries above the token's `max_tlp` and locally
  allowlisted values are left out, as on the active list.

## Connected nodes (scope `read`)

```sh
curl -H "Authorization: Bearer $TOKEN" https://ti-internal:8081/api/v1/nodes
```

```json
[{"actor": "https://peer.example.org/actor", "handle": "feed@peer.example.org",
  "name": "Peer Org", "summary": "abuse@peer.example.org",
  "operator": "https://peer.example.org/org", "evidence": 41,
  "state": "accepted", "followBack": "accepted"}]
```

The AP-TI nodes that follow this node, one entry each, with:

- the display `handle` and `name` (cached actor document);
- the resolved `operator`;
- how much `evidence` that actor has published;
- the `state` of its follow (`pending`, `accepted` or `rejected`);
- `followBack`, the state of our follow back (absent while we do not follow
  it).

A node connects by following us, which is what makes its evidence flow in,
so the directory follows from the follower list and a node is listed whether
or not it accepts the follow back. Followers that expose no `activeObjects`
collection are not AP-TI nodes and are left out, like in
[hub mode](../deployment/hub.md)'s automatic follow-back. `evidence` counts
only entries up to the token's `max_tlp`, like the active list and timeline.
On a hub this is the public node directory that `pubsec-statsd` republishes.

## Manage the allowlist

Token scopes:

| Scope | Allows |
|---|---|
| `read` | Listing local entries and published entries up to the token's `max_tlp`, without `source` |
| `allowlist` | Listing all entries; adding and removing local entries |
| `allowlist` + `publish` | Also published entries, which are federated as `strongly-disagree` Opinions |

```sh
# Add (scope defaults to "local"; behaviors empty = all)
curl -X POST https://ti-internal:8081/api/v1/allowlist \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"value": "45.13.7.0/24", "behaviors": ["scan"], "validUntil": "2026-12-31T00:00:00Z",
       "summary": "our vulnerability scanner"}'
# 201 {"id": 3, "scope": "local", "observableType": "ipv4-addr", "observableValue": "45.13.7.0/24", ...}

curl -H "Authorization: Bearer $TOKEN" 'https://ti-internal:8081/api/v1/allowlist?scope=local'
curl -H "Authorization: Bearer $TOKEN" https://ti-internal:8081/api/v1/allowlist/3
curl -X DELETE -H "Authorization: Bearer $TOKEN" https://ti-internal:8081/api/v1/allowlist/3
```

POST fields:

- `value` (required);
- `scope`: `local` or `published`;
- `behaviors`;
- `tlp` (published only);
- `validUntil`;
- `summary`: the rationale, published with the Opinion of a published entry;
- `source`: who manages the entry (for example a sync tool). It is stored
  and returned to tokens with the `allowlist` scope, but never published.

Behaviour:

- **Idempotent POST:** if an unexpired entry with the same scope, value and
  behaviours (and, for published entries, the same TLP) exists, POST returns
  it with `200` instead of `201`. If both have a `validUntil` and the new one
  is later, the entry is extended; a published entry's Opinion is sent again
  as an `Update` to the audience it was first published to.
- **Batching:** the `Create`, `Update` and `Delete` activities of published
  entries are sent with the next publish batch (`publish.batch_interval_secs`),
  grouped by type and audience with up to 1000 objects per activity
  (spec Section 5.3). Several changes to one entry within an interval become
  one activity: a `Create` carries the latest version, and a `Delete`
  replaces everything else. The Opinion is in `activeObjects` immediately.
- **Normalisation:** local entries accept any prefix length. Published
  entries must pass the same checks as published evidence.
- **Deleting a published entry** sends a `Delete` to followers (with the
  next batch).
- **Effect:** changes trigger a recompute. Allowlisted values are also
  rejected by `POST /api/v1/observations`.

## Health

`GET /api/v1/health` returns `{"status":"ok"}` and needs no token.
