# ActivityPub endpoints

The public listener (`[public].bind`) serves these paths below
`instance.base_url`. Put it behind a reverse proxy as described in
[Reverse proxy and TLS](../deployment/reverse-proxy.md).

| Path | Description |
|---|---|
| `/.well-known/webfinger` | `acct:<username>@<host>` |
| `/actor` | `Service` actor with `operator`, `activeObjects`, `publicKey`, `endpoints.sharedInbox` |
| `/org` | `Organization` with `operatedActors` (bidirectional operator link, spec Section 3.2) |
| `/actor/inbox`, `/inbox` | Inbox and shared inbox (HTTP signature required) |
| `/actor/active` | `activeObjects`, paged with 1000 items per page, newest first, Tombstones kept. Signed fetch required; filtered by TLP. |
| `/actor/outbox` | Recent activities visible to the requester |
| `/actor/followers`, `/actor/following` | Counts only |
| `/objects/{id}`, `/activities/{id}` | Single objects. Signed fetch required unless TLP:CLEAR. |
| `/ns/ti` | JSON-LD context of Appendix B of the spec |

## TLP visibility on fetch

| TLP | Who can see it |
|---|---|
| CLEAR | anyone |
| GREEN | accepted followers |
| AMBER, AMBER+STRICT | the named recipients that were configured when the object was first published. Later `Update`s and `Delete`s of the object go to the same recipients. |

## HTTP signatures

Only draft-cavage-12 signatures (`rsa-sha256` / `hs2019` with RSA) are
implemented; the spec allows them as an alternative to RFC 9421. Signed
requests must:

- carry a `Host` equal to the host of `instance.base_url`;
- be no older than `federation.signature_max_age_secs` (12 hours by default);
- for unknown signers, stay within the key-fetch rate limits
  (`key_fetch_rate_per_minute` per registrable domain,
  `key_fetch_total_rate_per_minute` in total).

Inbox `POST`s are rate-limited per signing actor
(`federation.inbox_rate_per_minute`).

## Quick checks

```sh
curl -s 'https://ti.example.net/.well-known/webfinger?resource=acct:feed@ti.example.net'
curl -s -H 'Accept: application/activity+json' https://ti.example.net/actor
curl -s -H 'Accept: application/activity+json' https://ti.example.net/org
```
