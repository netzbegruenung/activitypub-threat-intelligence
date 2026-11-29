# Limitations

These are deliberate scope cuts for a reference implementation:

- **HTTP signatures:** only draft-cavage-12 (`rsa-sha256` / `hs2019` with RSA)
  is implemented. The spec allows it as an alternative to RFC 9421.
- **Integrity proofs:** FEP-8b32 proofs are not verified. Content from
  `Announce` is fetched again from its origin with a signed fetch.
- **Publishing:** the daemon publishes Sightings (from sensors) and allowlist
  Opinions. It does not publish `ThreatIndicator`s or `agree`/`disagree`
  Opinions, but it consumes all three evidence types.
- **RDAP:** holder verification for `disagree` Opinions is not implemented.
  Opinions count only if their operator is trusted.
- **Exports:** JSON only. There are no TAXII, RPZ, DNSBL or nftables exports;
  `ttl` makes a client-side nftables export simple.
- **SSRF:** remote URLs must be https (or http with `allow_http`) and resolve
  to public addresses (unless `allow_private_addresses` is set). An actor's
  inbox, shared inbox and `activeObjects` must be on the actor's own host.
  An HTTP(S) proxy taken from the environment must also have a public
  address.
- **Scale:** the engine reloads all live evidence on every recompute. This is
  fine for tens of thousands of objects, but not for a large aggregator.
- **Shutdown:** in-flight HTTP requests are not drained on shutdown.
- **AMBER visibility:** AMBER objects are visible to the recipient list that
  was configured when they were first published, and refreshed Sightings are
  delivered only to that list. Changing the list later affects new objects
  only.
- **Withdrawing Sightings:** own Sightings cannot be withdrawn with `Delete`
  (for example after a false positive); they age out after T. Publish an
  allowlist entry to counter them.
- **Rate limits:** inbox requests are limited per signing actor, not per
  operator, and signed `GET`s are not rate-limited (Section 10 asks for both).
- **Federation peers:** the hosts of followed actors and followers are not
  allowlisted automatically (Section 10). Add them to `policy.allowlist`.
- **Documentation ranges:** `allow_documentation_ranges` accepts RFC 5737 /
  RFC 3849 / RFC 2606 values, which Section 10 requires consumers to reject.
  Use it for demos only.
