# pubsec-tui

`pubsec-tui` is the terminal UI for administering a running `pubsecd`. It is
part of the `pubsecd` package and talks to the daemon over the control
socket.

```sh
pubsec-tui                                      # default socket
pubsec-tui --socket /run/pubsecd/control.sock
```

Run it as root, as the `pubsecd` user, or as a user listed in
`control.allowed_uids` / `allowed_gids`. See
[Admin access without root](../deployment/pubsecd.md#admin-access-without-root).

## Navigation

Switch tabs with ++left++/++right++ or the number keys. Global keys: ++r++
refresh, ++shift+r++ recompute now, ++q++ quit.

On every table, ++f++ opens a filter with one field per column
(case-insensitive substring, all fields must match) and ++shift+f++ clears it.
Filters are kept per tab. The scroll bar and the bottom border show the
position of the selected row; with a filter active it reads
`selected/matching (total)`.

## Screenshots

The **Active** tab lists every observable on the active list with its
behaviour, state, time until expiry, TLP, the support (S) and dispute (D)
weights, and the operators whose evidence supports it:

![The Active tab of pubsec-tui, filtered to four addresses](../Observables.png)

++enter++ opens the **Lookup** tab for the selected value. It shows the
assessment, which of your own sensors reported it and with which token, every
piece of evidence from you and your peers, and any allowlist entries that
cover it:

![The Lookup tab of pubsec-tui for one address](../Details.png)

## Tabs

| Tab | Actions |
|---|---|
| Status | Counters, queues, last recompute; state of the [public block lists](../deployment/feeds.md), if any; TLP addressing overview. ++e++ set the default TLP and the AMBER recipient list |
| Following | One row per known actor, named by its WebFinger handle `user@host`. The dimmed operator column names the operator the row belongs to and how many actors share it, because trust applies to all of them. ++a++ follow (`user@host` or URL), ++d++ unfollow (an actor that is only known is forgotten), ++s++ full resync (also refetches the actor document, e.g. a changed contact), ++i++ details with the full actor and operator ids, ++t++ toggle the trust of its operator, ++e++ set trusted/weight (operator default or per behaviour), ++c++ clear a policy, ++m++ override actor→operator mapping |
| Followers | Named by handle as well. ++a++ approve, ++x++ reject or remove (needed for TLP:GREEN), ++i++ details |
| Behaviours | ++e++ set `k` (number or `off`), T, M and the publish TLP per behaviour |
| Tokens | REST API tokens: ++a++ create (secret shown once), ++e++ edit scopes and max TLP, ++n++ new secret, ++d++ delete |
| Review | ++d++ dismiss, ++s++ suspend `(O, b)`, ++w++ allowlist `O`, ++h++ show resolved, ++enter++ lookup |
| Allowlist | ++a++ add (local, or published as a `strongly-disagree` Opinion), ++d++ remove (published entries send `Delete`) |
| Active | ++d++ dismiss: suspend the selected `(O, b)` with a local allowlist entry (undo by removing it in the Allowlist tab), ++i++ include inactive or suspended entries, ++enter++ lookup |
| Lookup | ++slash++ look up a value: shows assessments with S/D weights, all evidence (including withdrawn) and covering allowlist entries. Filters apply to the evidence table. Also lists the API tokens that pushed the value ("Local observations (own sensors)") and the own Sighting they were published in |
