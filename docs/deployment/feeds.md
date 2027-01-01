# Public block lists

`pubsecd` can download public block lists and use them next to the evidence
of your own sensors and peers. The entries stay on your node: they are never
published, and peers and hubs do not see them.

```toml title="/etc/pubsecd/config.toml"
[[feed]]
name = "blocklist.de-ssh"
url = "https://lists.blocklist.de/lists/ssh.txt"
behavior = "ssh-bruteforce"
weight = 1
interval_secs = 3600
```

Validate the file with `pubsecd --check` and restart the daemon. The log line
`feed updated` shows how many entries were loaded. In `pubsec-tui`, listed
entries name `feed:<name>` among the supporting operators.

| Key | Default | Meaning |
|---|---|---|
| `name` | required | Unique name from `A-Z a-z 0-9 . _ -` |
| `url` | required | `https` URL of the list. Redirects are not followed, so use the final URL. |
| `behavior` | required | Behaviour assigned to every entry |
| `weight` | 1 | Weight towards the quorum `k` |
| `interval_secs` | 3600 | Time between downloads, 900 to 43200 |
| `min_v4_prefix`, `min_v6_prefix` | from `[policy]` | Shortest prefix accepted from this list (at least 8 and 16) |

## Choosing a weight

Each list counts as one trusted operator:

- **Below `k`** (default): an entry is listed only if your sensors, a trusted
  peer or another list report the same value for the same behaviour.
- **Equal to `k`**: every entry of the list is blocked. Use this only for
  lists with very few false positives.

Lists often share sources with each other and with your peers, so two lists
are not always two independent observations. In particular, do not combine a
provider's full list with its partial lists: they confirm each other.

Values are compared exactly, as everywhere in `pubsecd`. A prefix does not
confirm a single address inside it, so lists of networks have an effect only
with a weight of at least `k`.

## Format

One IP address, prefix or domain per line. `#` and `;` start a comment, and
further columns are ignored. Address ranges (`start end`) are not supported.
Private and other special-purpose addresses are always skipped, and so are
prefixes that are too short. Spamhaus DROP, for example, needs a smaller
`min_v4_prefix`.

## Failures, removals and false positives

- **The download fails**, or the answer is empty or not a list: the last
  entries stay in use and expire with the Sighting TTL of the behaviour
  (one day for `ssh-bruteforce`).
- **The provider removes an entry:** it loses the support of the list with
  the next download.
- **False positive:** add it to the [allowlist](federation.md#allowlisting).
  If a list contains a prefix around an allowlisted address, the whole
  prefix is ignored.
- **Shorter Sighting TTL:** if you lower T of a behaviour, keep it above
  `interval_secs`. Otherwise entries expire between two downloads.

!!! warning "Check the terms of each list"
    Free to download does not mean free for every use. Some lists exclude
    commercial use or ask for attribution.

!!! note "Keep feeds off public hubs"
    A hub's statistics are computed from its active list, so feeds would
    distort them.

Large lists slow down the recomputation of the active list, see
[Limitations](../development/limitations.md). Lists with more than 100,000
entries or 8 MiB are rejected.
