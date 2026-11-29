# Federation and trust

A node becomes useful once it exchanges evidence with others. This page
covers following peers, approving followers and deciding how much each peer's
evidence counts. Read [Concepts](../concepts.md) first if trust, quorum and
TLP are new to you.

All steps happen in `pubsec-tui`. See [pubsec-tui](../components/pubsec-tui.md)
for every key.

## Following and being followed

```mermaid
sequenceDiagram
    participant You as Your node
    participant Peer as Peer node
    You->>Peer: Follow
    Peer-->>You: Accept (manually, by default)
    Peer->>You: Sightings, Indicators, Opinions
    Note over You: stored, but ignored until you trust the peer's operator
    Peer->>You: Follow
    You-->>Peer: Accept (Followers tab)
    You->>Peer: Your Sightings (TLP:GREEN and CLEAR)
```

- **Following** a peer means *receiving* its evidence. It doesn't mean
  trusting it: until you trust the peer's operator, its evidence lands in the
  **Review** queue and never affects your active list.
- **Followers** receive your TLP:GREEN evidence. With
  `manually_approves_followers = true` (the default), you approve each
  follower yourself.

### Follow a peer

On the **Following** tab, press ++a++ and enter the peer's handle (for example
`feed@ti.partner.example`) or actor URL. Once the peer accepts, the daemon
pulls its `activeObjects` and keeps it in sync: incrementally every
`federation.sync_interval_secs` (15 minutes) and fully once a week.

Press ++s++ to force a full resync, and ++i++ to see the actor and operator IDs.

### Approve a follower

On the **Followers** tab, press ++a++ to approve or ++x++ to reject or remove a
follower. Only approve organisations you want to share TLP:GREEN with.

## Deciding trust

Trust applies to the **operator**, the organisation behind one or more
actors. The Following tab shows the operator of every actor and how many
actors share it. An operator is either a verified `operator` Organization
document or, failing that, the actor's registrable domain
(`domain:example.org`).

| Key (Following tab) | Action |
|---|---|
| ++t++ | Toggle trust of the selected actor's operator |
| ++e++ | Set trusted and weight, as a default or per behaviour |
| ++c++ | Clear a policy |
| ++m++ | Override the actor → operator mapping |

### Recommended starting point

| Setting | Value | Why |
|---|---|---|
| `k` (default) | 2 | Two independent sources needed |
| Your own weight (`local_weight`) | 2 or 1 | 2 lets your sensors list alone; 1 requires a peer to confirm |
| Close partners | weight 1 | Partner + you, or two partners, list an observable |
| Peers you don't know well | untrusted | Their evidence shows up in Review; trust them later |
| Public hub | untrusted | See [below](#the-public-hub) |

!!! danger "One operator should not reach `k` alone"
    A weight equal to `k` lets a single operator, or whoever compromises it,
    list arbitrary addresses on your firewall. Keep peer weights below `k`.

### Per behaviour

You can trust a partner for one kind of abuse but not for another, for
example for `ssh-bruteforce` but not for `smtp-spam`. Press ++e++ on the
Following tab and choose a behaviour.

On the **Behaviours** tab, press ++e++ to set per behaviour:

- `k`: a number, or `off` so that Sightings alone never list it (only
  Indicators do);
- T (Sighting TTL) and M (maximum evidence age);
- the TLP your own Sightings of that behaviour are published with.

### Bootstrap trust in the config file

For automated setups you can predefine trust in `config.toml`. Anything set
in the TUI overrides it.

```toml
[[policy.operator]]
id = "https://partner.example.org/org"   # or "domain:partner.example.org"
trusted = true
weight = 1

[[policy.operator]]
id = "https://partner.example.org/org"
behavior = "smtp-spam"
trusted = false
```

## Choosing a TLP

| You want… | Use |
|---|---|
| Your evidence to count on the public hub | `clear` |
| Only your approved followers to see it | `green` (default) |
| Only a named list of partners to see it | `amber` with a recipient list |

Set the default TLP and the AMBER recipient list on the **Status** tab with
++e++, or per behaviour on the Behaviours tab. Sensors can also request a TLP
per observation; for example, `pubsec-rspamd` can share sending IPs as
`green` and spam domains as `clear`.

The spec recommends `green` or stricter for scan, brute-force, spam and DDoS
sources, so that attackers are not warned that they have been detected.
Publishing at `clear` is a deliberate choice to contribute to the public
dataset.

## Working through the Review queue

Evidence from untrusted operators, and listed entries that a trusted peer
disputes, appear on the **Review** tab:

| Key | Action |
|---|---|
| ++d++ | Dismiss |
| ++s++ | Suspend the observable for that behaviour |
| ++w++ | Allowlist the observable |
| ++enter++ | Look up all evidence for the value |

## Allowlisting

Allowlisted values are never listed and are rejected when a sensor reports
them. There are three places to maintain them:

| Where | Scope | Use for |
|---|---|---|
| `policy.allowlist` in `config.toml` | local, covers subdomains | Critical infrastructure: public resolvers, your own networks |
| **Allowlist** tab in `pubsec-tui` | local, or published as a `strongly-disagree` Opinion | One-off decisions, false positives |
| [`pubsec-allowlist`](../components/pubsec-allowlist.md) | local or published, from a file | Bulk lists kept in configuration management |

A **published** allowlist entry tells your followers that you dispute the
listing. Their daemons suspend it if they trust you enough.

## The public hub

The project runs a public hub at `stats.pubsec.net`. Connecting to it is the
easiest way to get your first peers:

1. Publish at least some evidence at TLP:CLEAR. The hub drops everything
   else.
2. On the Following tab, press ++a++ and enter `feed@stats.pubsec.net`.
3. The hub follows you back and trusts your operator automatically.

The hub publishes nothing of its own; it aggregates. Its
[statistics page](https://stats.pubsec.net/) and node directory
(`/nodes.json`) show who is connected. Use the directory to find peers, then
follow them directly and decide on trust per operator.

!!! note "Hub evidence is self-declared"
    Anyone can connect several domains to the hub and present as several
    operators. Treat the hub's view as "reported by at least `k`
    self-declared operators", not as a verdict. See
    [Running a hub](hub.md#trust-model).
