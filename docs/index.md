# pubsec

**ActivityPub Threat Intelligence: federated abuse data, no central authority.**

Your fail2ban already knows which addresses attack you, and so does everyone
else's. **pubsec** shares those observations over ActivityPub, both between
your own servers and with other operators. The shared observables are IP
addresses, prefixes and domains linked to SSH brute force, spam, scanning or
command-and-control.

- **Nothing is listed forever.** Every piece of evidence ages out.
- **You decide whom to trust and how much.** Following a peer is not
  trusting it.
- **Quorum.** An observable is listed only once enough trusted operators
  report it.
- **TLP.** Every object carries a Traffic Light Protocol level that decides
  who may see it.

![The active list in pubsec-tui](Observables.png)

## Where to start

| I want to… | Read |
|---|---|
| Understand how trust, quorum and TLP work | [Concepts](concepts.md) |
| Install a node in five minutes | [Getting started](getting-started.md) |
| Run pubsec in production on Debian | [Deployment on Debian](deployment/index.md) |
| Look up what a component does and how to configure it | [Components](components/index.md) |
| Look up a config key, an API call or an endpoint | [Reference](reference/index.md) |
| Read the protocol | [Protocol specification](reference/protocol.md) |
| Build from source or contribute | [Development](development/index.md) |

## How the pieces fit together

```mermaid
flowchart LR
    subgraph host["Your servers"]
        f2b[fail2ban] -- bans --> pf2b[pubsec-fail2ban]
        rspamd[Rspamd] -- scan results --> prsp[pubsec-rspamd]
        pf2b -- push --> d[(pubsecd)]
        prsp -- push --> d
        d -- active list --> pf2b
        d -- active list --> prsp
        tui[pubsec-tui] -. control socket .-> d
    end
    d <-- ActivityPub --> peerA[Peer node]
    d <-- ActivityPub --> hub[Public hub]
```

1. Local sensors such as fail2ban or Rspamd push observations to `pubsecd`.
2. `pubsecd` batches them into Sightings and federates them to its followers.
3. `pubsecd` combines its own evidence with trusted peer evidence into an
   **active list**.
4. Enforcement tools pull that list. They never use ActivityPub themselves.

## Packages

| Package | What it does |
|---|---|
| [`pubsecd`](components/pubsecd.md) | The daemon: federation, storage, REST API, plus [`pubsec-tui`](components/pubsec-tui.md) to administer it |
| [`pubsec-fail2ban`](components/pubsec-fail2ban.md) | Reports fail2ban bans, and writes the active list back for fail2ban to ban from |
| [`pubsec-rspamd`](components/pubsec-rspamd.md) | Reports spam sources from Rspamd and serves the active list back as multimaps |
| [`pubsec-allowlist`](components/pubsec-allowlist.md) | Keeps the local allowlist in sync with a hand-edited file |
| [`pubsec-dashboard`](components/pubsec-dashboard.md) | Renders a static world map of where findings come from |
| [`pubsec-statsd`](components/pubsec-statsd.md) | Publishes aggregate statistics over a hub's TLP:CLEAR dataset |

## Elsewhere

- [pubsec.net](https://pubsec.net): project home page with the quick install
- [repo.pubsec.net](https://repo.pubsec.net/debian/): the Debian package pool
- [stats.pubsec.net](https://stats.pubsec.net/): statistics of the public hub
- [GitHub](https://github.com/netzbegruenung/activitypub-threat-intelligence):
  source code and issue tracker

!!! warning "Status"
    Experimental, work in progress. The specification is a draft and may
    change. The JSON-LD context URI is still a placeholder.
