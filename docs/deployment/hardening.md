# Hardening

A checklist for production nodes. Most items are defaults; the list makes
sure they stay that way.

## Network exposure

- [ ] The REST API (`[api].bind`) is on loopback or a private address and
      firewalled. It is not routed through the public reverse proxy.
- [ ] Only the reverse proxy reaches `[public].bind`.
- [ ] `pubsec-rspamd`'s endpoint (`[server].bind`, default `127.0.0.1:11380`)
      stays on loopback: its maps contain TLP-restricted data.
- [ ] `federation.allow_http` and `federation.allow_private_addresses` are
      `false`. They exist for development only.
- [ ] `policy.allow_documentation_ranges` is `false`.

## Never lock yourself out

Evidence from peers ends up in your firewall. Protect what must stay
reachable:

- [ ] Your own networks, management and VPN ranges are in `ignoreip` of
      `/etc/fail2ban/jail.d/pubsecd-ban.local`, and in `[DEFAULT]` of
      `jail.local`.
- [ ] The same ranges, your resolvers and your monitoring are in
      `policy.allowlist` or a [`pubsec-allowlist`](../components/pubsec-allowlist.md)
      file.
- [ ] The hosts of the peers you federate with are allowlisted. pubsecd
      doesn't do that automatically.
- [ ] If `pubsecd-ban` blocking all ports is too broad, restrict `behaviors`
      and `port` of the `[[pull.output]]` in pubsec-fail2ban, or use one
      output and jail per service.

## Trust

- [ ] No peer has a weight ≥ `k`, unless you want it to list addresses alone.
- [ ] `manually_approves_followers = true` on nodes that publish TLP:GREEN.
- [ ] You review the **Review** tab regularly.

## Tokens

- [ ] One token per connector and server, with the smallest scope.
- [ ] `max_tlp` of every `read` token matches what the client may see.
- [ ] Only trusted sensors get `push` tokens. Any `push` token can choose the
      TLP of what it reports.
- [ ] Unused tokens (see "last used" on the Tokens tab) are deleted.
- [ ] Configuration files with tokens are `root:<service> 0640`. The packages
      set this; check after copying files around:

    ```sh
    ls -l /etc/pubsec-*/config.toml
    ```

## Files and secrets

- [ ] `/var/lib/pubsecd/actor.pem` and `pubsecd.sqlite` are mode 0600, owned by
      `pubsecd`, and are backed up encrypted.
- [ ] The control socket is mode 0660 and only listed admins are in
      `allowed_uids`/`allowed_gids`.

## systemd sandboxing

All units ship with a restrictive sandbox: a dedicated user, an empty
capability set, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, a
`@system-service` syscall filter and only `AF_INET`, `AF_INET6` and `AF_UNIX`
sockets. See the shipped unit:

```ini title="/lib/systemd/system/pubsecd.service"
--8<-- "reference-daemon/packaging/systemd/pubsecd.service"
```

Check the exposure score with:

```sh
systemd-analyze security pubsecd.service
```

If you need to adjust a unit, use a drop-in (`systemctl edit pubsecd`)
rather than editing the shipped file.

## Privacy

IP addresses are personal data, even at TLP:CLEAR.

- [ ] `instance.contact` is a monitored address for removal requests.
- [ ] `policy.retention_days` is no longer than you need (default 30).
- [ ] `pubsec-dashboard` pages that show observables aren't public.
- [ ] `pubsec-dashboard`'s `[dns] resolve_domains` stays `false` unless you
      accept that it queries attacker-controlled name servers.
