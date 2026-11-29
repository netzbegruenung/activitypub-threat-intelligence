# Configuration files

These are the example configurations from the repository, included verbatim
so they always match the code. The Debian packages install them to the paths
shown in the titles. `pubsec-fail2ban` and `pubsec-rspamd` generate their
configuration from debconf answers instead and ship the example under
`/usr/share/<package>/config.toml.example`.

All connectors read `[pubsecd]` for the URL of the internal REST API and their
tokens. Validate any file with the component's `check` subcommand or
`--check` flag before restarting the service.

## pubsecd

Settings changed in `pubsec-tui` (trust, weights, `k`/T/M, TLP, tokens) are
stored in the database and override this file. The bounds checked at startup
are listed on the [pubsecd](../components/pubsecd.md#configuration) page.

```toml title="/etc/pubsecd/config.toml"
--8<-- "reference-daemon/config.example.toml"
```

## pubsec-fail2ban

```toml title="/etc/pubsec-fail2ban/config.toml"
--8<-- "reference-daemon/crates/pubsec-fail2ban/pubsec-fail2ban.example.toml"
```

## pubsec-rspamd

```toml title="/etc/pubsec-rspamd/config.toml"
--8<-- "reference-daemon/crates/pubsec-rspamd/pubsec-rspamd.example.toml"
```

## pubsec-allowlist

```toml title="/etc/pubsec-allowlist/config.toml"
--8<-- "reference-daemon/crates/pubsec-allowlist/pubsec-allowlist.example.toml"
```

## pubsec-dashboard

```toml title="/etc/pubsec-dashboard/config.toml"
--8<-- "reference-daemon/crates/pubsec-dashboard/pubsec-dashboard.example.toml"
```

## pubsec-statsd

```toml title="/etc/pubsec-statsd/config.toml"
--8<-- "reference-daemon/crates/pubsec-statsd/pubsec-statsd.example.toml"
```

## systemd units

??? note "pubsecd.service"
    ```ini
    --8<-- "reference-daemon/packaging/systemd/pubsecd.service"
    ```

??? note "pubsec-fail2ban.service"
    ```ini
    --8<-- "reference-daemon/packaging/systemd/pubsec-fail2ban.service"
    ```

??? note "pubsec-rspamd.service"
    ```ini
    --8<-- "reference-daemon/packaging/systemd/pubsec-rspamd.service"
    ```

??? note "pubsec-allowlist.service"
    ```ini
    --8<-- "reference-daemon/packaging/systemd/pubsec-allowlist.service"
    ```

??? note "pubsec-dashboard.service and .timer"
    ```ini
    --8<-- "reference-daemon/packaging/systemd/pubsec-dashboard.service"
    ```

    ```ini
    --8<-- "reference-daemon/packaging/systemd/pubsec-dashboard.timer"
    ```

??? note "pubsec-statsd.service"
    ```ini
    --8<-- "reference-daemon/packaging/systemd/pubsec-statsd.service"
    ```
