# Documentation

This site is built with [MkDocs](https://www.mkdocs.org/) and
[Material for MkDocs](https://squidfunk.github.io/mkdocs-material/). The
sources are in `docs/`, the configuration in `mkdocs.yml`.

## Preview locally

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements-docs.txt
.venv/bin/mkdocs serve
```

Then open <http://127.0.0.1:8000>. Before pushing, run the same check as CI:

```sh
.venv/bin/mkdocs build --strict
```

`--strict` fails on broken internal links and on missing snippet files.

## Including files from the repository

Configuration examples, systemd units and fail2ban files are included
verbatim with the snippets extension, so the documentation can't drift from
what the packages install:

````markdown
```toml title="/etc/pubsecd/config.toml"
--8<-- "reference-daemon/config.example.toml"
```
````

Paths are relative to the repository root. Change the source file, not a copy
in `docs/`.

## Publishing

`.github/workflows/docs.yml` builds the site for every pull request and
deploys it to GitHub Pages on every push to `main` that touches `docs/`,
`mkdocs.yml`, `requirements-docs.txt` or non-Rust files under
`reference-daemon/`. `.woodpecker/docs.yaml` runs the same build check
without publishing.

The repository's Pages source must be set to **GitHub Actions**
(Settings → Pages).

## Style

- Write for administrators: commands first, explanations after.
- Use `ti.example.net`, `example.org` and documentation address ranges
  (`192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`) in examples.
- Use content tabs (`=== "nginx"`) for alternatives such as web servers.
- Keep JavaScript out of custom content; use what the theme provides.
