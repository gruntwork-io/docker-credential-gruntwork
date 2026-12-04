# Contributing

[ARCHITECTURE.md](ARCHITECTURE.md) describes how the helper works.

## Build and test

```sh
mise install
mise run check
mise tasks
```

## Update dependencies

To update every tool, crate and action to its newest release at least 7 days old, then check the
result:

```sh
mise run update && mise run check && mise run lint-workflows && mise run audit
```

Run it before each release, and open a pull request with the changes.
