## What this changes, and why

<!-- The why matters more than the what; the diff already shows the what. -->

## Evidence

<!--
Required for anything touching identification.

Say what you MEASURED, on what device, on what date — not what you expect to be
true. An honest inference is fine, an inference described as a measurement is
not. See CONTRIBUTING.md § The evidence standard.
-->

## Checklist

- [ ] `go build ./...`
- [ ] `node --check` on every file in `internal/web/assets/*.js`
- [ ] `node --test 'internal/web/jstest/*.test.mjs'`
- [ ] `go vet ./...`
- [ ] `go test ./...`
- [ ] No data from a real network in the diff, tests, or this description
      (hostnames, addresses, MACs)

<!-- For a new or changed detection: -->

- [ ] Tests cover what the code **refuses** to answer, not only what it answers
- [ ] Any port the probe depends on is in the default list in `config.Default()`
      — a probe gated on an unscanned port compiles, passes tests, and never runs
