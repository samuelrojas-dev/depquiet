# Range check fixture

Lockfiles that pin releases an advisory's range leaves out while they still lack the fix
(confirmed by hand, see `benchmarks/range_check/README.md`):

- `go.mod`: kyverno 1.17.1, GHSA-f9g8-6ppc-pqq4
- `Gemfile.lock`: katello 4.20.0, GHSA-fwj4-6wgp-mpxm
- `Cargo.lock`: wasmtime 41.0.3, GHSA-243v-98vx-264h, which GitHub corrected on December 7,
  2026: it must no longer be reported.

The `range-check benchmark` workflow runs the Action with `range-check: true` on it and
checks that the first two are reported and wasmtime is not. Not a real project: nothing here is built or run.
