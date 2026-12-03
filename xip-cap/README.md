# xip-cap

One capability model for the XIP stack: the name grammar
`namespace.action[:scope]`, eight scope kinds with one `covers` rule each, a registry
of names, `GrantSet` (a normalized set plus integer limits) with `narrows` (the
delegation rule) and `decide` (the per-call answer), and the `Authority` / `Confiner`
seams. `no_std` + `alloc`, no dependencies, no crypto. The signed grant (`xip.grant`)
is in `xip-core`.

Adding a capability is one entry in `src/registry.rs` plus a test. Unregistered names
fail closed; `x-<owner>.*` is for prototypes. An unknown limit key means deny.
