# `cupeler-esr` (Deprecated — Renamed to [`cupeler`](https://crates.io/crates/cupeler))

> **This crate has been renamed to [`cupeler`](https://crates.io/crates/cupeler) at `0.2.0`.**
>
> Please update your `Cargo.toml` to depend on `cupeler` instead:
>
> ```toml
> [dev-dependencies]
> cupeler = "0.2.0"
> ```

`cupeler-esr 0.2.0` is a terminal deprecation-pointer release that re-exports
`cupeler = "0.2.0"` (`pub use cupeler::*;`). No future versions of
`cupeler-esr` will be published.

## Upgrading from `0.1.0`

- Replace `cupeler-esr = "0.1.0"` with `cupeler = "0.2.0"` (and update
  `use cupeler_esr::` imports to `use cupeler::`).
- If you stay on the published `0.1.0` companion crates (`cupeler-k8s-model
  0.1.0`, `cupeler-kube-runtime 0.1.0`, `cupeler-kine-harness 0.1.0`),
  `cupeler-esr 0.1.0` **remains un-yanked** on crates.io so fresh dependency
  resolution continues to work.
- See the [project changelog](https://github.com/cupeler/cupeler/blob/main/CHANGELOG.md)
  and [CIP-0002](https://github.com/cupeler/cupeler/blob/main/docs/cip-0002-trace-replay.md)
  for breaking changes in `0.2.0` (including the `ReplayWorld: TraceWorld`
  supertrait split and key-visible divergent-replay checks).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for
details.
