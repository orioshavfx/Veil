# Vendored crates

- `ipstack`: a fork of 1.0.1.
  - TCP (`src/stream/tcp.rs`) is rewritten. The original sent lost data again only when another packet of the
    same connection came in, so a connection whose last packets were lost hung for good. It did not tell the
    program that the other side had closed while data was on its way, did not notice a reset until the next
    packet, cut off the answer to a program that had closed its sending side, dropped data that came together
    with a FIN, and stored uploads without a limit.
  - A session that ends no longer takes away a new one with the same addresses, and needs no task of its own.
  - `build.rs`, the examples and the benchmarks are removed. On Windows targets `build.rs` ran `cargo metadata`
    to copy `wintun.dll` next to the examples, which fails inside a normal (or cross) build of a dependent
    crate. Veil ships `wintun.dll` itself, next to `veil-helper.exe`.

  Its tests run with the workspace: `cargo test -p ipstack`.
