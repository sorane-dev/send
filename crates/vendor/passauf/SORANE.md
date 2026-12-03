# passauf source snapshot

This directory contains the Rust crate sources and test fixtures from passauf
commit [7aef94fc8c9d2929c834586db61c98088aed3a1c](https://github.com/aveao/passauf/tree/7aef94fc8c9d2929c834586db61c98088aed3a1c)
under the upstream [MIT license](LICENSE). Sorane Send builds the library with
default features disabled and the `pace` feature enabled.
It builds the library as an `rlib` linked into `libsend_crypto_ffi.so`.

The library uses the plain `log` macros. The optional CLI uses `simplelog`
without the `paris` formatter. The FFI crate disables logging at compile time
to keep MRZs, APDUs, and session keys out of logs.
