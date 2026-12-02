# Pure Rust implementation of the FAEST digital signature scheme

[FAEST](https://faest.info/) is a digital signature algorithm designed to be secure against quantum
computers. The security of FAEST is based on standard cryptographic hashes and ciphers, specifically
SHA3 and AES, which are believed to remain secure against quantum adversaries.

This crate provides an implementation of FAEST written in Rust. The implementation is compatible
with version 3 of the FAEST specification.

## Testing

To verify the implementation against the test vectors of the FAEST submission to NIST run `cargo test --test nist`.
Add the `--release` flag for faster execution.

## Benchmarking

The benchmarks are contained in the `faest-benches` crate.
To reproduce the paper results, run from that folder:

- Table 2: `cargo bench --no-default-features --features faest/randomized-signer"` for the portable build, and `RUSTFLAGS="-C target_cpu=native" cargo bench"` for the SIMD build;
- Table 3: `RUSTFLAGS="-C target_cpu=native" cargo bench`;
- Table 4: `RUSTFLAGS="-C target_cpu=native" cargo bench` for the standard build, and `RUSTFLAGS="-C target_cpu=native" cargo bench --features opt-batch` for the custom build.

Append `-- "FAEST-(EM-)?[0-9]+[sf]/(sign|verify)$` to each command to only run the deterministic sign/verify benches.

You can check the efficiency limitations of the zeroize crate by comparing a build that enables it: `cargo bench --features zeroize`, agains a build that uses the bulk-wipe approach described in the paper: `cargo bench --features explicit-bzero`.

## Security Notes

This crate has received no security audit. Use at your own risk.

## License

This crate is licensed under Apache-2.0 or the MIT license. Some parts of `src/rijndael_32.rs` are
based on the bitspliced implementation of AES from the [aes](https://crates.io/crates/aes) crate
which is licensed under [Apache License version 2.0](http://www.apache.org/licenses/LICENSE-2.0) or
the MIT license.
