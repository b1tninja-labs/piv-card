# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- CI runs the tests on stable and a job on 1.85 so the claim is tested, not asserted. The `msrv` job ran once, in
  GitHub Actions run 43544521875 on `main` (2026-11-14, `ubuntu-latest`), and concluded success; it runs `cargo test`
  only, not clippy. No deliberate break has been shown to fail it.
- Raising the MSRV is a minor-version change at best, announced in the changelog, and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.
