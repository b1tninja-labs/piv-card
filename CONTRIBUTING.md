# Contributing to piv-card

1. Install Rust with `rustup`; `rust-toolchain.toml` selects the stable channel and the components.
2. Check out `cardkit` and `berkit` beside this repository (`../cardkit`, `../berkit`): they are path dependencies
   until they are published. `README.md` has the layout. On Linux install `libpcsclite-dev` and `pkg-config`.
3. Make a change with a test that fails without it. Break the code once and watch the test fail before you trust it.
4. Run the commands in `AGENTS.md` (format, clippy, test, doc and `python tools/matrix.py --check`). CI runs the same
   ones.
5. If the change touches a standards clause, read the clause in the standard, cite it by section, and add or update the
   row in `ROADMAP.md`. A row is `[ok]` only when its test was seen to fail with the code broken.
6. Do not put identifying detail of a real card, reader or machine (serial numbers, reader names, paths) in a test, a
   comment or a doc.
7. Keep commits small, with a message that says why. Open a pull request against `main`.

Compatibility: the crate builds on Rust 1.85 and newer. A change that needs a newer compiler is a
breaking decision recorded in `docs/msrv.md`, not a drive-by.
