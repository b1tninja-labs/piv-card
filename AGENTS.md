# Instructions for coding agents

`piv-card` is a Rust workspace (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules.

## Commands

Run these from this directory; all five must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps
    python tools/matrix.py --check

The crate has path dependencies on `../cardkit` and `../berkit`: check both out beside this directory (see `README.md`).

`ROADMAP.md` holds the obligations (`Status | Obligation | Anchor | Test`). `docs/matrix.md` is generated from the source,
the tests, the tracked docs and the ROADMAP rows: it shows where each standards clause is cited and the status of the
ROADMAP rows that cite it. Run `python tools/matrix.py` after changing a citation or a ROADMAP row;
`python tools/matrix.py --check` exits 1 when it is stale or when a row names a test that does not exist.

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert. A ROADMAP row is `[ok]` only after
  that; if the break goes unnoticed, the row stays `[open]` and says so.
- Read a standard before citing it, and cite it by section. Never state normative wording from memory.
- No identifying detail of a real card, reader, person or machine in the tree: no serial numbers or short ids, no
  reader names, no local paths. Describe a real observation neutrally ("a card with only 9E populated").
- Commit messages carry no AI attribution trailer.
