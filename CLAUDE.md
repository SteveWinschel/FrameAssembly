# CLAUDE.md — FrameAssembly Project Instructions

Read [`AGENTS.md`](AGENTS.md) at the repository root first for architecture, `.frasm` syntax rules, channel boundaries, and release discipline. Website & docs: [`https://frameassembly-lang.dev/`](https://frameassembly-lang.dev/).

## Quick Commands

```bash
cargo build --release
cargo test --locked
cargo run -- demo.frasm output.pcap          # root compile; '-' streams stdin/stdout PCAPNG
cargo run -- show demo.frasm                 # inspect .frasm or .pcap/.pcapng without disk I/O
cargo run -- reverse output.pcap out.frasm   # decompile .pcap/.pcapng -> .frasm
cargo run -- update                          # Cargo/rustup-first updater with SHA-256 fallback
```

## Critical Reminders

- **Never hallucinate `.frasm` syntax**: Built-in keywords/units (`ns`/`us`/`ms`/`s`/`m`) are strict lowercase `[a-z0-9]+` (use `srcport`, `dstport`, `acknum`, `ttl`, `hosthdr`, `transporthdr`, `sackperm`, `qinq <o> innervlan <i>`, `repeat`, bare TCP flags `syn ack`). Never emit `loop`, parameterless `flow`, `sport`/`dport`, `#` comments, `'single quotes'`, or `compile`/`-o` CLI flags.
- **README Voice & No Legacy Shims**: Keep `README.md` fun with dry/cynical solo-dev practitioner humor and concrete real-world use cases (zero corporate copy or marketing feature bullets). Keep human READMEs free of `"strict-lowercase"`, flagless-CLI, `.fasm` upgrade, or `2.x` alias warnings (syntax rules belong only in AI/LLM files), and never re-add v1/v2/`.fasm` code shims or `2.x` `*_fasm` WASM exports.
- **Hygiene**: Keep `src/`, `frameassembly-wasm/src/`, and `tests/` on Rust `1.89` with concise `//!`/`///` docstrings, keep `clap` gated to `not(target_arch = "wasm32")`, sync `Cargo.lock` on `Cargo.toml` edits, never link `.agents/` from tracked Markdown, and never auto-bump versions or run git write commands.
