# AGENTS.md — FrameAssembly Contributor Guide

**FrameAssembly** (`frameassembly`, [`https://frameassembly-lang.dev/`](https://frameassembly-lang.dev/), [`https://github.com/SteveWinschel/FrameAssembly`](https://github.com/SteveWinschel/FrameAssembly)) is a Rust 2024 compiler and reverse decompiler between `.frasm` network traffic code and `.pcap` / `.pcapng` captures across 206 native Layer 2 through Layer 7 protocols (`34` L2 / `39` L3 / `5` L4 / `128` L7).

## 1. Build, Test & CLI Contract

```bash
cargo build --release
cargo test --locked
CARGO_BUILD_WARNINGS=deny cargo clippy --locked --all-targets -- -D warnings

# Root compile + 5 subcommands: show, reverse, update, help, version (do not invent a `compile` subcommand or `-o`/`--output`)
cargo run -- demo.frasm [output.pcap]     # defaults to <stem>.pcap (.pcapng by extension; '-' streams stdin->stdout PCAPNG)
cargo run -- show <input.frasm|cap|->    # inspect packet ladder without disk writes
cargo run -- reverse <cap|-> [out.frasm] # defaults to <stem>.frasm; '-' streams stdin/stdout
cargo run -- update                      # Cargo/rustup-first updater with SHA-256 GitHub Release fallback
```

## 2. Repository Layout

- `src/`: Compiler frontend (`lexer/`, `parser/`, `ast/`, `error.rs`), wire `builders/`, `backend/` port-isolation state, `packet.rs`, `pcap.rs`, `inspect.rs`, CLI (`main.rs`, `updater.rs`), and `reverse/` capture decompiler.
- `grammar.ebnf`, `frameassembly.gbnf`, `frameassembly.lark`: Formal grammars kept synchronized with `src/lexer/mod.rs`, `src/parser/`, and `frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json` (6-way lockstep).
- `frameassembly-wasm/` & `frameassembly-vscode/`: WebAssembly engine (powers `frameassembly-lang.dev` and `frameassembly-vscode`, and is published to npm via `.github/workflows/release.yml`) and read-only VS Code extension (`frameassembly-vscode/wasm/` and `*.vsix` stay gitignored; run `npm run sync-wasm` in `frameassembly-vscode/` for local F5 dev; CI builds VSIX dynamically).
- `tests/`: Two Cargo integration test binaries—`tests/integration/main.rs` (library-only suites) and `tests/cli_e2e.rs` (`CARGO_BIN_EXE_frameassembly` + `install.sh` tests).
- `llms.txt` & `llms-full.txt`: `llms.txt` (`< 512` L, `< 25 KB`) is the concise AI search index; `llms-full.txt` is the self-contained `.frasm` context-injection bundle downloadable from `frameassembly-lang.dev` (`.frasm` language, protocols, examples, reverse, container/transport rules, and EBNF ONLY—never embed internal Rust `src/` or `frameassembly-wasm` TypeScript API signatures).

## 3. Core `.frasm` Syntax Rules (Never Hallucinate)

- **Keywords & identifiers**: Built-in keywords, protocols, modifiers, and duration units (`ns`, `us`, `ms`, `s`, `m`) are **strictly lowercase `[a-z0-9]+`** (zero `_`, zero `-`, no `ignore(ascii_case)`). User `host`, `flow`, and parameter IDs match `[a-zA-Z_][a-zA-Z0-9_]*(-[a-zA-Z0-9_]+)*`.
- **Structure**: Require `host <id> { [ip <ip>] [mac <mac>] }` and `compile { ... }`. Reusable parameterized `flow <id>(<params>) { ... }` and `repeat <u64> { ... }` (`<= 100,000` frames) are optional; never emit `loop` (use `repeat`).
- **Forbidden syntax**: Never emit uppercase/underscored built-in keywords (`HOST`, `echo_request`), `=`, `:`, `,`, CIDR `/24`, `ipv4`/`ipv6`/`mask` in `host`, parameterless `flow`, `from`/`to`/`reverse`/`send`, standalone `wait`, `+5ms`, `;`, `#` comments, `'single quotes'`, `sport`/`dport`/`ack <n>`/`flags [...]`/`hoplimit`, or mixed IPv4/IPv6 endpoints in one statement.
- **Zero mandatory modifiers & reverse parity**: Every protocol compiles with zero optional modifiers (`a -> b dns`). Reverse emits `host1`, `host2`, strict-lowercase keywords (`null`), and flat inline `compile { ... }` frames.

## 4. Repo Guardrails

- **Hobby Posture, Voice & Channels**: Keep the solo hobby-project / `best-effort` notice in `README.md` (`## License`) and `.github/SECURITY.md`. Keep `README.md` fun to read with dry/cynical practitioner humor and concrete real-world use cases (never sanitize it into corporate copy or marketing feature-pitch bullets). Never add `"strict-lowercase"`, `"zero compile / zero -o"`, `.fasm` upgrade notices, or `2.x` `*_fasm` compatibility warnings to human READMEs (keep syntax guardrails in AI/LLM files only), and never re-add v1/v2/`.fasm` CLI/diagnostic shims (`check_cli_safety_guards` guards only bare capture at root and `.frasm` as `OUTPUT`; `suggest_normalized_keyword` emits direct typo hints) or `2.x` `*_fasm` WASM exports in code. Root `README.md` promotes only Crates.io (`cargo install frameassembly`), GitHub Releases, `frameassembly-lang.dev`, and VS Code Marketplace—never `npm install frameassembly-wasm`, `brew install`, or `scoop install`. Standalone guides live on `https://frameassembly-lang.dev/` (`/learn`, `/docs`, `/use-cases`) (never add `docs/`, `examples/`, `CONTRIBUTING.md`, or `PULL_REQUEST_TEMPLATE*`). FrameAssembly users care about `.frasm` and the CLI rather than Rust source internals, so never link `docs.rs` or add `[package.metadata.docs.rs]` in READMEs, `llms*.txt`, `src/lib.rs`, or `Cargo.toml` (`documentation` in `Cargo.toml` and `frameassembly-wasm/Cargo.toml` points to `https://frameassembly-lang.dev/learn`).
- **Branding & Confidentiality**: Write `FrameAssembly` as one word (`frameassembly` in code/CLI); describe runs as offline and rootless (no `libpcap` or raw sockets required), and never claim zero crate dependencies (`"zero-dependency"`). Never use `"... as Code"` slogans, `"Official"`/`"We"` voice, `"Packet Studio"`, or private user context.
- **Rust & Hygiene**: Keep `src/`, `frameassembly-wasm/src/`, and `tests/` on Rust `1.89` (Edition 2024) with concise `//!` and `///` docstrings (`missing_docs_in_private_items = "warn"`), keep `clap` gated to `not(target_arch = "wasm32")`, keep `.agents/` local-only (never linked from tracked docs), sync `Cargo.lock` on `Cargo.toml` edits, and never bump versions or run git write commands unprompted (ask before finishing if published surfaces changed).
