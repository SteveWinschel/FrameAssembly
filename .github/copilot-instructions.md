# GitHub Copilot Instructions for FrameAssembly (`frameassembly`)

**FrameAssembly** ([`https://frameassembly-lang.dev/`](https://frameassembly-lang.dev/), [`https://github.com/SteveWinschel/FrameAssembly`](https://github.com/SteveWinschel/FrameAssembly)) compiles `.frasm` network traffic code into `.pcap` / `.pcapng` captures and decompiles captures back into `.frasm` across 206 native Layer 2 through Layer 7 protocols (`34` L2 / `39` L3 / `5` L4 / `128` L7). See [`AGENTS.md`](../AGENTS.md) for full architecture and repo rules.

## 1. Strict `.frasm` Syntax (Zero Hallucinations)

- Built-in keywords, protocols, modifiers, and time units (`ns`, `us`, `ms`, `s`, `m`) are **strictly lowercase `[a-z0-9]+`** (zero `_`, zero `-`, no `ignore(ascii_case)`). User `host`, `flow`, and parameter IDs allow `[a-zA-Z_][a-zA-Z0-9_]*(-[a-zA-Z0-9_]+)*`.
- Minimal valid files need `host` and `compile` (`flow <id>(<params>)` and `repeat <u64>` are optional):

```frameassembly
// Client and server endpoints for an HTTP healthcheck capture
host client { ip 10.0.0.10 mac 00:11:22:33:44:10 }
host server { ip 10.0.0.20 mac 00:11:22:33:44:20 }

// Reusable TCP 3-way handshake and HTTP/1.1 GET healthcheck sequence
flow http_healthcheck(c, s) {
    c -> s tcp syn srcport 51000 dstport 80 mss 1460
    c <- s tcp syn ack mss 1460 wait 1ms
    c -> s tcp ack wait 1ms
    c -> s http get uri "/healthz" hosthdr "api.internal" wait 2ms
    c <- s http status 200 reason "OK" body "{\"status\":\"healthy\"}" wait 2ms
}

// Emit the capture frames in chronological order
compile {
    http_healthcheck(client, server)
}
```

- **Forbidden syntax**: Uppercase or underscored built-in keywords (`HOST`, `echo_request`), `ipv4`/`ipv6`/`=`/`:`/`,`/`mask` in `host`, parameterless `flow`, `from`/`to`/`reverse`/`send`/`loop`, standalone `wait`, `+5ms`, `;`, `#` comments, `'single quotes'`, `sport`/`dport`/`ack <n>`/`flags [...]`/`hoplimit`, `http ... host`, `qinq 100 200` (use `qinq 100 innervlan 200`), or mixed IPv4/IPv6 endpoints in one statement.

## 2. CLI, Channels & Hygiene

- **CLI**: `frameassembly <in.frasm|-> [out.pcap|.pcapng|-]`, plus `show`, `reverse`, `update`, `help`, `version` (no `compile` subcommand, no `-o`/`--output`).
- **Voice & Channels**: FrameAssembly is a solo open-source hobby project (best-effort, no SLA). Keep `README.md` fun with dry/cynical practitioner humor and concrete real-world use cases (never sanitize it into corporate copy or marketing feature bullets), keep human READMEs free of `"strict-lowercase"`, flagless-CLI, `.fasm` upgrade, or `2.x` alias warnings (syntax rules belong only in AI/LLM files), and never re-add v1/v2/`.fasm` CLI/diagnostic shims or `2.x` `*_fasm` WASM exports. Write `FrameAssembly` as one word, describe runs as offline and rootless (no `libpcap` or raw sockets required), never claim zero crate dependencies (`"zero-dependency"`), never use `"... as Code"` slogans or `"Packet Studio"`, and in root `README.md` promote only Crates.io (`cargo install frameassembly`), GitHub Releases, `frameassembly-lang.dev` (`/learn`, `/docs`, `/use-cases`), and VS Code Marketplace (`frameassembly-wasm` powers `frameassembly-lang.dev` and `frameassembly-vscode` and publishes to npm via `release.yml`). Never create repo `docs/` tutorials, never link `docs.rs` or add `[package.metadata.docs.rs]` in READMEs, `llms*.txt`, `src/lib.rs`, or `Cargo.toml` (`documentation` points to `https://frameassembly-lang.dev/learn` because users care about `.frasm` and the CLI rather than Rust source internals), and keep `llms-full.txt` `.frasm`-only (zero internal Rust `src/` or `frameassembly-wasm` TypeScript API signatures).
- **Rust & CI**: Keep `src/`, `frameassembly-wasm/src/`, and `tests/` on Rust `1.89` with concise `//!`/`///` docstrings (`missing_docs_in_private_items = "warn"`), sync `Cargo.lock` with `Cargo.toml` changes, keep `.agents/` unlinked from tracked docs, never leak private prompt context, never auto-bump versions or run git write commands, and verify with `cargo test --locked`.
