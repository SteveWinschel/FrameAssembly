# CLAUDE.md — FrameAssembly Project Instructions for Claude Code & AI Agents

**FrameAssembly** (`frameassembly` v3.4.2, playground: [`https://frameassembly-lang.dev/`](https://frameassembly-lang.dev/), docs: [`https://frameassembly-lang.dev/docs`](https://frameassembly-lang.dev/docs), scenarios: [`https://frameassembly-lang.dev/use-cases`](https://frameassembly-lang.dev/use-cases), repo: [`https://github.com/SteveWinschel/FrameAssembly`](https://github.com/SteveWinschel/FrameAssembly)) compiles `.frasm` network traffic code into deterministic `.pcap` / `.pcapng` packet captures—and decompiles `.pcap` / `.pcapng` captures back into `.frasm` code—across **206 native Layer 2 through Layer 7 protocols** (`34` L2 / `39` L3 / `5` L4 / `128` L7).

Please read [`AGENTS.md`](AGENTS.md) at the repository root for complete naming, anti-slogan/anti-marketing, audience voice, release channel boundaries, confidentiality, Rustdoc `//!` docstring hygiene, and 6-way grammar lockstep rules.

---

## 1. Essential Build, Test & CLI Commands

```bash
# Bootstrap install (Windows PowerShell: irm https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.ps1 | iex)
curl -fsSL https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.sh | sh

cargo build --release
cargo test

# CLI: default root compile + 5 subcommands (show, reverse, update, help, version; no -o/--output flags, no `compile` subcommand)
cargo run -- demo.frasm output.pcap          # defaults to <input_stem>.pcap ('-' reads stdin .frasm and writes stdout PCAPNG)
cargo run -- show demo.frasm                 # print packet ladder without writing disk files (.frasm, .pcap/.pcapng, or '-')
cargo run -- reverse output.pcap out.frasm   # defaults to <input_stem>.frasm ('-' streams stdin/stdout)
cargo run -- update
cargo run -- help
cargo run -- version
```

---

## 2. Canonical `.frasm` v3.4.2 Syntax Rules (Zero Hallucinations)

1. **Program Structure, Strict-Lowercase Keywords (`[a-z0-9]+`) & Flexible Identifiers**:
   - **Built-In Keywords**: `1,495` tokens strictly lowercase alphanumeric with zero `_` and zero `-`, and no `ignore(ascii_case)` (`host`, `ip`, `mac`, `flow`, `repeat`, `compile`, `tcp`, `echorequest`, `innervlan`, `clienthello`, `hosthdr`, `transporthdr`, `sackperm`, `sackblock`, `tcpmd5`, `tcpao`, `mptcp`, `badipchecksum`, `badchecksum`, `nochecksum`, `badfcs`, `routeralert`, `readholdingregisters`).
   - **User Identifiers**: `host`, `flow`, and parameter names match `[a-zA-Z_][a-zA-Z0-9_]*(-[a-zA-Z0-9_]+)*` (`fw-dmz-01`, `core_sw`). Reverse decompilation (`frameassembly reverse`) emits `host1`, `host2` without `_`, strict lowercase, and chronological **inline directional frame statements inside `compile { ... }`** (zero `flow` blocks/calls, zero `loop`).
   - `host <id> { [ip <ipv4_or_ipv6>] [mac <mac>] }` (at least one of `ip` or `mac` required; MAC-only valid for all `34` L2 protocols — `profinet`/`ethercat` need `ip` with `transport udp`; never `ipv4`, `ipv6`, `=`, `:`, `,`, CIDR, or `mask`).
   - Optional reusable `flow <id>(<param1>, <param2>, ...) { ... }` (supports nested `flow` calls up to depth `64`, unshadowed global `host` refs, and `repeat <u64> { ... }` loops up to `100,000` frames; never parameterless `flow <id> { ... }`, `from`/`to`/`reverse`/`send`, standalone `wait` lines, or `+5ms`/`[+delay]`).
   - `compile { <flow_id>(<host1>, <host2>, ...) | repeat <u64> { ... } | <src> -> <dst> <protocol> ... }` (`loop` removed in v2.0.0; minimal `.frasm` programs only require `host` and `compile`—`flow` is optional).
2. **Exact Modifier Keywords & Dual-Stack Endpoints**:
   - Use `srcport`, `dstport`, `seq`, `acknum`, `win`/`window`, `sackperm`, `sackblock <left> <right>`, `tcpmd5 "<hex>"`, `tfo "<hex>"`, bare TCP flags `syn ack fin rst psh urg ece cwr` (never `sport`, `dport`, `ack_num`, `ack <n>`, `sack_perm`, `flags [...]`).
   - Use `ttl` for IPv4/IPv6 (never `hop_limit`/`hoplimit`), `qinq <outer> innervlan <inner>`, repeatable `mpls`, `comment "<str>"`, `fcs`/`badfcs`, `routeralert`, `badipchecksum`, `badchecksum`, `nochecksum`, `transport sctp|dccp|udplite|tcp|udp`, `bfd sbfd`, `twamp stamp`, `hosthdr`, `transporthdr`, `reqid`. Never mix IPv4 and IPv6 in one statement.
3. **Agent Scope, CI Doc Hygiene & `README.md` Voice**:
   - AI coding agents' job in this repo is **Development & QA + `README.md` (and subcrate READMEs on sync) + `llms.txt`/`llms-full.txt` (AI search index + prompt context)**; standalone user guides live at `https://frameassembly-lang.dev/docs` and `/use-cases`.
   - Keep `src/**/*.rs` and `tests/*.rs` with `//!` `words >= 50`, item `///` docstrings, and zero `0x00` NUL bytes; never put `// PROMPT:`, `// TOKENS:`, or `// INSTRUCTION:` in `README.md` or `llms*.txt`. Write `README.md` in direct `no-ai-slop` practitioner voice, preserving the author's personal `README.md` H1 and humor while banning `"... as Code"` slogans and corporate `"Official"` / `"We"` voice.

---

## 3. Repository Architecture & Discovery Map

- **Compiler & Reverse Pipeline (`src/`)**: [`src/lexer/mod.rs`](src/lexer/mod.rs) (`logos 0.14.4`, `1,495` keywords), [`src/ast/`](src/ast/mod.rs) (`34` L2 / `39` L3 / `5` L4 / `126` L7), `src/parser/{mod,ident,fields,statement,apply,validation}.rs` (`winnow 1.0.5`, `parse_program`, `validate_semantics`), [`src/builders/`](src/builders/mod.rs) (`34` L2 / `38` L3 + `ipsec.rs` / `5` L4 / `125` non-SNMP L7 + `snmp/`), [`src/main.rs`](src/main.rs) (`clap 4.6.10` gated to `not(target_arch = "wasm32")`), [`src/updater.rs`](src/updater.rs) (`sha2 0.11.2`), `src/backend/{mod,state,l2_l3_dispatch,l7_dispatch}.rs` (`7` `native_sctp` PPIDs; `6` upgrades: `tcp`, `bfd`, `twamp`, `socks` v4, `radius` CoA, `amqp` v1.0), [`src/inspect.rs`](src/inspect.rs), [`src/packet.rs`](src/packet.rs) (`etherparse 0.21.1`), [`src/pcap.rs`](src/pcap.rs), and [`src/reverse/`](src/reverse/mod.rs) (`34` L2 / `42` L3 / `5` L4 / `128` L7; `Cargo.toml` pins `aes 0.9.4`; retired `< 50 KB` `.rs` cap).
- **Grammars, Registration & Metadata**: [`grammar.ebnf`](grammar.ebnf), [`frameassembly.gbnf`](frameassembly.gbnf), [`frameassembly.lark`](frameassembly.lark), [`contrib/completions/`](contrib/completions/README.md), [`contrib/packaging/`](contrib/packaging/README.md), [`contrib/iana/text-vnd.frameassembly.md`](contrib/iana/text-vnd.frameassembly.md), [`contrib/mime/text-vnd.frameassembly.xml`](contrib/mime/text-vnd.frameassembly.xml), [`contrib/linguist/`](contrib/linguist/README.md), [`contrib/dataset/croissant.json`](contrib/dataset/croissant.json), [`AGENTS.md`](AGENTS.md), [`llms.txt`](llms.txt), [`llms-full.txt`](llms-full.txt), [`context7.json`](context7.json), [`CITATION.cff`](CITATION.cff), [`codemeta.json`](codemeta.json).
- **Boundaries & Hobby Posture**: FrameAssembly is a solo open-source hobby project (best-effort, no SLA; keep that notice in `README.md` `## License` & `.github/SECURITY.md`). User CLI channels are Crates.io (`cargo install frameassembly`, primary) and GitHub Releases (`frameassembly-wasm` is internal to `frameassembly-lang.dev` and `frameassembly-vscode`; never advertise `npm install frameassembly-wasm`, `brew install`, or `scoop install` in root `README.md`). `.agents/` is local-only (gitignored, never linked from tracked docs). Write `FrameAssembly` as one CamelCase word and keep private user context confidential.
- **Lockfile, CI & Bump Discipline**: `Cargo.toml` edits require atomic `Cargo.lock` sync (`cargo check` / `cargo metadata --locked`) in the same step; `rust.yml` uses `--locked`, and `release.yml` checks `--locked` in `prepare` (`checkout_ref`) and runs tag/registry publishes only in `publish` (never committing to `main`). Never silent-bump `version` or run `git commit`/`push`/`tag` unprompted; always ask whether to bump `X.Y.Z` when edits touch published surfaces.
