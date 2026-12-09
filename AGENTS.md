# AGENTS.md — FrameAssembly AI Agent & LLM Onboarding Guide

**FrameAssembly** (`frameassembly` v3.4.2, website & playground: [`https://frameassembly-lang.dev/`](https://frameassembly-lang.dev/), repository: [`https://github.com/SteveWinschel/FrameAssembly`](https://github.com/SteveWinschel/FrameAssembly)) is a Rust 2024 Domain-Specific Language (DSL) and optimizing compiler that compiles `.frasm` network traffic specifications into deterministic, nanosecond-precision `.pcap` / `.pcapng` captures—and decompiles `.pcap` / `.pcapng` captures back into `.frasm` code—across **206 native Layer 2 through Layer 7 protocols** (`34` L2 / `39` L3 / `5` L4 / `128` L7; docs: [`https://frameassembly-lang.dev/docs`](https://frameassembly-lang.dev/docs), scenarios: [`https://frameassembly-lang.dev/use-cases`](https://frameassembly-lang.dev/use-cases)).

---

## 1. Quick Build, Test & Verification Commands

```bash
# Bootstrap install (prebuilt binary or cargo install; Windows: irm https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.ps1 | iex)
curl -fsSL https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.sh | sh

# Build and verify (MSRV 1.89 in src/; tests/ may use Rust 1.100+ with outer #[clippy::msrv = "1.100.0"] on mod/items)
cargo build --release
cargo test
cargo test --test corpus_verification_tests

# CLI (default root compile + 5 subcommands: show, reverse, update, help, version; zero -o/--output flags, zero `compile` subcommand)
cargo run -- demo.frasm output.pcap          # defaults to <input_stem>.pcap (.pcap=libpcap, .pcapng=PCAPNG; '-' streams stdin/stdout)
cargo run -- show demo.frasm                 # print packet ladder without disk I/O (accepts .frasm, .pcap/.pcapng, or '-')
cargo run -- reverse output.pcap out.frasm   # decompile .pcap/.pcapng (defaults to <input_stem>.frasm; '-' streams stdin/stdout)
cargo run -- update                          # zero-flag self-updater (Cargo/rustup-first, SHA-256 GitHub Release fallback)
cargo run -- help
cargo run -- version
```

---

## 2. Unified `<layer>/<protocol>` Architecture & Discovery Map

FrameAssembly enforces strict `<layer>/<protocol>` symmetry across `src/ast/`, `src/parser/`, `src/builders/`, and `src/reverse/`:

- **`src/lexer/mod.rs`**: Zero-copy `logos 0.14.4` strict-lowercase tokenizer (`Token<'a>`, `1,495` keywords across `206` protocols, L2–L7 modifiers, SNMPv3 USM, time units `ns`/`us`/`ms`/`s`/`m`, IP/MAC/OID literals, flexible user `Token::Ident`; zero `ignore(ascii_case)`, zero `Token::Loop`; UTF-8 BOM stripped in `parse_program`).
- **`src/ast/{l2,l3,l4,l7}/<protocol>.rs`**: Typed AST nodes (`RunStatement::{Invocation, Frame, Repeat}`) and `*Spec` structs (`34` L2, `39` L3, `5` L4, `126` L7 files with `snmp.rs` covering `snmp1`/`snmp2`/`snmp3`) with lowercase `/// Syntax mapping:` and `#[doc(alias = "...")]`.
- **`src/parser/{mod,ident,fields,statement,apply,validation}.rs` & `{l2,l3,l4,l7}/<protocol>.rs`**: Two-phase `winnow 1.0.5` `Stream<'i, 'a>` combinators (`pub(crate) mod` internals, `whois` protocol-first guard + 3-tier dispatch, `repeat <u64> { ... }`, nested `flow` calls, global `host` refs), `replace '<raw>' with '<kw>'` / `loop`->`repeat` hints, and `validate_semantics`.
- **`src/builders/{l2,l3,l4,l7}/<protocol>.rs` & `src/packet.rs`**: Native zero-heap wire encoders (`34` L2, `38` L3 with `ipsec.rs` covering `esp`, `5` L4, `125` non-SNMP L7 + `l7/snmp/{builder,crypto}.rs`; `Cargo.toml` floors `aes 0.9.4`, `sha2 0.11.2`, `etherparse 0.21.1`) and `L7 -> L4 -> L3 -> L2` framing/bad-checksum/FCS overrides.
- **`src/backend/{mod,state,l2_l3_dispatch,l7_dispatch}.rs`, `src/inspect.rs` & `src/pcap.rs`**: 4-tuple TCP `seq`/`acknum` (`seq = 1000`, `psh ack`), `repeat`/nested-`flow` expansion (`100,000` frames, depth `64`), shared `state.rs` (`DEFAULT_SRC_PORT = 12345`, `client_port_explicit` isolation across UDP L7s, `<-` port swap), `7` `native_sctp` PPIDs (`ngap`/`s1ap`/`m3ua`/`xnap`/`f1ap`/`e1ap`/`x2ap`), multicast MACs, `L7DispatchResult`, `format_packet_ladder`, and `pcap-file 2.0.0` PCAP/PCAPNG (`IfTsResol(9)`).
- **`src/reverse/{l2,l3,l4,l7}/<protocol>.rs`**: Five-stage PCAP/PCAPNG-to-`.frasm` decompiler (`reverse_pcap_reader`, `reverse_pcap_bytes`, `reverse_pcap_file`) with `container.rs`, `topology.rs`, `oracle.rs`, `shadow_emit.rs`, **`34` L2 / `42` (`39` + `ip`/`ipv6`/`icmpv6`) L3 / `5` L4 / `128` (`125` + `snmp1`–`snmp3`) L7**, emitting `host1`, `host2`, strict-lowercase tokens, and chronological **inline directional frame statements inside `compile { ... }`** (no `flow` blocks/calls, no `loop`).
- **`src/main.rs` & `src/updater.rs`**: CLI entrypoint (`clap 4.6.10` gated to `not(target_arch = "wasm32")` so `frameassembly-wasm` stays `clap`-free, `-` stdin/stdout streaming, `show <capture>`) and Cargo-first + fail-closed `sha2 0.11.2` GitHub Release self-updater (`mod updater;`).
- **Agent Scope, Website Docs & `.agents/` Isolation**: AI coding agents' job here is **Development & QA + `README.md` (and subcrate READMEs on sync) + `llms.txt`/`llms-full.txt` (AI search index + prompt context)**; `https://frameassembly-lang.dev/` (`/docs`, `/use-cases`) owns standalone user guides (no `docs/`/`examples/`). `.agents/` is local-only (gitignored, never linked from tracked docs or CI-scanned).
- **Grammars, Standards & AI Metadata**: [`grammar.ebnf`](grammar.ebnf), [`frameassembly.gbnf`](frameassembly.gbnf), [`frameassembly.lark`](frameassembly.lark), [`contrib/completions/`](contrib/completions/README.md), [`contrib/packaging/`](contrib/packaging/README.md), [`contrib/iana/text-vnd.frameassembly.md`](contrib/iana/text-vnd.frameassembly.md), [`contrib/mime/text-vnd.frameassembly.xml`](contrib/mime/text-vnd.frameassembly.xml), [`contrib/linguist/`](contrib/linguist/README.md), [`contrib/dataset/croissant.json`](contrib/dataset/croissant.json), [`CLAUDE.md`](CLAUDE.md), [`.github/copilot-instructions.md`](.github/copilot-instructions.md), [`llms.txt`](llms.txt), [`llms-full.txt`](llms-full.txt), [`context7.json`](context7.json), [`codemeta.json`](codemeta.json), [`CITATION.cff`](CITATION.cff).

---

## 3. `.frasm` v3.4.2 Rules, Naming & Documentation Invariants

1. **Program Structure & Strict-Lowercase Keywords (`[a-z0-9]+`)**:
   - Minimal programs require `host <id> { [ip <ip>] [mac <mac>] }` and `compile { ... }` (`flow <id>(<params>) { ... }` is optional, supporting depth-`64` nested `flow`s and unshadowed global `host` refs; `repeat <u64> { ... }` loops up to `100,000` frames; `loop` removed in v2.0.0). MAC-only hosts work for all `34` L2 protocols (switching, TSN/redundancy `hsr`/`prp`/`mrp`/`gptp`/`rtag`/`avtp`/`epl`/`sercosiii`, SAN `fcoe`/`fip`, `mka`/`efmoam`/`udld`/`vtp`/`dtp`/`cfm`, etc.; `profinet`/`ethercat` need `ip` + `transport udp`); L3–L7 need `ip`.
   - Every built-in keyword, protocol, modifier, and time unit (`ns`, `us`, `ms`, `s`, `m`) is **strictly lowercase alphanumeric with zero `_` and zero `-`** (`1,495` tokens: `echorequest`, `innervlan`, `clienthello`, `hosthdr`, `transporthdr`, `sackperm`, `sackblock`, `tcpmd5`, `tcpao`, `mptcp`, `badipchecksum`, `badchecksum`, `nochecksum`, `badfcs`, `routeralert`, `readholdingregisters`). User `host`, `flow`, and parameter names accept `[a-zA-Z_][a-zA-Z0-9_]*(-[a-zA-Z0-9_]+)*` (`fw-dmz-01`, `core_sw`).
   - Flows are dual-stack across IPv4/IPv6 (never mix IPv4 and IPv6 in one statement). All `206` protocols compile with zero mandatory modifiers, support `transport sctp|dccp|udplite` across all `128` L7 protocols (`45` dual TCP/UDP protocols also support `transport tcp|udp`), `6` upgrades (`tcp` MPTCP/TCP-AO, `bfd sbfd`, `twamp stamp`, `socks` v4, `radius` CoA, `amqp` v1.0), repeatable `mpls`/`sid`/`rdata`/`header`, `comment "<str>"`, `fcs`/`badfcs`, and share 4-tuple TCP state (`seq = 1000`, `psh ack` on TCP L7).
2. **Anti-Hallucination Ban List**:
   - Never write uppercase built-in keywords (`HOST`, `TCP`, `WAIT`), underscores/hyphens in keywords (`echo_request`, `inner_vlan`, `host_hdr`, `sack_perm`), or `=`, colons, commas, CIDR `/24`, `ipv4`, `ipv6`, or `mask` in `host` blocks.
   - Never declare parameterless `flow <id> { ... }` or use `from`, `to`, `reverse`, `send`, `loop`, standalone `wait` lines, `+5ms`/`[+delay]`, `;`, `#` comments, or `'single quotes'`.
   - Never use `sport`, `dport`, `ack <n>`, `flags [...]`, `hop_limit`/`hoplimit`, `http ... host`, `rtsp ... transport`, or `qinq 100 200` (use `srcport`, `dstport`, `acknum <n>`, bare flags `syn ack`, `ttl`, `hosthdr`, `transporthdr`, `qinq 100 innervlan 200`).
   - Never invent a `compile` CLI subcommand or `-o`/`--output` flags, or call `compile` with argumentless flows.
3. **Naming, Hobby-Project Posture & Channel Boundaries**:
   - FrameAssembly is a solo open-source hobby project (best-effort, no SLA; keep that notice in `README.md` `## License` & `.github/SECURITY.md`). Never add marketing taglines, `"... as Code"` slogans, corporate `"Official"` prefixes, or royal `"We"` voice. `rust.yml` uses `--locked`; `release.yml` checks `--locked` in `prepare` (`checkout_ref`) and runs tag/registry publishes only in `publish` (never committing to `main`).
   - Write `FrameAssembly` as one CamelCase word (`frameassembly` for crate/CLI/URLs/code); never split with a space. Disambiguate `.frasm` (`text/vnd.frameassembly`, `source.frameassembly`) from Flat Assembler and FPGA FASM. Position upstream of `Wireshark`, `tshark`, `tcpreplay`, `Suricata`, `Zeek` (compare only vs. `Scapy`, `text2pcap`, `Ostinato`; `"rootless"`, `"offline"`, `"deterministic"`, `"no libpcap or raw sockets required"`—never claim zero external crate dependencies).
   - **Channels & Privacy**: User CLI docs (`README.md`, `llms.txt`) promote ONLY **Crates.io (`cargo install frameassembly`, primary)**, **GitHub Releases** (archives, `.deb`, `.vsix`, `SHA256SUMS.txt`), `frameassembly-lang.dev`, and VS Code Marketplace (`frameassembly-vscode`). `frameassembly-wasm` is internal (`frameassembly-lang.dev`/`frameassembly-vscode`; never advertise `npm install frameassembly-wasm`, `brew install`, or `scoop install` in `README.md`; `contrib/packaging/` and `release.yml` keep maintainer CI/recipes). Never include private user context anywhere.
4. **Audience Voice, Anti-Slop Rules, 6-Way Lockstep & Rust/Doc Hygiene**:
   - Keep `llms.txt` (`< 512` L, `< 25 KB`) as plain AI search index and `llms-full.txt` (`60–250 KB`) for full prompt context (no `AGENTS.md` rules or `src/ast/` code). Write `README.md` in direct practitioner voice (`Checkmk`, `Zabbix`, `Wireshark`, `Suricata`, `Zeek`, `tcpreplay`), calling `.frasm` **code** (never `"plain text"`), keeping the author's H1 and humor while banning marketing slogans and AI-slop (negative parallelism, rule-of-three padding, stacked em dashes, prose `->` arrows, `"readable"`/`"clean"`/`"editable"`/`"canonical"`/`"repeatable"`, PL jargon `"DSL"`/`"declarative"`/`"polymorphic"`/`"deterministic"`, unverified claims, prompt leaks).
   - Maintain 6-way lockstep (`src/lexer/mod.rs` <-> `src/parser/` <-> `grammar.ebnf` <-> `frameassembly.gbnf` <-> `frameassembly.lark` <-> `frameassembly.tmLanguage.json`), sync `frameassembly-wasm` (`*_frasm` canonical exports + `2.x` aliases), `README.md`, `src/lib.rs`, `llms*.txt`, `contrib/mime/text-vnd.frameassembly.xml`, and `contrib/linguist/heuristics.yml`, and ensure every ````frameassembly`/````frasm` block and `contrib/linguist/samples/*.frasm` file compiles cleanly.
   - Keep `src/**/*.rs` & `tests/*.rs` with `//!` (`>= 50` words), item `///` docstrings, zero `0x00` NULs (no `< 50 KB` `.rs` cap), no `// PROMPT:`/`// TOKENS:`/`// INSTRUCTION:` in `README.md`/`llms*.txt`, RAII temp cleanups (`DropGuard` in `tests/` with outer `#[clippy::msrv = "1.100.0"]`), `AGENTS.md <= 12,288` B, no outer `///` on `pub mod` with inner `//!`, `pub(crate) mod` parsers, `#[doc(inline)]` layer exports, and AST `*Spec` `/// Syntax mapping:` + `#[doc(alias = "...")]`. `Cargo.toml` edits require atomic `Cargo.lock` sync (`cargo check`/`cargo metadata --locked`) in the same step. Never silent-bump `version` or run `git commit`/`push`/`tag` unprompted; always ask whether to bump `X.Y.Z` when edits touch published surfaces.
