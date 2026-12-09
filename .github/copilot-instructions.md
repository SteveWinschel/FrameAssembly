# GitHub Copilot Instructions for FrameAssembly (`frameassembly`)

You are working on **FrameAssembly** (`frameassembly` v3.4.2, website & browser playground: [`https://frameassembly-lang.dev/`](https://frameassembly-lang.dev/), documentation: [`https://frameassembly-lang.dev/docs`](https://frameassembly-lang.dev/docs), use cases: [`https://frameassembly-lang.dev/use-cases`](https://frameassembly-lang.dev/use-cases), repository: [`https://github.com/SteveWinschel/FrameAssembly`](https://github.com/SteveWinschel/FrameAssembly)), a Rust 2024 Domain-Specific Language (DSL) and optimizing compiler that compiles `.frasm` network packet specifications into deterministic `.pcap` / `.pcapng` packet captures—and decompiles `.pcap` / `.pcapng` captures back into canonical `.frasm` code—across **206 native Layer 2 through Layer 7 protocols** (`34` L2 / `39` L3 / `5` L4 / `128` L7).

## 1. Canonical `.frasm` v3.4.2 Syntax Guardrails (Never Hallucinate Keywords)

When generating or editing FrameAssembly (`.frasm`) code or Markdown ````frameassembly` blocks:
1. **Strict-Lowercase Built-In Keywords (`[a-z0-9]+`, Zero `_`, Zero `-`) & Host + Compile Structure (Optional Flow)**:
   - Every built-in keyword, protocol, modifier, and time unit (`ns`, `us`, `ms`, `s`, `m`) is **strictly lowercase alphanumeric with zero `_` and zero `-`** (no `ignore(ascii_case)` across `1,495` lexer keywords), while user-defined `host`, `flow`, and parameter names remain flexible (`[a-zA-Z_][a-zA-Z0-9_]*(-[a-zA-Z0-9_]+)*`).
   - Always include `host` and `compile` blocks (plus optional reusable `flow` blocks supporting nested `flow` invocations and global `host` refs, and `repeat <u64> { ... }` loops inside `flow`/`compile`; `loop` was removed in v2.0.0) so every snippet compiles standalone:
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
2. **CLI Contract (Default Root Compile + 5 Subcommands `show`, `reverse`, `update`, `help`, `version` — Zero `-o`/`--output` Flags)**:
   - Compile (default root command): `cargo run -- demo.frasm output.pcap` (or `frameassembly demo.frasm [output.pcap]`, defaulting to `<input_stem>.pcap`, or `-` for `stdin` `.frasm` -> `stdout` PCAPNG)
   - Preview ladder: `cargo run -- show demo.frasm` (accepts `.frasm`, `.pcap`/`.pcapng`, or `-` `stdin`)
   - Reverse PCAP/PCAPNG: `cargo run -- reverse output.pcap reversed.frasm` (`-` streams `stdin`/`stdout`; emits `host1`, `host2` without `_`, strict lowercase, and chronological inline frame statements inside `compile { ... }` with zero `loop` blocks)
   - Self-update, help & version: `frameassembly update`, `frameassembly help [subcommand]`, and `frameassembly version` (hidden `-h`/`--help` and `-V`/`--version`; Tab completions in `contrib/completions/`)
3. **Forbidden Hallucinations**:
   - Never use uppercase built-in keywords (`HOST`, `TCP`, `SYN`, `WAIT 1MS`) or `_`/`-` inside built-in keywords (`echo_request`, `inner_vlan`, `client_hello`, `host_hdr`, `transport_hdr`, `sack_perm`, `who_is`, `pkt_type`, `read_holding_registers`).
   - Never use `ipv4`, `ipv6`, `=`, colons, commas, or `mask` inside `host { ... }` (only `[ip <ip>]` and `[mac <mac>]`).
   - Never declare parameterless `flow <id> { ... }` or use `from`, `to`, `reverse`, `send`, `loop`, standalone `wait` lines, or `+5ms` / `[+delay]` prefixes (always `flow <id>(<params>) { <a> -> <b> <proto> ... [wait <int><ns|us|ms|s|m>] }`).
   - Never use `sport`, `dport`, `ack_num`, `ack <n>`, `flags [...]`, `hop_limit`, `http ... host`, `rtsp ... transport`, or `req_id` (always use `srcport`, `dstport`, `acknum`, bare flags `syn ack`, `ttl`, `hosthdr`, `transporthdr`, and `reqid`).
   - Never write `qinq 100 200` (always write `qinq 100 innervlan 200`).
   - Never mix IPv4 and IPv6 endpoints in the same statement (`a -> b` or `a <- b`).

## 2. Agent Scope, Rust 2024 Compiler, Release Channels & Confidentiality Standards

- **Agent Scope & Ownership**: AI coding agents' job in this repository is **Development & QA + `README.md` (and subcrate READMEs on sync) + `llms.txt`/`llms-full.txt` (AI search index + prompt context)**; standalone user guides live at `https://frameassembly-lang.dev/docs` and `/use-cases`.
- **Rustdoc & File Hygiene**: Every `src/**/*.rs`, `frameassembly-wasm/src/**/*.rs`, and `tests/*.rs` file must begin with `//!` module-level documentation (`>= 50` words), document all structs, enums, fields, and functions with `///` (never combining outer `///` on `pub mod` with inner `//!`), contain zero `0x00` NUL bytes, and never place `// PROMPT:`, `// TOKENS:`, or `// INSTRUCTION:` in `README.md` or `llms*.txt`.
- **Exact Counts, Dependencies & 6-Way Lockstep**: `1,495` keywords across `206` protocols (`34` L2, `39` AST / `38` builder + `ipsec.rs` / `42` reverse L3, `5` L4, `128` L7 via `125` non-SNMP builders + `snmp/`, `7` `native_sctp` PPIDs), with `Cargo.toml` floor pins `aes 0.9.4`, `clap 4.6.10` (`not(target_arch = "wasm32")` only), `etherparse 0.21.1`, and `sha2 0.11.2`. Keep `src/lexer/mod.rs`, `src/parser/`, `grammar.ebnf`, `frameassembly.gbnf`, `frameassembly.lark`, `frameassembly-vscode/syntaxes/frameassembly.tmLanguage.json`, `frameassembly-wasm`, `README.md`, `src/lib.rs`, `llms.txt`, `llms-full.txt`, and `contrib/mime/text-vnd.frameassembly.xml` synchronized whenever lexer tokens or supported protocols change.
- **AI Context Files**: `llms.txt` (`< 512` lines, `< 25 KB`) serves as a plain AI search index for web-fetching assistants; `llms-full.txt` (`60–250 KB`) serves full prompt context (no `AGENTS.md` contributor rules or raw `src/ast/` code).
- **Practitioner Docs & `README.md` Voice**: FrameAssembly is a solo open-source hobby project (best-effort, no SLA; keep that notice in `README.md` `## License` and `.github/SECURITY.md`). Website docs (`https://frameassembly-lang.dev/docs`) and `README.md` target networking and cybersecurity practitioners (`Checkmk`, `Zabbix`, `Wireshark`, `Suricata`, `tcpreplay`) in a direct human voice, calling `.frasm` **code** (never `"plain text"`). Keep `README.md` problem-focused and preserve the author's personal `README.md` H1 and playful practitioner humor (such as the coworker SQL-injection hook and `:)`) while banning `"... as Code"` slogans/taglines, corporate `"Official"` prefixes, royal `"We"` voice, and AI-slop patterns (negative parallelism, rule-of-three padding, stacked em dashes, prose `->` arrows, filler adjectives `"readable"`, `"clean"`, `"editable"`, `"canonical"`, `"repeatable"`, PL jargon `"DSL"`, `"Domain-Specific Language"`, `"declarative"`, `"polymorphic"`, `"deterministic"`, unverified latency/scenario claims, and prompt leaks).
- **Subcrate READMEs**: Tailor `frameassembly-vscode/README.md` and `frameassembly-wasm/README.md` to their readers (`*_frasm` canonical WASM names with a `2.x` alias note).
- **Naming & Disambiguation**: Write `FrameAssembly` as one unspaced CamelCase word (`frameassembly` for crate/CLI/URLs/identifiers), never claim zero external crate dependencies (use `"rootless"`, `"offline"`, `"deterministic"`, `"no libpcap or raw sockets required"`), disambiguate `.frasm` (`text/vnd.frameassembly`) from x86 Flat Assembler and FPGA FASM `.fasm` files, and position FrameAssembly as the upstream companion to `tcpreplay`, `Wireshark`, `tshark`, `Suricata`, and `Zeek` (comparing only against `Scapy`, `text2pcap`, and `Ostinato`).
- **User-Facing CLI Channels & Internal WASM Engine**: User-facing CLI channels are Crates.io (`cargo install frameassembly`, primary recommended, Rust `1.89+`) and GitHub Releases (pre-built archives + Debian/Ubuntu `.deb`), alongside VS Code Marketplace (`frameassembly-vscode`). `frameassembly-wasm` is internal for `frameassembly-lang.dev` and `frameassembly-vscode`—never advertise `npm install frameassembly-wasm`, `Homebrew`, or `Scoop` in root `README.md`, and never add third-party registry workflows beyond `.github/workflows/release.yml`. `.agents/` is local-only (gitignored) and must never be linked in tracked docs or CI tests.
- **Private User Context Confidentiality**: Never include private background context shared by the user in prompts (such as employer names or employment/apprenticeship status) anywhere in code, comments, examples, documentation, or metadata.
- `Cargo.toml` edits require atomic `Cargo.lock` sync (`cargo check` / `cargo metadata --locked`) in the same step; `.github/workflows/rust.yml` uses `--locked`, and `release.yml` checks `--locked` in `prepare` (`checkout_ref`) and runs tag/registry publishes only in `publish` (never committing to `main`).
- Never silent-bump `version` in manifests or run `git commit`, `git push`, or `git tag` unless explicitly instructed; always ask whether to bump `X.Y.Z` when edits touch published surfaces.
- Run `cargo test` to verify all unit, integration, and documentation tests pass.
