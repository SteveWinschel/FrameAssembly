# Change Log

All notable changes to the `frameassembly-vscode` extension are documented in this file.

## [4.0.0] - 2027-01-01
- Updated grammar highlighting, snippets, and providers (`syntaxes/*.json`, `snippets/frameassembly.json`, `extension.js`) for the finalized `v4.0.0` language: `capture`, `copies`, `iterations`, scoped `config { mtu; capturestart; typing implicit|explicit; modules { ... }; random { seed; ip; wait; payload }; defaults { wait; ttl; srcport; win; ipid } }`, all `15` flow parameter types (incl. `protocol`, `duration`, `string`, and bare `"deadbeef"` `hex`), `h`/`d` duration units, direct `a..b` ranges, standalone `wait`, and the `16`-flow automatic lazy prelude (incl. unified dual-stack `ping` and `tcpreset`). Removed obsolete `compile`/`repeat`/`iterate`/`sweep`/`implicitsweep`/`maxmtu`/`use`/`std`/`import`/`perhost`/`perconnection`/`perpacket`/`typing static`/`ping4`/`ping6` highlights.
- Updated `extension.js` to scan `config { modules { ... } }` (bare names and quoted paths with implicit `.frasm` resolution) using unsaved dirty buffers ahead of `workspace.fs.readFile` with reverse-dependency re-validation, detect standalone library modules (`0` `capture {}` blocks), read `symbols.capture`, surface `preludeFlows` Hover cards and Completions, display accurate host Hovers for `ip random [<cidr>]` (`10.0.0.0/24`, `fd00::/64`), `mac random`, and `mac <other_host>` aliases, and keep cross-file diagnostics anchored on the importer without cross-file Quick Fixes.
- Synchronized bundled `frameassembly-wasm` (`4.0.0`) exports (`IdeSymbolAnalysis.capture`, `IdeLanguageData.preludeFlows`, `IdeDiagnostic.severity`/`file`, seeded compilation, `inspect_frasm_paged`, and virtual multi-module validation/compilation) and documentation.

## [3.9.2] - 2026-12-28
- Consolidated `aarch64-apple-darwin` and `x86_64-apple-darwin` release builds into a single `macos-15` job in `.github/workflows/release.yml` to halve hosted macOS ARM64 runner queue acquisitions while preserving identical release archives and artifact names.
- Synchronized all workspace manifests, WebAssembly package (`3.9.2`), documentation, and AI dataset metadata to `3.9.2`.

## [3.9.1] - 2026-12-27
- Replaced manual modulo divisibility checks with `.is_multiple_of()` across the OSC Layer 7 builder, reverse roundtrip integration suite, and dataset generator to satisfy `clippy::manual_is_multiple_of` cleanly across Rust toolchains.
- Aligned `.github/workflows/rust.yml` with `release.yml` on `dtolnay/rust-toolchain@stable` (`rustfmt`, `clippy`), synchronized `syn` `3.0.11` across all three workspace lockfiles, and updated manifests, documentation, WebAssembly package (`3.9.1`), and AI dataset metadata to `3.9.1`.

## [3.9.0] - 2026-12-26
- Removed `rust-version = "1.89"` MSRV pins across workspace manifests and dropped the MSRV CI job; all crates now target Rust 2024 edition directly.
- Streamlined the CLI to file-based workflows only (`frameassembly <INPUT.frasm> [OUTPUT.pcap] [-o|--output <FILE>]`, `show <INPUT>`, `reverse [-c|--confidential] <INPUT.pcap> [OUTPUT.frasm] [-o|--output <FILE>]`, `update`, and built-in `-h`/`--help` and `-V`/`--version`), removing stdin/stdout `-` streaming, `/dev/tty`/`CONIN$` fallbacks, and `help`/`version` subcommands.
- Fixed 28 Code Scanning alerts across flow recursion and compiled output memory bounds, RFC 7541 HPACK dynamic-table accounting, Kerberos principal encoding, SNMP/confidential redaction hygiene, CSPRNG temp-directory and installer safety, and GitHub Actions workflow permissions and checkout refs.
- Expanded wire builders and reverse dissectors across all `1,175` native L2–L7 protocols to achieve 1:1 roundtrip parity while preserving zero-modifier default frames.

## [3.8.0] - 2026-12-24
- Expanded syntax highlighting (`syntaxes/frameassembly.tmLanguage.json`), formal grammars (`grammar.ebnf`, `frameassembly.gbnf`, `frameassembly.lark`), and bundled `frameassembly-wasm` (`3.8.0`) validation/completions/hover from `206` to **1,175 native Layer 2 through Layer 7 protocols** (`221` L2, `138` L3, `8` L4, `808` L7; `+969` added over `3.7.0`) with zero new Cargo dependencies:
  - Covers **Tier 1** (`sharkd` out-of-the-box), **Tier 2** (`sharkd` `setconf` / `Decode As`), and **Tier 3** (open-spec IANA/RFC/IEEE/OT/Cloud/P2P protocols absent from stock Wireshark), including carrier-encapsulated suites (PPPoE/PPP, ONC-RPC v2, DCE/RPC CL v4, ZEP/802.15.4/6LoWPAN/Zigbee/Thread, TZSP/802.11 `wlan`, IEEE 1722 ACF, GSMTAP, MPLS G-ACh/OAM/PW, ISO/OSI TPKT/COTP), standalone `eth`/`llc`/`rawip` fallbacks, and 20 additional protocols (`mctp`, `mctpc`, `pldm`, `spdm`, `nvmemi`, `ntske`, `bhttp`, `ohttp`, `masque`, `edhoc`, `oscore`, `cose`, `rdmap`, `someipsd`, `uds`, `xcp`, `sgp22`, `sgp32`, `mavlink`, `derp`).
- Added TLS 1.3 `keyshare` support with 5 RFC 10024 post-quantum named groups (`x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024`, `mlkem768`, `mlkem1024`) alongside `x25519`.
- Added multi-IDB PCAPNG `LINUX_SLL2` (`276`, `ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) support for the 5 MCTP protocols (`mctp`, `mctpc`, `pldm`, `spdm`, `nvmemi`) with explicit classic `.pcap` mixed-linktype rejection advising `.pcapng`, expanded capture linktype normalization (`8 -> 22` linktypes / `23` DLT codes), standalone `eth`/`llc`/`rawip` fallbacks, true-protocol non-initial IP fragments (`fragoffset > 0`) with 32-bit IPv6 Fragment ID (`ipid`), OS NIC TX `CHECKSUM_PARTIAL` offload seed normalization, multi-chunk SCTP and coalesced TCP record unbundling (`TLS`, `BGP`, `Diameter`, `OpenFlow`, `TPKT`, `Modbus/TCP`), full `u64` nanosecond `wait` precision, snaplen-truncation & out-of-order timestamp warnings, and `> 64 KiB` TSO/GRO TCP super-frame splitting.
- Fixed wire and decompilation issues: `dnp3` IEEE 1815 reflected CRC-16 (`0xA6BC`) and default Read object header (`3c 02 06`), `hsms` default TCP port (`5001`, avoiding stock Wireshark `5000` `rsl` / `5500` `vnc` clashes), `glbp` default `srcport 3222` (TTL `1`, explicit unicast `dst` preserved; multicast `224.0.0.2`/`224.0.0.102` recommended for Wireshark), `caldav`/`carddav` response shadowing, `gopherplus plusflag` (`+`/`$`/`!`) and `afp dsicmd` (`2|6`) validation, and `smb`/`rdp`/`turn`/`dnp3sa` reverse-fallback gaps.
- Replaced `rasn*` with a zero-dependency bounded iterative SNMP BER codec (`-30` crates across lockfiles; zero `rasn*`/`nom`/`serde_json`/`xml-no-std`/`chrono`/`num-bigint`/`bitvec` remaining), consolidated lexer `Token` (`5,423 -> 31` variants) with sorted `BUILTIN_KEYWORDS` (`5,488` entries), and migrated protocol parsers to declarative `FieldSpec` tables (`-93K` LOC), shrinking `frameassembly_wasm_bg.wasm` from `8,586,615` B to **`5,733,346` B (`-33.23%`)**.
- Hardened CLI same-inode overwrite protection and full ECMA-48 CSI/OSC/DCS/APC terminal sanitization, added multi-linktype `LINUX_SLL2` (`276`) MCTP packet-ladder previews in `frameassembly show` and `inspectFrasm`, verified all `1,175/1,175` protocols cleanly through Wireshark `sharkd 4.6.10` (`0` `_ws.malformed`), and synchronized Docs7 (`16` balanced protocol pages), `llms*.txt`, the `55,000`-row `7`-config/`13`-split stratified ChatML + RLVR AI dataset (`1,175/1,175` recall per split), and dynamic `.vsix` packaging to `3.8.0`.

## [3.7.0] - 2026-12-20
- Added standard `-o` / `--output <FILE>` output flags (mutually exclusive with positional `[OUTPUT]`) on root compile and `frameassembly reverse`, plus visible global `-h` / `--help` and `-V` / `--version` flags across the CLI and shell completions.
- Added interactive `frameassembly reverse -c` / `--confidential` `[Y/n]` category-by-category redaction (Crypto-PAn prefix-preserving IPv4/IPv6 obfuscation, HMAC MAC OUI scrubbing and L2 discovery pseudonymization, L7 hostname/URI/subscriber pseudonymization, credential masking, and free-text body/comment/`payload`/`hexpayload` stripping), strictly emitting auditable `.frasm` code and requiring an interactive TTY.
- Renamed `ReverseOutput::fasm` to `ReverseOutput::frasm` (while keeping WASM JS/TS `ReversePcapResult.frasm` stable), refactored internal Rust variable and helper naming for readability, and bundled the unified `frameassembly-wasm` (`3.7.0`) engine.

## [3.6.0] - 2026-12-18
- Added declarative `.frasm` structural snippets (`host`, `flow`, `compile`, `repeat`) in `snippets/frameassembly.json` alongside in-memory Hover documentation cards, Document Outline (`Ctrl+Shift+O` / `Cmd+Shift+O`), Go-to-Definition (`F12`), and context-aware protocol, modifier, transport, and `wait` unit completions powered by the compiler registry.
- Upgraded `extension.js` to asynchronous `WebAssembly` instantiation (`mod.default`) for Web Extension Host (`vscode.dev`) compatibility, `doc.version` / `doc.isClosed` race guards, case-insensitive Quick Fix matching (including `#` to `//` comment repair), and UTF-16 astral surrogate range clamping.
- Bundled the unified `frameassembly-wasm` (`3.6.0`) engine featuring `< 1 ms` live validation, protocol-scoped typo hints, Wireshark `4.6.10` `kerberos` / `c1222` / `ipfix` wire fixes, and new PCAP-anonymization modifiers (`dns`/`mdns`/`doh` `flags`, `sip` `header`, `quic` `sni`/`alpn`, `bgp` `withdraw`/`community`, `lldp` `addr`, `radius` `callingid`/`calledid`/`hostname`).

## [3.5.2] - 2026-12-15
- Hardened release publishing workflow isolation (`runner.temp` staging and OIDC `.npmrc` hygiene) and synchronized extension version, WebAssembly validator (`3.5.2`), and dynamic `.vsix` packaging to `3.5.2`.

## [3.5.1] - 2026-12-15
- Updated Rust lockfile dependencies (`autocfg` `1.5.2`, `chrono` `0.4.46`, `cpufeatures` `0.3.2`, and `hybrid-array` `0.4.16`) and synchronized extension version, WebAssembly validator (`3.5.1`), and dynamic `.vsix` packaging to `3.5.1`.

## [3.5.0] - 2026-12-14
- Synchronized extension version, WebAssembly validator (`3.5.0`), and dynamic `.vsix` packaging to `3.5.0`.

## [3.4.2] - 2026-12-09
- Hardened lockstep release packaging and synchronized bundled `frameassembly-wasm` (`3.4.2`), manifests, and `.vsix` to `3.4.2`.

## [3.4.1] - 2026-12-08
- Removed deprecated slogan phrasing and tag metadata from the extension README, manifests, and packaged `.vsix`.
- Synchronized extension version, bundled `frameassembly-wasm` (`3.4.1`), and `.vsix` packaging to `3.4.1`.

## [3.4.0] - 2026-12-06
- Expanded syntax highlighting (`syntaxes/frameassembly.tmLanguage.json`) and bundled `frameassembly-wasm` (`3.4.0`) validation with 60 new Layer 2 through Layer 7 protocols (`1,495` keywords), bringing native support from 146 to 206 protocols (`34` L2, `39` L3, `5` L4, `128` L7):
  - Wave 1 (15 protocols): `cfm`, `eigrp`, `pcep`, `nhrp`, `babel`, `capwap`, `openvpn`, `dccp`, `udplite`, `zabbix`, `dtls`, `icap`, `ocsp`, `portmap`, `bittorrent`.
  - Waves 2–3 L2 & L3 (17 protocols): industrial TSN & Ethernet (`hsr`, `prp`, `mrp`, `epl`, `sercosiii`, `gptp`, `rtag`, `avtp`), campus/SAN links (`mka`, `efmoam`, `fcoe`, `fip`, `udld`, `vtp`, `dtp`), and L3 tunnels/diagnostics (`lspping`, `teredo`).
  - Waves 2–4 L7 (28 protocols): OT/grid/aviation (`ams`, `rtps`, `dlms`, `rgoose`, `pcom`, `lon`, `asterix`), campus/SMB/telemetry (`nbss`, `nbdgm`, `smb1`, `collectd`, `agentx`, `kpasswd`), telecom/5G/SIGTRAN (`m3ua`, `smpp`, `xnap`, `f1ap`, `e1ap`, `x2ap`), and databases/storage/IoT/cloud (`cql`, `drda`, `p9`, `isns`, `srt`, `proxyproto`, `slp`, `zep`, `matter`).
- Added syntax highlighting and validation for universal `transport dccp` and `transport udplite` Layer 7 carriers, TCP-AO (`tcpao`) and Multipath TCP (`mptcp`) options, Seamless BFD (`bfd sbfd`, `flags`) over UDP `7784`, RFC 8762/8972 STAMP (`twamp stamp`, `ssid`, `tlvtype`, `tlvflags`, `tlvvalue`), SOCKS4/SOCKS4a (`socks version 4`), RADIUS CoA/Disconnect (`coarequest`/`coaack`/`coanak`, `disconnectrequest`/`disconnectack`/`disconnectnak` over UDP `3799`), and AMQP 1.0 (`amqp version 1`, `heartbeat`).
- Synchronized extension version, documentation, and `.vsix` packaging to `3.4.0`.

## [3.3.2] - 2026-11-29
- Rebuilt the bundled `frameassembly-wasm` (`3.3.2`) validator without `clap` by target-gating `clap` to non-`wasm32` targets in root `Cargo.toml`.
- Updated the embedded compiler backend with UDP client-port isolation (`client_port_explicit`) so protocol-assigned client source ports (such as `dhcp` `68`/`546` and `mdns` `5353`) do not carry over to subsequent unrelated UDP protocols.
- Synchronized extension version, documentation, and `.vsix` packaging to `3.3.2`.

## [3.3.1] - 2026-11-27
- Rebuilt bundled `frameassembly-wasm` (`3.3.1`) with updated Rust dependencies (`clap` `4.6.10` and `sha2` `0.11.2`) and bumped extension version to `3.3.1`.

## [3.3.0] - 2026-11-25
- Expanded syntax highlighting (`syntaxes/frameassembly.tmLanguage.json`) and bundled `frameassembly-wasm` (`3.3.0`) validation with 65 new Layer 2, Layer 3, and Layer 7 protocols, bringing native support from 81 to 146 protocols (`18` L2, `31` L3, `3` L4, `94` L7) plus `repeat` blocks, `fcs`/`badfcs`, `routeralert`, `badipchecksum`, `tcpmd5`, `tfo`, and `comment` metadata.
- Added a hyphen-aware `wordPattern` to `language-configuration.json` so dashed host identifiers (`fw-dmz-01`) select as whole words without swallowing packet direction arrows (`->`, `<-`).
- Hardened `extension.js` with a dedicated `FrameAssembly` Output channel for WebAssembly load/validation diagnostics, safe EOF squiggle clamping on empty and non-empty trailing lines, and word-boundary guards on Quick Fix replacements so longer or hyphenated identifiers are never clipped.
- Bumped extension version to `3.3.0` and synchronized protocol counts and examples across the extension README and manifest.

## [3.2.2] - 2026-11-23
- Scoped the Quick Fix code action provider to `FrameAssembly` diagnostics (`diagnostic.source === 'FrameAssembly'`) so external linters are left untouched.
- Synchronized bundled `frameassembly-wasm` (`3.2.2`) with SNMPv3 RFC 7860 SHA-2 truncated MAC lengths and default documentation fixes, and bumped extension version to `3.2.2`.

## [3.2.1] - 2026-11-22
- Rebuilt the bundled `frameassembly-wasm` validator and synchronized the extension version with FrameAssembly `3.2.1`.

## [3.2.0] - 2026-11-22
- Added the rounded-square FrameAssembly brand icon (`icon.png`), updated the Marketplace `galleryBanner` background color to `#000000`, and registered the `.frasm` language file icon (`./icons/frasm.svg`).
- Rebuilt the bundled `frameassembly-wasm` validator for `3.2.0` with updated `https://frameassembly-lang.dev/` links.
- Synchronized extension documentation and version with FrameAssembly `3.2.0` (including the `frameassembly update` CLI subcommand).

## [3.1.2] - 2026-11-18
- Updated official website, documentation, and use-case links to https://frameassembly-lang.dev/.
- Synchronized the extension version with FrameAssembly 3.1.2.

## [3.1.1] - 2026-11-17
- Moved the documentation and examples to the official website: guides at https://frameassembly-lang.dev/docs and use cases at https://frameassembly-lang.dev/use-cases.
- Synchronized the extension version with FrameAssembly 3.1.1.

## [3.1.0] - 2026-11-15
- Streamlined the extension into a fast, read-only **Syntax Highlighting + Live WebAssembly Linter** (with 1-click Quick Fix support for lowercase keywords and common modifier typos), removing editor commands, Webview panels, startup popups, snippets, and custom autocomplete bloat.
- Declared explicit `capabilities.untrustedWorkspaces` and `capabilities.virtualWorkspaces` support so syntax highlighting and live linting remain active inside VS Code Restricted Mode and browser editors (`vscode.dev`, `github.dev`).
- Synchronized the embedded WebAssembly validator and `source.frameassembly` TextMate grammar (`report`, `nextheader`, `auth`, and all 81 protocols) with FrameAssembly 3.1.0.

## [3.0.0] - 2026-11-13
- Renamed FrameAssembly source files from `.fasm` to **`.frasm`** across the language registration and Markdown fenced-block highlighting (`frameassembly` and `frasm` blocks), preserving the `source.frameassembly` scope and `text/vnd.frameassembly` MIME type so `.fasm` x86 Flat Assembler and FPGA FASM files never collide.

## [2.0.0] - 2026-11-10
- Added embedded `frameassembly-wasm` live UTF-16 diagnostics and 1-click Quick Fixes across Desktop and Web (`vscode.dev`) Extension Hosts.
- Updated TextMate grammars (`syntaxes/frameassembly.tmLanguage.json` and `syntaxes/frameassembly.markdown.tmLanguage.json`) and `language-configuration.json` to lowercase keyword syntax.

## [1.5.0] - 2026-11-07
- Synchronized with FrameAssembly v1.5.0 release (MAC-only Layer 2 `host` blocks and inline frame statements inside `compile { ... }`).

## [1.4.3] - 2026-11-02
- Added Markdown fenced code block syntax injection (`syntaxes/frameassembly.markdown.tmLanguage.json`).

## [1.3.0] - 2026-10-31
- Extended MAC address TextMate syntax highlighting to support colon-separated (`00:1a:2b:3c:4d:5e`), hyphen-separated (`00-1A-2B-3C-4D-5E`), and Cisco IOS dotted-quad (`001a.2b3c.4d5e`) formats.
- Removed unsupported `/* ... */` block comments, `[...]` bracket auto-closing pairs, and `'...'` single-quote auto-closing pairs from `language-configuration.json`.

## [1.2.1] - 2026-10-28
- Lowered minimum VS Code engine requirement (`engines.vscode`) to `^1.75.0` for compatibility across VS Code, Cursor, Windsurf, VSCodium, and Antigravity IDE.

## [1.0.0] - 2026-10-23
- Initial 1.0 release with syntax highlighting across all 81 native Layer 2 through Layer 7 protocols, IPv4/IPv6/MAC/OID/hex literals, and duration units (`ns`, `us`, `ms`, `s`, `m`).
