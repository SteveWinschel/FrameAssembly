# FrameAssembly (.frasm v4.0.0) - Syntax Highlighting & Live Linter

[**Try in Browser**](https://frameassembly-lang.dev/) • [**Learn**](https://frameassembly-lang.dev/learn) • [**Documentation**](https://frameassembly-lang.dev/docs) • [**Use Cases**](https://frameassembly-lang.dev/use-cases) • [**Crates.io (`cargo install frameassembly`)**](https://crates.io/crates/frameassembly) • [**GitHub**](https://github.com/SteveWinschel/FrameAssembly)

Syntax highlighting, editor navigation, and live WebAssembly diagnostics for **FrameAssembly** (`.frasm` v4.0.0) across **1,175 Layer 2–Layer 7 protocols** (`221` L2, `138` L3, `8` L4, `808` L7), built for practitioners generating and editing packet captures for Wireshark, `tshark`, `tcpreplay`, Suricata, Zeek, Checkmk, and Zabbix.

## Features

1. **Syntax Highlighting & Snippets (`.frasm` & Markdown Runbooks):**
   - Highlights `config`, `host`, `flow`, `repeat`, `iterate`, `sweep`, and `compile` blocks, `use`/`import`/`random` directives, all `16` built-in stdlib flows, all 1,175 protocols and modifiers, IPv4/IPv6/CIDR/MAC literals, `..`/`/` operators, OIDs, and `wait` durations (`ns`, `us`, `ms`, `s`, `m`) via `source.frameassembly` (`text/vnd.frameassembly`).
   - Bundles declarative snippets for `config`, `host`, `flow`, `compile`, `repeat` (exact byte+wait copies), `iterate` (stateful re-execution), and `sweep` (single-range iteration), plus fenced ```` ```frameassembly ```` and ```` ```frasm ```` highlighting inside Markdown (`markdown.frameassembly.codeblock`).
   - Configures `//` comments, hyphen-aware identifier selection (`fw-dmz-01`), `{...}`/`(...)`/`"..."` pairs, and the `.frasm` icon without colliding with x86 Flat Assembler (`;` comments) or FPGA FASM (`#` comments).
2. **Live WebAssembly Linting, Multi-File Imports & 1-Click Quick Fixes:**
   - Validates `.frasm` code in memory as you type across multi-file `import "<path.frasm>"` projects (reading dirty open buffers ahead of disk and re-validating open importers when a library tab changes) and allows standalone library files (`0` `compile {}` blocks) without EOF errors.
   - Surfaces compiler warnings as yellow `DiagnosticSeverity.Warning` squiggles (e.g. stateful TCP/SCTP `repeat` blocks recommending `iterate`), keeps cross-file errors on the importer's `import` span without applying cross-file Quick Fixes to the wrong file, and provides `Ctrl+.` / `Cmd+.` Quick Fixes (`repeat` → `iterate`, `loop` → `iterate`, `ECHO_REQUEST` → `echorequest`, `inner_vlan` → `innervlan`, `sport` → `srcport`, `#` → `//`).
3. **Hover Cards, Outline, Go-to-Definition & Completions:**
   - Displays OSI layer, default transport/port, and valid modifiers on hover.
   - Populates the Document Outline for `host`, `flow`, and `compile` blocks, jumps to `host` and `flow` definitions (`F12`), and offers context-aware keyword completions.
4. **Restricted Mode & Web Editor Ready:**
   - Runs read-only in memory with zero file writes, shell spawns, or network sockets.
   - Works in VS Code Restricted Mode, `vscode.dev` / `github.dev`, Cursor, Windsurf, VSCodium, and Antigravity.

## Companion CLI

Install the `frameassembly` CLI to compile `.frasm` files into `.pcap` / `.pcapng`, inspect packet ladders, or reverse and sanitize captures (file-based; positional output and `-o`/`--output` are mutually exclusive):

```sh
cargo install frameassembly
frameassembly demo.frasm                            # writes demo.pcap
frameassembly demo.frasm -o demo.pcapng             # writes PCAPNG (or positional: frameassembly demo.frasm demo.pcapng)
frameassembly show demo.frasm                       # prints terminal packet ladder (zero disk writes)
frameassembly reverse cap.pcap -o cap.frasm         # decompiles capture (or positional: frameassembly reverse cap.pcap cap.frasm)
frameassembly reverse -c cap.pcap -o sanitized.frasm # interactive [Y/n] 5-category redaction (TTY required)
```

Prebuilt OS archives and `.deb` packages live on [**GitHub Releases**](https://github.com/SteveWinschel/FrameAssembly/releases/latest); full CLI options live at [**frameassembly-lang.dev/docs**](https://frameassembly-lang.dev/docs).

## Example `.frasm` Workflows

`wait <duration>` sets the delay after a frame is sent (`10ms` default when omitted), so the final frame needs no trailing `wait`:

```frameassembly
// SNMPv3 authPriv linkDown trap + RFC 5424 Syslog alert (5ms later)
host core_sw { ip 10.10.1.2  mac 001a.2b3c.4d01 }
host zabbix  { ip 10.10.1.50 mac 00:1a:2b:3c:4d:50 }

flow link_down_alert(sw, nms) {
    sw -> nms vlan 100 snmp3 trap user "netops" engineid "80001f8880510001" engineboots 5 enginetime 3600 auth sha256 "AuthPass123!" priv aes "PrivPass123!" oid 1.3.6.1.6.3.1.1.5.3 varbind 1.3.6.1.2.1.2.2.1.8.1 int 2 wait 5ms
    sw -> nms vlan 100 syslog facility 16 severity 3 hostname "core-sw-01" app "link" msg "Gi0/1 changed state to down"
}

compile { link_down_alert(core_sw, zabbix) }
```

More recipes for Shadow IT/NDR checks, stateful firewalls, VLAN/QinQ, OT/SCADA, 5G core, and PCAP sanitization live at [**frameassembly-lang.dev/use-cases**](https://frameassembly-lang.dev/use-cases).

## Protocol Coverage (1,175 Native Protocols)

FrameAssembly supports **1,175 protocols** across Layer 2 (`221`: switching, VLAN/QinQ/MPLS, PPPoE/PPP, TSN/redundancy, SAN, IEEE 1722 ACF, MCTP `LINUX_SLL2`, raw `eth`/`llc`), Layer 3 (`138`: ICMP, tunnels, VPNs, routing, MANET, raw `rawip`), Layer 4 (`8`: `tcp`, `udp`, `sctp`, `dccp`, `udplite`, `cltp`, `ipxspx`, `xnsspp`), and Layer 7 (`808`: SNMPv1/v2c/v3, web/TLS/PQC/QUIC/OHTTP/MASQUE, telecom/5G/SIGTRAN/eSIM, ONC-RPC/DCE-RPC/OSI, databases/brokers/VCS, IoT/wireless/GSMTAP, gaming/media, automotive/UAV, and industrial OT/SCADA). See [**frameassembly-lang.dev/docs**](https://frameassembly-lang.dev/docs) for the full field reference.

## License

MIT License. Copyright (c) 2026 [Steve Winschel](https://github.com/SteveWinschel/FrameAssembly).
