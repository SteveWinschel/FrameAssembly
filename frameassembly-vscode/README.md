# FrameAssembly (.frasm v4.0.0) - Syntax Highlighting & Live Linter

[**Try in Browser**](https://frameassembly-lang.dev/) • [**Learn**](https://frameassembly-lang.dev/learn) • [**Documentation**](https://frameassembly-lang.dev/docs) • [**Use Cases**](https://frameassembly-lang.dev/use-cases) • [**Download**](#download) • [**How to use**](#how-to-use) • [**GitHub**](https://github.com/SteveWinschel/FrameAssembly)

Syntax highlighting, editor navigation, and live WebAssembly diagnostics for **FrameAssembly** (`.frasm` v4.0.0) across **1,175 Layer 2–Layer 7 protocols** (`221` L2, `138` L3, `8` L4, `808` L7), built for practitioners generating and editing packet captures for Wireshark, `tshark`, `tcpreplay`, Suricata, Zeek, Checkmk, and Zabbix.

## Features

1. **Syntax Highlighting & Snippets (`.frasm` & Markdown Runbooks):**
   - Highlights `config`, `host`, `flow`, `copies`, `iterations`, and `capture` blocks, scoped `config { mtu; capturestart; typing; modules; random; defaults }` settings, all `16` automatic prelude flows (incl. unified dual-stack `ping` and `tcpreset`), all `15` flow parameter types (`host`, `protocol`, `ip`, `ipv4`, `ipv6`, `cidr`, `netmask`, `mac`, `port`, `vlan`, `duration`, `int`, `string`, `hex`, `oid`), all 1,175 protocols and modifiers, IPv4/IPv6/CIDR/MAC literals, `..`/`/` operators, OIDs, and `wait` durations (`ns`, `us`, `ms`, `s`, `m`, `h`, `d`) via `source.frameassembly` (`text/vnd.frameassembly`).
   - Bundles declarative snippets for `config`, `host`, `flow`, `capture`, `copies`, and `iterations`, plus fenced ```` ```frameassembly ```` and ```` ```frasm ```` highlighting inside Markdown (`markdown.frameassembly.codeblock`).
   - Configures `//` comments, hyphen-aware identifier selection (`fw-dmz-01`), `{...}`/`(...)`/`"..."` pairs, and the `.frasm` icon without colliding with x86 Flat Assembler (`;` comments) or FPGA FASM (`#` comments).
2. **Live WebAssembly Linting, Multi-File Modules & 1-Click Quick Fixes:**
   - Validates `.frasm` code in memory as you type across `config { modules { ... } }` projects (supporting bare names and quoted paths with implicit `.frasm` resolution, dirty open buffers ahead of disk, and reverse-dependency re-validation when a module tab changes) and allows standalone library modules (`0` `capture {}` blocks).
   - Surfaces cross-file errors on the importer's module entry without applying cross-file Quick Fixes to the wrong file, and provides `Ctrl+.` / `Cmd+.` Quick Fixes (`compile` → `capture`, `repeat` → `copies`, `iterate`/`loop` → `iterations`, `maxmtu` → `mtu`, `perhost`/`perconnection`/`perpacket` → `host`/`session`/`packet`, `text` → `string`, `typing static` → `typing explicit`, `ECHO_REQUEST` → `echorequest`, `inner_vlan` → `innervlan`, `sport` → `srcport`, `#` → `//`).
3. **Hover Cards, Outline, Go-to-Definition & Completions:**
   - Displays OSI layer, default transport/port, and valid modifiers on protocol hover; shows signatures and summaries for all `16` automatic prelude flows on Hover and Completion; and reports accurate `random (<cidr>)`, `random (10.0.0.0/24)`, `random (fd00::/64)`, `random (02:xx:xx:xx:xx:xx)`, and `alias -> <other_host>` host Hovers.
   - Populates the Document Outline for `host`, `flow`, and `capture` blocks, jumps to `host` and `flow` definitions (`F12`), and offers context-aware keyword completions.
4. **Restricted Mode & Web Editor Ready:**
   - Runs read-only in memory with zero file writes, shell spawns, or network sockets.
   - Works in VS Code Restricted Mode, `vscode.dev` / `github.dev`, Cursor, Windsurf, VSCodium, and Antigravity.

## Download

- **VS Code Marketplace:** `code --install-extension SteveWinschel.frameassembly-vscode`
- **FrameAssembly CLI (Crates.io):** `cargo install frameassembly`
- **Browser Playground (Nothing to Install):** [**frameassembly-lang.dev**](https://frameassembly-lang.dev/)
- **Prebuilt OS Archives & `.deb` Packages:** [**GitHub Releases**](https://github.com/SteveWinschel/FrameAssembly/releases/latest)

## How to use

Compile `.frasm` files into `.pcap` / `.pcapng`, inspect packet ladders, scaffold new captures, or reverse and sanitize captures (strictly file-based; extensions are inferred automatically when unambiguous; positional output and `-o`/`--output` are mutually exclusive):

```sh
frameassembly new demo                               # creates demo.frasm with default config {} + capture {}
frameassembly demo                                   # compiles demo.frasm -> demo.pcap (or -o demo.pcapng)
frameassembly show demo                              # prints terminal packet ladder (fails closed if 2+ files match)
frameassembly reverse cap                            # decompiles cap.pcap/.pcapng -> cap.frasm
frameassembly reverse -c cap -o sanitized            # interactive [Y/n] 5-category redaction (TTY required; --save-key/--key)
```

Full documentation lives at [**frameassembly-lang.dev/learn**](https://frameassembly-lang.dev/learn) and [**frameassembly-lang.dev/docs**](https://frameassembly-lang.dev/docs).

## Example `.frasm` Workflows

`wait <duration | random>` works both trailing on a frame line (`10ms` default) and standalone between flows or blocks:

```frameassembly
// SNMPv3 authPriv linkDown trap + RFC 5424 Syslog alert (5ms later)
host core_sw { ip 10.10.1.2  mac 001a.2b3c.4d01 }
host zabbix  { ip 10.10.1.50 mac 00:1a:2b:3c:4d:50 }

flow link_down_alert(host sw, host nms) {
    sw -> nms vlan 100 snmp3 trap user "netops" engineid "80001f8880510001" engineboots 5 enginetime 3600 auth sha256 "AuthPass123!" priv aes "PrivPass123!" oid 1.3.6.1.6.3.1.1.5.3 varbind 1.3.6.1.2.1.2.2.1.8.1 int 2 wait 5ms
    sw -> nms vlan 100 syslog facility 16 severity 3 hostname "core-sw-01" app "link" msg "Gi0/1 changed state to down"
}

capture { link_down_alert(core_sw, zabbix) }
```

More recipes for Shadow IT/NDR checks, stateful firewalls, VLAN/QinQ, OT/SCADA, 5G core, and PCAP sanitization live at [**frameassembly-lang.dev/use-cases**](https://frameassembly-lang.dev/use-cases).

## Protocol Coverage (1,175 Native Protocols)

FrameAssembly supports **1,175 protocols** across Layer 2 (`221`: switching, VLAN/QinQ/MPLS, PPPoE/PPP, TSN/redundancy, SAN, IEEE 1722 ACF, MCTP `LINUX_SLL2`, raw `eth`/`llc`), Layer 3 (`138`: ICMP, tunnels, VPNs, routing, MANET, raw `rawip`), Layer 4 (`8`: `tcp`, `udp`, `sctp`, `dccp`, `udplite`, `cltp`, `ipxspx`, `xnsspp`), and Layer 7 (`808`: SNMPv1/v2c/v3, web/TLS/PQC/QUIC/OHTTP/MASQUE, telecom/5G/SIGTRAN/eSIM, ONC-RPC/DCE-RPC/OSI, databases/brokers/VCS, IoT/wireless/GSMTAP, gaming/media, automotive/UAV, and industrial OT/SCADA). See [**frameassembly-lang.dev/docs**](https://frameassembly-lang.dev/docs) for the full field reference.

## License

MIT License. Copyright (c) 2026-2027 [Steve Winschel](https://github.com/SteveWinschel/FrameAssembly).
