---
title: "Quickstart"
description: "Install FrameAssembly v3.7.0 and compile, inspect, and reverse your first .frasm capture offline without root privileges."
---

Every installation path runs offline and rootless with no `libpcap` or raw sockets required, producing classic `.pcap` or nanosecond `.pcapng` captures ready for Wireshark, `tshark`, `tcpreplay`, Suricata, Zeek, Checkmk, and Zabbix.

## Install FrameAssembly

- **Cargo / Crates.io (recommended):** `cargo install frameassembly` (requires Rust `1.89+`, Edition 2024; update anytime with `frameassembly update`).
- **Browser Playground (zero install):** Open [frameassembly-lang.dev](https://frameassembly-lang.dev/) to compile `.frasm` code and reverse captures locally in WebAssembly.
- **macOS & Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.sh | sh
```

- **Windows (PowerShell, no Admin):**

```powershell
irm https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.ps1 | iex
```

- **VS Code Extension:** `code --install-extension SteveWinschel.frameassembly-vscode` (syntax highlighting, live WebAssembly error checking, and 1-click typo Quick Fixes).
- **Offline Archives & `.deb` Packages:** Download platform `.tar.gz`/`.zip` archives, Debian/Ubuntu `.deb` packages, shell completions, and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/SteveWinschel/FrameAssembly/releases/latest).

Verify the installed version:

```bash
frameassembly -V
```

## Write Your First `.frasm` File

Save the following code as `check.frasm`. Every `.frasm` program needs at least one `host` block and one `compile { ... }` block; `flow` and `repeat` are optional.

```frameassembly
host workstation { ip 10.10.20.15 mac 00:50:56:10:20:15 }
host checkmk     { ip 10.10.20.50 mac 00:50:56:10:20:50 }

compile {
    workstation -> checkmk dns query txid 0x1042 qname "alerts.example.net" qtype "a" wait 1ms
    workstation <- checkmk dns response txid 0x1042 qname "alerts.example.net" qtype "a" rdata 10.10.20.50 wait 2ms
    workstation -> checkmk snmp2 trap community "ops" varbind 1.3.6.1.6.3.1.1.4.1.0 oidval 1.3.6.1.6.3.1.1.5.3 wait 5ms
    workstation -> checkmk syslog severity 3 facility 16 msg "uplink ge-0/0/1 linkDown"
}
```

## Inspect, Compile, and Stream

1. Preview the decoded packet ladder without writing anything to disk:

```bash
frameassembly show check.frasm
```

2. Compile to classic `.pcap` (default output is `<input_stem>.pcap`, here `check.pcap`):

```bash
frameassembly check.frasm
```

3. Compile to nanosecond `.pcapng` using `-o` / `--output` (or a positional output path):

```bash
frameassembly check.frasm -o check.pcapng
```

4. Stream `stdin` straight into `tshark` (writes `PCAPNG` to `stdout` when using `-`):

```bash
frameassembly - < check.frasm | tshark -r -
```

## Reverse an Existing Capture

Turn a `.pcap` or `.pcapng` capture back into `.frasm` code:

```bash
frameassembly reverse check.pcap -o reversed.frasm
```

To anonymize a real customer capture interactively before sharing it with a vendor or bug tracker, pass `-c` / `--confidential` in a terminal:

```bash
frameassembly reverse -c customer.pcap -o sanitized.frasm
frameassembly sanitized.frasm -o sanitized.pcap
```

See [Confidential Redaction](/confidential-redaction) for what `-c` covers and what you should still inspect by hand.

## Next Steps

- [CLI Reference](/cli) — All commands, `-o`/`--output`, `-c`/`--confidential`, `-h`/`--help`, `-V`/`--version`, and safety guards.
- [Language Reference](/language) — Lexical rules, `host`/`flow`/`repeat`/`compile`, `wait` timing, L4 state, and cross-layer modifiers.
- [Recipes](/recipes) — Ready-to-compile multi-protocol captures for NMS, IDS/NDR, firewalls, routing, OT/SCADA, and 5G core.
