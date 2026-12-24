---
title: "FrameAssembly Documentation"
description: "Offline, rootless compiler and reverse decompiler between .frasm code and .pcap/.pcapng captures across 1,175 native L2-L7 protocols."
---

**FrameAssembly** (`v3.8.0`, MIT License) is a language and CLI tool for networking and cybersecurity practitioners who need deterministic `.pcap` and `.pcapng` captures without gluing together ad-hoc packet-crafting scripts or clicking through GUI editors.

Write concise `.frasm` code using plain networking keywords, compile it offline and rootless (no `libpcap` or raw sockets) for Wireshark, `tshark`, `tcpreplay`, Suricata, Zeek, Checkmk, and Zabbix — or reverse existing `.pcap` / `.pcapng` traces back into `.frasm` code to anonymize, edit, and recompile them.

## Why FrameAssembly?

- **1,175 Native Protocols:** `221` Layer 2, `138` Layer 3, `8` Layer 4, and `808` Layer 7 protocols — every one compiles with zero mandatory modifiers (`a -> b <proto>`), including standalone `eth`, `llc`, and `rawip` fallbacks.
- **Two-Way Compilation:** Compile `.frasm` code into classic `.pcap` or nanosecond `.pcapng`, and decompile `.pcap` / `.pcapng` captures back into editable `.frasm` with `frameassembly reverse`.
- **Stateful L4 Tracking:** Automatic 4-tuple TCP `seq`/`acknum` math, reply-port swapping, SCTP `vtag`/`tsn` tracking, and universal `transport sctp|dccp|udplite` carriers.
- **Interactive Redaction:** `frameassembly reverse -c` (`--confidential`) prompts `[Y/n]` per detected category in a terminal so you can sanitize customer captures into auditable `.frasm` before sharing them.
- **Offline & Rootless:** Runs locally with zero elevated privileges, zero raw sockets, and zero `libpcap` dependency.

## A Quick Taste

A complete 3-way TCP handshake plus an HTTP health check:

```frameassembly
host client   { ip 10.0.0.10 mac 00:11:22:33:44:55 }
host firewall {
    ip 10.0.0.1
    mac aa:bb:cc:dd:ee:ff
}

compile {
    client -> firewall tcp syn srcport 51234 dstport 80 win 65535 mss 1460 wait 1ms
    client <- firewall tcp syn ack win 65535 mss 1460 wait 1ms
    client -> firewall tcp ack wait 1ms
    client -> firewall http get uri "/healthz" hosthdr "api.example.com" wait 2ms
    client <- firewall http status 200 reason "OK" body "ok"
}
```

Inspect the packet ladder or compile it straight to a capture:

```bash
frameassembly show test.frasm
frameassembly test.frasm -o test.pcap
frameassembly reverse test.pcap -o edited.frasm
```

## Documentation Map

| Section | Pages |
| :--- | :--- |
| **Getting Started** | [Quickstart](/quickstart) · [CLI Reference](/cli) |
| **Language & Workflows** | [Language Reference](/language) · [Confidential Redaction](/confidential-redaction) · [Recipes](/recipes) |
| **Protocol Reference (1,175)** | [L2 Switching](/protocols/l2-switching-core) · [L2 Industrial & SAN](/protocols/l2-industrial-san-mesh) · [L3 Core & Tunnels](/protocols/l3-core-tunnels) · [L3 Routing](/protocols/l3-routing-multicast) · [L4 Transport](/protocols/l4-transport) · [L7 Classic](/protocols/l7-classic-internet) · [L7 Web & RPC](/protocols/l7-web-api-rpc-security) · [L7 Mail & Auth](/protocols/l7-mail-dir-auth-windows) · [L7 Storage & VCS](/protocols/l7-storage-fs-vcs) · [L7 DB & Cloud](/protocols/l7-databases-brokers-cloud) · [L7 Telemetry](/protocols/l7-telemetry-mgmt-obs) · [L7 Telecom](/protocols/l7-telecom-3gpp-voip) · [L7 OT & Grid](/protocols/l7-industrial-ot-grid) · [L7 IoT & Print](/protocols/l7-iot-wireless-health-print) · [L7 Media & Gaming](/protocols/l7-media-proav-gaming-chat) · [L7 Finance, Aero & ERP](/protocols/l7-finance-aero-enterprise) |
| **Ecosystem & Specs** | [VS Code & WebAssembly](/vscode-and-wasm) · [Containers, Grammars & Dataset](/containers-and-grammars) |

## Format Note

FrameAssembly `.frasm` (`text/vnd.frameassembly`) uses `//` comments, `host` / optional `flow` / `repeat` / `compile` blocks, and `->` / `<-` frame statements. It is unrelated to x86 Flat Assembler (`.fasm`, `;` comments) and FPGA FASM (`#` comments).

## Project Status & License

Released under the [MIT License](https://github.com/SteveWinschel/FrameAssembly/blob/main/LICENSE) — free for personal, academic, and commercial use. FrameAssembly is an open-source hobby project built and maintained by a solo developer on a best-effort basis, with no warranty or SLA.
