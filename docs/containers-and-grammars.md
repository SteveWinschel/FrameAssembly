---
title: "Containers, Grammars & Dataset"
description: "PCAP/PCAPNG container rules, 8 reverse linktypes, transport override matrix, formal .frasm grammars, and the in-repo AI dataset corpus."
---

This page summarizes how FrameAssembly reads and writes packet capture containers, handles transport overrides, publishes formal grammars for constrained decoding, and organizes its in-repo AI dataset corpus.

## Capture Container Serialization (Output)

- **Linktype & snaplen:** Emits Ethernet II (`LINKTYPE_ETHERNET`) frames with a `262,144`-byte (`256 KiB`) snaplen in little-endian byte order.
- **Classic `.pcap` precision:** Writes microsecond libpcap headers when every timestamp aligns to whole microseconds, and switches automatically to nanosecond libpcap headers when any `wait` uses sub-microsecond precision.
- **Nanosecond `PCAPNG`:** Writes a Section Header Block, an Ethernet Interface Description Block (`if_tsresol` `9`), a `NameResolutionBlock` for custom-named `host` IP mappings (skipping synthetic `host1`/`host2` labels), and Enhanced Packet Blocks carrying `comment "<str>"` options.

## Reverse Decompiler Input Support

- **Containers:** Reads classic microsecond/nanosecond `libpcap` (both endiannesses) and `PCAPNG` (`SectionHeaderBlock`, `InterfaceDescriptionBlock` decimal/binary `IfTsResol` and signed `IfTsOffset`, `EnhancedPacketBlock`, `SimplePacketBlock`, `PacketBlock`), stripping 60/64-byte Ethernet zero padding and 4-byte FCS trailers.
- **8 normalized linktypes:** `ETHERNET`, `RAW` (IPv4/IPv6 version-nibble detection), `IPV4`, `IPV6`, `LINUX_SLL` (`tcpdump -i any` v1), `LINUX_SLL2` (`tcpdump -i any` v2), `NULL` (BSD loopback), and `LOOP` (OpenBSD loopback). L3-only linktypes omit synthetic `mac` fields on `host<N>`.
- **Resource caps:** Up to `256 MiB` input stream size, `256 KiB` (`262,144` B) per-frame snaplen, and `100,000` frames per capture.

## Transport Override & Port-Selection Matrix

| Rule Category | Covered Protocols & Wire Behavior |
| :--- | :--- |
| **Universal `transport sctp\|dccp\|udplite`** | Accepted by all `128` L7 protocols. `sctp` defaults PPID to `60` (`ngap`), `18` (`s1ap`), `3` (`m3ua`), `61` (`xnap`), `62` (`f1ap`), `64` (`e1ap`), `27` (`x2ap`), `46` (`diameter`), and `0` otherwise. `dccp` sends DCCP `Data` packets (IP proto `33`); `udplite` sends UDP-Lite datagrams (IP proto `136`). |
| **Dual `transport tcp\|udp` (`45`)** | `ldp` (L3, `646`), `openvpn` (L3, `1194`), `dns` (`53`), `llmnr` (`5355`), `sip` (`5060`), `syslog` (`514`), `kerberos` (`88`), `nfs` (`2049`), `memcached` (`11211`), `modbus` (`502`), `dnp3` (`20000`), `ethernetip` (`44818`/`2222`), `ldap` (`389`), `snmp1`/`snmp2`/`snmp3` (`161`/`162`), `radius` (`1812`/`1813`/`3799`), `coap` (`5683`), `mqtt` (`1883`), `rtsp` (`554`), `ntp` (`123`), `twamp` (`862`), `rocplus` (`4000`), `bsap` (`1234`), `synchrophasor` (`4712`), `hartip` (`5094`), `fins` (`9600`), `melsec` (`5000`), `someip` (`30490`), `doip` (`13400`), `c1222` (`1153`), `turn` (`3478`), `h323` (`1720`/`1719`), `mgcp` (`2427`), `mssql` (`1433`), `kafka` (`9092`), `portmap` (`111`), `ams` (`48898`), `dlms` (`4059`), `asterix` (`8600`), `agentx` (`705`), `kpasswd` (`464`), `isns` (`3205`), `slp` (`427`), `matter` (`5540`). |
| **`transport udp` Overrides (`3`)** | `profinet` (`0x8892` → UDP `34964`), `ethercat` (`0x88A4` → UDP `34980`), `l2tp` v3 (IP proto `115` → UDP `1701`). |
| **Operation-Driven Port Switches** | `snmp1..3` (`161` query vs `162` `trap`/`inform`/`report`), `ptp` (`319` event vs `320` general), `radius` (`1812` auth vs `1813` acct vs `3799` CoA/Disconnect), `h323` (`1720` H.225 vs `1719` RAS), `ethernetip` (`44818` TCP vs `2222` UDP), `lisp` (`4341` data vs `4342` control), `hsrp` (`1985` v1 vs `2029` v2), `rip` (`520` v4 vs `521` v6), `dhcp` (`68->67` v4 vs `546->547` v6), `bfd` (`3784` vs `7784` `sbfd`), `capwap` (`5246` ctrl vs `5247` `data`), `zabbix` (`10050` passive vs `10051` active/sender). |

## Formal Grammars & AI Context Files

- [ISO/IEC 14977 EBNF (`grammar.ebnf`)](https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/grammar.ebnf) — Formal `.frasm` syntax grammar.
- [GGML BNF (`frameassembly.gbnf`)](https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/frameassembly.gbnf) — Constrained-decoding grammar for `llama.cpp` and `XGrammar`.
- [Lark Earley CFG (`frameassembly.lark`)](https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/frameassembly.lark) — Earley context-free grammar for `llguidance` and Lark-based engines.
- [AI Discovery Index (`llms.txt`)](https://frameassembly-lang.dev/llms.txt) and [Full Prompt Reference (`llms-full.txt`)](https://frameassembly-lang.dev/llms-full.txt) — Compact index and full 206-protocol prompt bundle.

## In-Repo Dataset Corpus (`datasets/` & `contrib/datasets/`)

For fine-tuning, constrained decoding, and evaluation work, the repository tracks a compiler-verified corpus in `datasets/` (kept separate from the `docs/` Docs7 site and excluded from Crates.io packaging) alongside its deterministic generator and validation tooling in `contrib/datasets/`:

- **`datasets/data/text_to_frasm/`** (`train` / `test` JSONL) — Practitioner prompts paired with verified `.frasm` programs, packet ladders, and frame hex across all `206` protocols.
- **`datasets/data/pcap_decompile_and_redact/`** (`train` / `test` JSONL) — Reversed captures paired with confidential inventories and redacted `.frasm` output.
- **`datasets/data/compiler_dpo_repair/`** (`train` / `test` JSONL) — Valid `chosen` programs paired with failing `rejected` drafts and real compiler diagnostics.
- **`datasets/data/eval_benchmark/`** (`test` JSONL) — Held-out evaluation tasks covering every protocol and multi-protocol workflow.
- **Metadata & grammars:** `datasets/` ships a Dataset Card (`README.md`), MLCommons Croissant `1.0` (`croissant.json`), Kaggle (`dataset-metadata.json`), Zenodo (`.zenodo.json`), `CITATION.cff`, `LICENSE`, and copied formal grammars under `datasets/grammars/`.

## Minimal Cross-Transport Example

```frameassembly
host client { ip 10.60.0.10 }
host server { ip 10.60.0.20 }

compile {
    client -> server dns query txid 0x2201 qname "lab.example.net" qtype "a" transport tcp wait 1ms
    client -> server ntp vn 4 mode 3 transport udplite wait 1ms
    client -> server syslog severity 6 msg "transport check" transport sctp
}
```
