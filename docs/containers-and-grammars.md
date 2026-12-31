---
title: "Containers, Grammars & Dataset"
description: "PCAP/PCAPNG container rules, 22 normalized reverse linktypes (23 DLT codes), transport override matrix, formal .frasm grammars, and the 60,000-row AI dataset corpus."
---

This page summarizes how FrameAssembly reads and writes packet capture containers, handles transport overrides, publishes formal grammars and AI context bundles, and organizes its in-repo AI dataset corpus.

## Capture Container Serialization (Output)

- **Linktype & snaplen:** Emits Ethernet II (`LINKTYPE_ETHERNET` `1`) frames — or `LINUX_SLL2` (`276`, `ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) for `mctp`, `mctpc`, `pldm`, `spdm`, and `nvmemi` using multi-IDB `.pcapng` when mixed (`ETHERNET` IDB `0`, `LINUX_SLL2` IDB `1`) — with a `262,144`-byte (`256 KiB`) snaplen in little-endian byte order. Classic `.pcap` rejects mixed linktypes with a hint to use `.pcapng`.
- **Classic `.pcap` precision:** Writes microsecond libpcap headers when every timestamp aligns to whole microseconds, and switches automatically to nanosecond libpcap headers when any `wait` uses sub-microsecond precision.
- **Nanosecond `PCAPNG`:** Writes a Section Header Block, an Ethernet Interface Description Block (`if_tsresol` `9`), a `NameResolutionBlock` for custom-named `host` IP mappings (skipping synthetic `host1`/`host2` labels), and Enhanced Packet Blocks carrying `comment "<str>"` options.

## Reverse Decompiler Input Support

- **Containers:** Reads classic microsecond/nanosecond `libpcap` (both endiannesses) and `PCAPNG` (`SectionHeaderBlock`, `InterfaceDescriptionBlock` decimal/binary `IfTsResol` and signed `IfTsOffset`, `EnhancedPacketBlock`, `SimplePacketBlock`, `PacketBlock`), stripping 60/64-byte Ethernet zero padding and 4-byte FCS trailers.
- **22 normalized linktypes (`23` DLT codes):** `ETHERNET` (`1`), `RAW` (`101`), `IPV4` (`228`), `IPV6` (`229`), `LINUX_SLL` (`113`), `LINUX_SLL2` (`276`), `NULL` (`0`), `LOOP` (`108`), `PKTAP` (`149`/`258`), `NFLOG` (`239`), `PFLOG` (`117`), `ENC` (`109`), `IPNET` (`226`), `PPP` (`9`), `PPP_HDLC` (`50`), `PPP_ETHER` (`51`), `C_HDLC` (`104`), `IEEE802_11` (`105`), `RADIOTAP` (`127`), `PRISM` (`119`), `AVS` (`163`), and `PPI` (`192`). L3-only linktypes omit synthetic `mac` fields on `host<N>`.
- **Structural fidelity:** Standalone `eth`/`llc`/`rawip` fallbacks (zero synthetic `vlan 1`/`udp`), true-protocol non-initial IP fragments (`fragoffset > 0`), 32-bit IPv6 Fragment ID (`ipid`), OS NIC TX `CHECKSUM_PARTIAL` offload seed normalization with warning, multi-chunk SCTP unbundling, exact length-delimited coalesced TCP record unbundling (`TLS`, `BGP`, `Diameter`, `OpenFlow`, `TPKT`, `Modbus/TCP`), full `u64` nanosecond `wait` precision, snaplen-truncation & out-of-order timestamp warnings, and `> 64 KiB` TSO/GRO TCP super-frame splitting (`<= 64,000B`, `wait 0ms`). Under `reverse -c` **only**, IPv6 Solicited-Node Multicast (`ff02::1:ffXX:XXXX` / `33:33:ff:XX:XX:XX`) updates its bottom 24 bits to match the anonymized target IPv6; plain `reverse` stays 100% lossless.
- **Native CLI streaming vs WASM caps:** The native CLI (`compile`, `reverse`, `reverse -c`, `show`) streams directly to/from disk with **no built-in frame or file-size limit**, `256 KiB` (`262,144` B) snaplen, atomic temp-file renames, and shared deterministic LRU eviction across `tcp_connections`, `sctp_associations`, and `perconnection` state. `frameassembly-wasm` retains browser safety guardrails: `4 MiB` `.frasm` source, `64 MiB` `reverse_pcap` input, `100,000` frames, and `256 MiB` wire output ceiling.

## Transport Override & Port-Selection Matrix

| Rule Category | Covered Protocols & Wire Behavior |
| :--- | :--- |
| **Universal `transport sctp\|dccp\|udplite`** | Accepted by all `808` L7 protocols. `26` native `L7Sctp` protocols default to SCTP without override, and `26` protocols carry non-zero default PPIDs (all `L7Sctp` except `sgsap`, plus `diameter` `46`). `dccp` sends DCCP `Data` packets (IP proto `33`); `udplite` sends UDP-Lite datagrams (IP proto `136`). |
| **Dual `transport tcp\|udp` (`98`)** | Complete list (`3` L3 + `95` L7 incl. `masque`, `uds`, `xcp`) in [`llms-full.txt` Section 5](https://frameassembly-lang.dev/llms-full.txt) (incl. `ldp`, `openvpn`, `dlep`, `dns`, `sip`, `syslog`, `kerberos`, `nfs`, `modbus`, `dnp3`, `ethernetip`, `ldap`, `snmp1`–`snmp3`, `radius`, `coap`, `mqtt`, `kafka`, `mssql`, `matter`). |
| **`transport udp` Overrides (`6`)** | `profinet` (`0x8892` → UDP `34964`), `ethercat` (`0x88A4` → UDP `34980`), `ipx` (`0x8137` → UDP `213`), `ecpri` (`0xAEFE` → UDP `44798`), `slmp` (`0x88D1` → UDP `5007`), and `l2tp` v3 (IP proto `115` → UDP `1701`). |
| **Operation-Driven Port Switches** | `snmp1..3` (`161` query vs `162` `trap`/`inform`/`report`), `ptp` (`319` event vs `320` general), `radius` (`1812` auth vs `1813` acct vs `3799` CoA/Disconnect), `h323` (`1720` H.225 vs `1719` RAS), `ethernetip` (`44818` TCP vs `2222` UDP), `lisp` (`4341` data vs `4342` control), `hsrp` (`1985` v1 vs `2029` v2), `rip` (`520` v4 vs `521` v6), `dhcp` (`68->67` v4 vs `546->547` v6), `bfd` (`3784` vs `7784` `sbfd`), `capwap` (`5246` ctrl vs `5247` `data`), `zabbix` (`10050` passive vs `10051` active/sender). |

## Formal Grammars & AI Context Files

- [ISO/IEC 14977 EBNF (`grammar.ebnf`)](https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/grammar.ebnf) — Formal `v4.0.0` `.frasm` syntax grammar (`config`, `host`, typed `flow`, `repeat`/`iterate`/`sweep`, `..` ranges, `/` CIDR, `random`, single-dot IPv6 constraint).
- [GGML BNF (`frameassembly.gbnf`)](https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/frameassembly.gbnf) — Constrained-decoding grammar for `llama.cpp` and `XGrammar` (newline-terminated `//` comments).
- [Lark Earley CFG (`frameassembly.lark`)](https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/frameassembly.lark) — Earley context-free grammar for `llguidance` and Lark-based engines.
- [AI Discovery Index (`llms.txt`)](https://frameassembly-lang.dev/llms.txt), [Compact Vibecoding Prompt (`llms-small.txt`)](https://github.com/SteveWinschel/FrameAssembly/blob/main/llms-small.txt), and [Full Prompt Reference (`llms-full.txt`)](https://frameassembly-lang.dev/llms-full.txt) — 3-tier prompt context from quick index to `~12K–15K`-token core prompt to all `1,175` protocol signatures.
- [Typed Protocol Catalog (`datasets/protocols.json`)](https://github.com/SteveWinschel/FrameAssembly/blob/main/datasets/protocols.json) — Machine-readable JSON schema for all `1,175` protocols (OSI layer, transport rules, modifier arities/placeholders, and wire defaults).

## In-Repo Dataset Corpus (`datasets/` & `contrib/datasets/`)

For supervised fine-tuning (SFT), preference optimization (DPO), verifiable reinforcement learning (RLVR), constrained decoding, and evaluation work, the repository tracks a compiler-verified `60,000`-record, `7`-config / `13`-split corpus in `datasets/` (kept separate from the `docs/` Docs7 site and excluded from Crates.io packaging) alongside its deterministic generator, verifier, and reward tooling in `contrib/datasets/` (`1,175/1,175` protocol modifier synthesis and stratified recall in every individual split with `0` cross-split leakage):

- **`datasets/data/text_to_frasm/`** (`train` / `test` JSONL) — Practitioner prompts paired with verified `.frasm` programs, packet ladders, frame hex, and native 3-turn and 5-turn multi-turn ChatML `messages` across all `1,175` protocols.
- **`datasets/data/pcap_decompile_and_redact/`** (`train` / `test` JSONL) — Reversed captures paired with confidential inventories, redacted `.frasm` output, and native ChatML `messages`.
- **`datasets/data/compiler_dpo_repair/`** (`train` / `test` JSONL) — Valid `chosen` programs paired with protocol-specific modifier-hallucination `rejected` drafts and real compiler diagnostics (`compiler_help`).
- **`datasets/data/frasm_edit_and_refactor/`** (`train` / `test` JSONL) — Baseline `.frasm` programs paired with targeted editing instructions, refactored `.frasm` outputs, and native 3-turn and 5-turn multi-turn ChatML `messages`.
- **`datasets/data/wire_hex_to_frasm_and_summary/`** (`train` / `test` JSONL) — Raw wire frame hex paired with packet-ladder summaries, decompiled `.frasm` programs, and native ChatML `messages`.
- **`datasets/data/rlvr_verifiable_tasks/`** (`train` / `test` JSONL) — Verifiable reinforcement-learning prompts and structural/wire constraint specs paired with graded partial-credit (`0.0..1.0`) `contrib/datasets/rlvr_reward.py` (`format_reward_func` and `frasm_compiler_reward_func`) for Hugging Face TRL `GRPOTrainer`.
- **`datasets/data/eval_benchmark/`** (`test` JSONL) — Held-out evaluation tasks covering every protocol and multi-protocol workflow.
- **Metadata, schema & grammars:** `datasets/` ships a Dataset Card (`README.md`), `datasets/protocols.json` (`1,175`-protocol JSON schema), MLCommons Croissant `1.0` with RAI metadata (`croissant.json`), Kaggle (`dataset-metadata.json`), Zenodo (`.zenodo.json`), `CITATION.cff`, `LICENSE`, and copied formal grammars under `datasets/grammars/`.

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
