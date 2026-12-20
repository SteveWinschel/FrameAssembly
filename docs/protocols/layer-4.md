---
title: "Layer 4 Transport Protocols (74–78)"
description: "Complete FrameAssembly v3.7.0 syntax, header options, checksums, and universal L7 carrier rules for all 5 native Layer 4 protocols."
---

FrameAssembly includes **5 native Layer 4 transport protocols** (entries `74–78` of `206`).

- **IP hosts required**: Both endpoints must declare `ip` (IPv4 or IPv6, never mixed in one statement).
- **Transport defaults**: IP protocol numbers are `6` (`tcp`), `17` (`udp`), `132` (`sctp`), `33` (`dccp`), and `136` (`udplite`). All 5 default to client `srcport 12345` and server `dstport 80`, tracking bidirectional port swaps across `->` and `<-` within the same endpoint pair.
- **Stateful TCP & universal L7 carriers**: Raw `tcp` and L7-over-TCP share 4-tuple sequence/acknowledgment tracking (initial `seq 1000`, `win 64240`, `SYN`/`FIN` advance by `1`, payloads advance by exact byte length, `FIN`/`RST` closes the tuple). Every one of the `128` Layer 7 protocols also accepts `transport sctp`, `transport dccp`, or `transport udplite`.
- **Zero mandatory modifiers**: Every protocol compiles as `a -> b <proto>` with no required fields.
- **Built-in casing & wrappers**: Built-in keywords are strictly lowercase `[a-z0-9]+`. Optional modifiers include `badchecksum` (all 5 transports), `nochecksum` (UDP only), `wait`, `comment`, `ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `vlan`, `qinq`, `mpls`, `fcs`, `badfcs`, `payload`, and `hexpayload`.

| Protocol | IP Proto | Default Ports | Checksum | Universal L7 Carrier |
| :--- | :--- | :--- | :--- | :--- |
| `tcp` | `6` | `12345 -> 80` | RFC 9293 pseudo-header | TCP-default / dual L7 protocols |
| `udp` | `17` | `12345 -> 80` | RFC 768 (`nochecksum` sets `0x0000`) | UDP-default / dual L7 protocols |
| `sctp` | `132` | `12345 -> 80` | CRC-32c | `transport sctp` on all 128 L7 protocols |
| `dccp` | `33` | `12345 -> 80` | RFC 4340 | `transport dccp` on all 128 L7 protocols |
| `udplite` | `136` | `12345 -> 80` | RFC 3828 partial `coverage` | `transport udplite` on all 128 L7 protocols |

## Layer 4 Protocols (`74–78`)

74. **`tcp`** (IP proto `6`, default `dstport 80`): `tcp [syn|ack|fin|rst|psh|urg|ece|cwr...] [srcport <u16>] [dstport <u16>] [seq <u32>] [acknum <u32>] [win|window <u16>] [urgent <u16>] [mss <u16>] [wscale <u8>] [sackperm] [sackblock <u32> <u32>] [tsval <u32>] [tsecr <u32>] [tcpmd5 "<hex>"] [tfo "<hex>"] [tcpao "<hex>"] [mptcp "<hex>"]`.
    - Repeatable: distinct TCP flags and `sackblock <left> <right>`; `tcpao` encodes RFC 5925 Kind `29` and `mptcp` encodes RFC 8684 Kind `30`; defaults: `srcport 12345`, `seq 1000`, `win 64240`.
75. **`udp`** (IP proto `17`, default `dstport 80`): `udp [srcport <u16>] [dstport <u16>] [nochecksum] [payload "<str>"] [hexpayload "<hex>"]`.
    - Defaults: `srcport 12345`, valid UDP length + checksum (`0x0000` only when `nochecksum` set).
76. **`sctp`** (IP proto `132`, CRC-32c): `sctp [data|init|initack|sack|heartbeat|heartbeatack|abort|shutdown|shutdownack|shutdowncomplete|cookieecho|cookieack|chunk <str>] [srcport <u16>] [dstport <u16>] [vtag <u32>] [tsn <u32>] [stream <u16>] [ssn <u16>] [ppid <u32>]`.
    - Universal `transport sctp`: supported on all 128 L7 protocols with auto-tracked `vtag`/`tsn` and PPID defaults (`60` `ngap`, `18` `s1ap`, `46` `diameter`, `3` `m3ua`, `61` `xnap`, `62` `f1ap`, `64` `e1ap`, `27` `x2ap`, `0` all other `transport sctp` flows).
77. **`dccp`** (IP proto `33`, default `dstport 80`): `dccp [request|response|data|ack|dataack|closereq|close|reset|sync|syncack] [srcport <u16>] [dstport <u16>] [servicecode <u32>] [seq <0..0xffffffffffff>] [acknum <0..0xffffffffffff>] [ccval <0..15>] [cscov <0..15>] [resetcode <u8>]`.
    - Bounds & universal carrier: 48-bit `seq`/`acknum`, `ccval`/`cscov` `0..=15`; universal `transport dccp` wraps any of the 128 L7 protocols in DCCP `Data` packets.
78. **`udplite`** (IP proto `136`, default `dstport 80`): `udplite [srcport <u16>] [dstport <u16>] [coverage <0|8..65535>] [payload "<str>"] [hexpayload "<hex>"]`.
    - Bounds & universal carrier: `coverage` rejects `1..=7` and `nochecksum` is rejected; universal `transport udplite` wraps any of the 128 L7 protocols in UDP-Lite headers.

## Example

Standalone TCP handshake with options (`tcpao`, `mptcp`, `sackblock`), UDP `nochecksum`, SCTP `data`, DCCP `request`, and UDP-Lite partial checksum `coverage`:

```frameassembly
host cli { ip 10.50.0.11 }
host srv { ip 10.50.0.22 }

compile {
    cli -> srv tcp syn srcport 54000 dstport 8443 win 65535 mss 1460 wscale 7 sackperm tsval 100 tsecr 0 tcpao "aabbccddeeff001122334455" wait 1ms
    cli <- srv tcp syn ack win 65535 mss 1460 wscale 7 sackperm tsval 500 tsecr 100 wait 1ms
    cli -> srv tcp ack mptcp "0000" sackblock 1000 1460 wait 1ms
    cli -> srv udp srcport 54001 dstport 9000 nochecksum payload "no-udp-crc" wait 1ms
    cli -> srv sctp data srcport 54002 dstport 9001 vtag 0x11223344 tsn 1 stream 0 ssn 0 ppid 60 payload "sctp-msg" wait 1ms
    cli -> srv dccp request srcport 54003 dstport 9002 servicecode 0x48545450 ccval 2 wait 1ms
    cli -> srv udplite srcport 54004 dstport 9003 coverage 12 payload "partial-crc"
}
```
