---
title: "L4 Transport & Session Framing (8)"
description: "FrameAssembly v3.9.0 field-by-field reference for L4 Transport & Session Framing protocols (#360-367)."
---

Complete syntax, wire metadata, and optional modifiers for **8 protocols** (`360–367` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

360. **`tcp`** (IP proto `6`, default `dstport 80`): `tcp [win <u16>] [window <u16>] [urgent <u16>] [mss <u16>] [wscale <u8>] [sackperm] [sackblock <left_u32> <right_u32>] [tsval <u32>] [tsecr <u32>] [tcpmd5 "<hex>"] [tfo "<hex>"] [tcpao "<hex>"] [mptcp "<hex>"] [syn] [ack] [fin] [rst] [psh] [urg] [ece] [cwr]`.
   - Defaults: IP proto `6`, `dstport` `80`, `win`/`window` `65535`, `syn` when empty (or `psh` + `ack` when `payload`/`hexpayload` is present); `sackblock` and distinct TCP flags are repeatable, and `tcpmd5`/`tfo`/`tcpao`/`mptcp` take quoted even-length hex.
361. **`udp`** (IP proto `17`, default `dstport 80`): `udp`.
   - Defaults: IP proto `17`, `srcport` `12345`, `dstport` `80`, empty payload, valid RFC 768 UDP checksum (override via `srcport`, `dstport`, `payload`/`hexpayload`, `nochecksum`, or `badchecksum`).
362. **`sctp`** (IP proto `132`, CRC-32c): `sctp [vtag <u32>] [stream <u16>] [ssn <u16>] [ppid <u32>] [tsn <u32>] [chunk <data|init|initack|sack|heartbeat|heartbeatack|abort|shutdown|shutdownack|shutdowncomplete|cookieecho|cookieack>] [data] [init] [initack] [sack] [heartbeat] [heartbeatack] [abort] [shutdown] [shutdownack] [shutdowncomplete] [cookieecho] [cookieack]`.
   - Defaults: IP proto `132`, `dstport` `80`, `init` chunk (or `data` when payload is set), `vtag` `0` (auto-tracked per association), `tsn` `1000`, `stream` `0`, `ssn` `0`, `ppid` `0`, Castagnoli CRC-32c.
363. **`dccp`** (IP proto `33`, default `dstport 80`): `dccp [servicecode <u32>] [seq <u48>] [acknum <u48>] [ccval <0..15>] [cscov <0..15>] [resetcode <u8>] [request] [response] [data] [ack] [dataack] [closereq] [close] [reset] [sync] [syncack]`.
   - Defaults: IP proto `33`, `dstport` `80`, `request` (or `data` with payload), 48-bit `seq` `1000`, `acknum` `0`, `servicecode` `0`, `ccval` `0`, `cscov` `0`, `resetcode` `0`.
364. **`udplite`** (IP proto `136`, default `dstport 80`): `udplite [coverage <0|8..65535>]`.
   - Defaults: IP proto `136`, `dstport` `80`, `coverage` `0` (full packet; values `1..7` are invalid per RFC 3828).
365. **`cltp`** (IP proto `29`, ISO 8602 / X.234, IP proto 29, UD TPDU 0x40 — ISO 8602 Connectionless Transport Protocol): `cltp [li <u8>] [tpdu <u8>]`.
   - Defaults: `li` `1`, `tpdu` `64`.
366. **`ipxspx`** (EtherType `0x8137`, Novell IPX/SPX, IPX Packet Type 5 — Novell Sequenced Packet Exchange): `ipxspx [connctrl <u8>] [srcconn <u16>] [dstconn <u16>]`.
   - Defaults: `srcconn` `1`, `dstconn` `2`.
367. **`xnsspp`** (EtherType `0x0600`, Xerox Network Systems SPP, IDP Packet Type 5 — Xerox XNS Sequenced Packet Protocol): `xnsspp [connctrl <u8>] [srcconn <u16>] [dstconn <u16>]`.
   - Defaults: `srcconn` `1`, `dstconn` `2`.
