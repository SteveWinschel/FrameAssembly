---
title: "L7 Classic Internet & Naming (27)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Classic Internet & Naming protocols (#368-394)."
---

Complete syntax, wire metadata, and optional modifiers for **27 protocols** (`368–394` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

368. **`dns`** (UDP/TCP `53`, default UDP): `dns [txid <u16>] [qname <str>] [qtype <str>] [rdata <str>] [rcode <u8>] [ansttl <u32>] [query] [response] [edns0] [udpsize <u16>] [dobit] [flags <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `53` (or TCP `53` with `transport tcp`), `query`, `txid` `0x1234`, `flags` `0x0100` (`RD=1`), `qname` `"example.com"`, `qtype` `"A"`, `ansttl` `300`, `udpsize` `4096`; `rdata` is repeatable.
369. **`mdns`** (UDP `5353`, default dst `224.0.0.251`/`ff02::fb`): `mdns [txid <u16>] [qname <str>] [qtype <str>] [rdata <str>] [rcode <u8>] [ansttl <u32>] [query] [response] [edns0] [udpsize <u16>] [dobit] [flags <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `5353`, `query`, `txid` `0`, `flags` `0x0000` (`0x8400` on `response`), `qname` `"example.com"`, `qtype` `"A"`, `ansttl` `300`; `rdata` is repeatable.
370. **`dhcp`** (UDP `68->67` v4 / `546->547` v6): `dhcp [discover] [solicit] [offer] [advertise] [request] [ack] [reply] [release] [xid <u32>] [ciaddr <ip>] [yiaddr <ip>] [siaddr <ip>] [chaddr <mac>] [hostname <str>] [dnsserver <ip>] [router <ip>] [subnetmask <ip>] [leasetime <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: DHCPv4 over UDP `68 -> 67` (`discover`, `xid` `0x12345678`, `chaddr` source MAC, `leasetime` `3600`) on IPv4 hosts; DHCPv6 over UDP `546 -> 547` (`solicit`, 24-bit `xid` `0x123456`) on IPv6 hosts.
371. **`ntp`** (UDP `123`, `transport tcp|udp|sctp|dccp|udplite` supported): `ntp [li <u8>] [vn <u8>] [mode <u8>] [stratum <u8>] [poll <u8>] [precision <i8>] [refid <str>] [txtimestamp <u64>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `123`, `li` `0`, `vn` `4` (NTPv4), `mode` `3` (Client), `stratum` `0`, `poll` `4`, `precision` `-6`, `txtimestamp` `0xe500000040000001`.
372. **`syslog`** (UDP/TCP `514`, default UDP): `syslog [facility <0..23>] [severity <0..7>] [pri <u8>] [hostname <str>] [app <str>] [procid <str>] [msgid <str>] [msg <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `514` (or RFC 6587 octet-counted TCP `514` with `transport tcp`), RFC 5424 `facility` `1` (user), `severity` `6` (info, `pri` `14`), `hostname` source IP, `app` `"app"`, `msg` `"System notification"`.
373. **`tftp`** (UDP `69`): `tftp [rrq] [wrq] [data] [ack] [err] [error] [filename <str>] [mode <str>] [block <u16>] [errcode <u16>] [errmsg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `69`, `rrq` (Read Request), `filename` `"boot.bin"`, `mode` `"octet"`, `block` `1`, `errcode` `1`.
374. **`ftp`** (TCP `21`): `ftp [cmd <str>] [arg <str>] [code <u16>] [reply <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `21`, client `cmd` `"USER"` (or server `220 Service ready` when `code`/`reply` is set).
375. **`ssh`** (TCP `22`): `ssh [banner <str>] [kexinit] [newkeys] [msgcode <u8>] [cookie <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `22`, `SSH-2.0-OpenSSH_9.6` banner (or binary SSHv2 packet `20` `SSH_MSG_KEXINIT` / `21` `SSH_MSG_NEWKEYS`).
376. **`telnet`** (TCP `23`): `telnet [will <u8>] [option <u8>] [wont <u8>] [do <u8>] [dont <u8>] [data <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `23`, IAC option negotiation (`will`/`wont`/`do`/`dont` also accept optional `option` keyword before `<u8>`).
377. **`whois`** (TCP `43`): `whois [domain <str>] [registrar <str>] [query] [response] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `43`, `query` for `domain` `"example.com"` (`registrar` `"IANA"` on `response`).
378. **`llmnr`** (UDP/TCP `5355`, default `ttl 1`, dst `224.0.0.252`/`ff02::1:3`): `llmnr [query] [response] [txid <u16>] [qname <str>] [qtype <str>] [rdata <str>] [rcode <0..15>] [ansttl <u32>] [flags <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `5355` (or TCP `5355` with `transport tcp`), `query`, `txid` `0x1234`, `qname` `"fileserver"`, `qtype` `"A"`, `ansttl` `30`; `rdata` is repeatable.
379. **`rlogin`** (TCP `513`, RFC 1282 (IANA TCP 513) — BSD Remote Login Protocol (rlogin)): `rlogin [clientuser <str>] [serveruser <str>] [termtype <str>] [termspeed <u32>] [controlmsg] [rows <u16>] [cols <u16>] [xpixel <u16>] [ypixel <u16>] [rawdata <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `clientuser` `alice`, `serveruser` `bob`, `termtype` `xterm`, `termspeed` `9600`, `rows` `24`, `cols` `80`.
380. **`rsh`** (TCP `514`, BSD 4.2 rsh / rcmd Protocol (IANA TCP 514) — BSD Remote Shell Protocol (rsh)): `rsh [stderrport <u16>] [clientuser <str>] [serveruser <str>] [command <str>] [streamdata <str>] [errbyte] [errtext <str>] [noclientnul] [stdoutmode] [keepalive] [transport sctp|dccp|udplite]`.
   - Defaults: `clientuser` `alice`, `serveruser` `bob`, `command` `id`.
381. **`atnbp`** (UDP `44118`, Inside AppleTalk 2nd Ed. (NBP over UDP/DDP) — AppleTalk Name Binding Protocol (over UDP)): `atnbp [op <u8>] [count <u8>] [tid <u8>] [net <u16>] [node <u8>] [socket <u8>] [enumerator <u8>] [object <str>] [objtype <str>] [zone <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `op` `2`, `count` `1`, `tid` `1`, `net` `1`, `node` `1`, `socket` `2`, `enumerator` `1`, `object` `=`.
382. **`chargen`** (TCP/UDP `19`, RFC 864 Character Generator Protocol (TCP/UDP 19) — Character Generator Protocol): `chargen [data <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `data` `!"#$%&'()*+,-./0123456789\r\n`.
383. **`daytime`** (TCP/UDP `13`, RFC 867 Daytime Protocol (TCP/UDP 13) — Daytime Protocol): `daytime [timestr <str>] [isrequest] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `timestr` `21 Dec 2026 12:00:00 UTC\r\n`.
384. **`ddtp`** (UDP `1052`, DDT Dynamic DNS Tools Protocol v4 (UDP 1052) — Dynamic DNS Tools Protocol): `ddtp [version <u32>] [encrypt <u32>] [hostid <u32>] [msgtype <u32>] [opcode <u32>] [ipaddr <ip>] [status <u32>] [dummy <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `encrypt` `1`, `hostid` `1`, `msgtype` `1`, `opcode` `1`, `ipaddr` `10.0.0.1`.
385. **`dhcpv6bulk`** (TCP `547`, RFC 5460 DHCPv6 Bulk Leasequery (TCP 547) — DHCPv6 Bulk Leasequery Protocol): `dhcpv6bulk [size <u16>] [msgtype <u8>] [reserved <u8>] [xid <u32>] [options "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `size` `12`, `msgtype` `14`.
386. **`discard`** (TCP/UDP `9`, RFC 863 Discard Protocol (TCP/UDP 9) — Discard Protocol): `discard [data "<hex>"] [text <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `text` `discard test payload`.
387. **`doirp`** (TCP/UDP `2641`, RFC 3652 Handle System / DONA DO-IRP (UDP/TCP 2641) — Digital Object Identifier Resolution Protocol): `doirp [majver <u8>] [minver <u8>] [msgflags <u16>] [sessionid <u32>] [reqid <u32>] [seqno <u32>] [msglen <u32>] [opcode <u32>] [respcode <u32>] [opflag <u32>] [siteinfover <u32>] [body "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `majver` `2`, `minver` `1`, `reqid` `1`, `msglen` `24`, `opcode` `1`.
388. **`echoproto`** (TCP/UDP `7`, RFC 862 Echo Protocol (TCP/UDP 7) — Echo Protocol): `echoproto [data "<hex>"] [text <str>] [isresponse] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `text` `hello echo`.
389. **`finger`** (TCP `79`, RFC 1288 Finger Protocol (TCP 79) — Finger User Information Protocol): `finger [query <str>] [response <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `query` `user`.
390. **`gopher`** (TCP `70`, RFC 1436 — Gopher): `gopher [selector <str>] [directory] [itemtype <u8>] [display <str>] [serverhost <str>] [port <u16>] [search <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `selector` `/`, `itemtype` `49`, `display` `Home`, `serverhost` `gopher.example`, `port` `70`.
391. **`iperf2`** (TCP/UDP `5001`, iPerf 2.x Wire Header Format (default TCP/UDP 5001) — iPerf2 Packet Data): `iperf2 [seqnum <i32>] [sec <u32>] [usec <u32>] [flags <u32>] [numthreads <u32>] [clientport <u32>] [buflen <u32>] [bandwidth <u32>] [amount <i32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `seqnum` `1`, `sec` `1700000000`, `usec` `123456`, `numthreads` `1`, `clientport` `5001`, `amount` `1000`.
392. **`timeproto`** (TCP/UDP `37`, RFC 868 (Time Protocol, TCP/UDP 37) — Time Protocol (RFC 868)): `timeproto [timestamp <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `timestamp` `3900000000`.
393. **`tsp`** (UDP `525`, BSD timed(8) Time Synchronization Protocol (UDP 525) — BSD Time Synchronization Protocol (timed)): `tsp [type <u8>] [version <u8>] [sequence <u16>] [sec <u32>] [usec <u32>] [hopcnt <u8>] [hostname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `type` `1`, `version` `1`, `hostname` `host1`.
394. **`xyplex`** (UDP `173`, Xyplex UDP 173 (Wireshark packet-xyplex.c) — Xyplex Terminal Server Protocol): `xyplex [type <u8>] [pad <u8>] [serverport <u16>] [returnport <u16>] [reserved <u16>] [reply <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `type` `1`, `serverport` `1`, `data` `000000000000`.
