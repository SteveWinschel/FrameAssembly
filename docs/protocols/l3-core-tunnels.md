---
title: "L3 Core, IPv4/IPv6 & Tunnels (101)"
description: "FrameAssembly v3.8.0 field-by-field reference for L3 Core, IPv4/IPv6 & Tunnels protocols (#222-322)."
---

Complete syntax, wire metadata, and optional modifiers for **101 protocols** (`222–322` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

222. **`icmp`** (IP proto `1` v4 / NextHdr `58` v6): `icmp [echorequest] [echoreply] [destunreach] [timeexceeded] [redirect] [gateway <ip>] [type <u8>] [code <u8>] [id <u16>] [seq <u16>]`.
   - Defaults: `echorequest` (IPv4 Type `8` / IPv6 ICMPv6 Type `128`), `code` `0`, `id` `0x1234`, `seq` `1` (auto-adapts to ICMPv4 proto `1` on IPv4 hosts or ICMPv6 Next Header `58` on IPv6 hosts).
223. **`ndp`** (IPv6-only, ICMPv6 `133..137`, default `ttl 255`): `ndp [routersolicit] [routeradvert] [neighborsolicit] [neighboradvert] [redirect] [target <ipv6>] [slla <mac>] [tlla <mac>] [routerlifetime <u16>]`.
   - Defaults: IPv6-only; `neighborsolicit` (Type `135`, hop limit `255`), `target` destination IPv6, `slla`/`tlla` source MAC, `routerlifetime` `1800`.
224. **`gre`** (IP proto `47`): `gre [grekey <u32>] [key <u32>] [greseq <u32>] [greproto <u16>] [checksum]`.
   - Defaults: IP proto `47`, `greproto` `0x0800` (IPv4); `K`/`S`/`C` flag bits set automatically when `grekey`/`key`, `greseq`, or `checksum` are present.
225. **`vxlan`** (UDP `4789`): `vxlan [vni <0..16777215>] [vnid <0..16777215>]`.
   - Defaults: UDP `4789`, `I`-flag `0x08`, `vni`/`vnid` `4096`.
226. **`geneve`** (UDP `6081`): `geneve [vni <0..16777215>] [vnid <0..16777215>] [optclass <u16>] [opttype <u8>] [protocoltype <u16>]`.
   - Defaults: UDP `6081`, `vni`/`vnid` `4096`, `protocoltype` `0x6558` (Transparent Ethernet Bridging), `opttype` `0`.
227. **`ipsec`** (IP proto `50`, ESP alias): `ipsec [spi <u32>] [seq <u32>] [iv "<hex>"] [icv "<hex>"] [nextheader <u8>]`.
   - Defaults: ESP (IP proto `50`), `spi` `0x1000`, `seq` `1`, `nextheader` `59` (No Next Header).
228. **`esp`** (IP proto `50`, Encapsulating Security Payload): `esp [spi <u32>] [seq <u32>] [iv "<hex>"] [icv "<hex>"] [nextheader <u8>]`.
   - Defaults: IP proto `50`, `spi` `0x1000`, `seq` `1`, `nextheader` `59` (No Next Header).
229. **`ah`** (IP proto `51`, Authentication Header): `ah [spi <u32>] [seq <u32>] [icv "<hex>"] [nextheader <u8>]`.
   - Defaults: IP proto `51`, `spi` `0x2000`, `seq` `1`, `nextheader` `59`, 12-byte zeroed `icv`.
230. **`ikev2`** (UDP `500`): `ikev2 [auth] [initiatorspi <u64>] [responderspi <u64>] [exchange <sainit|auth|createchildsa|informational>] [sainit] [createchildsa] [informational] [msgid <u32>] [flags <u8>] [nextpayload <u8>] [nextheader <u8>]`.
   - Defaults: UDP `500`, `sainit` (`IKE_SA_INIT`), `initiatorspi` `0x0102030405060708`, `responderspi` `0`, `flags` `0x08` (Initiator), `msgid` `0`.
231. **`wireguard`** (UDP `51820`): `wireguard [type <initiation|response|cookie|data>] [initiation] [response] [cookie] [data] [sender <u32>] [receiver <u32>] [counter <u64>]`.
   - Defaults: UDP `51820`, `initiation` (Handshake Initiation, 148 B), `sender` `1`, `receiver` `2` (or `1`), `counter` `0`.
232. **`openflow`** (TCP `6653`): `openflow [version <u8>] [xid <u32>] [dpid <u64>] [tableid <u8>] [priority <u16>] [type <hello|featuresreq|featuresreply|packetin|packetout|flowmod|echoreq|echorequest|echoreply>] [featuresreq] [featuresreply] [packetin] [packetout] [flowmod] [echoreq] [echorequest] [echoreply] [hello]`.
   - Defaults: TCP `6653`, `version` `4` (OpenFlow 1.3), `hello` (or `featuresreply` when `dpid` is set), `xid` `1`, `dpid` `1`, `priority` `100` on `flowmod`.
233. **`ipip`** (IP proto `4` v4 / `41` v6): `ipip [v4] [v6] [version <4|6>] [srcip <ip>] [dstip <ip>] [innerttl <u8>] [innerdscp <0..63>] [proto <u8>]`.
   - Defaults: inner IP family matches outer hosts (`v4` proto `4` / `v6` proto `41`), `srcip`/`dstip` from endpoints, `innerttl` `64`, `innerdscp` `0`.
234. **`srv6`** (IPv6-only, NextHdr `43` Routing Header Type `4`): `srv6 [nextheader <u8>] [segleft <u8>] [flags <u8>] [tag <u16>] [sid <ipv6>]`.
   - Defaults: IPv6-only (Next Header `43` Routing Type `4`), `nextheader` `59`, `flags` `0`, `tag` `0`, `segleft` `N-1`; `sid` is repeatable.
235. **`erspan`** (GRE `0x88be` v2 / `0x22eb` v3, IP proto `47`): `erspan [v2] [v3] [version <2|3>] [sessionid <0..1023>] [vid <0..4095>] [cos <0..7>] [greseq <u32>] [index <0..1048575>] [timestamp <u32>] [direction <0|1>]`.
   - Defaults: ERSPAN Type II (`v2`, GRE `0x88be`; `v3` selects Type III `0x22eb`), `sessionid` `1`, `greseq` `1`, `vid` `0`, `cos` `0`, `direction` `0`.
236. **`bmp`** (TCP `1790`): `bmp [routemon] [statsreport] [peerdown] [peerup] [initiation] [termination] [version <u8>] [peertype <u8>] [flags <u8>] [peerip <ip>] [asn <u32>] [bgpid <ip>] [sysname <str>] [sysdesc <str>] [reason <u16>]`.
   - Defaults: TCP `1790`, `version` `3`, `initiation` (or `routemon` when peer fields are set), `asn` `65001`, `peerip` destination IP, `peertype` `0`.
237. **`rpkirtr`** (TCP `323`): `rpkirtr [version <u8>] [sessionid <u16>] [serial <u32>] [announce] [withdraw] [flags <u8>] [prefix <str>] [maxlen <0..128>] [asn <u32>] [refresh <u32>] [retry <u32>] [expire <u32>] [errcode <u16>] [errmsg <str>] [serialnotify] [serialquery] [resetquery] [cacheresponse] [ipv4prefix] [ipv6prefix] [endofdata] [cachereset] [errorreport]`.
   - Defaults: TCP `323`, `version` `1`, `serialnotify` (or prefix PDU when `prefix` is set), `sessionid` `1`, `serial` `1`, `flags` `1` (`announce`), `asn` `65001`, `refresh` `3600`, `retry` `600`, `expire` `7200`.
238. **`l2tp`** (v2 UDP `1701`, v3 IP proto `115` unless `transport udp` -&gt; `1701`): `l2tp [v2] [v3] [version <u8>] [data] [hello] [sccrq] [sccrp] [scccn] [stopccn] [msgtype <str>] [tunnelid <u32>] [sessionid <u32>] [ns <u16>] [nr <u16>] [flags <u16>] [transport udp]`.
   - Defaults: L2TPv2 (`version` `2`) over UDP `1701` (`v3` uses IP proto `115`, or UDP `1701` with `transport udp`), `sccrq` control message, `tunnelid` `1`, `ns` `0`, `nr` `0`.
239. **`lisp`** (UDP `4341` Data / `4342` Control): `lisp [data] [maprequest] [mapreply] [mapregister] [mapnotify] [ecm] [flags <u8>] [iid <0..16777215>] [nonce <u64>] [eid <str>] [rloc <ip>] [priority <u8>] [weight <u8>]`.
   - Defaults: UDP `4341` on `data` (or UDP `4342` on control PDUs `maprequest`/`mapreply`/`mapregister`/`mapnotify`/`ecm`), `iid` `0`, `priority` `1`, `weight` `100`.
240. **`gtpu`** (UDP `2152`): `gtpu [gpdu] [echorequest] [echoreply] [errorindication] [endmarker] [teid <u32>] [flags <u8>] [seqnum <u16>] [npdu <u8>] [qfi <0..63>]`.
   - Defaults: UDP `2152`, `gpdu` (`0xff`), `teid` `1` (`0` on echo), `flags` `0x30` (GTPv1 PT=1), `qfi` `1`.
241. **`pcep`** (TCP `4189`): `pcep [open] [pcreq] [pcrep] [pcinitiate] [pcupd] [pcrpt] [close] [sid <u8>] [deadtimer <u8>] [keepalive <u8?>]`.
   - Defaults: TCP `4189`, `open` (`sid` `0`, `keepalive` `30`, `deadtimer` `120`); bare `keepalive` selects a Keepalive PDU while `keepalive <u8>` sets the OPEN timer.
242. **`capwap`** (UDP `5246` ctrl / `5247` `data`): `capwap [discoveryreq] [discoveryresp] [joinreq] [joinresp] [echoreq] [echoresp] [data] [msgtype <u32>] [seqnum <u8>] [wtpname <str>]`.
   - Defaults: UDP `5246` (`5247` when `data` is set), `discoveryreq`, `seqnum` `1`, `wtpname` `"wtp1"`.
243. **`openvpn`** (UDP `1194` default, `transport tcp|udp` supported): `openvpn [hardresetclientv2] [hardresetserverv2] [controlv1] [ackv1] [datav1] [datav2] [keyid <0..7>] [sessionid <u64>] [pktid <u32>] [peerid <0..16777215>] [transport tcp|udp]`.
   - Defaults: UDP `1194` (or 2-byte length-prefixed TCP `1194` with `transport tcp`), `hardresetclientv2`, `keyid` `0`, `sessionid` `1`, `pktid` `1`, `peerid` `1`.
244. **`lspping`** (UDP `3503`, RFC 8029): `lspping [request] [reply] [replymode <u8>] [returncode <u8>] [handle <u64>] [seqnum <u32>] [fec <ip>]`.
   - Defaults: UDP `3503`, `request` (Echo Request), `replymode` `2`, `returncode` `0`, `handle` `1`, `seqnum` `1`, `fec` `10.1.1.0`.
245. **`teredo`** (UDP `3544`, RFC 4380): `teredo [auth] [origin] [clientport <u16>] [clientip <ip>] [inneripv6 <ipv6>]`.
   - Defaults: UDP `3544`, `clientport` `12345`, inner IPv6 Echo Request packet.
246. **`etherip`** (IP proto `97`, RFC 3378 — EtherIP (Ethernet-within-IP Encapsulation)): `etherip [version <u8>] [reserved <u16>] [innerdstmac <mac>] [innersrcmac <mac>] [innerethertype <u16>] [cvlan <u16>] [innerpcp <u8>] [innersrcip <ip>] [innerdstip <ip>] [innerproto <u8>] [innersport <u16>] [innerdport <u16>]`.
   - Defaults: `version` `3`, `reserved` `0`, `innerdstmac` `02:00:00:00:00:02`, `innersrcmac` `02:00:00:00:00:01`, `innerethertype` `0x0800`, `cvlan` `0`, `innerpcp` `0`, `innersrcip` `10.0.0.1`.
247. **`mplsinip`** (IP proto `137`, RFC 4023 — MPLS-in-IP Encapsulation): `mplsinip [label <u32>] [label2 <u32>] [tcval <u8>] [ttlval <u8>] [bosval] [innersrcip <ip>] [innerdstip <ip>] [innerproto <u8>] [innersport <u16>] [innerdport <u16>] [entropy]`.
   - Defaults: `label` `100`, `label2` `0`, `tcval` `0`, `ttlval` `64`, `bosval` `true`, `innersrcip` `10.0.0.1`, `innerdstip` `10.0.0.2`, `innerproto` `17`.
248. **`mplsinudp`** (UDP `6635`, RFC 7510 — MPLS-in-UDP Encapsulation): `mplsinudp [label <u32>] [label2 <u32>] [tcval <u8>] [ttlval <u8>] [bosval] [entropyport <u16>] [innersrcip <ip>] [innerdstip <ip>] [innerproto <u8>] [innersport <u16>] [innerdport <u16>]`.
   - Defaults: `label` `100`, `label2` `0`, `tcval` `0`, `ttlval` `64`, `bosval` `true`, `entropyport` `12345`, `innersrcip` `10.0.0.1`, `innerdstip` `10.0.0.2`.
249. **`ethoverip`** (IP proto `143`, RFC 8986 Section 4.10 / IANA IP Proto 143 — Ethernet-over-IP (RFC 8986 IP Proto 143)): `ethoverip [innerdstmac <mac>] [innersrcmac <mac>] [innerethertype <u16>] [cvlan <u16>] [innerpcp <u8>] [innerdei] [innersrcip <ip>] [innerdstip <ip>] [innerproto <u8>] [innersport <u16>] [innerdport <u16>]`.
   - Defaults: `innerdstmac` `02:00:00:00:00:02`, `innersrcmac` `02:00:00:00:00:01`, `innerethertype` `0x0800`, `cvlan` `0`, `innerpcp` `0`, `innersrcip` `10.0.0.1`, `innerdstip` `10.0.0.2`, `innerproto` `17`.
250. **`pgm`** (IP proto `113`, RFC 3208 — Pragmatic General Multicast (PGM)): `pgm [sport <u16>] [dport <u16>] [msgtype <u8>] [spm] [odata] [rdata] [nak] [ncf] [optflags <u8>] [checksum <u16>] [gsi "<hex>"] [tsdu <u16>] [seqno <u32>] [trail <u32>] [lead <u32>]`.
   - Defaults: `sport` `12345`, `dport` `5000`, `msgtype` `0`, `optflags` `0`, `checksum` `auto`, `gsi` `010203040506`, `tsdu` `0`, `seqno` `1`.
251. **`hip`** (IP proto `139`, RFC 7401 / RFC 5770 (UDP 10500) — Host Identity Protocol v2 (HIP)): `hip [nexthdr <u8>] [hdrlen <u8>] [pkttype <u8>] [i1] [r1] [i2] [r2] [update] [notify] [version <u8>] [controls <u16>] [checksum <u16>] [senderhit "<hex>"] [receiverhit "<hex>"]`.
   - Defaults: `nexthdr` `59`, `hdrlen` `4`, `pkttype` `1`, `version` `2`, `controls` `0`, `checksum` `auto`, `senderhit` `20010020000000000000000000000001`, `receiverhit` `20010020000000000000000000000002`.
252. **`shim6`** (IP proto `140`, RFC 5533 — Shim6 Level 3 Multihoming Shim Protocol): `shim6 [nexthdr <u8>] [hdrextlen <u8>] [pbit] [msgtype <u8>] [i1] [r1] [i2] [r2] [keepalive] [checksum <u16>] [ctag <u32>] [nonce <u32>]`.
   - Defaults: `nexthdr` `59`, `hdrextlen` `1`, `pbit` `true`, `msgtype` `1`, `checksum` `0`, `ctag` `1`, `nonce` `0x12345678`.
253. **`mipv6`** (IP proto `135`, RFC 6275 / RFC 5555 (UDP 5436) — Mobile IPv6 Mobility Header (MIPv6)): `mipv6 [nexthdr <u8>] [hdrlen <u8>] [mhtype <u8>] [brr] [hoti] [coti] [bu] [ba] [be] [checksum <u16>] [seqno <u16>] [homebit] [lifetime <u16>]`.
   - Defaults: `nexthdr` `59`, `hdrlen` `0`, `mhtype` `0`, `checksum` `0`, `seqno` `1`, `lifetime` `60`.
254. **`igrp`** (IP proto `9`, Cisco IGRP Specification (IANA IP Proto 9) — Cisco Interior Gateway Routing Protocol (IGRP)): `igrp [version <u8>] [opcode <u8>] [update] [request] [edition <u8>] [asn <u16>] [interior <u16>] [system <u16>] [exterior <u16>] [checksum <u16>] [routeip <ip>] [delay <u32>] [bandwidth <u32>] [reliability <u8>]`.
   - Defaults: `version` `1`, `opcode` `1`, `edition` `0`, `asn` `100`, `interior` `0`, `system` `0`, `exterior` `0`, `checksum` `auto`.
255. **`xtp`** (IP proto `36`, XTP Forum Specification Rev 4.0 (IANA IP Proto 36) — Xpress Transport Protocol 4.0 (XTP)): `xtp [key <u64>] [cmd <u32>] [ptype <u8>] [first] [data] [cntl] [dlen <u32>] [checksum <u32>] [sort <u32>] [sync <u32>] [seqno <u64>] [sreq] [dreq]`.
   - Defaults: `key` `1`, `cmd` `1`, `ptype` `1`, `dlen` `0`, `checksum` `auto`, `sort` `0`, `sync` `1`, `seqno` `0`.
256. **`dsr`** (IP proto `48`, RFC 4728 — Dynamic Source Routing (DSR)): `dsr [nexthdr <u8>] [flowstate] [paylen <u16>] [opttype <u8>] [rreq] [rrep] [rerr] [ackreq] [srcrt] [reqid <u16>] [targetip <ip>] [salvage <u8>] [segleft <u8>]`.
   - Defaults: `nexthdr` `59`, `paylen` `4`, `opttype` `1`, `reqid` `1`, `salvage` `0`, `segleft` `0`.
257. **`ax25`** (IP proto `93`, AX.25 Link Access Protocol v2.2 / RFC 1226 / IP Proto 93 — Amateur Radio AX.25 over IP): `ax25 [dstcall <str>] [dstssid <u8>] [srccall <str>] [srcssid <u8>] [digicall <str>] [digissid <u8>] [digihbit] [control <u8>] [ui] [sabm] [ua] [pid <u8>] [info <str>]`.
   - Defaults: `dstcall` `APRS`, `dstssid` `0`, `srccall` `N0CALL`, `srcssid` `0`, `digissid` `0`, `control` `0x03`, `pid` `0xF0`, `info` `TEST`.
258. **`ipcomp`** (IP proto `108`, RFC 3173 — IP Payload Compression Protocol (IPComp)): `ipcomp [nexthdr <u8>] [flags <u8>] [cpi <u16>] [deflate] [lzs] [lzjh] [oui] [compdata "<hex>"] [datalen <u16>] [raw]`.
   - Defaults: `nexthdr` `17`, `flags` `0`, `cpi` `2`, `compdata` `000102030405`, `datalen` `6`.
259. **`dvmrp`** (IP proto `2`, RFC 1075 / draft-ietf-idmr-dvmrp-v3 — Distance Vector Multicast Routing Protocol (DVMRP)): `dvmrp [code <u8>] [probe] [report] [prune] [graft] [graftack] [checksum <u16>] [capabilities <u8>] [minorver <u8>] [majorver <u8>] [genid <u32>] [group <ip>] [source <ip>]`.
   - Defaults: `code` `1`, `checksum` `auto`, `capabilities` `0`, `minorver` `255`, `majorver` `3`, `genid` `1`.
260. **`rgmp`** (IP proto `2`, RFC 3488 — Router-port Group Management Protocol (RGMP)): `rgmp [msgtype <u8>] [hello] [bye] [join] [leave] [code <u8>] [checksum <u16>] [group <ip>] [mcastdst] [ttlone]`.
   - Defaults: `msgtype` `0xFF`, `code` `0`, `checksum` `auto`, `group` `0.0.0.0`, `mcastdst` `true`, `ttlone` `true`.
261. **`vinesfrp`** (IP proto `83`, Banyan VINES FRP (IANA IP Proto 83) — Banyan VINES Fragmentation Protocol (FRP)): `vinesfrp [seqno <u16>] [flags <u8>] [bom] [eom] [reserved <u8>] [vipcksum <u16>] [vipproto <u8>] [dstnet <u32>] [dstsub <u16>] [srcnet <u32>] [srcsub <u16>]`.
   - Defaults: `seqno` `1`, `flags` `3`, `bom` `true`, `eom` `true`, `reserved` `0`, `vipcksum` `0xFFFF`, `vipproto` `1`, `dstnet` `1`.
262. **`amt`** (UDP `2268`, RFC 7450 — Automatic Multicast Tunneling (AMT)): `amt [version <u8>] [msgtype <u8>] [discovery] [adv] [request] [query] [update] [data] [teardown] [nonce <u32>] [pflag] [lflag] [relayip <ip>]`.
   - Defaults: `version` `0`, `msgtype` `1`, `nonce` `1`.
263. **`mip`** (UDP `434`, RFC 5944 — Mobile IPv4 Registration (RFC 5944)): `mip [msgtype <u8>] [regreq] [regrep] [simult] [bcast] [decaps] [minenc] [grebit] [revtunnel] [lifetime <u16>] [homeaddr <ip>] [homeagent <ip>] [careof <ip>] [ident <u64>] [code <u8>]`.
   - Defaults: `msgtype` `1`, `lifetime` `60`, `homeaddr` `10.0.0.5`, `homeagent` `10.0.0.2`, `careof` `10.0.0.1`, `ident` `1`, `code` `0`.
264. **`autorp`** (UDP `496`, Cisco Auto-RP (IANA UDP 496 pim-rp-disc) — Cisco PIM Auto-RP): `autorp [version <u8>] [msgtype <u8>] [announce] [discovery] [rpcount <u8>] [holdtime <u16>] [rpaddr <ip>] [pimver <u8>] [negative] [prefixlen <u8>] [groupaddr <ip>]`.
   - Defaults: `version` `1`, `msgtype` `2`, `rpcount` `1`, `holdtime` `180`, `rpaddr` `10.0.0.2`, `pimver` `1`, `prefixlen` `4`, `groupaddr` `224.0.0.0`.
265. **`dlep`** (TCP/UDP `854`, RFC 8175 — Dynamic Link Exchange Protocol (DLEP)): `dlep [msgtype <u16>] [discovery] [offer] [init] [heartbeat] [terminate] [destup] [metrics] [peer <str>] [macaddr <mac>] [mdr <u64>] [latency <u64>] [interval <u32>] [transport tcp|udp]`.
   - Defaults: `msgtype` `1`, `mdr` `0`, `latency` `0`, `interval` `5000`.
266. **`ayiya`** (UDP `5072`, draft-massar-v6ops-ayiya-02 (UDP 5072) — AYIYA (Anything in Anything IPv6 Tunneling)): `ayiya [idlen <u8>] [idtype <u8>] [siglen <u8>] [hashtype <u8>] [authtype <u8>] [opcode <u8>] [nexthdr <u8>] [epoch <u32>] [identity <ip>] [forward] [echo]`.
   - Defaults: `idlen` `2`, `idtype` `1`, `siglen` `0`, `hashtype` `0`, `authtype` `0`, `opcode` `1`, `nexthdr` `59`, `epoch` `0`.
267. **`batman`** (UDP `4305`, draft-wunderlich-openmesh-manet-routing-00 (UDP 4305) — B.A.T.M.A.N. Layer 3 Mesh Routing): `batman [version <u8>] [flags <u8>] [batttl <u8>] [gwflags <u8>] [seqno <u16>] [gwport <u16>] [orig <ip>] [oldorig <ip>] [tq <u8>] [hnacount <u8>] [hnaip <ip>] [hnamask <u8>]`.
   - Defaults: `version` `3`, `flags` `0`, `batttl` `50`, `gwflags` `0`, `seqno` `1`, `gwport` `0`, `orig` `10.0.0.1`, `oldorig` `10.0.0.1`.
268. **`ancp`** (TCP `6068`, RFC 6320 — Access Node Control Protocol (ANCP)): `ancp [version <u8>] [msgtype <u8>] [adjacency] [portup] [portdown] [timer <u16>] [length <u16>] [partitionid <u8>] [transid <u32>] [sendername <mac>] [receivername <mac>] [senderport <u32>]`.
   - Defaults: `version` `50`, `msgtype` `10`, `timer` `0`, `length` `20`, `partitionid` `0`, `transid` `0`, `sendername` `00:00:00:00:00:00`, `receivername` `00:00:00:00:00:00`.
269. **`cpha`** (UDP `8116`, Check Point ClusterXL CPHA (UDP 8116) — Check Point High Availability Protocol (CPHA)): `cpha [magic <u16>] [version <u8>] [opcode <u8>] [clusterid <u16>] [memberid <u16>] [state <u8>] [priority <u8>] [seqno <u32>] [seed <u32>] [ifnum <u16>]`.
   - Defaults: `magic` `0x1A90`, `version` `6`, `opcode` `1`, `clusterid` `0`, `memberid` `0`, `state` `0`, `priority` `0`, `seqno` `0`.
270. **`asap`** (UDP `3863`, RFC 5352 — Aggregate Server Access Protocol (RSerPool ASAP)): `asap [msgtype <u8>] [reg] [dereg] [regresp] [hres] [keepalive] [flags <u8>] [length <u16>] [poolhandle <str>] [peid <u32>] [peip <ip>] [peport <u16>]`.
   - Defaults: `msgtype` `1`, `flags` `0`, `length` `4`, `peid` `0`, `peport` `0`.
271. **`wccp`** (UDP `2048`, draft-wilson-wrec-wccp-v2-01 (UDP 2048) — Cisco Web Cache Communication Protocol v2 (WCCP)): `wccp [msgtype <u32>] [hereiam] [iseeyou] [version <u16>] [secopt <u32>] [svctype <u8>] [svcid <u8>] [priority <u8>] [svcproto <u8>] [svcflags <u32>] [wcip <ip>] [hashrev <u16>] [weight <u16>] [changenum <u32>]`.
   - Defaults: `msgtype` `10`, `version` `0x0200`, `secopt` `0`, `svctype` `0`, `svcid` `0`, `priority` `0`, `svcproto` `0`, `svcflags` `0`.
272. **`wlccp`** (UDP `2887`, Cisco WLCCP (UDP 2887) — Cisco Wireless LAN Context Control Protocol (WLCCP)): `wlccp [version <u8>] [msgtype <u8>] [flags <u8>] [length <u16>] [seqno <u16>] [srcaddr <mac>] [dstaddr <mac>] [hopcount <u8>] [priority <u8>] [age <u16>]`.
   - Defaults: `version` `0xC1`, `msgtype` `1`, `flags` `0`, `length` `16`, `seqno` `0`, `srcaddr` `00:00:00:00:00:00`, `dstaddr` `00:00:00:00:00:00`, `hopcount` `0`.
273. **`jmirror`** (UDP `30030`, Juniper JUNOS Dynamic Flow Capture / JMIRROR (UDP 30030) — Juniper Packet Mirror (JMIRROR)): `jmirror [interceptid <u32>] [sessionid <u32>] [innersrcip <ip>] [innerdstip <ip>] [innerproto <u8>] [innersport <u16>] [innerdport <u16>] [innerdscp <u8>] [innerttl <u8>] [innerip6]`.
   - Defaults: `interceptid` `1`, `sessionid` `1`, `innersrcip` `10.0.0.1`, `innerdstip` `10.0.0.2`, `innerproto` `17`, `innersport` `1234`, `innerdport` `5678`, `innerdscp` `0`.
274. **`mactelnet`** (UDP `20561`, MikroTik RouterOS MAC-Telnet (UDP 20561) — MikroTik MAC-Telnet): `mactelnet [version <u8>] [pkttype <u8>] [start] [data] [ackpkt] [endpkt] [srcmacval <mac>] [dstmacval <mac>] [sessionid <u16>] [clienttype <u16>] [counter <u32>]`.
   - Defaults: `version` `1`, `pkttype` `0`, `srcmacval` `66:77:88:99:aa:bb`, `dstmacval` `00:11:22:33:44:55`, `sessionid` `1`, `clienttype` `0x0015`, `counter` `0`.
275. **`mndp`** (UDP `5678`, MikroTik MNDP Specification (UDP 5678) — MikroTik Neighbor Discovery Protocol (MNDP)): `mndp [ttlval <u16>] [seqno <u16>] [macaddr <mac>] [identity <str>] [versionstr <str>] [platform <str>] [uptime <u32>] [softid <str>] [board <str>] [iface <str>] [ipv6addr <ip>]`.
   - Defaults: `ttlval` `0`, `seqno` `1`, `macaddr` `00:11:22:33:44:55`, `uptime` `0`.
276. **`arubaadp`** (UDP `8200`, Aruba ADP (UDP 8200) — Aruba Discovery Protocol (ADP)): `arubaadp [version <u8>] [opcode <u8>] [request] [reply] [length <u16>] [flags <u16>] [seqno <u16>] [apmac <mac>] [switchip <ip>] [domain <str>]`.
   - Defaults: `version` `2`, `opcode` `1`, `length` `0`, `flags` `0`, `seqno` `0`, `apmac` `00:00:00:00:00:00`.
277. **`papi`** (UDP `8211`, Aruba PAPI (UDP 8211) — Aruba Process Application Programming Interface (PAPI)): `papi [magic <u16>] [version <u16>] [seqno <u32>] [srcipval <ip>] [dstipval <ip>] [srcportval <u16>] [dstportval <u16>] [flags <u16>] [paylen <u16>] [body "<hex>"]`.
   - Defaults: `magic` `0x4972`, `version` `0`, `seqno` `0`, `srcipval` `10.0.0.1`, `dstipval` `10.0.0.2`, `srcportval` `0`, `dstportval` `0`, `flags` `0`.
278. **`dhcpfo`** (TCP `647`, draft-ietf-dhc-failover-12 (IANA TCP 647) — DHCP Failover Protocol): `dhcpfo [length <u16>] [msgtype <u8>] [poolreq] [bndupd] [bndack] [connect] [state] [moff <u8>] [timeval <u32>] [xid <u32>] [mclt <u32>] [maxunacked <u32>]`.
   - Defaults: `length` `12`, `msgtype` `1`, `moff` `12`, `timeval` `1`, `xid` `1`, `mclt` `3600`, `maxunacked` `10`.
279. **`portcontrol`** (UDP `5351`, RFC 6887 (PCP v2) / RFC 6886 (NAT-PMP v0) — Port Control Protocol & NAT-PMP (PCP / NAT-PMP)): `portcontrol [version <u8>] [response] [opcode <u8>] [announce] [map] [peer] [resultcode <u8>] [lifetime <u32>] [clientip <ip>] [nonce "<hex>"] [proto <u8>] [intport <u16>] [extport <u16>] [extip <ip>]`.
   - Defaults: `version` `2`, `opcode` `0`, `resultcode` `0`, `lifetime` `0`, `clientip` `10.0.0.1`, `proto` `6`, `intport` `0`, `extport` `0`.
280. **`aggfrag`** (IP proto `144`, RFC 9347 (IANA 144) — AGGFRAG / IP-TFS Payload Header (RFC 9347)): `aggfrag [subtype <u8>] [flags <u8>] [blkoffset <u16>] [datablock "<hex>"]`.
   - Defaults: `datablock` `00000000000000000000000000000000`.
281. **`ax4000ip`** (IP proto `173`, Spirent AX/4000 Test Block (Wireshark epan/dissectors/packet-ax4000.c, IP 173 / UDP+TCP 3357) — AX/4000 Test Block): `ax4000ip [chass <u8>] [portnum <u8>] [index <u16>] [seqnum <u32>] [tstmp <u32>]`.
282. **`batgw`** (UDP `4306`, draft-wunderlich-openmesh-manet-routing-00 GW Tunnel (UDP 4306) — B.A.T.M.A.N. Layer 3 Gateway Tunnel): `batgw [gwtype <u8>] [innerip "<hex>"]`.
   - Defaults: `gwtype` `1`.
283. **`batvis`** (UDP `4307`, draft-wunderlich-openmesh-manet-routing-00 VIS (UDP 4307) — B.A.T.M.A.N. Layer 3 Visualization): `batvis [senderip <ip>] [visver <u8>] [gwflags <u8>] [tqmax <u8>] [datatype <u8>] [tqval <u8>] [netmask <u8>] [dataip <ip>]`.
   - Defaults: `senderip` `10.0.0.1`, `visver` `23`, `tqmax` `255`, `tqval` `255`, `netmask` `24`, `dataip` `10.0.0.2`.
284. **`chaos`** (IP proto `16`, MIT AI Memo 628 / Moon 1981 (IANA 16 / EtherType 0x0804) — Chaosnet (CHAOS)): `chaos [opcode <u8>] [fwdcnt <u8>] [bytecnt <u16>] [dstaddr <u16>] [dstidx <u16>] [srcaddr <u16>] [srcidx <u16>] [pktnum <u16>] [ackpkt <u16>]`.
   - Defaults: `opcode` `1`, `dstaddr` `258`, `srcaddr` `257`, `pktnum` `1`.
285. **`fcipproto`** (IP proto `133`, RFC 6172 / IANA 133 (pre-standard raw IP FC encapsulation) — Fibre Channel over IP (IANA 133)): `fcipproto [rctl <u8>] [did <u32>] [csctl <u8>] [sid <u32>] [fctype <u8>] [fctl <u32>] [seqid <u8>] [seqcnt <u16>] [oxid <u16>] [rxid <u16>]`.
   - Defaults: `rctl` `6`, `did` `1`, `sid` `2`, `fctype` `8`, `fctl` `2686976`, `oxid` `1`, `rxid` `65535`.
286. **`gue`** (UDP `6080`, draft-ietf-intarea-gue-09 (IANA UDP 6080) — Generic UDP Encapsulation (GUE)): `gue [version <u8>] [ctrl] [hlen <u8>] [protoctype <u8>] [gueflags <u16>] [extdata "<hex>"]`.
   - Defaults: `protoctype` `4`.
287. **`homa`** (IP proto `146`, draft-ousterhout-tsvwg-homa / Ousterhout HomaModule (IANA 146) — Homa Low-Latency Datacenter Transport): `homa [hsport <u16>] [hdport <u16>] [hseq <u32>] [htype <u8>] [doff <u8>] [hflags <u8>] [hwindow <u16>] [checksum <u16>] [senderid <u64>]`.
   - Defaults: `hsport` `40000`, `hdport` `4000`, `htype` `16`, `doff` `96`, `senderid` `1`.
288. **`hopopt`** (IP proto `0`, RFC 8200 §4.3 / RFC 2711 — IPv6 Hop-by-Hop Options Header): `hopopt [nxthdr <u8>] [hdrextlen <u8>] [opttype <u8>] [optlen <u8>] [ralert <u16>] [optdata "<hex>"]`.
   - Defaults: `nxthdr` `59`, `opttype` `5`, `optlen` `2`.
289. **`il`** (IP proto `40`, Presotto & Winterbottom, Plan 9 IL (IANA 40) — Plan 9 IL Transport Protocol): `il [checksum <u16>] [iltype <u8>] [special <u8>] [ilsrc <u16>] [ildst <u16>] [ilid <u32>] [ilack <u32>]`.
   - Defaults: `ilsrc` `1000`, `ildst` `17008`, `ilid` `1`.
290. **`ipv6frag`** (IP proto `44`, RFC 8200 §4.5 — IPv6 Fragment Header): `ipv6frag [nxthdr <u8>] [reserved <u8>] [offset <u16>] [resbits <u8>] [morefrags] [fragid <u32>] [fragdata "<hex>"]`.
   - Defaults: `nxthdr` `59`, `fragid` `305419896`.
291. **`ipv6nonxt`** (IP proto `59`, RFC 8200 §4.7 — IPv6 No Next Header): `ipv6nonxt [data "<hex>"]`.
292. **`ipv6opts`** (IP proto `60`, RFC 8200 §4.6 — IPv6 Destination Options Header): `ipv6opts [nxthdr <u8>] [hdrextlen <u8>] [opttype <u8>] [optlen <u8>] [optdata "<hex>"]`.
   - Defaults: `nxthdr` `59`, `opttype` `1`, `optlen` `4`, `optdata` `00000000`.
293. **`ipv6route`** (IP proto `43`, RFC 8200 §4.4 / RFC 6275 / RFC 6554 — IPv6 Routing Header (Non-SRv6 Types 0/2/3)): `ipv6route [nxthdr <u8>] [hdrextlen <u8>] [rtype <u8>] [segleft <u8>] [reserved <u32>] [addr <ip>]`.
   - Defaults: `nxthdr` `59`, `hdrextlen` `2`, `segleft` `1`, `addr` `2001:db8::3`.
294. **`ipxinip`** (IP proto `111`, RFC 1234 / IANA 111 — IPX-in-IP Encapsulation): `ipxinip [checksum <u16>] [ipxlen <u16>] [hops <u8>] [pkttype <u8>] [dstnet <u32>] [dstnode "<hex>"] [dstsock <u16>] [srcnet <u32>] [srcnode "<hex>"] [srcsock <u16>]`.
   - Defaults: `checksum` `65535`, `ipxlen` `30`, `dstnode` `000000000000`, `srcnode` `000000000000`.
295. **`irtp`** (IP proto `28`, RFC 938 (IANA 28) — Internet Reliable Transaction Protocol (IRTP)): `irtp [pkttype <u8>] [flags <u8>] [irtpport <u16>] [seqnum <u16>] [irtplen <u16>] [checksum <u16>]`.
   - Defaults: `irtpport` `1`, `seqnum` `1`, `irtplen` `16`.
296. **`isakmp`** (UDP `500`, RFC 2408 (ISAKMP) / RFC 2409 (IKEv1) — ISAKMP / IKEv1): `isakmp [ispi "<hex>"] [rspi "<hex>"] [nextpayload <u8>] [majorver <u8>] [minorver <u8>] [exchangetype <u8>] [flags <u8>] [msgid <u32>] [doi <u32>] [situation <u32>] [vendorid "<hex>"]`.
   - Defaults: `ispi` `0102030405060708`, `rspi` `0000000000000000`, `majorver` `1`, `exchangetype` `2`, `doi` `1`, `situation` `1`.
297. **`isotp4`** (IP proto `29`, RFC 905 / ISO/IEC 8073 (IANA 29) — ISO Transport Protocol Class 4 (ISO-TP4)): `isotp4 [li <u8>] [tpducode <u8>] [dstref <u16>] [srcref <u16>] [tpdunr <u8>] [checksum <u16>]`.
   - Defaults: `li` `6`, `tpducode` `240`, `dstref` `1`, `tpdunr` `128`.
298. **`mux`** (IP proto `18`, IEN 90 (IANA 18) — Multiplexing Protocol (IEN 90 MUX)): `mux [proto <u8>] [flags <u8>] [datalen <u16>]`.
   - Defaults: `proto` `17`, `datalen` `4`.
299. **`ncs`** (IP proto `224`, Novell Cluster Services Heartbeat (Wireshark packet-ncs.c, IP 224) — Novell Cluster Services): `ncs [rawbody "<hex>"]`.
   - Defaults: `rawbody` `0000000000000000000000000000000000000000`.
300. **`netblt`** (IP proto `30`, RFC 998 (IANA 30) — Bulk Data Transfer Protocol (NETBLT)): `netblt [version <u8>] [pkttype <u8>] [connid <u16>] [seqnum <u32>] [nbaltack <u32>] [nbdport <u16>] [nbsport <u16>]`.
   - Defaults: `version` `1`, `connid` `1`, `seqnum` `1`, `nbdport` `2`, `nbsport` `1`.
301. **`nvgre`** (IP proto `47`, RFC 7637 (IP proto 47, GRE K=1, Protocol=0x6558) — Network Virtualization Using GRE (NVGRE)): `nvgre [vsid <u32>] [flowid <u8>] [innerframe "<hex>"]`.
   - Defaults: `vsid` `100`.
302. **`nvp2`** (IP proto `11`, RFC 741 (IANA 11) — Network Voice Protocol II (NVP-II)): `nvp2 [cmd <u8>] [subcmd <u8>] [pktlen <u16>] [samples "<hex>"]`.
   - Defaults: `cmd` `16`, `pktlen` `4`.
303. **`ple`** (IP proto `147`, RFC 9801 (IANA 147 BIT-EMU) — Private Line Emulation / BIT-EMU): `ple [pfn <u8>] [lbit] [rbit] [rsv <u8>] [frg <u8>] [cwlen <u8>] [cwseq <u16>] [bitstream "<hex>"]`.
   - Defaults: `cwseq` `1`, `bitstream` `1111111111111111111111111111111111111111111111111111111111111111`.
304. **`pup`** (IP proto `12`, Boggs et al., IEEE Trans. Comm. 1980 (IANA 12) — Xerox PARC Universal Packet (PUP)): `pup [puplen <u16>] [tctrl <u8>] [ptype <u8>] [pupid <u32>] [dstnet <u8>] [dsthost <u8>] [dstsock <u32>] [srcnet <u8>] [srchost <u8>] [srcsock <u32>] [checksum <u16>]`.
   - Defaults: `puplen` `22`, `ptype` `1`, `dsthost` `2`, `dstsock` `1`, `srchost` `1`, `srcsock` `1`.
305. **`rawip`** (IP proto `253`, RFC 3692 (IP protocol 253 Experimental/Testing) — Raw IPv4/IPv6 Experimental Payload Fallback): `rawip [proto <u8>]`.
   - Defaults: `proto` `253`.
306. **`rfc1241encap`** (IP proto `98`, RFC 1241 (IANA 98) — IP Encapsulation Header (RFC 1241)): `rfc1241encap [version <u8>] [hdrlen <u8>] [mtype <u8>] [reason <u8>] [checksum <u16>] [flowid <u32>]`.
   - Defaults: `version` `1`, `hdrlen` `8`, `mtype` `1`, `flowid` `1`.
307. **`rfc908rdp`** (IP proto `27`, RFC 908 / RFC 1151 (IANA 27) — Reliable Data Protocol (RFC 908/1151 RDP)): `rfc908rdp [flags <u8>] [version <u8>] [hdrlen <u8>] [rdpsport <u8>] [rdpdport <u8>] [dlen <u16>] [seqnum <u32>] [rdpack <u32>] [checksum <u16>]`.
   - Defaults: `flags` `128`, `version` `2`, `hdrlen` `9`, `rdpsport` `1`, `rdpdport` `2`, `seqnum` `1`.
308. **`rohcinip`** (IP proto `142`, RFC 5856 / RFC 5858 (IANA 142) — ROHC over IP/IPsec (RFC 5856/5858)): `rohcinip [rohcpkt "<hex>"]`.
   - Defaults: `rohcpkt` `f9000001`.
309. **`scps`** (IP proto `105`, CCSDS 713.0-B-1 / ISO 15891 (IANA 105) — Space Communications Protocol Standards NP (SCPS-NP)): `scps [vpi <u8>] [plen <u16>] [tpid <u8>] [control <u8>] [bqos <u8>]`.
   - Defaults: `vpi` `6`, `plen` `5`, `tpid` `6`.
310. **`sixlowpaneth`** (EtherType `0xa0ed`, RFC 4944 / EtherType 0xA0ED — 6LoWPAN over Ethernet (0xA0ED)): `sixlowpaneth [dispatch <u8>] [lpdata "<hex>"]`.
   - Defaults: `dispatch` `65`, `lpdata` `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
311. **`skipproto`** (IP proto `57`, RFC 2356 (IANA 57) — Simple Key-Management for IP (SKIP)): `skipproto [version <u8>] [kijalg <u8>] [kpalg <u8>] [miralg <u8>] [nsid <u8>] [ndid <u8>] [nxthdr <u8>] [mkid "<hex>"]`.
   - Defaults: `version` `1`, `kpalg` `1`, `miralg` `1`, `nsid` `1`, `ndid` `1`, `nxthdr` `59`.
312. **`sscopmce`** (IP proto `128`, ITU-T Q.2111 (IANA 128) — SSCOPMCE (ITU-T Q.2111)): `sscopmce [pdutype <u8>] [padlen <u8>] [sendseq <u32>]`.
   - Defaults: `pdutype` `8`.
313. **`st2`** (IP proto `5`, RFC 1819 (IANA 5) — Internet Stream Protocol Version 2 (ST2)): `st2 [version <u8>] [stype <u8>] [priority <u8>] [totlen <u16>] [sid <u32>] [hdrcksum <u32>]`.
   - Defaults: `version` `2`, `totlen` `12`, `sid` `1`.
314. **`stt`** (TCP `7471`, draft-davie-stt-08 (IANA TCP 7471) — Stateless Transport Tunneling (STT)): `stt [version <u8>] [sttflags <u8>] [l4offset <u16>] [sttmss <u16>] [sttvlan <u16>] [sttpcp <u8>] [contextid <u64>]`.
   - Defaults: `sttmss` `1460`, `contextid` `1`.
315. **`swipe`** (IP proto `53`, Ioannidis & Blaze (swIPe, Columbia 1993) / IANA 53 — swIPe IP Security Protocol): `swipe [ptype <u8>] [hdrlen <u8>] [policyid <u32>] [pktseq <u32>] [auth "<hex>"]`.
   - Defaults: `ptype` `17`, `hdrlen` `12`, `policyid` `1`, `pktseq` `1`, `auth` `00000000`.
316. **`tcpencap`** (TCP `4500`, RFC 8229 (TCP port 4500) — TCP Encapsulation of IPsec Packets): `tcpencap [spi <u32>] [seq <u32>]`.
   - Defaults: `spi` `287454020`, `seq` `1`.
317. **`udpencap`** (UDP `4500`, RFC 3948 (UDP port 4500, non-zero SPI) — UDP Encapsulation of IPsec Packets (NAT-T)): `udpencap [spi <u32>] [seq <u32>]`.
   - Defaults: `spi` `287454020`, `seq` `1`.
318. **`vmtp`** (IP proto `81`, RFC 1045 (IANA 81) — Versatile Message Transaction Protocol (VMTP)): `vmtp [clientid <u64>] [transid <u32>] [dlvrmask <u32>] [control <u32>] [code <u32>]`.
   - Defaults: `clientid` `1`, `transid` `1`.
319. **`vxlangpe`** (UDP `4790`, draft-ietf-nvo3-vxlan-gpe-13 (IANA UDP 4790) — VXLAN Generic Protocol Extension (VXLAN-GPE)): `vxlangpe [ver <u8>] [ibit] [pbit] [bbit] [obit] [nxtproto <u8>] [vni <u32>]`.
   - Defaults: `ibit` `True`, `pbit` `True`, `nxtproto` `1`, `vni` `1`.
320. **`wesp`** (IP proto `141`, RFC 5840 (IANA 141) — Wrapped Encapsulating Security Payload (WESP)): `wesp [nxthdr <u8>] [hdrlen <u8>] [wespflags <u8>] [reserved <u8>] [spi <u32>] [seqnum <u32>]`.
   - Defaults: `nxthdr` `50`, `hdrlen` `12`, `spi` `256`, `seqnum` `1`.
321. **`xip`** (EtherType `0xc0de`, CMU XIA / XIP (EtherType 0xC0DE) — eXpressive Internet Protocol (XIP, 0xC0DE)): `xip [version <u8>] [nxthdr <u8>] [paylen <u16>] [hlim <u8>] [xipdata "<hex>"]`.
   - Defaults: `version` `1`.
322. **`xnet`** (IP proto `15`, IEN 158 (IANA 15) — Cross Net Debugger (XNET)): `xnet [opcode <u8>] [flags <u8>] [sessionid <u16>] [seqnum <u16>]`.
   - Defaults: `opcode` `1`.
