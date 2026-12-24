---
title: "L3 Routing, Multicast & Mobility (37)"
description: "FrameAssembly v3.8.0 field-by-field reference for L3 Routing, Multicast & Mobility protocols (#323-359)."
---

Complete syntax, wire metadata, and optional modifiers for **37 protocols** (`323–359` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

323. **`igmp`** (IPv4-only, IP proto `2`, default `ttl 1`, Router Alert): `igmp [query] [report] [leave] [v1] [v2] [v3] [version <u8>] [group <ipv4|u8>] [maxresp <u8>]`.
   - Defaults: IPv4-only (IP proto `2`), `v2` `report` (`0x16`), `group` `239.1.1.1` (`0.0.0.0` on general `query`), `maxresp` `100`.
324. **`mld`** (IPv6-only, ICMPv6 `130..132`/`143`, default `ttl 1`, Hop-by-Hop Router Alert): `mld [query] [report] [done] [multicastaddr <ipv6>] [maxrespdelay <u16>]`.
   - Defaults: IPv6-only (ICMPv6 Next Header `58` + Router Alert), `report` (Type `131`), `maxrespdelay` `0`.
325. **`ospf`** (IP proto `89`, default `ttl 1`, dst `224.0.0.5`/`ff02::5`): `ospf [hello] [dbd] [lsr] [lsu] [lsack] [routerid <ipv4>] [areaid <u32|ipv4>] [hellointerval <u16>] [deadinterval <u32>] [priority <u8>]`.
   - Defaults: IP proto `89` (OSPFv2 on IPv4 / OSPFv3 on IPv6), `hello`, `areaid` `0`, `priority` `1`, `hellointerval` `10`, `deadinterval` `40`, `routerid` from source IP.
326. **`bgp`** (TCP `179`): `bgp [open] [update] [notification] [keepalive] [asn <u32>] [holdtime <u16>] [bgpid <ipv4>] [prefix <str>] [nlri <str>] [nexthop <ip>] [withdraw <str>] [community <str>]`.
   - Defaults: TCP `179`, `open` (or `update` when `prefix`/`nlri`/`withdraw`/`community` is set), `asn` `65001`, `holdtime` `180`, `nexthop` source IP; `community` is repeatable.
327. **`rip`** (UDP `520` v4 `ttl 1` dst `224.0.0.9` / UDP `521` v6 `ttl 255` dst `ff02::9`): `rip [request] [reply] [response] [command <request|response|1|2>] [metric <u32>] [prefix <ip>] [nexthop <ip>] [tag <u16>]`.
   - Defaults: RIPv2 over UDP `520` on IPv4 (RIPng over UDP `521` on IPv6), `response`, `metric` `1`, `tag` `0`.
328. **`vrrp`** (IP proto `112`, default `ttl 255`, dst `224.0.0.18`/`ff02::12`): `vrrp [vrid <1..255>] [priority <u8>] [advint <u16>] [vip <ip>] [version <u8>]`.
   - Defaults: IP proto `112`, `version` `3` (VRRPv3), `vrid` `1`, `priority` `100`, `advint` `1` (`100` cs), `vip` source IP.
329. **`hsrp`** (UDP `1985` v1 / `2029` v2, default `ttl 1`, multicast `dst` `224.0.0.2` v1 / `ff02::66` v6): `hsrp [group <u8>] [priority <u8>] [state <u8>] [auth <str>] [vip <ip>] [hellotime <u8>] [holdtime <u8>]`.
   - Defaults: UDP `1985` (IPv6 UDP `2029`), `group` `1`, `priority` `100`, `state` `16` (Active), `hellotime` `3`, `holdtime` `10`, `auth` `"cisco"`. Explicit unicast destination IPs are preserved; set destination host `ip 224.0.0.2` (or `ff02::66`) for automatic Wireshark `hsrp` dissection.
330. **`pim`** (IP proto `103`, default `ttl 1`, dst `224.0.0.13`/`ff02::d`): `pim [hello] [joinprune] [register] [group <ip>] [source <ip>] [rp <ip>] [holdtime <u16>] [drpriority <u32>]`.
   - Defaults: IP proto `103` (PIMv2), `hello`, `holdtime` `105` (`210` on `joinprune`), `drpriority` `1`.
331. **`bfd`** (UDP `3784` / S-BFD `7784`, default `ttl 255`): `bfd [state <0..3>] [diag <0..31>] [mydisc <u32>] [yourdisc <u32>] [mintx <u32>] [minrx <u32>] [mult <u8>] [sbfd] [flags <u8>]`.
   - Defaults: UDP `3784` (`7784` when `sbfd` is set), `state` `3` (Up), `diag` `0`, `mult` `3`, `mydisc` `1`, `yourdisc` `0`, `mintx`/`minrx` `1000000` us.
332. **`rsvp`** (IP proto `46`): `rsvp [path] [resv] [patherr] [resverr] [pathtear] [resvtear] [resvconf] [hello] [tunnelid <u16>] [lspid <u16>] [label <0..1048575>] [refresh <u32>] [srcip <ip>] [dstip <ip>] [errcode <u8>]`.
   - Defaults: IP proto `46`, `path`, `refresh` `30000` ms, `lspid` `0`, `errcode` `2`.
333. **`ldp`** (TCP `646` default, `transport udp` supported): `ldp [hello] [init] [keepalive] [notification] [labelmapping] [labelrequest] [labelwithdraw] [labelrelease] [lsrid <ipv4>] [labelspace <u16>] [msgid <u32>] [holdtime <u16>] [label <0..1048575>] [prefix <str>] [status <u32>] [transport tcp|udp]`.
   - Defaults: TCP `646` (`hello` over UDP `646` with `transport udp`), `hello` (or `labelmapping` when `label`/`prefix` is set), `labelspace` `0`, `msgid` `1`, `holdtime` `15` (`45` on `init`), `label` `16`.
334. **`glbp`** (UDP `3222`, default `srcport 3222`, `ttl 1`, multicast `dst` `224.0.0.102`/`ff02::66`): `glbp [hello] [request] [response] [version <u8>] [group <0..1023>] [ownerid <mac>] [state <u8>] [priority <u8>] [weight <u8>] [forwarder <u8>] [hellotime <u32>] [holdtime <u32>] [redirect <u16>] [timeout <u16>] [vip <ip>] [vmac <mac>] [auth <str>]`.
   - Defaults: UDP `3222` (`srcport 3222`, TTL `1`), `hello`, `version` `1`, `group` `1`, `priority` `100`, `weight` `100`, `hellotime` `3000`, `holdtime` `10000`. Explicit unicast destination IPs are preserved; set destination host `ip 224.0.0.102` for automatic Wireshark `glbp` dissection.
335. **`eigrp`** (IP proto `88`, default `ttl 2`, dst `224.0.0.10`/`ff02::a`): `eigrp [hello] [update] [query] [reply] [ack] [asnum <u32>] [seq <u32>] [acknum <u32>] [k1 <u8>] [holdtime <u16>]`.
   - Defaults: IP proto `88` (TTL `2`), `hello`, `asnum` `100`, `k1` `1`, `holdtime` `15`, `seq` `0` (`1` on `update`/`query`/`reply`).
336. **`nhrp`** (GRE `0x2001` IP proto `47`, or IP proto `54` via `directip`): `nhrp [resolutionreq] [resolutionrep] [registrationreq] [registrationrep] [purgereq] [trafficind] [directip] [reqid <u32>] [nbma <ip>] [protoaddr <ip>]`.
   - Defaults: GRE `0x2001` over IP proto `47` (`directip` switches to raw IP proto `54`), `resolutionreq`, `reqid` `1`, `nbma`/`protoaddr` from source IP.
337. **`babel`** (UDP `6696`, default `ttl 1`, dst `224.0.0.111`/`ff02::1:6`): `babel [hello] [ihu] [update] [routereq] [seqnoreq] [seqno <u16>] [interval <u16>] [metric <u16>] [prefix <ip>] [plen <0..128>]`.
   - Defaults: UDP `6696` (TTL `1`), `hello`, `seqno` `1`, `interval` `400` cs, `metric` `96`, `plen` `24` (IPv4) / `64` (IPv6).
338. **`msdp`** (TCP `639`, RFC 3618 — Multicast Source Discovery Protocol (MSDP)): `msdp [msgtype <u8>] [sa] [sareq] [saresp] [keepalive] [notify] [entrycount <u8>] [rpaddr <ip>] [prefixlen <u8>] [groupaddr <ip>] [sourceaddr <ip>] [errcode <u8>] [errsubcode <u8>]`.
   - Defaults: `msgtype` `4`, `entrycount` `0`, `rpaddr` `10.0.0.1`, `prefixlen` `32`, `groupaddr` `239.0.0.1`, `sourceaddr` `10.0.0.10`, `errcode` `0`, `errsubcode` `0`.
339. **`aodv`** (UDP `654`, RFC 3561 — Ad hoc On-Demand Distance Vector Routing (AODV)): `aodv [msgtype <u8>] [rreq] [rrep] [rerr] [rrepack] [flags <u8>] [hopcount <u8>] [rreqid <u32>] [dstip <ip>] [dstseq <u32>] [origip <ip>] [origseq <u32>] [lifetime <u32>]`.
   - Defaults: `msgtype` `1`, `flags` `0`, `hopcount` `0`, `rreqid` `1`, `dstip` `10.0.0.9`, `dstseq` `1`, `origip` `10.0.0.1`, `origseq` `1`.
340. **`olsr`** (UDP `698`, RFC 3626 — Optimized Link State Routing Protocol (OLSR)): `olsr [pktlen <u16>] [pktseq <u16>] [msgtype <u8>] [hello] [tcmsg] [mid] [hna] [vtime <u8>] [msgsize <u16>] [origaddr <ip>] [hopttl <u8>] [hopcount <u8>] [msgseq <u16>]`.
   - Defaults: `pktlen` `16`, `pktseq` `1`, `msgtype` `1`, `vtime` `0x40`, `msgsize` `12`, `origaddr` `10.0.0.1`, `hopttl` `1`, `hopcount` `0`.
341. **`cbt`** (IP proto `7`, RFC 2189 (IANA 7) — Core-Based Trees (CBTv2) Multicast Routing): `cbt [version <u8>] [mtype <u8>] [reserved <u16>] [checksum <u16>] [cbtdata "<hex>"]`.
   - Defaults: `version` `2`.
342. **`egp`** (IP proto `8`, RFC 888 / RFC 904 (IANA 8) — Exterior Gateway Protocol (EGP)): `egp [version <u8>] [mtype <u8>] [code <u8>] [status <u8>] [checksum <u16>] [asnum <u16>] [seqnum <u16>] [egpdata "<hex>"]`.
   - Defaults: `version` `2`, `mtype` `5`, `asnum` `65001`, `seqnum` `1`.
343. **`ggp`** (IP proto `3`, RFC 823 (IANA 3) — Gateway-to-Gateway Protocol): `ggp [mtype <u8>] [code <u8>] [updateseq <u16>] [ggpdata "<hex>"]`.
   - Defaults: `mtype` `8`.
344. **`hmp`** (IP proto `20`, RFC 869 (IANA 20) — Host Monitoring Protocol (HMP)): `hmp [mtype <u8>] [version <u8>] [seqnum <u16>] [hmpdata "<hex>"]`.
   - Defaults: `mtype` `1`.
345. **`idpr`** (IP proto `35`, RFC 1479 (IANA 35) — Inter-Domain Policy Routing Protocol (IDPR)): `idpr [version <u8>] [mtype <u8>] [msglen <u16>] [pathid <u32>]`.
   - Defaults: `version` `1`, `msglen` `8`, `pathid` `1`.
346. **`idprcmtp`** (IP proto `38`, RFC 1479 (IANA 38) — IDPR Control Message Transport Protocol): `idprcmtp [version <u8>] [mtype <u8>] [msglen <u16>] [seqnum <u32>] [acknum32 <u32>]`.
   - Defaults: `version` `1`, `msglen` `12`, `seqnum` `1`.
347. **`idrp`** (IP proto `45`, ISO/IEC 10747:1993 (IANA 45) — Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP)): `idrp [pid <u8>] [pdulen <u16>] [pdutype <u8>] [seqnum <u32>] [acknum32 <u32>] [coffset <u8>] [validation "<hex>"]`.
   - Defaults: `pid` `133`, `pdulen` `29`, `pdutype` `1`, `validation` `00000000000000000000000000000000`.
348. **`ifmp`** (IP proto `101`, RFC 1953 (IANA 101) — Ipsilon Flow Management Protocol (IFMP)): `ifmp [version <u8>] [optype <u8>] [reserved <u16>] [msglen <u32>] [flowid <u32>]`.
   - Defaults: `version` `1`, `optype` `1`, `msglen` `8`.
349. **`igap`** (IP proto `2`, draft-hayashi-igap (IGMP message types 0x41/0x42) — Internet Group Membership Authentication Protocol): `igap [msgtype <u8>] [group <ip>]`.
   - Defaults: `msgtype` `66`, `group` `239.1.1.1`.
350. **`ilnp`** (IP proto `60`, RFC 6744 (IPv6 Destination Options Nonce type 0x8B) — Identifier-Locator Network Protocol (IPv6 Nonce)): `ilnp [nonce "<hex>"]`.
   - Defaults: `nonce` `11223344`.
351. **`isisipv4`** (IP proto `124`, RFC 5303 / ISO/IEC 10589 (IANA 124) — IS-IS over IPv4): `isisipv4 [irpd <u8>] [hdrlen <u8>] [version <u8>] [idlen <u8>] [pdutype <u8>] [circtype <u8>] [sysid "<hex>"] [holdtime <u16>] [pdulen <u16>] [localcid <u8>]`.
   - Defaults: `irpd` `131`, `hdrlen` `20`, `version` `1`, `pdutype` `17`, `circtype` `3`, `sysid` `001122334455`, `holdtime` `10`, `pdulen` `20`.
352. **`lisptcp`** (TCP `4342`, draft-ietf-lisp-pubsub / RFC 9301 LISP Reliable Transport (TCP 4342) — LISP Reliable Transport (TCP)): `lisptcp [msgtype <u16>] [msgid <u32>] [iid <u32>] [eidafi <u16>] [eidprefixlen <u8>] [eid <str>] [rloc <str>] [errcode <u8>] [xtrid "<hex>"] [siteid "<hex>"]`.
   - Defaults: `msgtype` `1`, `msgid` `1`, `eidafi` `1`, `eidprefixlen` `32`, `eid` `192.0.2.0`, `rloc` `198.51.100.1`.
353. **`manet`** (IP proto `138`, RFC 5498 / RFC 5444 (IANA 138, UDP 269) — MANET Generalized Packet Format (RFC 5498/5444)): `manet [version <u8>] [pktflags <u8>] [pktseq <u16>] [msgtype <u8>] [tlvdata "<hex>"]`.
   - Defaults: `pktflags` `8`, `pktseq` `1`.
354. **`mobile`** (IP proto `55`, RFC 2004 (IANA 55) — IP Mobility Minimal Encapsulation (RFC 2004)): `mobile [proto <u8>] [srcpresent] [reserved <u8>] [checksum <u16>] [origdst <ip>] [origsrc <ip>]`.
   - Defaults: `proto` `17`, `origdst` `10.0.0.2`, `origsrc` `10.0.0.1`.
355. **`msnip`** (IP proto `2`, draft-ietf-magma-msnip (IGMP message type 0x23) — Multicast Source Notification of Interest Protocol): `msnip [msgtype <u8>]`.
   - Defaults: `msgtype` `35`.
356. **`mtp`** (IP proto `92`, RFC 1301 (IANA 92) — Multicast Transport Protocol (MTP)): `mtp [version <u8>] [pkttype <u8>] [modifier <u8>] [subchan <u8>] [srcconn <u32>] [dstconn <u32>] [accept <u32>] [heartbeat <u32>] [windowval <u16>] [retention <u16>]`.
   - Defaults: `version` `1`, `srcconn` `1`, `heartbeat` `1000`, `windowval` `16`, `retention` `10`.
357. **`norm`** (UDP `44119`, RFC 5740 (NACK-Oriented Reliable Multicast Protocol) — NACK-Oriented Reliable Multicast (NORM)): `norm [version <u8>] [msgtype <u8>] [hlen <u8>] [sequence <u16>] [sourceid <str>] [instanceid <u16>] [grtt <u8>] [backoff <u8>] [gsize <u8>] [flags <u8>] [objtid <u16>]`.
   - Defaults: `version` `1`, `msgtype` `1`, `hlen` `4`, `sequence` `1`, `sourceid` `10.0.0.1`.
358. **`rsvpe2ei`** (IP proto `134`, RFC 3175 §4 (IANA 134) — RSVP-E2E-IGNORE Aggregation Header): `rsvpe2ei [version <u8>] [flags <u8>] [msgtype <u8>] [checksum <u16>] [sendttl <u8>] [reserved <u8>] [msglen <u16>]`.
   - Defaults: `version` `1`, `msgtype` `1`, `sendttl` `64`, `msglen` `8`.
359. **`sdrp`** (IP proto `42`, RFC 1940 (IANA 42) — Source Demand Routing Protocol (SDRP)): `sdrp [nxthdr <u8>] [hdrext <u8>] [flags <u8>] [routelen <u8>] [pointer <u16>] [routedata "<hex>"]`.
   - Defaults: `nxthdr` `59`, `pointer` `8`.
