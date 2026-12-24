---
title: "L2 Switching, Core & Fallbacks (86)"
description: "FrameAssembly v3.8.0 field-by-field reference for L2 Switching, Core & Fallbacks protocols (#1-86)."
---

Complete syntax, wire metadata, and optional modifiers for **86 protocols** (`1–86` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

1. **`arp`** (EtherType `0x0806`): `arp [request] [reply] [gratuitous] [garp] [sha <mac>] [sendermac <mac>] [spa <ipv4>] [senderip <ipv4>] [tha <mac>] [targetmac <mac>] [tpa <ipv4>] [targetip <ipv4>]`.
   - Defaults: `request` (`OPER=1`; broadcast dst `ff:ff:ff:ff:ff:ff` and `tha` `00:00:00:00:00:00`, or unicast `dst` MAC on `reply`), `sha`/`spa` from source host, `tpa` from destination host (`gratuitous`/`garp` sets `tpa = spa`).
2. **`vlan`** (EtherType `0x8100`): `vlan [<0..4095>] [pcp <0..7>] [dei <0|1>]`.
   - Defaults: VID `1`, `pcp` `0`, `dei` `0`, standalone inner `ethertype` `0x88b5` (usable standalone or as an outer L2 wrapper before another protocol; mutually exclusive with `qinq`).
3. **`qinq`** (EtherType `0x88a8` outer + `0x8100` inner): `qinq [<0..4095>] [innervlan <0..4095>]`.
   - Defaults: outer S-VID `1` (`0x88a8`), `innervlan` C-VID `1` (`0x8100`), `pcp` `0`, `dei` `0`, standalone inner `ethertype` `0x88b5` (usable standalone or as an outer L2 wrapper; mutually exclusive with `vlan`).
4. **`lldp`** (EtherType `0x88cc`, default dst `01:80:c2:00:00:0e`): `lldp [chassisid <str>] [sysname <str>] [sysdesc <str>] [portid <u16|str>] [addr <ip>]`.
   - Defaults: dst MAC `01:80:c2:00:00:0e`, `chassisid` from source MAC, `portid` `"eth0"`, `ttl` `120` (`0..65535`); string TLVs `<= 510`/`511` B.
5. **`stp`** (802.3 LLC `0x424203`, default dst `01:80:c2:00:00:00`): `stp [rootid <str>] [bridgeid <str>] [portid <u16|str>] [cost <u32>] [maxage <u16>] [hellotime <u16>] [forwarddelay <u16>] [rstp] [flags <u8>]`.
   - Defaults: 802.1D Configuration BPDU (`rstp` selects 802.1w RSTP v2) to `01:80:c2:00:00:00`, priority `32768` + source MAC for `rootid`/`bridgeid`, `portid` `0x8001`, `cost` `0`, `maxage` `20`, `hellotime` `2`, `forwarddelay` `15`, `flags` `0`.
6. **`lacp`** (EtherType `0x8809`, default dst `01:80:c2:00:00:02`): `lacp [actorsys <mac>] [actorkey <u16>] [actorport <u16>] [partnersys <mac>] [partnerkey <u16>] [partnerport <u16>] [actorstate <u8>] [partnerstate <u8>]`.
   - Defaults: dst MAC `01:80:c2:00:00:02`, `actorsys` source MAC, `partnersys` destination MAC, `actorkey`/`actorport`/`partnerkey`/`partnerport` `1`, `actorstate`/`partnerstate` `0x3d`.
7. **`eapol`** (EtherType `0x888e`, default dst `01:80:c2:00:00:03`): `eapol [version <u8>] [eapcode <u8>] [eapid <u8>] [eapmethod <u8>] [identity <str>] [type <start|logoff|key|eappacket>] [start] [logoff] [key] [eappacket]`.
   - Defaults: `eappacket` to `01:80:c2:00:00:03`, `version` `1`, `eapcode` `1` (Request), `eapid` `1`, `eapmethod` `1` (Identity), `identity` `""`.
8. **`mpls`** (EtherType `0x8847`): `mpls [<0..1048575>] [label <0..1048575>] [exp <0..7>] [tc <0..7>] [bos <0|1>] [mplsttl <u8>]`.
   - Defaults: `label` `0` (or `16` when wrapping L3), `exp`/`tc` `0`, `bos` `1` on bottom entry, `mplsttl` `64` (repeatable for label stacks; usable standalone or as an outer L2.5 wrapper).
9. **`cdp`** (802.3 LLC/SNAP `0x2000`, default dst `01:00:0c:cc:cc:cc`): `cdp [version <u8>] [deviceid <str>] [addr <ip>] [portid <str>] [capabilities <u32>] [swversion <str>] [platform <str>] [nativevlan <0..4095>]`.
   - Defaults: CDPv2 (`version` `2`, `ttl` `180`) to `01:00:0c:cc:cc:cc`, `deviceid` `"switch1"`, `portid` `"GigabitEthernet0/1"`, `capabilities` `0x00000028`, `platform` `"cisco WS-C3750"`.
10. **`macsec`** (EtherType `0x88e5`): `macsec [tci <u8>] [an <0..3>] [sl <0..63>] [pn <u32>] [sci <u64>] [icv "<hex>"]`.
   - Defaults: `tci` `0x2c` (`SC|E|C`), `an` `0`, `sl` `0`, `pn` `1`, `sci` derived from source MAC + port `0x0001`, 16-byte `icv` stub.
11. **`pppoe`** (EtherType `0x8863` Discovery / `0x8864` Session): `pppoe [sessionid <u16>] [servicename <str>] [acname <str>] [hostuniq "<hex>"] [accookie "<hex>"] [pppproto <u16|lcp|pap|chap|ipcp|ipv6cp|ipv4|ipv6>] [type <padi|pado|padr|pads|padt|session>] [padi] [pado] [padr] [pads] [padt] [session]`.
   - Defaults: `padi` Discovery (`0x8863`, broadcast dst `ff:ff:ff:ff:ff:ff`, `sessionid` `0`); `session` switches to EtherType `0x8864` with `sessionid` `1` and `pppproto` `0xc021` (`lcp`).
12. **`cfm`** (EtherType `0x8902`, default dst `01:80:c2:00:00:30`): `cfm [ccm] [lbm] [lbr] [ltm] [ltr] [dmm] [dmr] [raps] [mdlevel <0..7>] [mepid <u16>] [maid <str>] [seqnum <u32>]`.
   - Defaults: `ccm` to `01:80:c2:00:00:30`, `mdlevel` `0`, `mepid` `1`, `maid` `"MAID1"`, `seqnum` `1`.
13. **`udld`** (802.3 LLC/SNAP `00:00:0C:0x0111`, default dst `01:00:0c:cc:cc:cc`): `udld [probe] [echo] [flush] [deviceid <str>] [portid <str>]`.
   - Defaults: `probe` to `01:00:0c:cc:cc:cc`, `deviceid` `"switch1"`, `portid` `"GigabitEthernet0/1"`.
14. **`vtp`** (802.3 LLC/SNAP `00:00:0C:0x2003`, default dst `01:00:0c:cc:cc:cc`): `vtp [summaryadv] [subsetadv] [advreq] [join] [domain <str>] [revision <u32>]`.
   - Defaults: `summaryadv` to `01:00:0c:cc:cc:cc`, `domain` `"CORP"`, `revision` `1`.
15. **`dtp`** (802.3 LLC/SNAP `00:00:0C:0x2004`, default dst `01:00:0c:cc:cc:cc`): `dtp [domain <str>] [trunkstatus <u8>] [trunktype <u8>] [neighbor <mac>]`.
   - Defaults: dst MAC `01:00:0c:cc:cc:cc`, `domain` `"CORP"`, `trunkstatus` `0x81`, `trunktype` `0xa5` (802.1Q), `neighbor` from source MAC.
16. **`mvrp`** (EtherType `0x88F5`, IEEE 802.1ak-2007 / IEEE 802.1Q — IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol): `mvrp [version <u8>] [attrtype <u8>] [attrlen <u8>] [leaveall <u8>] [numvals <u16>] [firstvid <u16>] [event1 <u8>] [event2 <u8>] [event3 <u8>] [multimsg] [endmark <u16>]`.
   - Defaults: `version` `0`, `attrtype` `1`, `attrlen` `2`, `leaveall` `0`, `numvals` `1`, `firstvid` `100`, `event1` `1`, `event2` `0`.
17. **`mmrp`** (EtherType `0x88F6`, IEEE 802.1ak-2007 / IEEE 802.1Q — IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol): `mmrp [version <u8>] [attrtype <u8>] [attrlen <u8>] [leaveall <u8>] [numvals <u16>] [service <u8>] [macaddr <mac>] [event1 <u8>] [event2 <u8>] [event3 <u8>] [endmark <u16>]`.
   - Defaults: `version` `0`, `attrtype` `1`, `attrlen` `1`, `leaveall` `0`, `numvals` `1`, `service` `1`, `macaddr` `01:00:5e:00:00:01`, `event1` `1`.
18. **`gvrp`** (LLC/SNAP `424203`, IEEE 802.1D-2004 / IEEE 802.1Q — IEEE 802.1D/802.1Q GARP VLAN Registration Protocol): `gvrp [protoid <u16>] [attrtype <u8>] [attrlen <u8>] [event <u8>] [vid <u16>] [joinempty] [joinin] [leaveempty] [leavein] [leaveall] [endmark <u8>]`.
   - Defaults: `protoid` `1`, `attrtype` `1`, `attrlen` `4`, `event` `1`, `vid` `100`, `endmark` `0`.
19. **`gmrp`** (LLC/SNAP `424203`, IEEE 802.1D-2004 — IEEE 802.1D GARP Multicast Registration Protocol): `gmrp [protoid <u16>] [attrtype <u8>] [attrlen <u8>] [event <u8>] [service <u8>] [groupmac <mac>] [joinempty] [joinin] [leaveempty] [leavein] [leaveall]`.
   - Defaults: `protoid` `1`, `attrtype` `2`, `attrlen` `3`, `event` `1`, `service` `1`, `groupmac` `01:00:5e:00:00:01`.
20. **`pagp`** (LLC/SNAP `aaaa0300000c0104`, Cisco PAgP Protocol (SNAP 00:00:0C PID 0x0104) — Cisco Port Aggregation Protocol (PAgP)): `pagp [version <u8>] [pdutype <u8>] [flags <u8>] [localdevid <mac>] [locallearn <u16>] [localprio <u8>] [localif <u8>] [localgroup <u32>] [partnerdevid <mac>] [partnergroup <u32>] [partnerif <u8>] [agport <u16>]`.
   - Defaults: `version` `1`, `pdutype` `1`, `flags` `1`, `localdevid` `00:00:00:00:00:00`, `locallearn` `0`, `localprio` `128`, `localif` `0`, `localgroup` `0`.
21. **`atcp`** (EtherType `0x8864`, RFC 1378 — PPP AppleTalk Control Protocol): `atcp [sessionid <u16>] [code <u8>] [ident <u8>] [atnet <u16>] [atnode <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `atnet` `1`, `atnode` `10`.
22. **`avsp`** (EtherType `0xd28b`, Arista Metamako / EOS AVSP Timestamping Trailer/Header (EtherType 0xD28B) — Arista Vendor Specific Protocol): `avsp [subtype <u16>] [tsver <u8>] [tai <u8>] [sec <u64>] [nsec <u32>] [deviceid <u32>] [portid <u16>] [hwinfo "<hex>"]`.
   - Defaults: `subtype` `1`.
23. **`bacp`** (EtherType `0x8864`, RFC 2125 — PPP Bandwidth Allocation Control Protocol): `bacp [sessionid <u16>] [code <u8>] [ident <u8>] [favoredpeer <u32>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `favoredpeer` `305419896`.
24. **`bap`** (EtherType `0x8864`, RFC 2125 — PPP Bandwidth Allocation Protocol): `bap [sessionid <u16>] [code <u8>] [ident <u8>] [linkspeed <u16>] [linktype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `linkspeed` `64`, `linktype` `1`.
25. **`bcpbpdu`** (EtherType `0x8864`, RFC 3518 — PPP Bridging Control Protocol Bridged PDU): `bcpbpdu [sessionid <u16>] [bcpflags <u8>] [mactype <u8>] [innerhex "<hex>"]`.
   - Defaults: `sessionid` `1`, `mactype` `1`.
26. **`bcpncp`** (EtherType `0x8864`, RFC 3518 — PPP Bridging Control Protocol NCP): `bcpncp [sessionid <u16>] [code <u8>] [ident <u8>] [bridgeid <u16>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `bridgeid` `1`.
27. **`bncp`** (EtherType `0x8864`, RFC 1220 / IANA PPP — PPP Stream Protocol Control Protocol): `bncp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
28. **`bofl`** (EtherType `0x8102`, Wellfleet/Bay/Nortel BOFL (EtherType 0x8102) — Wellfleet / Nortel Breath of Life (0x8102)): `bofl [pdu <u32>] [seqnum <u32>]`.
   - Defaults: `pdu` `16842752`, `seqnum` `1`.
29. **`cbcp`** (EtherType `0x8864`, Microsoft CBCP (draft-ietf-pppext-callback-cp-02) — PPP Callback Control Protocol): `cbcp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
30. **`ccp`** (EtherType `0x8864`, RFC 1962 — PPP Compression Control Protocol): `ccp [sessionid <u16>] [code <u8>] [ident <u8>] [comptype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `comptype` `26`, `optdata` `7800`.
31. **`cdpcp`** (EtherType `0x8864`, Cisco CDPCP — PPP CDP Control Protocol): `cdpcp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
32. **`chap`** (EtherType `0x8864`, RFC 1994 — PPP Challenge Handshake Authentication Protocol): `chap [sessionid <u16>] [code <u8>] [ident <u8>] [value "<hex>"] [peername <str>] [message <str>]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `value` `0102030405060708`, `peername` `peer`.
33. **`dncp`** (EtherType `0x8864`, RFC 1762 — PPP DECnet Phase IV Control Protocol): `dncp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
34. **`ecpppp`** (EtherType `0x8864`, RFC 1968 — PPP Encryption Control Protocol): `ecpppp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
35. **`eth`** (EtherType `0x88b5`, IEEE 802.3 Ethernet II (default EtherType 0x88B5 IEEE Local Experimental) — Raw Ethernet II Frame Fallback): `eth [ethertype <u16>]`.
   - Defaults: `ethertype` `34997`.
36. **`fgcphb`** (EtherType `0x8890`, Fortinet FortiGate Cluster Protocol HeartBeat (EtherType 0x8890) — Fortinet FGCP Cluster HeartBeat): `fgcphb [magic <u16>] [mode <u8>] [flags <u8>] [groupname <str>] [groupid <u16>] [body "<hex>"]`.
37. **`fgcpsess`** (EtherType `0x8893`, Fortinet FortiGate Cluster Protocol Session Sync (EtherType 0x8893) — Fortinet FGCP Cluster Session Sync): `fgcpsess [magic <u16>] [sesstype <u16>] [innerip "<hex>"]`.
38. **`hperm`** (UDP `7932`, HP ProCurve/Aruba Encapsulated Remote Mirroring (UDP 7932) — HP Encapsulated Remote Mirroring): `hperm [priority <u8>] [cfi] [vlanid <u16>] [tagged] [innerbytes "<hex>"]`.
39. **`hpextllc`** (LLC/SNAP `0xf8f803`, HP Extended LLC (DSAP/SSAP 0xF8) — HP Extended LLC (SAP 0xF8)): `hpextllc [dxsap <u16>] [sxsap <u16>] [hpdata "<hex>"]`.
   - Defaults: `hpdata` `000000000000000000`.
40. **`intelans`** (EtherType `0x886d`, Intel Advanced Networking Services Probe (EtherType 0x886D) — Intel ANS NIC Teaming Probe): `intelans [appid <u16>] [revid <u16>] [seqnum <u32>] [senderid <u32>] [teamid <u32>]`.
41. **`ipv6cp`** (EtherType `0x8864`, RFC 5072 — PPP IPv6 Control Protocol): `ipv6cp [sessionid <u16>] [code <u8>] [ident <u8>] [ifaceid "<hex>"] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `ifaceid` `020000fffe000001`.
42. **`ipxcp`** (EtherType `0x8864`, RFC 1552 — PPP Novell IPX Control Protocol): `ipxcp [sessionid <u16>] [code <u8>] [ident <u8>] [ipxnet <u32>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `ipxnet` `1`.
43. **`lcp`** (EtherType `0x8864`, RFC 1661 — PPP Link Control Protocol): `lcp [sessionid <u16>] [code <u8>] [ident <u8>] [mru <u16>] [magicnum <u32>] [authproto <u16>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `mru` `1492`.
44. **`llc`** (LLC/SNAP `0x000003`, IEEE 802.2 / ISO/IEC 8802-2 (802.3 length &lt;= 1500 or EtherType 0x8870) — IEEE 802.2 LLC / SNAP Raw Fallback): `llc [dsap <u8>] [ssap <u8>] [ctrl <u8>] [oui "<hex>"] [pid <u16>]`.
   - Defaults: `ctrl` `3`, `oui` `000000`, `pid` `34997`.
45. **`llcudp`** (UDP `12000`, Cisco Any/STUN/DLSw LLC-over-UDP (Wireshark llc.udp.port=12000-12004) — Cisco LLC-over-UDP Encapsulation (UDP 12000-12004)): `llcudp [dsap <u8>] [ssap <u8>] [ctrl <u8>] [llcdata "<hex>"]`.
   - Defaults: `ctrl` `3`, `llcdata` `0000000000000000000000000000000000000000`.
46. **`lqr`** (EtherType `0x8864`, RFC 1989 — PPP Link Quality Report): `lqr [sessionid <u16>] [magicnum <u32>] [lastoutlqrs <u32>] [lastoutpkts <u32>] [lastoutocts <u32>] [peerinlqrs <u32>] [peerinpkts <u32>] [peerindisc <u32>] [peerinerrs <u32>] [peerinocts <u32>] [peeroutpkts <u32>] [peeroutocts <u32>]`.
   - Defaults: `sessionid` `1`, `magicnum` `305419896`, `lastoutlqrs` `1`, `lastoutpkts` `10`, `lastoutocts` `500`, `peerinlqrs` `1`, `peerinpkts` `20`, `peerinocts` `1000`.
47. **`mplscp`** (EtherType `0x8864`, RFC 3032 §6 — PPP MPLS Control Protocol): `mplscp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
48. **`mplsmac`** (EtherType `0x8847`, RFC 7392 (GAL Label 13 + G-ACh 0x0028) — MPLS Static PW MAC Withdraw (RFC 7392)): `mplsmac [reserved <u16>] [totaltlvlen <u16>] [mwflags <u8>] [tlvseq <u32>]`.
   - Defaults: `reserved` `1`.
49. **`mplsmcc`** (EtherType `0x8847`, RFC 5586 / RFC 5718 (GAL Label 13 + G-ACh Channel Type 0x0001) — MPLS-TP Management Communication Channel (G-ACh 0x0001)): `mplsmcc [achver <u8>] [mccdata "<hex>"]`.
   - Defaults: `mccdata` `0000000000000000000000000000000000000000000000000000000000000000000000000000`.
50. **`mplspmdlm`** (EtherType `0x8847`, RFC 6374 (GAL Label 13 + G-ACh 0x000A) — MPLS Direct Loss Measurement (RFC 6374 DLM)): `mplspmdlm [ver <u8>] [pmflags <u8>] [ctrlcode <u8>] [dflags <u8>] [otf <u8>] [sessionid <u32>] [counter1 <u64>] [counter2 <u64>]`.
   - Defaults: `sessionid` `1`.
51. **`mplspmdlmdm`** (EtherType `0x8847`, RFC 6374 (GAL Label 13 + G-ACh 0x000D) — MPLS Direct Loss + Delay Measurement (RFC 6374 DLM+DM)): `mplspmdlmdm [ver <u8>] [pmflags <u8>] [ctrlcode <u8>] [qtf <u8>] [rtf <u8>] [rptf <u8>] [sessionid <u32>]`.
   - Defaults: `rtf` `3`, `rptf` `3`, `sessionid` `1`.
52. **`mplspmdm`** (EtherType `0x8847`, RFC 6374 (GAL Label 13 + G-ACh 0x000C) — MPLS Delay Measurement (RFC 6374 DM)): `mplspmdm [ver <u8>] [pmflags <u8>] [ctrlcode <u8>] [qtf <u8>] [rtf <u8>] [rptf <u8>] [sessionid <u32>]`.
   - Defaults: `rtf` `3`, `rptf` `3`.
53. **`mplspmilm`** (EtherType `0x8847`, RFC 6374 (GAL Label 13 + G-ACh 0x000B) — MPLS Inferred Loss Measurement (RFC 6374 ILM)): `mplspmilm [ver <u8>] [pmflags <u8>] [ctrlcode <u8>] [dflags <u8>] [otf <u8>] [sessionid <u32>] [counter1 <u64>] [counter2 <u64>]`.
   - Defaults: `sessionid` `1`.
54. **`mplspmilmdm`** (EtherType `0x8847`, RFC 6374 (GAL Label 13 + G-ACh 0x000E) — MPLS Inferred Loss + Delay Measurement (RFC 6374 ILM+DM)): `mplspmilmdm [ver <u8>] [pmflags <u8>] [ctrlcode <u8>] [qtf <u8>] [rtf <u8>] [rptf <u8>] [sessionid <u32>]`.
   - Defaults: `rtf` `3`, `rptf` `3`, `sessionid` `1`.
55. **`mplspsc`** (EtherType `0x8847`, RFC 6378 (GAL Label 13 + G-ACh 0x0024) — MPLS-TP Protection State Coordination (RFC 6378 PSC)): `mplspsc [ver <u8>] [req <u8>] [pt <u8>] [rev] [fpath <u8>] [dpath <u8>] [tlvlen <u16>]`.
   - Defaults: `ver` `1`.
56. **`mplstpfm`** (EtherType `0x8847`, RFC 6427 (GAL Label 13 + G-ACh 0x0058) — MPLS-TP Fault Management (RFC 6427 FM)): `mplstpfm [ver <u8>] [msgtype <u8>] [fmflags <u8>] [refreshtimer <u8>]`.
   - Defaults: `ver` `1`, `msgtype` `1`.
57. **`mplstplock`** (EtherType `0x8847`, RFC 6435 (GAL Label 13 + G-ACh 0x0026) — MPLS-TP Lock Instruct (RFC 6435 LI)): `mplstplock [ver <u8>] [reserved <u8>] [refreshtimer <u16>]`.
   - Defaults: `ver` `1`.
58. **`mplsy1711`** (EtherType `0x8847`, ITU-T Y.1711 (MPLS OAM Alert Label 14, 44-byte payload) — MPLS ITU-T Y.1711 OAM): `mplsy1711 [func <u8>] [ttsitype <u8>] [defect <u16>]`.
   - Defaults: `func` `1`.
59. **`nbfcp`** (EtherType `0x8864`, RFC 2097 — PPP NetBIOS Framing Control Protocol): `nbfcp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
60. **`nsrp`** (EtherType `0x8133`, Juniper ScreenOS NSRP (EtherType 0x8133) — Juniper NetScreen Redundancy Protocol (0x8133)): `nsrp [version <u8>] [msgtype <u8>] [clusterid <u8>] [vsdgrp <u8>] [memberid <u8>] [encflags <u8>] [nsrplen <u16>]`.
   - Defaults: `version` `1`, `msgtype` `1`, `memberid` `1`, `nsrplen` `16`.
61. **`oampdu`** (EtherType `0x8809`, IEEE 802.3ah Clause 57 (Slow Protocols subtype 0x03) — IEEE 802.3ah Ethernet OAM PDU): `oampdu [flags <u16>] [code <u8>]`.
   - Defaults: `flags` `80`.
62. **`osinlcp`** (EtherType `0x8864`, RFC 1377 — PPP OSI Network Layer Control Protocol): `osinlcp [sessionid <u16>] [code <u8>] [ident <u8>] [alignnpdu <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `alignnpdu` `1`.
63. **`pap`** (EtherType `0x8864`, RFC 1334 §2 — PPP Password Authentication Protocol): `pap [sessionid <u16>] [code <u8>] [ident <u8>] [peerid <str>] [password <str>] [message <str>]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `peerid` `user`, `password` `pass`.
64. **`pppcomp`** (EtherType `0x8864`, RFC 1962 — PPP Compressed Datagram): `pppcomp [sessionid <u16>] [compbytes "<hex>"]`.
   - Defaults: `sessionid` `1`, `compbytes` `0001020304050607`.
65. **`pppeap`** (EtherType `0x8864`, RFC 3748 — EAP over PPP): `pppeap [sessionid <u16>] [code <u8>] [ident <u8>] [eaptype <u8>] [typedata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `eaptype` `1`.
66. **`pppeth`** (EtherType `0x880b`, IEEE EtherType 0x880B / RFC 1661 — Raw PPP over Ethernet Type (0x880B)): `pppeth [pppproto <u16>] [pppdata "<hex>"]`.
   - Defaults: `pppproto` `49185`.
67. **`pppipcp`** (EtherType `0x8864`, RFC 1332 — PPP IP Control Protocol): `pppipcp [sessionid <u16>] [code <u8>] [ident <u8>] [ipaddr <ip>] [pridns <ip>] [secdns <ip>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `ipaddr` `10.0.0.1`, `pridns` `0.0.0.0`, `secdns` `0.0.0.0`.
68. **`pppmp`** (EtherType `0x8864`, RFC 1990 — PPP Multilink Protocol): `pppmp [sessionid <u16>] [fragflags <u8>] [mpseq <u32>] [innerpid <u16>] [fragdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `fragflags` `192`, `mpseq` `1`, `innerpid` `32801`, `fragdata` `01010004`.
69. **`pppmux`** (EtherType `0x8864`, RFC 3153 — PPP Multiplexing): `pppmux [sessionid <u16>] [pff] [lxt] [subpid <u16>] [subdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `pff` `True`, `subpid` `32801`, `subdata` `01010004`.
70. **`pppmuxcp`** (EtherType `0x8864`, RFC 3153 — PPP Multiplexing Control Protocol): `pppmuxcp [sessionid <u16>] [code <u8>] [ident <u8>] [defaultpid <u16>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `defaultpid` `33`.
71. **`pwethcw`** (EtherType `0x8847`, RFC 4385 / RFC 4448 (MPLS 0x8847 + CW nibble 0x0) — MPLS PW Ethernet Control Word (RFC 4448/4385)): `pwethcw [label <u32>] [flags <u8>] [frg <u8>] [cwlen <u8>] [cwseq <u16>]`.
   - Defaults: `label` `100`, `cwseq` `1`.
72. **`pwethnocw`** (EtherType `0x8847`, RFC 4448 (MPLS 0x8847 raw inner Ethernet) — MPLS PW Ethernet No Control Word (RFC 4448)): `pwethnocw [label <u32>] [innerframe "<hex>"]`.
   - Defaults: `label` `100`.
73. **`pwoam`** (EtherType `0x8847`, RFC 6478 (GAL Label 13 + G-ACh 0x0027) — MPLS Pseudowire OAM (RFC 6478)): `pwoam [refreshtimer <u16>] [totaltlvlen <u16>] [oamflags <u8>] [tlvtype <u16>] [code <u32>]`.
74. **`rarp`** (EtherType `0x8035`, RFC 903 (EtherType 0x8035) — Reverse Address Resolution Protocol (RARP)): `rarp [htype <u16>] [ptype <u16>] [hlen <u8>] [plen <u8>] [opcode <u16>] [sendermac <mac>] [senderip <ip>] [targetmac <mac>] [targetip <ip>]`.
   - Defaults: `htype` `1`, `ptype` `2048`, `hlen` `6`, `plen` `4`, `opcode` `3`, `sendermac` `00:00:5e:00:01:02`, `senderip` `0.0.0.0`, `targetmac` `00:00:5e:00:01:02`.
75. **`realtek`** (EtherType `0x8899`, Realtek Layer 2 Protocols (EtherType 0x8899) — Realtek Layer 2 Protocol): `realtek [proto <u8>]`.
   - Defaults: `proto` `4`.
76. **`realtekrep`** (EtherType `0x8899`, Realtek Layer 2 Protocols (EtherType 0x8899, proto 0x02) — Realtek Echo Protocol (REP)): `realtekrep [proto <u8>]`.
   - Defaults: `proto` `2`.
77. **`roce`** (EtherType `0x8915`, IBTA Annex A16 RoCEv1 (EtherType 0x8915) — RoCEv1 / InfiniBand over Ethernet (0x8915)): `roce [grhver <u8>] [tclass <u8>] [flabel <u32>] [paylen <u16>] [nxthdr <u8>] [hlim <u8>] [sgid <ip>] [dgid <ip>]`.
   - Defaults: `grhver` `6`, `paylen` `10`, `nxthdr` `27`, `sgid` `fe80::`, `dgid` `fe80::`.
78. **`slccp`** (EtherType `0x8864`, RFC 1962 / IANA PPP — PPP Single-Link CCP in Multilink): `slccp [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
79. **`snap`** (LLC/SNAP `0xaaaa03:0x000000`, IEEE 802.2 SNAP / RFC 1042 (DSAP/SSAP=0xAA, Ctrl=0x03) — IEEE 802.2 SNAP Frame (RFC 1042)): `snap [oui "<hex>"] [pid <u16>] [snapdata "<hex>"]`.
   - Defaults: `oui` `000000`, `pid` `2048`.
80. **`spap`** (EtherType `0x8864`, IANA PPP (Shiva SPAP) — PPP Shiva Password Authentication Protocol): `spap [sessionid <u16>] [code <u8>] [ident <u8>] [cplen <u16>] [opttype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `cplen` `4`, `opttype` `1`.
81. **`teb`** (EtherType `0x6558`, RFC 1701 / IEEE 802 (EtherType 0x6558) — Transparent Ethernet Bridging Frame (0x6558)): `teb [innerframe "<hex>"]`.
82. **`vjc`** (EtherType `0x8864`, RFC 1144 — PPP Van Jacobson Compressed TCP/IP): `vjc [sessionid <u16>] [change <u8>] [conn <u8>] [tcpcsum <u16>] [deltas "<hex>"]`.
   - Defaults: `sessionid` `1`, `change` `8`, `conn` `1`, `tcpcsum` `4660`, `deltas` `00010001`.
83. **`vjuc`** (EtherType `0x8864`, RFC 1144 — PPP Van Jacobson Uncompressed TCP/IP): `vjuc [sessionid <u16>] [conn <u8>] [hdrhex "<hex>"]`.
   - Defaults: `sessionid` `1`.
84. **`vlacp`** (EtherType `0x8103`, Avaya/Nortel VLACP (EtherType 0x8103) — Avaya/Nortel Virtual LACP (0x8103)): `vlacp [subtype <u8>] [ver <u8>] [holdtime <u16>]`.
   - Defaults: `subtype` `2`, `ver` `1`, `holdtime` `1`.
85. **`vsncp`** (EtherType `0x8864`, 3GPP2 X.S0011 / RFC 3772 — PPP Vendor-Specific Network Control Protocol): `vsncp [sessionid <u16>] [code <u8>] [ident <u8>] [pdntype <u8>] [optdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `code` `1`, `ident` `1`, `pdntype` `1`.
86. **`vsnp`** (EtherType `0x8864`, 3GPP2 X.S0011 / RFC 3772 — PPP Vendor-Specific Network Protocol): `vsnp [sessionid <u16>] [pdnid <u8>] [vsnpdata "<hex>"]`.
   - Defaults: `sessionid` `1`, `pdnid` `1`, `vsnpdata` `0000000000`.
