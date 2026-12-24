---
title: "L2 Industrial, SAN, Mesh & Legacy (135)"
description: "FrameAssembly v3.8.0 field-by-field reference for L2 Industrial, SAN, Mesh & Legacy protocols (#87-221)."
---

Complete syntax, wire metadata, and optional modifiers for **135 protocols** (`87–221` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

87. **`isis`** (802.3 LLC `0xfefe03`, L1 dst `01:80:c2:00:00:14`, L2 dst `01:80:c2:00:00:15`): `isis [type <l1iih|hello|l2iih|p2piih|l1lsp|l2lsp|l1csnp|l2csnp|l1psnp|l2psnp>] [sysid <str>] [area <str>] [holdtime <u16>] [priority <0..127>] [lanid <str>] [circuittype <1..3>] [lifetime <u16>] [seqnum <u32>] [hostname <str>] [l1iih] [hello] [l2iih] [p2piih] [l1lsp] [l2lsp] [l1csnp] [l2csnp] [l1psnp] [l2psnp]`.
   - Defaults: `l1iih` (`hello`) to `01:80:c2:00:00:14` (L2 PDUs use `01:80:c2:00:00:15`), `holdtime` `30`, `priority` `64`, `circuittype` `3` (L1/L2), `lifetime` `1200`, `seqnum` `1`.
88. **`pfc`** (EtherType `0x8808` op `0x0101`, default dst `01:80:c2:00:00:01`): `pfc [enable <u16>] [quanta <u16>] [q0 <u16>] [q1 <u16>] [q2 <u16>] [q3 <u16>] [q4 <u16>] [q5 <u16>] [q6 <u16>] [q7 <u16>]`.
   - Defaults: dst MAC `01:80:c2:00:00:01`, `enable` bitmask inferred from active `q0..q7` (or `0x00ff`), `quanta` `65535` (`0xffff`).
89. **`nsh`** (EtherType `0x894f`): `nsh [version <0..3>] [oam] [mdtype <0..15>] [nextproto <u8|ipv4|ipv6|ethernet|nsh|mpls>] [spi <0..16777215>] [si <u8>] [context "<hex>"]`.
   - Defaults: `version` `0`, `ttl` `63` (`0..63`), `mdtype` `1`, `nextproto` `3` (`ethernet`), `spi` `1`, `si` `255`, zeroed 16-byte `context`.
90. **`profinet`** (EtherType `0x8892`, or UDP `34964` with `transport udp`): `profinet [frameid <u16>] [cycle <u16>] [datastatus <u8>] [transferstatus <u8>] [xid <u32>] [service <str>] [request] [response] [read] [write] [get] [set] [release] [connect] [transport udp]`.
   - Defaults: native L2 RT (`0x8892`, `frameid` `0x8000`, `cycle` `1`, `datastatus` `0x35`, `transferstatus` `0`); `transport udp` switches to PNIO-CM DCE/RPC over UDP `34964` (`xid` `1`, requires host `ip`).
91. **`goose`** (EtherType `0x88b8`, default dst `01:0c:cd:01:00:01`): `goose [appid <u16>] [gocbref <str>] [timetolive <u32>] [datset <str>] [goid <str>] [stnum <u32>] [sqnum <u32>] [simulation] [confrev <u32>] [ndscom] [numdatsetentries <u32>]`.
   - Defaults: dst MAC `01:0c:cd:01:00:01`, `appid` `0x1000`, `gocbref` `"IED1/LLN0$GO$gcb01"`, `datset` `"IED1/LLN0$ds01"`, `goid` `"gcb01"`, `timetolive` `2000`, `stnum` `1`, `sqnum` `0`, `confrev` `1`.
92. **`sv`** (EtherType `0x88ba`, default dst `01:0c:cd:04:00:01`): `sv [appid <u16>] [svid <str>] [datset <str>] [smpcnt <u16>] [confrev <u32>] [smpsynch <u8>] [smprate <u16>] [simulation]`.
   - Defaults: dst MAC `01:0c:cd:04:00:01`, `appid` `0x4000`, `svid` `"IED1MU01"`, `smpcnt` `0`, `confrev` `1`, `smpsynch` `2`.
93. **`ethercat`** (EtherType `0x88a4`, or UDP `34980` with `transport udp`): `ethercat [cmd <str>] [nop] [read] [write] [idx <u8>] [adp <u16>] [ado <u16>] [offset <u16>] [addr <u16>] [irq <u16>] [wkc <u16>] [transport udp]`.
   - Defaults: native L2 (`0x88a4`), `read` (`APRD`), `idx` `0`, `adp`/`addr` `0`, `ado`/`offset` `0`, `irq` `0`, `wkc` `0`; `transport udp` encapsulates over UDP `34980` (requires host `ip`).
94. **`hsr`** (EtherType `0x892f`): `hsr [pathid <0..15>] [seqnum <u16>] [netid <0..7>] [innerethertype <u16>]`.
   - Defaults: `pathid` `0`, `netid` `0`, `seqnum` `1`, `innerethertype` `0x88b5`.
95. **`prp`** (EtherType `0x88fb`, default dst `01:15:4e:00:01:00`): `prp [duplicateaccept] [duplicatediscard] [seqnum <u16>] [macaddress <mac>]`.
   - Defaults: `duplicatediscard` Supervision frame to `01:15:4e:00:01:00`, `seqnum` `1`, `macaddress` from source MAC.
96. **`mrp`** (EtherType `0x88e3`, default dst `01:15:4e:00:00:01`): `mrp [test] [topologychange] [linkdown] [linkup] [prio <u16>] [sa <mac>] [portrole <u16>] [ringstate <u16>] [seqid <u16>]`.
   - Defaults: `test` to `01:15:4e:00:00:01`, `prio` `0x8000`, `sa` source MAC, `portrole` `0`, `ringstate` `1` (Closed), `seqid` `1`.
97. **`epl`** (EtherType `0x88ab`, default dst `01:11:1e:00:00:01`): `epl [soc] [preq] [pres] [soa] [asnd] [dstnode <u8>] [srcnode <u8>]`.
   - Defaults: `soc` to `01:11:1e:00:00:01`, `srcnode` `240` (Managing Node), `dstnode` `255` (broadcast on `soc`/`soa`, `1` on `preq`).
98. **`sercosiii`** (EtherType `0x88cd`, default dst `01:80:c2:00:00:0e`): `sercosiii [mst] [mdt] [at] [phase <0..4>] [cyclecnt <u16>]`.
   - Defaults: `mst` to `01:80:c2:00:00:0e`, `phase` `4` (CP4), `cyclecnt` `0`.
99. **`gptp`** (EtherType `0x88f7`, default dst `01:80:c2:00:00:0e`): `gptp [sync] [followup] [pdelayreq] [pdelayresp] [announce] [domain <u8>] [seqid <u16>] [clockid <u64>]`.
   - Defaults: `sync` (`majorSdoId=1`) to `01:80:c2:00:00:0e`, `domain` `0`, `seqid` `1`, `clockid` `0x000000fffe000001`.
100. **`rtag`** (EtherType `0xf1c1`): `rtag [seqnum <u16>] [innerethertype <u16>]`.
   - Defaults: `seqnum` `1`, `innerethertype` `0x88b5`.
101. **`avtp`** (EtherType `0x22f0`, default dst `91:e0:f0:01:00:00`): `avtp [aaf] [iec61883] [cvf] [ntcf] [tscfa] [maap] [streamid <u64>] [seqnum <u8>] [avtptime <u32>]`.
   - Defaults: `aaf` to `91:e0:f0:01:00:00`, `streamid` `1`, `seqnum` `1`, `avtptime` `0`.
102. **`mka`** (EtherType `0x888e` EAPOL v3 Type `5`, default dst `01:80:c2:00:00:03`): `mka [prio <u8>] [ckn "<hex>"] [mi "<hex>"] [mn <u32>]`.
   - Defaults: EAPOL v3 Type `5` to `01:80:c2:00:00:03`, `prio` `16`, `ckn` `"01020304"`, 12-byte `mi`, `mn` `1`.
103. **`efmoam`** (EtherType `0x8809` Subtype `0x03`, default dst `01:80:c2:00:00:02`): `efmoam [info] [event] [varreq] [varresp] [loopback] [flags <u16>] [revision <u16>]`.
   - Defaults: `info` OAMPDU to `01:80:c2:00:00:02`, `flags` `0x0050`, `revision` `1`.
104. **`fcoe`** (EtherType `0x8906`, default dst `0e:fc:00:<did>`): `fcoe [sof <u8>] [eof <u8>] [did <0..16777215>] [sid <0..16777215>] [oxid <u16>]`.
   - Defaults: `sof` `0x2e` (`SOFi3`), `eof` `0x42` (`EOFn`), `did` `0x010101` (default dst MAC `0e:fc:00:01:01:01`), `sid` `0x020202`, `oxid` `0x1234`.
105. **`fip`** (EtherType `0x8914`, default dst `01:10:18:01:00:01`): `fip [vlanreq] [vlanrep] [sol] [adv] [flogi] [fcfmac <mac>] [vlanid <0..4095>]`.
   - Defaults: `vlanreq` to `01:10:18:01:00:01`, `fcfmac` source MAC, `vlanid` `100`.
106. **`pbb`** (EtherType `0x88E7`, IEEE 802.1ah-2008 / IEEE 802.1Q — IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG)): `pbb [ipcp <u8>] [idei] [uca] [res1] [res2 <u8>] [isid <u32>] [bvid <u16>] [bsrcmac <mac>] [bdstmac <mac>] [innersrcmac <mac>] [innerdstmac <mac>] [innerethertype <u16>] [cvlan <u16>]`.
   - Defaults: `ipcp` `0`, `res2` `0`, `isid` `100`, `bvid` `0`, `bsrcmac` `66:77:88:99:aa:bb`, `bdstmac` `00:11:22:33:44:55`, `innersrcmac` `02:00:00:00:00:01`, `innerdstmac` `02:00:00:00:00:02`.
107. **`etag`** (EtherType `0x893F`, IEEE 802.1BR-2012 / IEEE 802.1Q — IEEE 802.1BR Bridge Port Extension (E-TAG)): `etag [epcp <u8>] [edei] [ingressecidbase <u16>] [reserved <u8>] [grp <u8>] [ecidbase <u16>] [ingressecidext <u8>] [ecidext <u8>] [innerethertype <u16>] [innersrcip <ip>] [innerdstip <ip>] [innersport <u16>] [innerdport <u16>]`.
   - Defaults: `epcp` `0`, `ingressecidbase` `10`, `reserved` `0`, `grp` `0`, `ecidbase` `20`, `ingressecidext` `0`, `ecidext` `0`, `innerethertype` `0x0800`.
108. **`trill`** (EtherType `0x22F3`, RFC 6325 — IETF TRILL (Transparent Interconnection of Lots of Links)): `trill [version <u8>] [reserved <u8>] [multidest] [optlen <u8>] [hopcount <u8>] [egressnick <u16>] [ingressnick <u16>] [chb] [ce2e] [innersrcmac <mac>] [innerdstmac <mac>] [cvlan <u16>] [innerethertype <u16>]`.
   - Defaults: `version` `0`, `reserved` `0`, `optlen` `0`, `hopcount` `32`, `egressnick` `2`, `ingressnick` `1`, `innersrcmac` `02:00:00:00:00:01`, `innerdstmac` `02:00:00:00:00:02`.
109. **`mrpmsrp`** (EtherType `0x22EA`, IEEE 802.1Qat-2010 / IEEE 802.1Q — IEEE 802.1Qat Multiple Stream Reservation Protocol): `mrpmsrp [version <u8>] [attrtype <u8>] [attrlen <u8>] [listlen <u16>] [leaveall <u8>] [numvals <u16>] [srclassid <u8>] [srclassprio <u8>] [srvid <u16>] [streamid <u64>] [dstaddr <mac>] [framesize <u16>] [interval <u16>] [accumlat <u32>] [event1 <u8>]`.
   - Defaults: `version` `0`, `attrtype` `4`, `attrlen` `4`, `listlen` `10`, `leaveall` `0`, `numvals` `1`, `srclassid` `6`, `srclassprio` `2`.
110. **`aoe`** (EtherType `0x88A2`, Coraid AoE Specification Rev 11 — ATA over Ethernet (AoE)): `aoe [version <u8>] [response] [errorflag] [errcode <u8>] [major <u16>] [minor <u8>] [cmd <u8>] [tag <u32>] [bufcnt <u16>] [firmware <u16>] [scnt <u8>] [aoever <u8>] [ccmd <u8>] [aflags <u8>] [lba <u64>]`.
   - Defaults: `version` `1`, `errcode` `0`, `major` `1`, `minor` `2`, `cmd` `1`, `tag` `1`, `bufcnt` `16`, `firmware` `256`.
111. **`homeplugav`** (EtherType `0x88E1`, HomePlug AV 1.1 / IEEE 1901-2010 — HomePlug AV / IEEE 1901 Powerline MME): `homeplugav [mmv <u8>] [mmtype <u16>] [fmi <u16>] [nfmi <u8>] [fnmi <u8>] [fmsn <u8>] [oui "<hex>"] [category <u8>] [msgdir <u8>] [swver] [nwinfo] [devcap <u8>]`.
   - Defaults: `mmv` `1`, `mmtype` `0xA000`, `fmi` `0`, `nfmi` `0`, `fnmi` `0`, `fmsn` `0`, `oui` `00b052`, `category` `0`.
112. **`homeplug`** (EtherType `0x887B`, HomePlug 1.0 Specification — HomePlug 1.0 Powerline MAC Management): `homeplug [nummme <u8>] [mctrlres <u8>] [mev <u8>] [mmtype <u8>] [mel <u8>] [tone <u8>] [txrate <u8>] [rxrate <u8>] [netflag] [keytype <u8>] [padlen <u8>]`.
   - Defaults: `nummme` `1`, `mctrlres` `0`, `mev` `0`, `mmtype` `0`, `mel` `1`, `tone` `0`, `txrate` `0`, `rxrate` `0`.
113. **`lltd`** (EtherType `0x88D9`, Microsoft LLTD Protocol Specification (MS-LLTD) — Link Layer Topology Discovery (LLTD)): `lltd [version <u8>] [tos <u8>] [reserved <u8>] [function <u8>] [realdst <mac>] [realsrc <mac>] [seqnum <u16>] [gennum <u16>] [numstations <u16>] [discover] [hello] [query] [reset]`.
   - Defaults: `version` `1`, `tos` `0`, `reserved` `0`, `function` `0`, `realdst` `00:00:00:00:00:00`, `realsrc` `66:77:88:99:aa:bb`, `seqnum` `1`, `gennum` `0`.
114. **`batadv`** (EtherType `0x4305`, Open-Mesh batman-adv Packet Format v15 (Linux kernel) — B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV)): `batadv [pkttype <u8>] [version <u8>] [batttl <u8>] [flags <u8>] [seqno <u32>] [orig <mac>] [prevsender <mac>] [reserved <u8>] [tq <u8>] [tvlvlen <u16>] [ogm] [bcast] [unicast]`.
   - Defaults: `pkttype` `0`, `version` `15`, `batttl` `50`, `flags` `0`, `seqno` `1`, `orig` `66:77:88:99:aa:bb`, `prevsender` `66:77:88:99:aa:bb`, `reserved` `0`.
115. **`aarp`** (EtherType `0x80F3`, Inside AppleTalk (2nd Ed.) Ch. 3 — AppleTalk Address Resolution Protocol (AARP)): `aarp [hwtype <u16>] [prototype <u16>] [hwlen <u8>] [protolen <u8>] [opcode <u16>] [request] [response] [probe] [srchw <mac>] [srcnet <u16>] [srcnode <u8>] [dsthw <mac>] [dstnet <u16>] [dstnode <u8>]`.
   - Defaults: `hwtype` `1`, `prototype` `0x809B`, `hwlen` `6`, `protolen` `4`, `opcode` `1`, `srchw` `66:77:88:99:aa:bb`, `srcnet` `1`, `srcnode` `1`.
116. **`ddp`** (LLC/SNAP `aaaa03080007809b`, Inside AppleTalk (2nd Ed.) Ch. 4 — AppleTalk Datagram Delivery Protocol (DDP)): `ddp [hops <u8>] [length <u16>] [checksum <u16>] [dstnet <u16>] [srcnet <u16>] [dstnode <u8>] [srcnode <u8>] [dstsock <u8>] [srcsock <u8>] [ddptype <u8>] [rtmp] [nbp] [atp] [zip]`.
   - Defaults: `hops` `0`, `length` `16`, `checksum` `0`, `dstnet` `1`, `srcnet` `1`, `dstnode` `2`, `srcnode` `1`, `dstsock` `128`.
117. **`ipx`** (EtherType `0x8137` / UDP `213`, Novell IPX Specification / RFC 1234 — Novell Internetwork Packet Exchange (IPX)): `ipx [checksum <u16>] [length <u16>] [hops <u8>] [pkttype <u8>] [dstnet <u32>] [dstnode <mac>] [dstsock <u16>] [srcnet <u32>] [srcnode <mac>] [srcsock <u16>] [rip] [sap] [spx] [ncp] [transport udp]`.
   - Defaults: `checksum` `0xFFFF`, `length` `30`, `hops` `0`, `pkttype` `0`, `dstnet` `1`, `dstnode` `00:11:22:33:44:55`, `dstsock` `0x4000`, `srcnet` `1`.
118. **`decdna`** (EtherType `0x6003`, DECnet Phase IV DNA Routing Spec (AA-X435A-TK) — DECnet Phase IV DNA Routing): `decdna [length <u16>] [msgflags <u8>] [version <u8>] [eco <u8>] [usereco <u8>] [nodeid "<hex>"] [iinfo <u8>] [blksize <u16>] [priority <u8>] [area <u8>] [hellotimer <u16>] [routerhello] [endnodehello]`.
   - Defaults: `length` `13`, `msgflags` `0x0B`, `version` `2`, `eco` `0`, `usereco` `0`, `nodeid` `aa0004000104`, `iinfo` `2`, `blksize` `1498`.
119. **`declat`** (EtherType `0x6004`, DEC LAT Protocol Specification v5.2 — DEC Local Area Transport (LAT)): `declat [msgtype <u8>] [rrf] [master] [numslots <u8>] [dstconn <u16>] [srcconn <u16>] [nextseq <u8>] [ackseq <u8>] [run] [start] [stop] [service]`.
   - Defaults: `msgtype` `0`, `numslots` `0`, `dstconn` `0`, `srcconn` `0`, `nextseq` `0`, `ackseq` `0`.
120. **`decstp`** (EtherType `0x8038`, DEC Bridge Protocol (pre-IEEE 802.1D) — DEC Spanning Tree Protocol (DEC STP)): `decstp [protoid <u8>] [version <u8>] [bpdutype <u8>] [flags <u8>] [rootprio <u16>] [rootmac <mac>] [rootcost <u16>] [bridgeprio <u16>] [bridgemac <mac>] [portid <u8>] [msgage <u8>] [maxage <u8>] [hellotime <u8>] [fwddelay <u8>]`.
   - Defaults: `protoid` `0x81`, `version` `1`, `bpdutype` `2`, `flags` `0`, `rootprio` `32768`, `rootmac` `66:77:88:99:aa:bb`, `rootcost` `0`, `bridgeprio` `32768`.
121. **`vinesip`** (EtherType `0x0BAD`, Banyan VINES Protocol Definition (000605-000) — Banyan VINES IP): `vinesip [checksum <u16>] [length <u16>] [tctrl <u8>] [hops <u8>] [protocol <u8>] [dstnet <u32>] [dstsub <u16>] [srcnet <u32>] [srcsub <u16>] [ipc] [spp] [arp] [rtp]`.
   - Defaults: `checksum` `0xFFFF`, `length` `18`, `tctrl` `0`, `hops` `0`, `protocol` `1`, `dstnet` `1`, `dstsub` `1`, `srcnet` `1`.
122. **`xnsidp`** (EtherType `0x0600`, Xerox System Integration Standard XSIS 028112 — Xerox Network Systems IDP (XNS)): `xnsidp [checksum <u16>] [length <u16>] [hops <u8>] [pkttype <u8>] [dstnet <u32>] [dsthost <mac>] [dstsock <u16>] [srcnet <u32>] [srchost <mac>] [srcsock <u16>] [rip] [echo] [pep] [spp]`.
   - Defaults: `checksum` `0xFFFF`, `length` `30`, `hops` `0`, `pkttype` `1`, `dstnet` `1`, `dsthost` `00:11:22:33:44:55`, `dstsock` `1`, `srcnet` `1`.
123. **`ncsi`** (EtherType `0x88F8`, DMTF DSP0222 v1.2.0 — DMTF NC-SI (Network Controller Sideband Interface)): `ncsi [mcid <u8>] [hdrrev <u8>] [instanceid <u8>] [cmdtype <u8>] [pkgid <u8>] [channelid <u8>] [paylen <u16>] [response] [respcode <u16>] [reasoncode <u16>] [checksum <u32>] [clearstate] [getver] [getcap]`.
   - Defaults: `mcid` `0`, `hdrrev` `1`, `instanceid` `1`, `cmdtype` `0`, `pkgid` `0`, `channelid` `0`, `paylen` `0`, `respcode` `0`.
124. **`rrcp`** (EtherType `0x8899`, OpenRRCP / Realtek RTL8324/8326 Spec — Realtek Remote Control Protocol (RRCP)): `rrcp [proto <u8>] [opcode <u8>] [reply] [authkey <u16>] [regaddr <u16>] [regdata <u16>] [downlink <u8>] [uplink <u8>] [uplinkmac <mac>] [chipid <u16>] [vendorid <u32>] [hello] [get] [set]`.
   - Defaults: `proto` `1`, `opcode` `0`, `authkey` `0x2379`, `regaddr` `0`, `regdata` `0`, `downlink` `0`, `uplink` `0`, `uplinkmac` `00:00:00:00:00:00`.
125. **`rldp`** (EtherType `0x8899`, Realtek Layer 2 Protocol (0x8899 proto 0x03) — Realtek Loop Detection Protocol (RLDP)): `rldp [proto <u8>] [opcode <u8>] [authkey <u16>] [loopid <u16>] [srcportnum <u8>] [dstportnum <u8>] [devmac <mac>] [vlanid <u16>] [interval <u16>] [padlen <u8>]`.
   - Defaults: `proto` `3`, `opcode` `0`, `authkey` `0x2379`, `loopid` `0`, `srcportnum` `0`, `dstportnum` `0`, `devmac` `00:00:00:00:00:00`, `vlanid` `0`.
126. **`wol`** (EtherType `0x0842`, AMD Magic Packet Technology White Paper (0x0842) — Wake-on-LAN Magic Packet (WoL)): `wol [targetmac <mac>] [syncbytes <u8>] [repetitions <u8>] [secureon] [password "<hex>"] [broadcast] [unicast] [porttag <u16>] [padlen <u8>] [repeatcount <u8>]`.
   - Defaults: `targetmac` `00:11:22:33:44:55`, `syncbytes` `6`, `repetitions` `16`, `broadcast` `true`, `porttag` `9`, `padlen` `0`, `repeatcount` `1`.
127. **`ectp`** (EtherType `0x9000`, DIX Ethernet v2.0 Section 8 (CTP) — Ethernet Configuration Testing Protocol (LOOP/ECTP)): `ectp [skipcount <u16>] [function <u16>] [fwdaddr <mac>] [func2 <u16>] [receipt <u16>] [reply] [forward] [fwdaddr2 <mac>] [pattern "<hex>"] [patlen <u16>]`.
   - Defaults: `skipcount` `0`, `function` `2`, `fwdaddr` `66:77:88:99:aa:bb`, `func2` `1`, `receipt` `1`, `patlen` `0`.
128. **`cfp`** (EtherType `0x8903`, Cisco FabricPath Frame Format (0x8903) — Cisco FabricPath (CFP)): `cfp [ftag <u16>] [fpttl <u8>] [srcswitch <u16>] [dstswitch <u16>] [srcsub <u8>] [dstsub <u8>] [srclid <u16>] [dstlid <u16>] [ooo] [dl] [innersrcmac <mac>] [innerdstmac <mac>] [innerethertype <u16>]`.
   - Defaults: `ftag` `1`, `fpttl` `32`, `srcswitch` `1`, `dstswitch` `2`, `srcsub` `0`, `dstsub` `0`, `srclid` `0`, `dstlid` `0`.
129. **`ciscometadata`** (EtherType `0x8909`, Cisco TrustSec SGT MetaData Header (0x8909) — Cisco MetaData (TrustSec CMD / SGT)): `ciscometadata [version <u8>] [length <u8>] [opttype <u16>] [sgt <u16>] [innerethertype <u16>] [innersrcip <ip>] [innerdstip <ip>] [innerproto <u8>] [innersport <u16>] [innerdport <u16>]`.
   - Defaults: `version` `1`, `length` `1`, `opttype` `1`, `sgt` `16`, `innerethertype` `0x0800`, `innersrcip` `10.0.0.1`, `innerdstip` `10.0.0.2`, `innerproto` `17`.
130. **`vntag`** (EtherType `0x8926`, Cisco VN-Tag / IEEE 802.1Qbh draft — Cisco VN-Tag (IEEE 802.1Qbh)): `vntag [dir] [pointer] [dstvif <u16>] [looped] [version <u8>] [srcvif <u16>] [innerethertype <u16>] [innersrcip <ip>] [innerdstip <ip>] [innersport <u16>] [innerdport <u16>]`.
   - Defaults: `dstvif` `1`, `version` `0`, `srcvif` `2`, `innerethertype` `0x0800`, `innersrcip` `10.0.0.1`, `innerdstip` `10.0.0.2`, `innersport` `1234`, `innerdport` `5678`.
131. **`ecp`** (EtherType `0x8940`, IEEE 802.1Qbg-2012 — IEEE 802.1Qbg Edge Control Protocol (ECP)): `ecp [version <u8>] [op <u8>] [subtype <u16>] [seqnum <u16>] [req] [ackflag] [vdp] [schan] [tlvtype <u8>] [tlvlen <u16>]`.
   - Defaults: `version` `1`, `op` `0`, `subtype` `1`, `seqnum` `1`, `tlvtype` `0`, `tlvlen` `0`.
132. **`gnw`** (EtherType `0x8947`, ETSI EN 302 636-4-1 v1.4.1 — ETSI GeoNetworking (ITS-G5 / V2X)): `gnw [version <u8>] [basicnh <u8>] [lifetime <u8>] [rhl <u8>] [commonnh <u8>] [htype <u8>] [hstype <u8>] [tcval <u8>] [flags <u8>] [mhl <u8>] [gnaddr <mac>] [lat <i32>] [lon <i32>] [speed <i16>] [heading <u16>]`.
   - Defaults: `version` `1`, `basicnh` `1`, `lifetime` `0x52`, `rhl` `1`, `commonnh` `0`, `htype` `1`, `hstype` `0`, `tcval` `0`.
133. **`llt`** (EtherType `0xCAFE`, Veritas Cluster Server LLT Wire Format (0xCAFE) — Veritas Low Latency Transport (LLT)): `llt [version <u8>] [flags <u8>] [msgtype <u8>] [clusterid <u16>] [nodeid <u8>] [dstnode <u8>] [linkid <u8>] [seqnum <u32>] [ackseq <u32>] [port <u8>]`.
   - Defaults: `version` `5`, `flags` `0`, `msgtype` `1`, `clusterid` `0`, `nodeid` `0`, `dstnode` `0`, `linkid` `0`, `seqnum` `0`.
134. **`ieee1905`** (EtherType `0x893A`, IEEE Std 1905.1-2013 / Wi-Fi EasyMesh — IEEE 1905.1a Hybrid Home Networking): `ieee1905 [version <u8>] [reserved <u8>] [msgtype <u16>] [msgid <u16>] [fragid <u8>] [lastfrag] [relayed] [almac <mac>] [macaddr <mac>] [discovery] [query] [vendoroui "<hex>"]`.
   - Defaults: `version` `0`, `reserved` `0`, `msgtype` `0`, `msgid` `1`, `fragid` `0`, `lastfrag` `true`, `almac` `00:00:00:00:00:00`, `macaddr` `00:00:00:00:00:00`.
135. **`wsmp`** (EtherType `0x88DC`, IEEE Std 1609.3-2016 — WAVE Short Message Protocol (IEEE 1609.3 WSMP)): `wsmp [version <u8>] [subtype <u8>] [optind] [tpid <u8>] [psid <u32>] [elemid <u8>] [channel <u8>] [datarate <u8>] [txpower <i8>] [wsmlen <u16>] [wsmdata "<hex>"]`.
   - Defaults: `version` `2`, `subtype` `0`, `tpid` `0`, `psid` `0x20`, `elemid` `0x80`, `channel` `0`, `datarate` `0`, `txpower` `0`.
136. **`cesoeth`** (EtherType `0x88D8`, MEF 8 Implementation Agreement — MEF 8 Circuit Emulation Service over Ethernet (CESoETH)): `cesoeth [ecid <u32>] [lbit] [rbit] [mbit <u8>] [frg <u8>] [cwlen <u8>] [cwseq <u16>] [reserved <u16>] [pattern "<hex>"] [paylen <u16>]`.
   - Defaults: `ecid` `1`, `mbit` `0`, `frg` `0`, `cwlen` `4`, `cwseq` `0`, `reserved` `0`, `pattern` `aaaaaaaa`, `paylen` `4`.
137. **`cgmp`** (EtherType `0x2001`, Cisco CGMP Specification (EtherType 0x2001 / SNAP 00:00:0C:2001) — Cisco Group Management Protocol (CGMP)): `cgmp [version <u8>] [msgtype <u8>] [join] [leave] [count <u8>] [reserved <u16>] [gda <mac>] [usa <mac>] [gda2 <mac>] [usa2 <mac>]`.
   - Defaults: `version` `1`, `msgtype` `1`, `count` `1`, `reserved` `0`, `gda` `01:00:5e:00:00:01`, `usa` `66:77:88:99:aa:bb`.
138. **`edp`** (LLC/SNAP `aaaa0300e02b00bb`, Extreme Networks EDP (SNAP 00:E0:2B PID 0x00BB) — Extreme Discovery Protocol (EDP)): `edp [version <u8>] [reserved <u8>] [length <u16>] [seqnum <u16>] [checksum <u16>] [sysmac <mac>] [display <str>] [info <str>] [vlanname <str>] [vlantag <u16>] [esrpip <ip>] [nulltlv]`.
   - Defaults: `version` `1`, `reserved` `0`, `length` `16`, `seqnum` `1`, `checksum` `auto`, `sysmac` `66:77:88:99:aa:bb`, `vlantag` `0`.
139. **`fdp`** (LLC/SNAP `aaaa0300e0522000`, Foundry / Brocade FDP (SNAP 00:E0:52 PID 0x2000) — Foundry / Brocade Discovery Protocol (FDP)): `fdp [version <u8>] [holdtime <u8>] [checksum <u16>] [deviceid <str>] [ipaddr <ip>] [portid <str>] [capability <u32>] [software <str>] [platform <str>] [vlanid <u16>]`.
   - Defaults: `version` `1`, `holdtime` `180`, `checksum` `auto`, `capability` `0`, `vlanid` `0`.
140. **`sonmp`** (LLC/SNAP `aaaa0300008101a2`, Nortel SONMP / Bay Networks NDP (SNAP 00:00:81 PID 0x01A2) — Nortel / Avaya Discovery Protocol (SONMP)): `sonmp [ipaddr <ip>] [segmentid <u32>] [chassis <u8>] [backplane <u8>] [state <u8>] [numlinks <u8>] [slot <u8>] [port <u8>] [local] [global]`.
   - Defaults: `ipaddr` `0.0.0.0`, `segmentid` `0`, `chassis` `1`, `backplane` `1`, `state` `1`, `numlinks` `1`, `slot` `0`, `port` `0`.
141. **`clnp`** (LLC/SNAP `fefe03`, ISO/IEC 8473-1 / X.233 / RFC 1070 — ISO 8473 Connectionless Network Protocol (CLNP)): `clnp [nlpid <u8>] [hdrlen <u8>] [version <u8>] [lifetime <u8>] [sp] [moreseg] [er] [pdutype <u8>] [seglen <u16>] [checksum <u16>] [dstnsap "<hex>"] [srcnsap "<hex>"] [duid <u16>] [segoff <u16>] [totallen <u16>]`.
   - Defaults: `nlpid` `0x81`, `hdrlen` `27`, `version` `1`, `lifetime` `64`, `pdutype` `0x1C`, `seglen` `27`, `checksum` `0`, `dstnsap` `4900010000000001`.
142. **`esis`** (LLC/SNAP `fefe03`, ISO/IEC 9542 / RFC 995 — ISO 9542 End System to Intermediate System (ES-IS)): `esis [nlpid <u8>] [hdrlen <u8>] [version <u8>] [reserved <u8>] [pdutype <u8>] [esh] [ish] [rd] [holdtime <u16>] [checksum <u16>] [numaddrs <u8>] [nsap "<hex>"] [snpa <mac>]`.
   - Defaults: `nlpid` `0x82`, `hdrlen` `19`, `version` `1`, `reserved` `0`, `pdutype` `2`, `holdtime` `60`, `checksum` `0`, `numaddrs` `1`.
143. **`rohc`** (EtherType `0x22F1`, RFC 3095 / RFC 5225 / IEEE EtherType 0x22F1 — RObust Header Compression (ROHC over Ethernet)): `rohc [pkttype <u8>] [profile <u8>] [cid <u16>] [largecid] [addcid] [crc <u8>] [ir] [irdyn] [innersrcip <ip>] [innerdstip <ip>] [innersport <u16>] [innerdport <u16>]`.
   - Defaults: `pkttype` `0xFD`, `profile` `0`, `cid` `0`, `crc` `0`, `innersrcip` `10.0.0.1`, `innerdstip` `10.0.0.2`, `innersport` `1234`, `innerdport` `5678`.
144. **`brdwlk`** (EtherType `0x88AE`, Cisco Boardwalk Header Format (0x88AE) — Cisco Boardwalk Fibre Channel Encapsulation): `brdwlk [version <u8>] [flags <u8>] [vsan <u16>] [sof <u8>] [eof <u8>] [rctl <u8>] [did <u32>] [sid <u32>] [fctype <u8>] [oxid <u16>] [rxid <u16>]`.
   - Defaults: `version` `1`, `flags` `0`, `vsan` `1`, `sof` `0x2E`, `eof` `0x41`, `rctl` `0x22`, `did` `1`, `sid` `2`.
145. **`mdshdr`** (EtherType `0xFCFC`, Cisco MDS 9000 Internal Switch Header (0xFCFC) — Cisco MDS Switch Header (MDSHDR)): `mdshdr [version <u8>] [sofbits <u8>] [pktlen <u16>] [dstidx <u16>] [srcidx <u16>] [vsan <u16>] [rctl <u8>] [did <u32>] [sid <u32>] [fctype <u8>] [oxid <u16>]`.
   - Defaults: `version` `0`, `sofbits` `0`, `pktlen` `40`, `dstidx` `0`, `srcidx` `0`, `vsan` `1`, `rctl` `0x22`, `did` `1`.
146. **`elmi`** (EtherType `0x88EE`, MEF 16 Implementation Agreement — MEF 16 Ethernet Local Management Interface (E-LMI)): `elmi [version <u8>] [msgtype <u8>] [enquiry] [status] [reporttype <u8>] [sendseq <u8>] [recvseq <u8>] [datainst <u32>] [evcid <u16>] [evcstatus <u8>] [uniname <str>] [cevlans "<hex>"]`.
   - Defaults: `version` `1`, `msgtype` `0x75`, `reporttype` `0`, `sendseq` `1`, `recvseq` `0`, `datainst` `0`, `evcid` `0`, `evcstatus` `0`.
147. **`mih`** (EtherType `0x8917`, IEEE Std 802.21-2008 — IEEE 802.21 Media Independent Handover (MIH)): `mih [version <u8>] [ackreq] [ackrsp] [uir] [mflag] [fn <u8>] [sid <u8>] [opcode <u8>] [aid <u16>] [tid <u16>] [paylen <u16>] [tlvtype <u8>]`.
   - Defaults: `version` `1`, `fn` `0`, `sid` `1`, `opcode` `1`, `aid` `1`, `tid` `1`, `paylen` `0`, `tlvtype` `0`.
148. **`ismp`** (EtherType `0x81FD`, Cabletron ISMP Wire Format (0x81FD) — Cabletron / Enterasys InterSwitch Message Protocol (ISMP)): `ismp [version <u8>] [msgtype <u8>] [seqnum <u16>] [code <u16>] [edpver <u8>] [edptype <u8>] [holdtime <u16>] [ipaddr <ip>] [vlanid <u16>] [padlen <u8>]`.
   - Defaults: `version` `1`, `msgtype` `1`, `seqnum` `0`, `code` `0`, `edpver` `0`, `edptype` `0`, `holdtime` `0`, `ipaddr` `0.0.0.0`.
149. **`ibmrpl`** (LLC/SNAP `fcfc03`, IBM RPL Specification (LLC DSAP/SSAP 0xFC) — IBM Remote Program Load (RPL)): `ibmrpl [length <u16>] [cmd <u16>] [find] [found] [sendfile] [filedata] [correlator <u32>] [respcorrelator <u32>] [maxframe <u16>] [connclass <u16>]`.
   - Defaults: `length` `8`, `cmd` `1`, `correlator` `0`, `respcorrelator` `0`, `maxframe` `1492`, `connclass` `0`.
150. **`ieee802a`** (EtherType `0x88B7`, IEEE Std 802a-2003 / IEEE 802 OUI Extended EtherType — IEEE 802a OUI Extended EtherType): `ieee802a [oui "<hex>"] [pid <u16>] [body "<hex>"] [bodylen <u16>] [tag <u16>] [seqno <u16>] [flags <u8>] [version <u8>] [priority <u8>] [padbyte <u8>]`.
   - Defaults: `oui` `00005e`, `pid` `1`, `bodylen` `41`, `tag` `0`, `seqno` `0`, `flags` `0`, `version` `0`, `priority` `0`.
151. **`brcmtag`** (EtherType `0x8874`, Linux net/dsa/tag_brcm.c / Broadcom StrataXGS/Robo — Broadcom Switch Tag Protocol (BRCM-Tag)): `brcmtag [opcode <u8>] [tcval <u8>] [te <u8>] [ts] [dstportmap <u16>] [srcportid <u8>] [reason <u8>] [mirror] [padbyte <u8>] [paylen <u16>]`.
   - Defaults: `opcode` `0`, `tcval` `0`, `te` `0`, `dstportmap` `0`, `srcportid` `0`, `reason` `0`, `padbyte` `0xaa`, `paylen` `42`.
152. **`hyperscsi`** (EtherType `0x889A`, HyperSCSI Protocol Spec (IEEE EtherType 0x889A) — HyperSCSI (SCSI over Ethernet)): `hyperscsi [version <u8>] [cmd <u8>] [tag <u16>] [fragno <u8>] [lastfrag] [devid <u8>] [lun <u8>] [paylen <u16>] [status <u8>] [padlen <u8>]`.
   - Defaults: `version` `1`, `cmd` `0`, `tag` `1`, `fragno` `0`, `devid` `0`, `lun` `0`, `paylen` `0`, `status` `0`.
153. **`dlr`** (EtherType `0x80E1`, ODVA CIP Volume 2 (EtherNet/IP DLR, EtherType 0x80E1) — Device Level Ring): `dlr [subtype <u8>] [version <u8>] [frametype <u8>] [dlrport <u8>] [sourceip <ip>] [seqid <u32>] [ringstate <u8>] [precedence <u8>] [interval <u32>] [timeout <u32>] [numnodes <u16>] [port1active] [port2active]`.
   - Defaults: `subtype` `2`, `version` `1`, `frametype` `1`, `dlrport` `1`, `sourceip` `10.0.0.1`, `seqid` `1`, `ringstate` `1`, `interval` `400`.
154. **`rtmac`** (EtherType `0x9021`, RTnet RTmac v2 / TDMA Discipline (EtherType 0x9021) — RTnet Real-Time MAC / TDMA): `rtmac [discipline <u16>] [version <u8>] [tunnel] [tdmaver <u16>] [msgid <u16>] [cycle <u32>] [xmitstamp <u64>] [schedxmit <u64>] [rplcycle <u32>] [rplslot <u64>] [reqstamp <u64>] [rcvstamp <u64>]`.
   - Defaults: `discipline` `1`, `version` `2`, `tdmaver` `0x0201`, `cycle` `1`.
155. **`ecpri`** (EtherType `0xAEFE`, eCPRI v2.0 — evolved Common Public Radio Interface): `ecpri [owdelay] [remotereset] [eventind] [iqdata] [bitseq] [rtctrl] [genxfer] [rmemaccess] [revision <u8>] [concat] [msgtype <u8>] [measid <u8>] [actiontype <u8>] [compvalue <u64>] [resetid <u16>] [transport udp]`.
   - Defaults: `owdelay` `True`, `revision` `1`, `msgtype` `5`, `measid` `17`, `resetid` `1`.
156. **`asamcmp`** (EtherType `0x99FE`, ASAM CMP v1.0 — ASAM Capture Module Protocol (CMP)): `asamcmp [version <u8>] [deviceid <u16>] [msgtype <str>] [streamid <u8>] [seqno <u16>] [interfaceid <u32>] [timestamp <u64>] [msgpayloadtype <str>] [vendorid <u16>] [flags <u16>] [data "<hex>"]`.
   - Defaults: `version` `1`, `deviceid` `1`, `msgtype` `data`, `streamid` `1`, `seqno` `1`, `interfaceid` `1`, `timestamp` `0`, `msgpayloadtype` `can`.
157. **`tecmp`** (EtherType `0x99FE`, Technica Engineering TECMP v1.7+ — Technica Engineering Capture Module Protocol (TECMP)): `tecmp [deviceid <u16>] [counter <u16>] [version <u8>] [msgtype <str>] [datatype <str>] [devflags <u16>] [interfaceid <u32>] [timestamp <u64>] [dataflags <u16>] [canid <u32>] [data "<hex>"]`.
   - Defaults: `deviceid` `1`, `counter` `1`, `version` `3`, `msgtype` `logstream`, `datatype` `can`, `devflags` `1`, `interfaceid` `1`, `timestamp` `1700000000000000000`.
158. **`tte`** (EtherType `0x891D`, SAE AS6802 (TTEthernet) — TTEthernet (SAE AS6802 Protocol Control Frame)): `tte [constfield <u32>] [ctid <u16>] [cycle <u32>] [membership <u32>] [syncprio <u8>] [syncdomain <u8>] [pcftype <str>] [transclock <u64>] [reserved "<hex>"] [pad <u16>]`.
   - Defaults: `constfield` `33554432`, `ctid` `2`, `cycle` `16909060`, `membership` `84281096`, `syncprio` `0`, `syncdomain` `0`, `pcftype` `unknown`, `transclock` `0`.
159. **`lacpmarker`** (EtherType `0x8809`, IEEE 802.1AX / 802.3ad — IEEE 802.3ad Link Aggregation Marker Protocol): `lacpmarker [version <u8>] [tlvtype <str>] [reqport <u16>] [reqsys <str>] [reqtxid <u32>] [pad <u16>] [termtype <u8>] [termlen <u8>] [reservedlen <u8>] [subtype <u8>]`.
   - Defaults: `version` `1`, `tlvtype` `info`, `reqport` `1`, `reqsys` `02:00:00:00:00:01`, `reqtxid` `1`, `pad` `0`, `termtype` `0`, `termlen` `0`.
160. **`ossp`** (EtherType `0x8809`, IEEE 802.3 Annex 57A — IEEE 802.3 Organization Specific Slow Protocol (OSSP)): `ossp [subtype <u8>] [oui "<hex>"] [ossubtype <u8>] [data "<hex>"] [padlen <u8>] [esmcflag] [ql <u8>] [eventflag] [version <u8>] [tlvdata "<hex>"]`.
   - Defaults: `subtype` `10`, `oui` `000000`, `ossubtype` `0`, `data` `0000000000000000`, `padlen` `41`, `ql` `0`, `version` `1`.
161. **`macc`** (EtherType `0x8808`, IEEE 802.3 Annex 31B — IEEE 802.3 MAC Control (PAUSE)): `macc [opcode <str>] [quanta <u16>] [padlen <u8>] [timestamp <u32>] [grantcount <u8>] [flags <u8>] [llid <u16>] [synctime <u16>] [echoed <u16>] [data "<hex>"]`.
   - Defaults: `opcode` `pause`, `quanta` `0`, `padlen` `42`, `timestamp` `0`, `grantcount` `0`, `flags` `0`, `llid` `0`, `synctime` `0`.
162. **`msnlb`** (EtherType `0x886F`, Microsoft NLB Cluster Heartbeat — Microsoft Network Load Balancing (NLB) Heartbeat): `msnlb [signature <u32>] [version <u32>] [hostid <u32>] [clusterip <str>] [hostip <str>] [myhostid <u16>] [defaulthostid <u16>] [convstate <u16>] [portrules <u16>] [hostcode <u32>]`.
   - Defaults: `signature` `3235774911`, `version` `2`, `hostid` `1`, `clusterip` `10.0.0.2`, `hostip` `10.0.0.2`, `myhostid` `0`, `defaulthostid` `0`, `convstate` `0`.
163. **`acfcan`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.2 — IEEE 1722 ACF CAN): `acfcan [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"] [canid <u32>] [fdf] [eff]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`, `canid` `291`.
164. **`acfcanbrief`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.3 — IEEE 1722 ACF CAN Brief): `acfcanbrief [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"] [canid <u32>] [fdf] [eff]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`, `canid` `291`.
165. **`acfflexray`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.6 — IEEE 1722 ACF FlexRay): `acfflexray [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`.
166. **`acflin`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.4 — IEEE 1722 ACF LIN): `acflin [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"] [linid <u8>]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`, `linid` `60`.
167. **`acfmost`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.5 — IEEE 1722 ACF MOST): `acfmost [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`.
168. **`acfparallel`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.8 — IEEE 1722 ACF Parallel): `acfparallel [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`.
169. **`acfsensor`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.9 — IEEE 1722 ACF Sensor): `acfsensor [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`.
170. **`acfsensorbrief`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.10 — IEEE 1722 ACF Sensor Brief): `acfsensorbrief [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`.
171. **`acfserial`** (EtherType `0x22f0`, IEEE 1722-2016 §9.4.7 — IEEE 1722 ACF Serial): `acfserial [streamid <u64>] [seqnum <u8>] [busid <u8>] [msgts <u64>] [busdata "<hex>"]`.
   - Defaults: `streamid` `1`, `seqnum` `1`, `busid` `1`, `busdata` `11223344`.
172. **`avdeccacmp`** (EtherType `0x22f0`, IEEE Std 1722.1-2021 (AVDECC over AVTP EtherType 0x22F0) — IEEE 1722.1 AVDECC Control Management (ACMP)): `avdeccacmp [subtype <u8>] [msgtype <u8>] [validtime <u8>] [entityid <u64>] [modelid <u64>] [entitycaps <u32>] [talkersources <u16>] [talkercaps <u16>] [listenersinks <u16>] [listenercaps <u16>] [controllercaps <u32>] [availableidx <u32>]`.
   - Defaults: `subtype` `250`, `entityid` `73495586389099605`.
173. **`avdeccadp`** (EtherType `0x22f0`, IEEE 1722.1-2013 §6 — IEEE 1722.1 AVDECC Discovery (ADP)): `avdeccadp [msgtype <u8>] [validtime <u8>] [entityid <u64>] [modelid <u64>] [entitycaps <u32>]`.
   - Defaults: `msgtype` `2`, `validtime` `10`, `entityid` `4823557480858709`.
174. **`avdeccaecp`** (EtherType `0x22f0`, IEEE 1722.1-2013 §9 — IEEE 1722.1 AVDECC Control (AECP)): `avdeccaecp [msgtype <u8>] [status <u8>] [targetid <u64>] [ctrlid <u64>] [seqid <u16>] [cmdtype <u16>]`.
   - Defaults: `targetid` `1`, `ctrlid` `2`, `seqid` `1`.
175. **`bier`** (EtherType `0xab37`, RFC 8296 (EtherType 0xAB37 non-MPLS / MPLS BIFT) — Bit Index Explicit Replication (BIER, RFC 8296)): `bier [biftid <u32>] [tcval <u8>] [sbit] [bierttl <u8>] [nibble <u8>] [ver <u8>] [bsl <u8>] [entropy <u32>] [oam <u8>] [proto <u8>] [bfirid <u16>] [bitstring "<hex>"]`.
   - Defaults: `biftid` `1`, `bierttl` `64`, `nibble` `5`, `bsl` `1`, `proto` `4`, `bfirid` `1`, `bitstring` `0000000000000001`.
176. **`bluecom`** (EtherType `0x892d`, Bachmann bluecom Real-Time Ethernet (EtherType 0x892D) — Bachmann bluecom Real-Time Ethernet): `bluecom [version <u8>] [format <u8>] [protflags <u8>] [blocknb <u16>] [segcode <u8>] [auth <u8>] [sourceid <u16>] [destid <u16>] [data "<hex>"]`.
   - Defaults: `version` `1`.
177. **`bpq`** (EtherType `0x08ff`, G8BPQ Ethernet AX.25 (EtherType 0x08FF) — Amateur Radio BPQ AX.25 over Ethernet (0x08FF)): `bpq [bpqlen <u16>] [dstcall <str>] [srccall <str>] [ctrl <u8>] [axpid <u8>]`.
   - Defaults: `bpqlen` `16`, `dstcall` `APRS`, `srccall` `N0CALL`, `ctrl` `3`, `axpid` `240`.
178. **`cl3`** (EtherType `0xb4e3`, CableLabs Dual-Channel Wi-Fi CL3 (EtherType 0xB4E3) — CableLabs Layer-3 Protocol (CL3, 0xB4E3)): `cl3 [version <u8>] [cmd <u8>] [cl3data "<hex>"]`.
   - Defaults: `version` `1`, `cl3data` `0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
179. **`crf`** (EtherType `0x22f0`, IEEE 1722-2016 Clause 10 (AVTP subtype 0x04) — IEEE 1722 Clock Reference Format): `crf [type <u8>] [crflen <u16>]`.
   - Defaults: `crflen` `8`.
180. **`csmencaps`** (EtherType `0x889b`, Mindspeed CSM_ENCAPS VoIP DSP Control (EtherType 0x889B) — Mindspeed CSM Encapsulation Protocol): `csmencaps [opcode <u16>] [seqnum <u8>] [ctrl <u8>] [channel <u16>] [index <u16>] [length <u8>] [classid <u8>] [typeid <u8>] [data "<hex>"]`.
181. **`dectmitel`** (EtherType `0xa000`, Mitel DECT-over-Ethernet (EtherType 0xA000) — Aastra/Mitel DECT-over-Ethernet (0xA000)): `dectmitel [dectdata "<hex>"]`.
   - Defaults: `dectdata` `00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
182. **`eero`** (EtherType `0x9104`, eero Mesh L2 (EtherType 0x9104) — eero Mesh Ethernet Protocol (0x9104)): `eero [etype <u16>] [edata "<hex>"]`.
   - Defaults: `etype` `1`, `edata` `0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
183. **`eoe`** (EtherType `0x88a4`, ETG.1000.6 EoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x02) — Ethernet over EtherCAT (EoE)): `eoe [adp <u16>] [ado <u16>] [mbprio <u8>] [mbcnt <u8>] [eoetype <u8>] [eoeport <u8>] [lastfrag] [fragno <u8>] [frameno <u8>] [wkc <u16>]`.
   - Defaults: `adp` `4097`, `ado` `4096`, `mbcnt` `1`, `lastfrag` `True`, `wkc` `1`.
184. **`foe`** (EtherType `0x88a4`, ETG.1000.6 FoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x04) — File Access over EtherCAT (FoE)): `foe [adp <u16>] [ado <u16>] [mbprio <u8>] [mbcnt <u8>] [opcode <u8>] [password <u32>] [wkc <u16>] [foedata "<hex>"]`.
   - Defaults: `adp` `4097`, `ado` `4096`, `mbcnt` `1`, `opcode` `1`, `wkc` `1`.
185. **`ipxllc`** (LLC/SNAP `0xe0e003`, Novell IPX 802.2 LLC (DSAP/SSAP 0xE0) — Novell IPX over IEEE 802.2 LLC (SAP 0xE0)): `ipxllc [checksum <u16>] [ipxlen <u16>] [hops <u8>] [pkttype <u8>] [dstnet <u32>] [dstsock <u16>] [srcnet <u32>] [srcsock <u16>]`.
   - Defaults: `checksum` `65535`, `ipxlen` `30`.
186. **`l2isis`** (EtherType `0x22f4`, IEEE 802.1aq / RFC 6329 (EtherType 0x22F4) — IS-IS over Ethernet II (EtherType 0x22F4)): `l2isis [irpd <u8>] [hdrlen <u8>] [version <u8>] [idlen <u8>] [pdutype <u8>] [circtype <u8>] [sysid "<hex>"] [holdtime <u16>] [pdulen <u16>] [localcid <u8>]`.
   - Defaults: `irpd` `131`, `hdrlen` `20`, `version` `1`, `pdutype` `17`, `circtype` `3`, `sysid` `001122334455`, `holdtime` `10`, `pdulen` `20`.
187. **`lapbether`** (EtherType `0x6000`, Linux LAPBETHER / X.25 LAPB (EtherType 0x6000) — LAPB over Ethernet (0x6000)): `lapbether [lapblen <u16>] [addr <u8>] [ctrl <u8>] [lapbdata "<hex>"]`.
   - Defaults: `lapblen` `4`, `addr` `1`, `ctrl` `1`, `lapbdata` `0000`.
188. **`linx`** (EtherType `0x8911`, ENEA LINX Ethernet CM (EtherType 0x8911) — ENEA LINX Inter-Process Communication (0x8911)): `linx [hdrword <u16>] [linxdata "<hex>"]`.
   - Defaults: `linxdata` `0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
189. **`llap`** (EtherType `0x809b`, Inside AppleTalk / EtherType 0x809B — AppleTalk LLAP / EtherTalk Wrapper (0x809B)): `llap [dstnode <u8>] [srcnode <u8>] [llaptype <u8>] [ddplen <u16>] [ddptype <u8>]`.
   - Defaults: `dstnode` `2`, `srcnode` `1`, `llaptype` `2`, `ddplen` `13`, `ddptype` `5`.
190. **`mopdl`** (EtherType `0x6001`, DEC Maintenance Operations Protocol v4 (EtherType 0x6001) — DEC MOP Dump/Load Service (0x6001)): `mopdl [moplen <u16>] [mopfunc <u8>] [mopdev <u8>] [mopver <u8>]`.
   - Defaults: `moplen` `6`, `mopfunc` `8`.
191. **`moprc`** (EtherType `0x6002`, DEC Maintenance Operations Protocol v4 (EtherType 0x6002) — DEC MOP Remote Console Service (0x6002)): `moprc [moplen <u16>] [mopfunc <u8>] [mopres <u8>] [mopdata "<hex>"]`.
   - Defaults: `moplen` `2`, `mopfunc` `5`.
192. **`mpoa`** (EtherType `0x884c`, ATM Forum AF-MPOA-0087 (EtherType 0x884C) — ATM MPOA over Ethernet (0x884C)): `mpoa [tag <u16>] [mpoadata "<hex>"]`.
   - Defaults: `tag` `1`, `mpoadata` `0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
193. **`netbiosllc`** (LLC/SNAP `0xf0f003`, IBM NetBIOS Frames / RFC 1001/1002 precursor (DSAP/SSAP 0xF0) — NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0)): `netbiosllc [nblen <u16>] [delim <u16>] [nbcmd <u8>] [optdata1 <u8>] [optdata2 <u16>] [nbxmit <u16>] [nbrsp <u16>] [destname <str>] [srcname <str>]`.
   - Defaults: `nblen` `44`, `delim` `61439`, `nbcmd` `10`.
194. **`ntscf`** (EtherType `0x22f0`, IEEE 1722-2016 Clause 9.3 (AVTP subtype 0x82) — IEEE 1722 Non-Time-Synchronous Control Format): `ntscf [seqnum <u8>] [streamid "<hex>"]`.
   - Defaults: `streamid` `0000000000000000`.
195. **`nwp`** (EtherType `0xc0df`, Neighborhood Watch Protocol (EtherType 0xC0DF, Wireshark packet-nwp.c) — Neighborhood Watch Protocol): `nwp [version <u8>] [msgtype <u8>] [hidcount <u8>] [haddrlen <u8>] [hid <str>] [haddr "<hex>"]`.
   - Defaults: `msgtype` `1`, `haddrlen` `6`.
196. **`oranfhcus`** (EtherType `0xaefe`, O-RAN.WG4.CUS.0 (over eCPRI EtherType 0xAEFE) — O-RAN Fronthaul CUS-Plane (eCPRI)): `oranfhcus [msgtype <u8>] [eaxc <u16>] [frameid <u8>]`.
   - Defaults: `msgtype` `2`.
197. **`pnmrrt`** (EtherType `0x8892`, IEC 61158 / PROFINET MRRT (EtherType 0x8892, FrameID 0xFF60) — PROFINET Media Redundancy Real-Time): `pnmrrt [frameid <u16>] [version <u8>]`.
   - Defaults: `frameid` `65376`, `version` `1`.
198. **`pnptcp`** (EtherType `0x8892`, IEC 61158 / PROFINET PTCP (EtherType 0x8892, FrameID 0xFF00..0xFF4F) — PROFINET Precision Transparent Clock Protocol): `pnptcp [frameid <u16>]`.
   - Defaults: `frameid` `65280`.
199. **`pwcesopsn`** (UDP `45212`, RFC 5086 (CESoPSN, Structure-Aware TDM Circuit Emulation) — MPLS CESoPSN Pseudowire over UDP (RFC 5086)): `pwcesopsn [bits03 <u8>] [lm <u8>] [rbit] [frag <u8>] [length <u8>] [seqno <u16>] [data "<hex>"]`.
   - Defaults: `seqno` `1`, `data` `0000000000000000000000000000000000000000000000000000000000000000`.
200. **`pwsatopcw`** (UDP `45213`, RFC 4553 (SAToP, Structure-Agnostic TDM over Packet) — MPLS SAToP Pseudowire over UDP (RFC 4553)): `pwsatopcw [bits03 <u8>] [flags <u8>] [length <u8>] [seqno <u16>] [data "<hex>"]`.
   - Defaults: `seqno` `1`, `data` `0000000000000000000000000000000000000000000000000000000000000000`.
201. **`qnet`** (EtherType `0x8204`, QNX Neutrino QNET Ethernet LWL4 (EtherType 0x8204) — QNX6 QNET LWL4 Protocol (0x8204)): `qnet [ver <u8>] [flags <u8>] [lwl4data "<hex>"]`.
   - Defaults: `ver` `1`, `lwl4data` `0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
202. **`rawfr`** (EtherType `0x6559`, RFC 1701 / ITU-T Q.922 (EtherType 0x6559) — Raw Frame Relay over Ethernet (0x6559)): `rawfr [dlci <u16>] [fecn] [becn] [frnlpid <u8>]`.
   - Defaults: `dlci` `16`, `frnlpid` `204`.
203. **`roofnet`** (EtherType `0x0641`, MIT Roofnet (EtherType 0x0641) — MIT Roofnet Mesh Protocol (0x0641..0x0645)): `roofnet [version <u8>] [rtype <u8>] [nlinks <u8>] [nextent <u8>] [rlen <u16>]`.
   - Defaults: `version` `1`, `rtype` `1`.
204. **`rplllc`** (LLC/SNAP `0xfcfc03`, IBM RPL (DSAP/SSAP 0xFC) — IBM Remote Program Load over LLC (SAP 0xFC)): `rplllc [rpllen <u16>] [rplcmd <u16>] [rpldata "<hex>"]`.
   - Defaults: `rpllen` `17`, `rplcmd` `1`, `rpldata` `00000000000000000000000000`.
205. **`rtcfg`** (EtherType `0x9022`, RTnet RTcfg (EtherType 0x9022) — RTnet Real-Time Configuration Protocol (0x9022)): `rtcfg [msgtype <u8>] [version <u8>] [rtdata "<hex>"]`.
   - Defaults: `msgtype` `1`, `rtdata` `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
206. **`siii`** (EtherType `0x88cd`, IEC 61158 / SERCOS III (EtherType 0x88CD) — SERCOS III Industrial Ethernet): `siii [mstctrl <u8>] [phase <u8>]`.
207. **`slmp`** (EtherType `0x88d1` / UDP `5007`, Mitsubishi CC-Link IE / SLMP 3E Binary (EtherType 0x88D1 / TCP+UDP 5007) — Mitsubishi Seamless Message Protocol (SLMP)): `slmp [subheader <u16>] [netno <u8>] [plcno <u8>] [iomodule <u16>] [stationno <u8>] [dlen <u16>] [timer <u16>] [cmd <u16>] [subcmd <u16>] [transport udp]`.
   - Defaults: `subheader` `20480`, `plcno` `255`, `iomodule` `1023`, `dlen` `12`, `timer` `16`, `cmd` `1025`.
208. **`snaeth`** (EtherType `0x80d5`, IBM SNA Ethernet Type 0x80D5 — IBM SNA over Ethernet (0x80D5)): `snaeth [snalen <u16>] [padbyte <u8>] [dsap <u8>] [ssap <u8>] [ctrl <u8>]`.
   - Defaults: `snalen` `3`, `dsap` `4`, `ssap` `4`, `ctrl` `3`.
209. **`snallc`** (LLC/SNAP `0x040403`, IBM SNA / IEEE 802.2 (DSAP/SSAP 0x04) — IBM SNA over IEEE 802.2 LLC (SAP 0x04)): `snallc [dsap <u8>] [ssap <u8>] [ctrl <u8>] [snadata "<hex>"]`.
   - Defaults: `dsap` `4`, `ssap` `4`, `ctrl` `3`, `snadata` `00000000000000000000000000`.
210. **`tdmoe`** (EtherType `0xd00d`, Digium/Asterisk DAHDI TDMoE (EtherType 0xD00D) — Digium TDMoE Protocol (0xD00D)): `tdmoe [subaddr <u16>] [samples <u8>] [flags <u8>] [channels <u8>]`.
211. **`telkonet`** (EtherType `0x88a1`, Telkonet Powerline Communications (EtherType 0x88A1) — Telkonet Powerline Protocol (0x88A1)): `telkonet [tktype <u8>] [tkdata "<hex>"]`.
   - Defaults: `tktype` `1`, `tkdata` `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
212. **`vinesecho`** (EtherType `0x0baf`, Banyan VINES Echo (EtherType 0x0BAF) — Banyan VINES Echo (0x0BAF)): `vinesecho [echodata "<hex>"]`.
   - Defaults: `echodata` `00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
213. **`vinesllc`** (LLC/SNAP `0xbcbc03`, Banyan VINES LLC (DSAP/SSAP 0xBC) — Banyan VINES over IEEE 802.2 LLC (SAP 0xBC)): `vinesllc [vproto <u8>] [vdata "<hex>"]`.
   - Defaults: `vproto` `2`, `vdata` `0000000000000000000000000000000000000000000000000000`.
214. **`wimaxm2m`** (EtherType `0x08f0`, IEEE 802.16 WiMAX M2M (EtherType 0x08F0) — WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0)): `wimaxm2m [m2mdata "<hex>"]`.
   - Defaults: `m2mdata` `00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
215. **`wpaneth`** (EtherType `0x809a`, IEEE 802.15.4-2020 (Wireshark EtherType 0x809A) — IEEE 802.15.4 over Ethernet (0x809A)): `wpaneth [fcf <u16>] [macseq <u8>] [panid <u16>] [dstshort <u16>] [srcshort <u16>] [macdata "<hex>"]`.
   - Defaults: `fcf` `34881`, `macseq` `1`, `panid` `4660`, `dstshort` `65535`, `srcshort` `1`, `macdata` `aabb`.
216. **`x25llc`** (LLC/SNAP `0x7e7e03`, ISO 8208 / X.25 over LLC (DSAP/SSAP 0x7E) — X.25 over IEEE 802.2 LLC (SAP 0x7E)): `x25llc [gfi <u8>] [lcn <u16>] [pkttype <u8>] [x25data "<hex>"]`.
   - Defaults: `gfi` `1`, `lcn` `1`, `x25data` `0000000000000000000000000000`.
217. **`mctp`** (LINUX_SLL2 `276`, `ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`, DMTF DSP0236 MCTP base transport (multi-IDB PCAPNG when mixed with Ethernet)): `mctp [dsteid <u8>] [srceid <u8>] [som] [eom] [pktseq <u8>] [to] [tag <u8>] [ic] [msgtype <u8>]`.
   - Defaults: `dsteid` `10`, `srceid` `11`, `som`/`eom`/`to` `true`, `pktseq` `0`, `tag` `0`, `ic` `false`. Requires `.pcapng` when mixed with Ethernet frames.
218. **`mctpc`** (LINUX_SLL2 `276`, MCTP `msgtype 0x00`, DMTF DSP0236 §12 MCTP Control Message protocol): `mctpc [dsteid <u8>] [srceid <u8>] [rq] [dgram] [instid <u8>] [cmd <u8>] [compcode <u8>]`.
   - Defaults: `dsteid` `10`, `srceid` `11`, `rq` `true`, `dgram` `false`, `instid` `0`, `cmd` `0x02` (Get Endpoint ID). Requires `.pcapng` when mixed with Ethernet frames.
219. **`pldm`** (LINUX_SLL2 `276`, MCTP `msgtype 0x01`, DMTF DSP0240 Platform Level Data Model (PLDM)): `pldm [dsteid <u8>] [srceid <u8>] [rq] [dgram] [instid <u8>] [pldmtype <u8>] [cmd <u8>] [compcode <u8>]`.
   - Defaults: `dsteid` `10`, `srceid` `11`, `rq` `true`, `dgram` `false`, `instid` `0`, `pldmtype` `0`, `cmd` `0x02` (GetTID). Requires `.pcapng` when mixed with Ethernet frames.
220. **`spdm`** (LINUX_SLL2 `276`, MCTP `msgtype 0x05`, DMTF DSP0274 Security Protocol and Data Model (SPDM)): `spdm [dsteid <u8>] [srceid <u8>] [spdmver <u8>] [reqcode <u8>] [param1 <u8>] [param2 <u8>]`.
   - Defaults: `dsteid` `10`, `srceid` `11`, `spdmver` `0x10` (1.0), `reqcode` `0x84` (GET_VERSION), `param1` `0`, `param2` `0`. Requires `.pcapng` when mixed with Ethernet frames.
221. **`nvmemi`** (LINUX_SLL2 `276`, MCTP `msgtype 0x04`, NVMe Management Interface (NVMe-MI 1.2/2.0)): `nvmemi [dsteid <u8>] [srceid <u8>] [ror] [nmimt <u8>] [csi <u8>] [opcode <u8>] [dword0 <u32>] [dword1 <u32>]`.
   - Defaults: `dsteid` `10`, `srceid` `11`, `ror` `false`, `nmimt` `1`, `csi` `0`, `opcode` `0`, `dword0` `0`, `dword1` `0`. Requires `.pcapng` when mixed with Ethernet frames.
