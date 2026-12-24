---
title: "L7 Finance, Aerospace, ERP & Misc (68)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Finance, Aerospace, ERP & Misc protocols (#1108-1175)."
---

Complete syntax, wire metadata, and optional modifiers for **68 protocols** (`1108–1175` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

1108. **`bittorrent`** (TCP `6881`): `bittorrent [handshake] [keepalive] [choke] [unchoke] [interested] [have] [request] [piece] [infohash "<hex>"] [peerid "<hex>"] [pieceindex <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `6881`, 68-byte BEP 3 `handshake`, `pieceindex` `0`.
1109. **`rtps`** (UDP `7400`, DDS-RTPS): `rtps [data] [heartbeat] [acknack] [gap] [infots] [infodst] [guidprefix "<hex12b>"] [readerid <u32>] [writerid <u32>] [seqnum <u64>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `7400`, DDSI-RTPS v2.3 `data` submessage, `readerid` `0x00000104`, `writerid` `0x00000103`, `seqnum` `1`; `guidprefix` requires exact `12` B (`24` hex chars).
1110. **`asterix`** (UDP `8600`, EUROCONTROL ASTERIX, `transport tcp|udp|sctp|dccp|udplite` supported): `asterix [cat <u8>] [sac <u8>] [sic <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `8600` (or TCP `8600`), EUROCONTROL ASTERIX `cat` `48`, `sac` `1`, `sic` `2`.
1111. **`djiuav`** (TCP `2001`, DJI Phantom / UAV TCP Control Wire Format — DJI UAV Drone Control Protocol): `djiuav [magic <u16>] [flags <u8>] [seqno <u16>] [pdutype <u8>] [data "<hex>"] [badcsum] [year <u16>] [month <u8>] [day <u8>] [hour <u8>] [minute <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `21947`, `flags` `0`, `seqno` `1`, `pdutype` `4`, `data` `20261221153000`, `year` `2026`, `month` `12`, `day` `21`.
1112. **`s5066sis`** (TCP `5066`, NATO STANAG 5066 Annex A (SIS) — STANAG 5066 SIS Layer): `s5066sis [version <u8>] [pdutype <str>] [sapid <u8>] [rank <u8>] [txmode <u8>] [confirm <u8>] [inorder] [extended] [retries <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `0`, `pdutype` `bindreq`, `sapid` `0`, `rank` `1`, `txmode` `0`, `confirm` `0`, `retries` `0`, `data` `000000000000000000`.
1113. **`bpv6`** (UDP `4556`, RFC 5050 / CCSDS 734.2-B — DTN Bundle Protocol v6): `bpv6 [procflags <u8>] [fragment] [admin] [dontfrag] [custody] [singleton] [priority <str>] [timestamp <u32>] [seqno <u32>] [lifetime <u32>] [dict <str>] [data <str>] [hexdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `procflags` `0`, `priority` `bulk`, `timestamp` `0`, `seqno` `0`, `lifetime` `60`, `dict` `dtn`, `data` `test`.
1114. **`bpv7`** (UDP `4556`, RFC 9171 (CBOR) — DTN Bundle Protocol v7): `bpv7 [srcnode <u64>] [srcsvc <u64>] [dstnode <u64>] [dstsvc <u64>] [reportnode <u64>] [reportsvc <u64>] [bundleflags <u32>] [dtntime <u64>] [seqno <u64>] [lifetime <u64>] [crctype <str>] [data <str>] [hexdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcnode` `1`, `srcsvc` `1`, `dstnode` `1`, `dstsvc` `1`, `reportnode` `1`, `reportsvc` `1`, `bundleflags` `0`, `dtntime` `0`.
1115. **`ltp`** (UDP `1113`, RFC 5326 / CCSDS 734.1-B — Licklider Transmission Protocol (LTP)): `ltp [version <u8>] [segtype <str>] [originator <u32>] [sessionno <u32>] [hdrexts <u8>] [trlexts <u8>] [clientid <u8>] [offset <u32>] [data <str>] [hexdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `0`, `segtype` `reddata`, `originator` `1`, `sessionno` `1`, `hdrexts` `0`, `trlexts` `0`, `clientid` `1`, `offset` `0`.
1116. **`sap`** (UDP `9875`, RFC 2974 (SAP) + RFC 8866 (SDP) — Session Announcement Protocol (SAP/SDP)): `sap [version <u8>] [ipv6addr] [deletion] [encrypted] [compressed] [msgidhash <u16>] [originip <str>] [mimetype <str>] [sessionname <str>] [mediaport <u16>] [groupip <str>] [rtpmap <str>] [sdp <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgidhash` `4660`, `originip` `10.0.0.1`, `mimetype` `application/sdp`, `sessionname` `Test Stream`, `mediaport` `5004`, `groupip` `239.69.1.1`, `rtpmap` `96 L24/48000/2`.
1117. **`fmtp`** (TCP `8500`, EUROCONTROL-SPEC-0100 (FMTP v2) — Flight Message Transfer Protocol (FMTP)): `fmtp [version <u8>] [reserved <u8>] [msgtype <str>] [data <str>] [hexdata "<hex>"] [lengthoverride <u16>] [callsign <str>] [origin <str>] [dest <str>] [systemid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `2`, `reserved` `0`, `msgtype` `system`, `data` `12345`, `lengthoverride` `0`, `systemid` `heartbeat`.
1118. **`dvbipdc`** (UDP `9214`, ETSI TS 102 471 (DVB-IPDC) — ETSI DVB-IPDC ESG Bootstrap): `dvbipdc [alcver <u8>] [cflag <u8>] [sflag] [oflag <u8>] [hflag] [tflag] [aflag] [bflag] [hdrlen <u8>] [codepoint <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `alcver` `1`, `cflag` `0`, `oflag` `0`, `hdrlen` `0`, `codepoint` `0`, `data` `000000000000000000000000`.
1119. **`nano`** (TCP/UDP `7075`, Nano Node Wire Protocol — Nano Cryptocurrency P2P Protocol): `nano [network <str>] [vermax <u8>] [verusing <u8>] [vermin <u8>] [msgtype <str>] [extensions <u16>] [peercount <u8>] [peerip <str>] [peerport <u16>] [data "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `network` `prod`, `vermax` `18`, `verusing` `18`, `vermin` `18`, `msgtype` `keepalive`, `extensions` `0`, `peercount` `8`, `peerip` `::`.
1120. **`nmf`** (TCP `9389`, Microsoft [MC-NMF] — .NET Message Framing Protocol (NMF / MC-NMF)): `nmf [major <u8>] [minor <u8>] [mode <str>] [via <str>] [encoding <u8>] [upgrade <str>] [endpreamble] [sizedlen <u32>] [data "<hex>"] [recordtype <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `major` `1`, `minor` `0`, `mode` `duplex`, `encoding` `0`, `endpreamble` `true`, `sizedlen` `0`, `recordtype` `0`.
1121. **`packetbb`** (UDP `269`, RFC 5444 (MANET PacketBB) — RFC 5444 PacketBB (MANET Generalized Packet/Message Format)): `packetbb [version <u8>] [pktflags <u8>] [hasseq] [pktseq <u16>] [msgtype <str>] [msgflags <u8>] [addrlen <u8>] [hasorigin] [originip <str>] [tlvlen <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `0`, `pktflags` `0`, `pktseq` `1`, `msgtype` `tc`, `msgflags` `0`, `addrlen` `0`, `originip` `10.0.0.1`, `tlvlen` `0`.
1122. **`fix`** (TCP `9876`, FIX Protocol 4.0-5.0SP2 (FIX Trading Community) — Financial Information eXchange (FIX)): `fix [beginstring <str>] [msgtype <str>] [msgseqnum <u64>] [sendercomp <str>] [targetcomp <str>] [sendingtime <str>] [encryptmethod <u8>] [heartbeat <u32>] [symbol <str>] [side <u8>] [orderqty <u64>] [price <str>] [clordid <str>] [badfixcsum] [transport sctp|dccp|udplite]`.
   - Defaults: `beginstring` `FIX.4.2`, `msgtype` `A`, `msgseqnum` `1`, `sendercomp` `CLIENT`, `targetcomp` `BROKER`, `sendingtime` `20260101-00:00:00.000`, `heartbeat` `30`, `side` `1`.
1123. **`sapni`** (TCP `3200`, SAP Network Interface (NI) Framing Protocol — SAP Network Interface (SAP NI)): `sapni [cmd <str>] [length <u32>] [msgtext <str>] [nulterm] [niversion <u8>] [routever <u8>] [entries <u8>] [talkmode <u8>] [restnodes <u8>] [routeoffset <u32>] [errcode <i32>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `ping`, `length` `8`, `msgtext` `NI_PING`, `nulterm` `True`, `niversion` `40`, `routever` `2`.
1124. **`sapdiag`** (TCP `3200`, SAP Diag / Dispatcher Protocol (SAP NetWeaver) — SAP Diag Protocol (SAP GUI)): `sapdiag [mode <u8>] [comflag <u8>] [modestat <u8>] [errno <u8>] [msgtype <u8>] [msginfo <u8>] [msgrc <u8>] [compress <u8>] [nilength <u32>] [dpheader] [stepid <u8>] [usercmd "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `mode` `1`, `nilength` `8`.
1125. **`sapigs`** (TCP `40000`, SAP Internet Graphic Server (IGS) Binary Protocol — SAP Internet Graphic Server (SAP IGS)): `sapigs [function <str>] [listener <str>] [hostname <str>] [igsid <str>] [pcodepage <u32>] [codepage <u32>] [mode <u8>] [returncode <u32>] [tables <u32>] [nilength <u32>] [data <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `function` `ADM:STAT`, `nilength` `192`.
1126. **`saprfc`** (TCP `3300`, SAP Gateway / Remote Function Call (RFC/CPIC) — SAP RFC / Gateway Protocol): `saprfc [version <u8>] [reqtype <u8>] [address <ip>] [cancel <u8>] [lu <str>] [tp <str>] [convid <str>] [cmdapp <u8>] [params "<hex>"] [info <u8>] [errcode <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `2`, `reqtype` `1`, `address` `10.0.0.1`.
1127. **`saphdb`** (TCP `30015`, SAP HANA SQL Command Network Protocol Specification — SAP HANA SQL Command Network Protocol): `saphdb [sessionid <u64>] [packetcount <u32>] [varpartlen <u32>] [varpartsize <u32>] [numsegm <u16>] [packetopts <u8>] [segmlen <u32>] [segmofs <u32>] [numparts <u16>] [segmnum <u16>] [segmkind <u8>] [msgtype <u8>] [commit <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `sessionid` `1`, `packetcount` `1`, `varpartlen` `24`, `varpartsize` `24`, `numsegm` `1`, `segmlen` `24`, `numparts` `1`, `segmnum` `1`.
1128. **`rmi`** (TCP `1099`, Oracle Java RMI Wire Protocol (JRMI, IANA TCP 1099) — Java Remote Method Invocation (JRMI)): `rmi [rmiver <u16>] [rmiproto <u8>] [streamproto] [singleop] [multiplex] [msgop <u8>] [endpoint <str>] [endport <u32>] [sermagic <u16>] [server <u16>] [objid <u64>] [serdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `rmiver` `2`, `rmiproto` `75`, `msgop` `80`, `sermagic` `44269`, `server` `5`.
1129. **`thrift`** (TCP `9090`, Apache Thrift Binary/Strict Protocol Specification (default TCP 9090) — Apache Thrift Binary Protocol): `thrift [tmsgtype <u8>] [tversion <u16>] [methodname <str>] [tseqid <i32>] [call] [reply] [exception] [oneway] [fieldtype <u8>] [fieldid <u16>] [fieldstr <str>] [fieldi32 <i32>] [framed] [transport sctp|dccp|udplite]`.
   - Defaults: `tmsgtype` `1`, `tversion` `32769`, `methodname` `ping`, `tseqid` `1`, `fieldid` `1`.
1130. **`idmp`** (TCP `1102`, ITU-T X.519 (IANA TCP 1102) — X.519 Internet Directly Mapped Protocol (IDMP)): `idmp [idmpver <u8>] [final <u8>] [idmplen <u32>] [pdutype <u8>] [invokeid <u32>] [opcode <u32>] [protooid <str>] [callingae <str>] [calledae <str>] [argder "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `idmpver` `1`, `final` `1`.
1131. **`z3950`** (TCP `210`, ISO 23950 / ANSI/NISO Z39.50-2003 (IANA TCP 210) — ANSI/NISO Z39.50 Information Retrieval Protocol): `z3950 [apdu <u8>] [refid <str>] [protoversion "<hex>"] [options "<hex>"] [prefmsgsize <u32>] [excrecsize <u32>] [implid <str>] [implname <str>] [implver <str>] [idauth <str>] [database <str>] [querystr <str>] [closereason <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `protoversion` `05c0`, `options` `010000`, `prefmsgsize` `4096`, `excrecsize` `4096`.
1132. **`tetra`** (UDP `7074`, ETSI EN 300 392-2 TETRA V+D over Osmocom UDP 7074 — TETRA Digital Radio Protocol (UDP)): `tetra [channeltype <u8>] [pdutype <u8>] [addrtype <u8>] [ssi <u32>] [mcc <u16>] [mnc <u16>] [la <u16>] [colourcode <u8>] [timeslot <u8>] [framenum <u8>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `timeslot` `1`, `framenum` `1`.
1133. **`ardrone`** (UDP `5556`, Parrot AR.Drone SDK AT Command Protocol (UDP 5556) — Parrot AR.Drone AT Control Protocol): `ardrone [command <str>] [seqnum <u32>] [arg <str>] [roll <i32>] [pitch <i32>] [gaz <i32>] [yaw <i32>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `REF`, `seqnum` `1`, `arg` `290717696`.
1134. **`ax4000`** (TCP/UDP `3357`, Spirent AX/4000 Broadband Test Block (UDP/TCP 3357) — Spirent AX/4000 Test Block): `ax4000 [portid <u8>] [chassis <u8>] [fill <u8>] [index <u8>] [timestamp <u32>] [seqno <u32>] [crc <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `portid` `1`, `chassis` `1`, `seqno` `1`.
1135. **`bitcoin`** (TCP `8333`, Bitcoin Core P2P Protocol (TCP 8333 mainnet) — Bitcoin P2P Network Protocol): `bitcoin [magic <u32>] [cmd <str>] [length <u32>] [checksum <u32>] [protover <u32>] [services <u64>] [timestamp <u64>] [useragent <str>] [startheight <u32>] [nonce <u64>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `4190024921`, `cmd` `verack`, `checksum` `1576460514`, `protover` `70016`, `services` `1`.
1136. **`capnp`** (TCP `40001`, Cap'n Proto Serialization Encoding (https://capnproto.org/encoding.html) — Cap'n Proto Stream Framing): `capnp [segcount <u32>] [seg0words <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `segcount` `1`, `seg0words` `1`, `body` `0000000000000000`.
1137. **`cboeboe`** (TCP `40003`, Cboe BOE v2 Specification (https://www.cboe.com/us/equities/support/technical/) — Cboe Binary Order Entry (BOE v2)): `cboeboe [startmarker <u16>] [msglen <u16>] [msgtype <u8>] [matchingunit <u8>] [seqno <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `startmarker` `47802`, `msglen` `8`, `msgtype` `9`, `seqno` `1`.
1138. **`ccsds`** (UDP `42001`, CCSDS 133.0-B-2 Space Packet Protocol — CCSDS Space Packet Protocol): `ccsds [version <u8>] [pkttype <u8>] [sechdrflag] [apid <u16>] [seqflags <u8>] [seqcount <u16>] [datalen <u16>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `apid` `1`, `seqflags` `3`, `datalen` `9`, `body` `00000000000000000000`.
1139. **`cfdp`** (UDP `42008`, CCSDS 727.0-B-5 File Delivery Protocol (CFDP) — CCSDS File Delivery Protocol): `cfdp [version <u8>] [pdutype <u8>] [direction <u8>] [transmode <u8>] [crcflag] [pdulen <u16>] [srcentity <u64>] [dstentity <u64>] [txseq <u64>] [directive <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `pdulen` `10`, `srcentity` `1`, `dstentity` `2`, `txseq` `1`, `directive` `4`.
1140. **`cigi`** (UDP `8004`, SISO-STD-009 / CIGI v3.3 Simulation Interface (UDP 8004) — Common Image Generator Interface v3): `cigi [packetid <u8>] [packetsize <u8>] [version <u8>] [dbnum <u8>] [igmode <u8>] [byteorder <u16>] [framecnt <u32>] [timestamp <u32>] [lastigframe <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `packetid` `1`, `packetsize` `24`, `version` `3`, `byteorder` `32768`, `framecnt` `1`.
1141. **`dstar`** (UDP `30001`, DExtra / DSVT Amateur Radio Spec (https://www.dstarinfo.com/) — D-STAR DSVT Voice/Data Stream): `dstar [magic <str>] [config <u8>] [streamid <u16>] [pktid <u8>] [rptr2 <str>] [rptr1 <str>] [yourcall <str>] [mycall <str>] [suffix <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `DSVT`, `config` `16`, `streamid` `4660`, `pktid` `128`, `rptr2` `REF001CL`, `rptr1` `REF001 G`, `yourcall` `CQCQCQ  `, `mycall` `N0CALL  `.
1142. **`dubbo`** (TCP `20880`, Apache Dubbo Protocol Spec (https://dubbo.apache.org/en/overview/mannual/java-sdk/reference-manual/protocol/dubbo/overview/) — Apache Dubbo Binary RPC): `dubbo [magic <u16>] [reqflag] [twoway] [evflag] [serialid <u8>] [status <u8>] [reqid <u64>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `55995`, `reqflag` `True`, `twoway` `True`, `serialid` `2`, `reqid` `1`, `body` `7b7d`.
1143. **`ehs`** (UDP `42013`, NASA/ESA Enhanced HOSC System (EHS) Protocol — ESA Enhanced Header Space (EHS)): `ehs [version <u8>] [project <u8>] [supportmode <u8>] [datamode <u8>] [mission <u8>] [proto <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `2`.
1144. **`epicsca`** (TCP/UDP `5064`, EPICS CA Protocol Specification v4.13 (https://epics.anl.gov/base/R3-16/0-docs/CAproto/index.html) — EPICS Channel Access (CA)): `epicsca [cmd <u16>] [paylen <u16>] [datatype <u16>] [datacount <u16>] [param1 <u32>] [param2 <u32>] [body "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `datatype` `1`, `datacount` `13`.
1145. **`erspanmarker`** (UDP `42015`, Cisco ERSPAN3 Marker Packet Header — Cisco ERSPAN Type III Marker Packet): `erspanmarker [version <u8>] [mtype <u8>] [ssid <u8>] [granularity <u8>] [utcoffset <u8>] [asicts <u64>] [utcsec <u32>] [utcusec <u32>] [seqno <u32>] [transport sctp|dccp|udplite]`.
1146. **`fixsbe`** (TCP `40002`, FIX SBE v2 / SOFH v1 (https://www.fixtrading.org/standards/sbe/) — FIX Simple Binary Encoding (SBE) w/ SOFH): `fixsbe [msglen <u32>] [enctype <u16>] [blocklen <u16>] [templateid <u16>] [schemaid <u16>] [schemaver <u16>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msglen` `14`, `enctype` `60240`, `templateid` `1`, `schemaid` `1`, `schemaver` `1`.
1147. **`graphql`** (TCP `80`, GraphQL over HTTP Spec (https://graphql.github.io/graphql-over-http/draft/) — GraphQL over HTTP): `graphql [method <str>] [uri <str>] [hosthdr <str>] [query <str>] [opname <str>] [variables <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/graphql`, `hosthdr` `api.example.test`, `query` `{ __typename }`.
1148. **`hessian`** (TCP `80`, Caucho Hessian 2.0 Web Services Protocol (http://hessian.caucho.com/doc/hessian-ws.html) — Hessian 2.0 Binary RPC): `hessian [hmajor <u8>] [hminor <u8>] [op <str>] [method <str>] [argcount <u8>] [uri <str>] [hosthdr <str>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `hmajor` `2`, `op` `C`, `method` `ping`, `uri` `/hessian`, `hosthdr` `rpc.example.test`.
1149. **`iec61162450`** (UDP `60001`, IEC 61162-450:2018 (https://webstore.iec.ch/publication/31861) — IEC 61162-450 Maritime Lightweight Ethernet (LWE)): `iec61162450 [token <str>] [srctag <str>] [dsttag <str>] [lineno <u32>] [grpcount <str>] [sentence <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `token` `UdPbC`, `srctag` `IN0001`, `sentence` `$GPZDA,120000.00,01,01,2026,00,00*68`.
1150. **`iexdeep`** (UDP `40004`, IEX-TP v1.0 Spec (https://iextrading.com/docs/IEX%20Transport%20Specification.pdf) — IEX-TP Market Data Transport Protocol): `iexdeep [version <u8>] [protocolid <u16>] [channelid <u32>] [sessionid <u32>] [paylen <u16>] [msgcount <u16>] [streamoffset <u64>] [firstseq <u64>] [sendtime <u64>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `protocolid` `32771`, `channelid` `1`, `sessionid` `1`, `sendtime` `1700000000000000000`.
1151. **`interlink`** (UDP `44125`, Wireshark packet-interlink.c (magic 'IC' UDP framing) — Interlink Protocol): `interlink [version <u16>] [cmd <u16>] [seqnum <u16>] [reqack] [incackport] [blocktype <u8>] [blockver <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `cmd` `1`, `seqnum` `1`.
1152. **`iso8583`** (TCP `44107`, ISO 8583-1 (Financial Transaction Card Originated Messages) — ISO 8583-1 Financial Card Message): `iso8583 [mti <str>] [bitmap1 <str>] [bitmap2 <str>] [fields <str>] [bigendian] [transport sctp|dccp|udplite]`.
   - Defaults: `mti` `0200`, `bitmap1` `0000000000000000`.
1153. **`jgroups`** (UDP `45588`, JGroups Wire Format Spec (http://www.jgroups.org/manual5/index.html) — JGroups Cluster Messaging Protocol): `jgroups [jgver <u16>] [flags <u8>] [msgcount <u16>] [hdrid <u16>] [srcuuid "<hex>"] [cluster <str>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `jgver` `1283`, `flags` `2`, `msgcount` `1`, `srcuuid` `00000000000000000000000000000000`.
1154. **`jsonrpc`** (TCP `80`, JSON-RPC 2.0 Specification (https://www.jsonrpc.org/specification) — JSON-RPC 2.0 over HTTP): `jsonrpc [rpcver <str>] [method <str>] [params <str>] [rpcid <u64>] [result <str>] [errcode <i32>] [hosthdr <str>] [uri <str>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `rpcver` `2.0`, `method` `ping`, `params` `[]`, `rpcid` `1`, `hosthdr` `rpc.example.test`, `uri` `/rpc`.
1155. **`m17`** (UDP `17000`, M17 Protocol Specification v1.0 (https://spec.m17project.org/) — M17 Amateur Radio Digital Voice): `m17 [magic <str>] [streamid <u16>] [lichdst "<hex>"] [lichsrc "<hex>"] [typefield <u16>] [framenum <u16>] [audio "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `M17 `, `streamid` `4660`, `lichdst` `ffffffffffff`, `lichsrc` `000000000001`, `typefield` `5`, `audio` `00000000000000000000000000000000`.
1156. **`moldudp`** (UDP `44115`, Nasdaq MoldUDP Dissemination Specification — Nasdaq MoldUDP): `moldudp [session <str>] [seqnum <u32>] [count <u16>] [msgdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `session` `SESSION001`, `seqnum` `1`.
1157. **`moldudp64`** (UDP `44116`, Nasdaq MoldUDP64 Dissemination Specification v1.00 — Nasdaq MoldUDP64): `moldudp64 [session <str>] [seqnum <u64>] [count <u16>] [msgdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `session` `SESSION001`, `seqnum` `1`.
1158. **`monero`** (TCP `18080`, Monero P2P Levin Bucket Header Specification (TCP 18080) — Monero Levin P2P Protocol): `monero [signature "<hex>"] [expectresp] [command <u32>] [retcode <i32>] [flags <u32>] [version <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `signature` `0121010101010101`, `command` `1007`, `flags` `1`, `version` `1`, `body` `01110101010102010100`.
1159. **`nasdaqsoup`** (TCP `44117`, Nasdaq SoupTCP Version 2.0 Specification (LF-terminated ASCII) — Nasdaq SoupTCP v2.0): `nasdaqsoup [msgtype <str>] [username <str>] [password <str>] [session <str>] [seqnum <str>] [rejectcode <str>] [text <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `H`.
1160. **`nmea0183`** (UDP `10110`, NMEA 0183 Standard v4.11 (ASCII over UDP 10110) — NMEA 0183 Marine GPS/Navigation): `nmea0183 [talker <str>] [sentence <str>] [fields <str>] [checksum <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `talker` `GP`, `sentence` `GGA`, `fields` `123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,`.
1161. **`ntrip`** (TCP `2101`, RTCM 10410.1 NTRIP v2 (https://igs.bkg.bund.de/root_ftp/NTRIP/documentation/NtripDocumentation.pdf) — NTRIP v1/v2 GNSS Corrections): `ntrip [method <str>] [mountpoint <str>] [ntripver <str>] [useragent <str>] [hosthdr <str>] [status <u16>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `mountpoint` `/RTCM3`, `ntripver` `Ntrip/2.0`, `useragent` `NTRIP client/2.0`, `hosthdr` `caster.example.test:2101`.
1162. **`ouch`** (TCP `45242`, Nasdaq OUCH 4.2 Protocol Specification — Nasdaq OUCH Order Entry): `ouch [msgtype <str>] [ordertoken <str>] [buysell <str>] [shares <u32>] [stock <str>] [price <u32>] [tif <u32>] [firm <str>] [display <str>] [capacity <str>] [iso <str>] [minqty <u32>] [crosstype <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `O`, `ordertoken` `00000000000001`, `buysell` `B`, `shares` `100`, `stock` `AAPL    `, `price` `1000000`, `tif` `99999`, `firm` `    `.
1163. **`p772`** (TCP `102`, NATO STANAG 4406 — STANAG 4406 Military Messaging (P772)): `p772 [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
1164. **`pmul`** (UDP `2784`, NATO ACP 142 (P_Mul Protocol for Multicast Transfer) — NATO ACP 142 P_Mul Reliable Multicast): `pmul [length <u16>] [priority <u8>] [pdutype <u8>] [msid <u32>] [seqno <u16>] [nopdus <u16>] [checksum <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `30`, `msid` `16909060`, `seqno` `1`, `nopdus` `1`.
1165. **`rftap`** (UDP `45236`, RFtap Protocol Specification (rftap.github.io) — RFtap Radio Metadata Encapsulation): `rftap [magic <str>] [hdrlen <u16>] [flags <u16>] [dlt <u32>] [freq <u64>] [nomfreq <u64>] [freqofs <i64>] [power <str>] [noise <str>] [snr <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `RFta`, `hdrlen` `3`, `flags` `1`, `dlt` `1`, `data` `0000000000000000000000000000`.
1166. **`seedlink`** (TCP `18000`, GEOFON SeedLink v3.1 Spec (https://www.seiscomp.de/doc/apps/seedlink.html) — SeedLink Seismology Waveform Streaming): `seedlink [command <str>] [station <str>] [network <str>] [selector <str>] [seqnum <str>] [response <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `HELLO`.
1167. **`soap`** (TCP `80`, W3C SOAP Version 1.2 Part 1 (https://www.w3.org/TR/soap12/) — SOAP 1.2 Envelope over HTTP): `soap [soapver <str>] [action <str>] [uri <str>] [hosthdr <str>] [bodyelem <str>] [faultcode <str>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `soapver` `1.2`, `uri` `/soap`, `hosthdr` `soap.example.test`, `bodyelem` `<Ping/>`.
1168. **`soupbintcp`** (TCP `45241`, Nasdaq SoupBinTCP 4.0 Specification (nasdaqtrader.com) — Nasdaq SoupBinTCP 4.0): `soupbintcp [pktlen <u16>] [pkttype <str>] [username <str>] [password <str>] [session <str>] [seqnum <str>] [rejectcode <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pktlen` `1`, `pkttype` `R`.
1169. **`tcpcl`** (TCP `4556`, RFC 7242 (TCPCL v3) / RFC 9174 (TCPCL v4) — DTN TCP Convergence Layer (TCPCL v3/v4)): `tcpcl [magic <str>] [version <u8>] [flags <u8>] [keepalive <u16>] [pkttype <u8>] [eid <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `dtn!`, `version` `4`, `keepalive` `60`.
1170. **`tcpros`** (TCP `11311`, ROS 1 TCPROS Specification (wiki.ros.org/ROS/TCPROS) — ROS 1 TCPROS Transport Protocol): `tcpros [headerlen <u32>] [fieldlen <u32>] [field <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `headerlen` `12`, `fieldlen` `8`, `field` `topic=/a`.
1171. **`tuxedo`** (TCP `45222`, Oracle Tuxedo ATMI wire framing (Wireshark packet-tuxedo.c) — Oracle / BEA Tuxedo ATMI): `tuxedo [magic <u32>] [opcode <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `2432931957`, `opcode` `16`, `data` `0000000000000000`.
1172. **`uhd`** (UDP `49153`, Ettus Research USRP UHD UDP Control Protocol (UDP 49152/49153) — Ettus USRP Hardware Driver (UHD Control)): `uhd [version <u32>] [id <u32>] [seqnum <u32>] [ipaddr <ip>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `ipaddr` `0.0.0.0`.
1173. **`vrt`** (UDP `4991`, ANSI/VITA 49.0-2007 Radio Transport Standard (UDP 4991) — VITA 49 VITA Radio Transport (VRT)): `vrt [pkttype <u8>] [cidflag] [tflag] [tsmflag] [tsi <u8>] [tsf <u8>] [pktcnt <u8>] [wordlen <u16>] [streamid <u32>] [tsint <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pkttype` `1`, `wordlen` `4`, `streamid` `1`, `data` `0000000000000000`.
1174. **`xmlrpc`** (TCP `80`, XML-RPC Specification (http://xmlrpc.com/spec.md) — XML-RPC over HTTP): `xmlrpc [method <str>] [uri <str>] [hosthdr <str>] [rpcname <str>] [isresp] [params <str>] [faultcode <i32>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/RPC2`, `hosthdr` `xmlrpc.example.test`, `rpcname` `ping`.
1175. **`zvt`** (TCP `20007`, ZVT Protocol Specification v13.10 (Electronic Cash Terminal Interface) — ZVT Kassenschnittstelle (German POS EFT)): `zvt [ccrc <u8>] [aprc <u8>] [length <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ccrc` `6`, `length` `4`, `data` `00000000`.
