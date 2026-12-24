---
title: "L7 IoT, Wireless, Health & Printing (71)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 IoT, Wireless, Health & Printing protocols (#961-1031)."
---

Complete syntax, wire metadata, and optional modifiers for **71 protocols** (`961–1031` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

961. **`coap`** (UDP `5683`, `transport tcp|udp|sctp|dccp|udplite` supported): `coap [con] [non] [ack] [rst] [msgtype <str>] [get] [post] [put] [delete] [created] [changed] [notfound] [code <str>] [msgid <u16>] [token <u64|str>] [uripath <str>] [contentformat <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `5683` (or TCP `5683`), `con` (`Confirmable`) `GET` (`0.01`), `msgid` `0x1234`, `token` `<= 8` B.
962. **`ssdp`** (UDP `1900`, default dst `239.255.255.250`/`ff02::c`): `ssdp [msearch] [notify] [hosthdr <str>] [man <str>] [mx <u8>] [st <str>] [nt <str>] [nts <str>] [usn <str>] [location <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `1900`, `M-SEARCH * HTTP/1.1` (`msearch`), `st` `"ssdp:all"`, `man` `"\"ssdp:discover\""`, `mx` `3`.
963. **`wsdiscovery`** (UDP `3702`, default dst `239.255.255.250`/`ff02::c`): `wsdiscovery [probe] [hello] [msgtype <str>] [msgid <str>] [types <str>] [scopes <str>] [xaddrs <str>] [addr <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `3702`, SOAP 1.2 `probe`, `types` `"wsdp:Device"`, `xaddrs` `"http://127.0.0.1:5357/ws"`.
964. **`knxnetip`** (UDP `3671`, broadcast supported): `knxnetip [connect] [connack] [disconnect] [service <str>] [channel <u8>] [seqnum <u8>] [status <u8>] [src <u16>] [dst <u16>] [read] [write] [value <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `3671`, `tunnelreq` (`0x0420`), `channel` `1`, `seqnum` `0`, `src` `0x1101`, `dst` `0x0801`, `value` `1`.
965. **`zep`** (UDP `17754`, ZEPv2 802.15.4): `zep [ack] [channel <u8>] [deviceid <u16>] [lqi <u8>] [seqnum <u32>] [panid <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `17754`, ZEPv2 Type 1 IEEE 802.15.4 frame (`ack` emits 8-byte Type 2 ACK), `channel` `11`, `deviceid` `1`, `lqi` `200`, `panid` `0x1234`.
966. **`matter`** (UDP `5540`, `transport tcp|udp|sctp|dccp|udplite` supported): `matter [pbkdfparamreq] [pbkdfparamresp] [pasepake1] [mrpack] [exchangeid <u16>] [msgcounter <u32>] [srcnodeid <u64>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `5540` (or TCP `5540`), unencrypted `pbkdfparamreq` (`0x20`), `exchangeid` `1`, `msgcounter` `1`.
967. **`atmtcp`** (TCP `2812`, Linux atm-tools ATMTCP (IANA TCP 2812) — ATM over TCP (ATMTCP)): `atmtcp [vpi <u16>] [vci <u16>] [length <u32>] [control] [cmdtype <u32>] [result <u32>] [qosclass <u8>] [pcr <u32>] [body "<hex>"] [padlen <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `vpi` `0`, `vci` `32`, `length` `0`, `cmdtype` `0`, `result` `0`, `qosclass` `0`, `pcr` `0`, `padlen` `0`.
968. **`dpp`** (TCP `7871`, Wi-Fi Alliance Easy Connect / DPP TCP (port 7871) — Wi-Fi Device Provisioning Protocol): `dpp [actiontype <u8>] [status <u8>] [transid <u8>] [protocolver <u8>] [capabilities <u8>] [opclass <u8>] [channel <u8>] [group <u16>] [codeid <str>] [attrs "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `protocolver` `2`, `group` `19`.
969. **`acdr`** (UDP `925`, AudioCodes Debug Recording — AudioCodes Debug Recording Trace): `acdr [version <u8>] [timestamp <u32>] [srcid <u16>] [dstid <u16>] [extradata <u8>] [tracepoint <u8>] [mediatype <u8>] [ploffset <u16>] [channel <u16>] [tracebody "<hex>"] [transport sctp|dccp|udplite]`.
970. **`wsp`** (UDP `9200`, WAP-230-WSP — WAP Wireless Session Protocol): `wsp [tid <u8>] [get] [post] [reply] [connect] [connectreply] [disconnect] [push] [pdutype <u8>] [uri <str>] [status <u8>] [contenttype <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tid` `1`, `get` `True`, `pdutype` `64`, `uri` `/`, `status` `32`.
971. **`wtp`** (UDP `9201`, WAP-224-WTP — WAP Wireless Transaction Protocol): `wtp [invoke] [result] [ackpdu] [abort] [continue] [gtr] [ttr] [rid] [tid <u16>] [tcl <u8>] [wspuri <str>] [abortreason <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `invoke` `True`, `gtr` `True`, `ttr` `True`, `tid` `1`, `wspuri` `/`.
972. **`iapp`** (UDP `2313`, IEEE 802.11F — IEEE 802.11F Inter-Access-Point Protocol): `iapp [version <u8>] [cmd <u8>] [announcereq] [announceresp] [handoverreq] [handoverresp] [pduid <u16>] [stamac <mac>] [bssid <mac>] [pdus "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `announcereq` `True`.
973. **`lwapp`** (UDP `12223`, RFC 5412 — Lightweight Access Point Protocol): `lwapp [control] [dataplane] [apid <mac>] [version <u8>] [rid <u8>] [fragbit] [lastfrag] [fragid <u8>] [msgtype <u8>] [seqnum <u8>] [elems "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `control` `True`, `apid` `00:00:00:00:00:00`, `msgtype` `1`.
974. **`dmp`** (UDP `5031`, NATO STANAG 4406 Annex E (DMP) — Direct Message Profile (STANAG 4406 Annex E)): `dmp [version <u8>] [hopcount <u8>] [addrencoding <str>] [usechecksum] [contenttype <str>] [msgid <u16>] [subtime <u16>] [msgtype <str>] [precedence <str>] [secclass <u8>] [secpolicy <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `hopcount` `0`, `addrencoding` `direct`, `contenttype` `message`, `msgid` `0`, `subtime` `0`, `msgtype` `operation`, `precedence` `deferred`.
975. **`mint`** (UDP `24576`, Extreme/Motorola WiNG MINT — Media Independent Network Transport (MINT)): `mint [mintttl <u8>] [hdrunk1 <u8>] [hdrunk2 <u16>] [dstid <u32>] [srcid <u32>] [mdstport <u16>] [msrcport <u16>] [ctrl "<hex>"] [vlanid <u16>] [flags <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `mintttl` `1`, `hdrunk1` `0`, `hdrunk2` `1`, `dstid` `287454020`, `srcid` `1432778632`, `mdstport` `0`, `msrcport` `0`, `ctrl` `0000000000000000`.
976. **`pptp`** (TCP `1723`, RFC 2637 (PPTP) — Point-to-Point Tunneling Protocol (PPTP)): `pptp [msgtype <str>] [ctrltype <str>] [cookie <u32>] [version <u16>] [framing <u32>] [bearer <u32>] [maxchannels <u16>] [firmware <u16>] [hostname <str>] [vendor <str>] [callid <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `control`, `ctrltype` `sccrq`, `cookie` `439041101`, `version` `256`, `framing` `1`, `bearer` `1`, `maxchannels` `0`, `firmware` `0`.
977. **`dicom`** (TCP `104`, ISO 12052 / NEMA PS3.8 (DICOM, IANA TCP 104) — DICOM Upper Layer Protocol): `dicom [pdutype <u8>] [dicomver <u16>] [calledae <str>] [callingae <str>] [appctx <str>] [pcid <u8>] [abstractsyntax <str>] [transfersyntax <str>] [maxpdu <u32>] [impluid <str>] [implver <str>] [rejectresult <u8>] [abortreason <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `pdutype` `1`, `dicomver` `1`, `calledae` `ANY-SCP`, `callingae` `SCU`, `appctx` `1.2.840.10008.3.1.1.1`, `pcid` `1`, `abstractsyntax` `1.2.840.10008.1.1`, `transfersyntax` `1.2.840.10008.1.2`.
978. **`hl7`** (TCP `2575`, HL7 v2.x over MLLP (IANA TCP 2575) — Health Level Seven v2.x (HL7 over MLLP)): `hl7 [sendingapp <str>] [sendingfac <str>] [recvapp <str>] [recvfac <str>] [msgtime <str>] [msgtype <str>] [controlid <str>] [procid <str>] [hl7ver <str>] [mllp] [ackcode <str>] [segments <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `sendingapp` `SEND`, `sendingfac` `FAC`, `recvapp` `RECV`, `recvfac` `FAC`, `msgtime` `20260101000000`, `msgtype` `ADT^A01`, `controlid` `1`, `procid` `P`.
979. **`ipp`** (TCP `631`, RFC 8010 / RFC 8011 (IPP over HTTP, IANA TCP 631) — Internet Printing Protocol (IPP v2.0)): `ipp [ippmajor <u8>] [ippminor <u8>] [opid <u16>] [reqid <u32>] [charset <str>] [lang <str>] [printeruri <str>] [jobname <str>] [username <str>] [path <str>] [targethost <str>] [docformat <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `ippmajor` `2`, `opid` `11`, `reqid` `1`, `charset` `utf-8`, `lang` `en`, `printeruri` `ipp://10.0.0.2:631/ipp/print`, `path` `/ipp/print`, `targethost` `10.0.0.2:631`.
980. **`lpd`** (TCP `515`, RFC 1179 (Line Printer Daemon Protocol, IANA TCP 515) — Line Printer Daemon Protocol (LPD/LPR)): `lpd [cmd <u8>] [queue <str>] [subcmd <u8>] [count <u64>] [filename <str>] [agent <str>] [jobnum <u32>] [ctrlhost <str>] [ctrluser <str>] [ctrltitle <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `2`, `queue` `lp`.
981. **`tapa`** (UDP `5000`, Trapeze Networks / Juniper Mobility TAPA (UDP 5000) — Trapeze Access Point Access Protocol (TAPA)): `tapa [tapaver <u8>] [tapafive <u8>] [tapatype <u8>] [zeroes "<hex>"] [tdstmac <mac>] [tsrcmac <mac>] [tapaseq <u16>] [tapalen <u16>] [bodyhex "<hex>"] [discover] [transport sctp|dccp|udplite]`.
   - Defaults: `tapatype` `1`, `zeroes` `0000002000000000`, `tdstmac` `00:00:00:00:00:00`, `tsrcmac` `00:00:00:00:00:00`, `bodyhex` `000000000000`.
982. **`tipc`** (UDP `6118`, Linux TIPC v2 Protocol Specification (UDP 6118 & EtherType 0x88CA) — Transparent Inter Process Communication (TIPC)): `tipc [tipcver <u8>] [user <u8>] [hdrsize <u8>] [nonseq] [msgsz <u32>] [ackseq <u16>] [linkseq <u16>] [prevnode <u32>] [origport <u32>] [destport <u32>] [bodyhex "<hex>"] [l2only] [transport sctp|dccp|udplite]`.
   - Defaults: `tipcver` `2`, `hdrsize` `6`, `msgsz` `24`, `destport` `16781313`.
983. **`xmcp`** (TCP `4788`, Cisco XMCP Draft (STUN-derived, TCP 4788) — eXtensible Messaging Client Protocol (XMCP)): `xmcp [msgclass <u8>] [msgmethod <u16>] [txid "<hex>"] [magic <u32>] [clientname <str>] [clienthandle <u32>] [serviceid <u16>] [servicever <u16>] [domainname <str>] [realm <str>] [username <str>] [nonce <str>] [errcode <u16>] [reason <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgmethod` `1`, `txid` `000000000000000000000000`, `magic` `2136631362`.
984. **`zebra`** (TCP `2600`, Quagga / FRRouting ZAPI IPC Wire Protocol (TCP 2600) — Quagga / FRRouting Zebra Protocol (ZAPI)): `zebra [zapiver <u8>] [zapimarker <u8>] [zapicmd <u16>] [vrfid <u16>] [routetype <u8>] [routeflags <u8>] [prefix4 <ip>] [prefixlen <u8>] [nexthop4 <ip>] [ifindex <u32>] [ifname <str>] [metric <u32>] [distance <u8>] [zapilen <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `zapiver` `2`, `zapimarker` `255`, `zapicmd` `1`, `prefix4` `10.0.0.0`, `prefixlen` `24`, `nexthop4` `10.0.0.1`, `ifindex` `1`, `ifname` `eth0`.
985. **`ath`** (UDP `45564`, Apache Tomcat Tribes Group Communication Membership Multicast (UDP 45564) — Apache Tribes Heartbeat Protocol): `ath [alivetime <u64>] [memberport <u32>] [secureport <u32>] [hostip <ip>] [commandstr <str>] [domainstr <str>] [uniqueid "<hex>"] [bodyhex "<hex>"] [memberlen <u32>] [badend] [transport sctp|dccp|udplite]`.
   - Defaults: `alivetime` `1000`, `memberport` `4000`, `secureport` `4001`, `hostip` `10.0.0.1`, `uniqueid` `01010101010101010101010101010101`, `memberlen` `53`.
986. **`tplinksmarthome`** (UDP `9999`, TP-Link Kasa Smart Home XOR-JSON LAN Protocol (UDP 9999) — TP-Link Kasa Smart Home Protocol): `tplinksmarthome [getsysinfo] [relaystate <u8>] [setrelay] [ledoff <u8>] [alias <str>] [deviceid <str>] [model <str>] [swver <str>] [hwver <str>] [rssi <i32>] [emeter] [powermw <u32>] [voltagemv <u32>] [currentma <u32>] [rawjson <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `relaystate` `1`, `model` `HS110`, `rssi` `-50`, `voltagemv` `120000`.
987. **`tfp`** (TCP `4223`, Tinkerforge Brick Daemon TCP/IP Protocol (TCP 4223) — Tinkerforge Low-Level Protocol (TFP)): `tfp [tfpuid <u32>] [tfplen <u8>] [fid <u8>] [tfpseq <u8>] [respexp] [authbit] [oooptions <u8>] [errcode <u8>] [futureuse <u8>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tfplen` `8`, `fid` `254`, `tfpseq` `1`.
988. **`ajns`** (TCP/UDP `9956`, AllJoyn Name Service v0/v1 (UDP/TCP 9956) — AllJoyn Name Service Protocol): `ajns [sendver <u8>] [msgver <u8>] [questions <u8>] [answers <u8>] [timer <u16>] [busname <str>] [guid "<hex>"] [nsport <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `nsport` `9955`.
989. **`amp`** (UDP `4557`, CCSDS/IETF DTN Asynchronous Management Protocol (UDP 4557) — DTN Asynchronous Management Protocol): `amp [msgheader <u8>] [msgtype <u8>] [cborbody "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgheader` `1`.
990. **`brp`** (UDP `42006`, Wireshark BRP UDP Dissector (packet-brp.c) — Broadcom/Bosch BRP Protocol): `brp [brptype <u8>] [trans <u8>] [ver <u8>] [stat <u8>] [srcip <ip>] [dstip <ip>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `brptype` `1`, `trans` `1`, `ver` `1`, `srcip` `10.0.0.1`, `dstip` `10.0.0.2`.
991. **`cwids`** (UDP `42010`, Cisco WLC Wireless IDS Frame Capture (UDP) — Cisco Wireless IDS Capture Protocol): `cwids [version <u16>] [timestamp <u64>] [channel <u8>] [origlen <u16>] [caplen <u16>] [wlanframe "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `channel` `6`, `origlen` `10`, `caplen` `10`, `wlanframe` `d4000000020000000001`.
992. **`dectnr`** (UDP `42011`, ETSI TS 103 636-4 DECT-2020 NR+ MAC/PHY — DECT-2020 New Radio (NR+)): `dectnr [hdrfmt <u8>] [lentype <u8>] [pktlen <u8>] [shortnwid <u8>] [txid <u16>] [macpdu "<hex>"] [transport sctp|dccp|udplite]`.
993. **`devp2p`** (TCP `30303`, Ethereum devp2p RLPx Spec (https://github.com/ethereum/devp2p/blob/master/rlpx.md) — Ethereum devp2p RLPx): `devp2p [authsize <u16>] [authdata "<hex>"] [rlpver <u8>] [clientid <str>] [listenport <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `authsize` `16`, `rlpver` `5`, `listenport` `30303`.
994. **`dmrd`** (UDP `62031`, MMDVM Homebrew Repeater Protocol (https://github.com/g4klx/MMDVMHost) — MMDVM Homebrew DMR Protocol): `dmrd [magic <str>] [seqno <u8>] [srcid <u32>] [dstid <u32>] [rptrid <u32>] [bits <u8>] [streamid <u32>] [ber <u8>] [rssi <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `DMRD`, `seqno` `1`, `srcid` `1193046`, `dstid` `91`, `rptrid` `123456`, `streamid` `2882400001`, `rssi` `80`.
995. **`escpos`** (TCP `9100`, Epson ESC/POS Application Programming Guide (https://download4.epson.biz/sec_pubs/pos/reference_en/escpos/) — Epson ESC/POS Thermal Receipt Printer): `escpos [init] [align <u8>] [bold] [cut] [feed <u8>] [text <str>] [raw "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `init` `True`, `cut` `True`, `text` `Receipt`.
996. **`ethdiscv4`** (UDP `30303`, Ethereum devp2p discv4 Spec (https://github.com/ethereum/devp2p/blob/master/discv4.md) — Ethereum Node Discovery v4 (discv4)): `ethdiscv4 [dochash "<hex>"] [sig "<hex>"] [pktkind <u8>] [version <u8>] [rlpdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pktkind` `1`, `version` `4`, `rlpdata` `c20401`.
997. **`ethdiscv5`** (UDP `9000`, Ethereum devp2p discv5.1 Spec (https://github.com/ethereum/devp2p/blob/master/discv5/discv5-wire.md) — Ethereum Node Discovery v5 (discv5)): `ethdiscv5 [maskingiv "<hex>"] [protocolid <str>] [version <u16>] [flag <u8>] [nonce "<hex>"] [authsize <u16>] [authdata "<hex>"] [msgdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `protocolid` `discv5`, `version` `1`.
998. **`fhir`** (TCP `80`, HL7 FHIR R4 Specification (https://hl7.org/fhir/R4/http.html) — HL7 FHIR R4 REST API): `fhir [method <str>] [resource <str>] [resourceid <str>] [format <str>] [hosthdr <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `resource` `Patient`, `resourceid` `123`, `format` `application/fhir+json`, `hosthdr` `fhir.example.test`.
999. **`hpjpl`** (TCP `9100`, HP PJL Technical Reference Manual (https://developers.hp.com/system/files/PJL_Technical_Reference_Manual.pdf) — HP Printer Job Language (PJL)): `hpjpl [uel] [command <str>] [variable <str>] [value <str>] [raw <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `uel` `True`, `command` `INFO`, `variable` `ID`.
1000. **`ieee802154`** (UDP `17754`, IEEE 802.15.4-2020 — IEEE 802.15.4 MAC over ZEPv2): `ieee802154 [channel <u8>] [lqi <u8>] [panid <u16>] [dstshort <u16>] [srcshort <u16>] [fcf <u16>] [macseq <u8>] [macdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `channel` `11`, `lqi` `200`, `panid` `4660`, `srcshort` `1`, `fcf` `34881`, `macseq` `1`, `macdata` `aabb`.
1001. **`kdsp`** (TCP `2502`, Kismet Drone/Server Binary Protocol (KDSP, TCP 2502) — Kismet Drone/Server Protocol): `kdsp [command <u32>] [kdspver <u32>] [serverver <str>] [hostname <str>] [strflags <u32>] [message <str>] [freq <u16>] [signal <i16>] [noise <i16>] [channel <u16>] [transport sctp|dccp|udplite]`.
1002. **`libp2p`** (TCP `4001`, libp2p multistream-select Spec (https://github.com/multiformats/multistream-select) — libp2p multistream-select 1.0): `libp2p [protoid <str>] [ls] [na] [transport sctp|dccp|udplite]`.
   - Defaults: `protoid` `/multistream/1.0.0`.
1003. **`mausb`** (TCP `44111`, USB-IF Media Agnostic USB (MA-USB) Specification v1.0 — Media Agnostic USB (MA-USB)): `mausb [version <u8>] [flags <u8>] [msgtype <u8>] [devhandle <u16>] [ephandle <u16>] [devaddr <u8>] [ssid <u8>] [status <u8>] [token <u16>] [seqnum <u32>] [reqid <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgtype` `1`.
1004. **`mle`** (UDP `17754`, Thread Specification / draft-kelsey-intarea-mesh-link-establishment (UDP 19788 over 6LoWPAN/ZEP) — Mesh Link Establishment (Thread / OpenThread)): `mle [cmd <u8>] [sechdr <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `sechdr` `255`.
1005. **`mqttsn`** (UDP `1884`, OASIS / IBM MQTT-SN Protocol Specification v1.2 — MQTT for Sensor Networks (MQTT-SN)): `mqttsn [msgtype <u8>] [gwid <u8>] [duration <u16>] [protoid <u8>] [flags <u8>] [topicid <u16>] [msgid <u16>] [clientid <str>] [topic <str>] [returncode <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `gwid` `1`, `duration` `60`, `protoid` `1`.
1006. **`nebula`** (UDP `4242`, Slack Nebula Open-Source Spec (https://github.com/slackhq/nebula/blob/master/header/header.go) — Slack Nebula Overlay Protocol): `nebula [nebver <u8>] [msgtype <u8>] [subtype <u8>] [remoteidx <u32>] [msgcounter <u64>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `nebver` `1`, `msgtype` `1`, `remoteidx` `1`, `msgcounter` `1`, `body` `00000000`.
1007. **`nostr`** (TCP `80`, Nostr NIP-01 (https://github.com/nostr-protocol/nips/blob/master/01.md) — Nostr Relay Protocol (NIP-01)): `nostr [msgtype <str>] [subid <str>] [eventid <str>] [pubkey <str>] [kind <u16>] [content <str>] [filter <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `REQ`, `subid` `sub1`, `kind` `1`, `filter` `{"kinds":[1],"limit":10}`.
1008. **`nxp802154sniffer`** (UDP `49999`, NXP JN51xx/KW41Z IEEE 802.15.4 Sniffer UDP Format (UDP 49999) — NXP 802.15.4 Sniffer Protocol): `nxp802154sniffer [timestamp <u32>] [snifferid <str>] [channel <u8>] [lqi <u8>] [wpanbytes "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `timestamp` `1`, `snifferid` `SNF`, `channel` `11`, `lqi` `100`, `wpanbytes` `0000000000`.
1009. **`obex`** (TCP `650`, IrDA / Bluetooth SIG OBEX 1.5 (TCP/UDP 650) — OBEX (Object Exchange) over TCP/IP): `obex [opcode <u8>] [pktlen <u16>] [version <u8>] [flags <u8>] [maxpkt <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `128`, `pktlen` `7`, `version` `16`, `maxpkt` `1024`.
1010. **`peekremote`** (UDP `45238`, WildPackets/Savvius OmniPeek PeekRemote protocol (Wireshark packet-peekremote.c) — OmniPeek / AiroPeek Remote 802.11 Capture): `peekremote [channel <u8>] [signaldbm <i8>] [noisedbm <i8>] [packetlen <u16>] [slicelen <u16>] [flags <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `packetlen` `24`, `slicelen` `24`, `data` `48000000ffffffffffff0200000000010200000000010000`.
1011. **`rtls`** (UDP `8212`, Aruba/HPE RTLS Server Protocol Specification (v2/v3) — Aruba Real-Time Location System (RTLS)): `rtls [msgtype <u16>] [msgid <u16>] [vermaj <u8>] [vermin <u8>] [datalen <u16>] [apmac <mac>] [signature "<hex>"] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `20`, `msgid` `1`, `vermaj` `2`, `apmac` `02:00:00:00:00:01`, `signature` `0000000000000000000000000000000000000000`.
1012. **`scop`** (UDP `17755`, ZigBee SCoP (Smart Control Protocol, UDP/TCP 17755-17756, Wireshark packet-scop.c) — ZigBee Smart Energy / SCoP Transport): `scop [xport <u8>] [version <u8>] [length <u16>] [service <u16>] [type <u8>] [status <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `xport` `1`, `length` `1`.
1013. **`sixlowpan`** (UDP `17754`, RFC 4944 / RFC 6282 — 6LoWPAN over ZEPv2 / IEEE 802.15.4): `sixlowpan [channel <u8>] [panid <u16>] [dispatch <u8>] [hoplimit <u8>] [srcv6 <ip>] [dstv6 <ip>] [innerdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `channel` `11`, `panid` `4660`, `dispatch` `65`, `hoplimit` `64`, `srcv6` `fe80::1`, `dstv6` `ff02::1`.
1014. **`stratumv1`** (TCP `3333`, Stratum v1 Protocol Spec (https://en.bitcoin.it/wiki/Stratum_mining_protocol) — Stratum v1 Mining JSON-RPC): `stratumv1 [rpcid <u64>] [method <str>] [worker <str>] [jobid <str>] [useragent <str>] [params <str>] [result <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `rpcid` `1`, `method` `mining.subscribe`, `useragent` `miner/1.0`, `params` `["miner/1.0"]`.
1015. **`syncthing`** (TCP `22000`, Syncthing BEP v1 Spec (https://docs.syncthing.net/specs/bep-v1.html) — Syncthing Block Exchange Protocol (BEP v1)): `syncthing [magic <u32>] [devicename <str>] [clientname <str>] [clientver <str>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `782752011`, `devicename` `node1`.
1016. **`tor`** (TCP `9001`, Tor Protocol Specification tor-spec.txt §3 (https://spec.torproject.org/tor-spec/) — Tor Link/OR Cell Protocol (v4+)): `tor [circid <u32>] [command <u8>] [linkver <u16>] [paylen <u16>] [cellbody "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `7`, `linkver` `4`, `paylen` `2`, `cellbody` `0004`.
1017. **`trel`** (UDP `45221`, Thread 1.3+ TREL Specification (openthread.io) — Thread Radio Encapsulation Link (TREL)): `trel [version <u8>] [ackreq] [type <u8>] [channel <u8>] [panid <u16>] [packetno <u32>] [srcaddr "<hex>"] [dstaddr "<hex>"] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `channel` `1`, `panid` `1`, `packetno` `1`, `srcaddr` `0203040506070809`, `data` `000000000000000000000000000000000000000000000000`.
1018. **`tsdisco`** (UDP `41641`, Tailscale Open-Source disco/disco.go (https://github.com/tailscale/tailscale/blob/main/disco/disco.go) — Tailscale Magicsock Disco Protocol): `tsdisco [magic "<hex>"] [senderkey "<hex>"] [nonce "<hex>"] [msgtype <u8>] [msgver <u8>] [txid "<hex>"] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `5453f09f92ac`, `msgtype` `1`.
1019. **`ubdp`** (UDP `10001`, Ubiquiti Discovery Protocol v1/v2 (UDP 10001) — Ubiquiti Discovery Protocol (UBDP)): `ubdp [version <u8>] [command <u8>] [size <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`.
1020. **`wassp`** (UDP `13907`, Extreme/Enterasys Wireless Access Station Session Protocol (UDP 13907/13910) — Extreme/Enterasys WASSP): `wassp [version <u8>] [msgtype <u8>] [seqnum <u16>] [length <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `3`, `msgtype` `1`, `length` `12`, `data` `0000000000000000`.
1021. **`wlan`** (UDP `37008`, IEEE 802.11-2020 (encapsulated in TZSP v1 encap 0x0012) — IEEE 802.11 Wireless LAN (via TZSP)): `wlan [subtype <u8>] [frametype <u8>] [duration <u16>] [addr1 <mac>] [addr2 <mac>] [bssid <mac>] [beaconint <u16>] [capinfo <u16>] [ssid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `subtype` `8`, `addr1` `ff:ff:ff:ff:ff:ff`, `addr2` `02:00:00:00:00:01`, `bssid` `02:00:00:00:00:01`, `beaconint` `100`, `capinfo` `1025`, `ssid` `test`.
1022. **`zbeeaps`** (UDP `17754`, ZigBee PRO R22 §2.2.5 — ZigBee Application Support Layer (APS)): `zbeeaps [panid <u16>] [nwkdst <u16>] [nwksrc <u16>] [apsfcf <u8>] [dstep <u8>] [clusterid <u16>] [profileid <u16>] [srcep <u8>] [apscnt <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `panid` `4660`, `nwksrc` `4660`, `dstep` `1`, `profileid` `260`, `srcep` `1`, `apscnt` `1`.
1023. **`zbeebeacon`** (UDP `17754`, ZigBee PRO R22 §3.6.7 — ZigBee Beacon Frame): `zbeebeacon [panid <u16>] [srcshort <u16>] [superframe <u16>] [stackprof <u8>] [epid "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `panid` `4660`, `superframe` `53247`, `stackprof` `2`, `epid` `0000000000000000`.
1024. **`zbeegp`** (UDP `17754`, ZigBee Green Power Spec 1.1.2 — ZigBee Green Power (ZGP)): `zbeegp [gpfcf <u8>] [srcid <u32>] [gpcmd <u8>] [gpdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `gpfcf` `12`, `srcid` `305419896`, `gpcmd` `32`.
1025. **`zbeenwk`** (UDP `17754`, ZigBee PRO R22 §3.3 — ZigBee Network Layer (NWK) over ZEPv2): `zbeenwk [channel <u8>] [panid <u16>] [nwkfcf <u16>] [nwkdst <u16>] [nwksrc <u16>] [radius <u8>] [nwkseq <u8>] [nwkdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `channel` `11`, `panid` `4660`, `nwkfcf` `8`, `nwksrc` `4660`, `radius` `10`, `nwkseq` `1`.
1026. **`zbeezcl`** (UDP `17754`, ZigBee ZCL Specification Rev 8 — ZigBee Cluster Library (ZCL)): `zbeezcl [panid <u16>] [clusterid <u16>] [profileid <u16>] [zclfc <u8>] [zclseq <u8>] [zclcmd <u8>] [attrid <u16>] [zcldata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `panid` `4660`, `clusterid` `6`, `profileid` `260`, `zclseq` `1`.
1027. **`zbeezdp`** (UDP `17754`, ZigBee PRO R22 §2.4 — ZigBee Device Profile (ZDP)): `zbeezdp [panid <u16>] [clusterid <u16>] [zdpseq <u8>] [nwkaddr <u16>] [profileid <u16>] [zdpdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `panid` `4660`, `clusterid` `6`, `zdpseq` `1`, `profileid` `260`, `zdpdata` `0101060000`.
1028. **`zbipbeacon`** (UDP `17754`, ZigBee IP / IEEE 802.15.4 Beacon (protocol ID 0x02) — ZigBee IP Beacon): `zbipbeacon [protoid <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `protoid` `2`.
1029. **`zpl`** (TCP `9100`, Zebra ZPL II Programming Guide (https://www.zebra.com/content/dam/zebra_new_ia/en-us/manuals/printers/common/programming/zpl-zbi2-pm-en.pdf) — Zebra Programming Language (ZPL II)): `zpl [x <u32>] [y <u32>] [font <str>] [height <u16>] [width <u16>] [text <str>] [qty <u32>] [raw <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `x` `50`, `y` `50`, `font` `N`, `height` `36`, `width` `20`, `text` `Test`.
1030. **`edhoc`** (UDP `5683`, RFC 9528 Ephemeral Diffie-Hellman Over COSE (EDHOC over CoAP)): `edhoc [method <u8>] [suite <u8>] [gx <hex>] [cid <u8>] [msgid <u16>] [prependtrue] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `3`, `suite` `6`, `cid` `14`, `msgid` `1`, `prependtrue` `false` (omit `0xF5` for CoAP POST correlation).
1031. **`oscore`** (UDP `5683`, RFC 8613 Object Security for Constrained RESTful Environments (OSCORE over CoAP)): `oscore [piv <hex>] [kid <hex>] [kidctx <hex>] [msgid <u16>] [ciphertext <hex>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgid` `2`, `piv` `01`, `kid` `00` (RFC 8613 §6.1 option flag bits).
