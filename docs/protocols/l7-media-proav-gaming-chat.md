---
title: "L7 Media, Pro-AV, Gaming & Chat (76)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Media, Pro-AV, Gaming & Chat protocols (#1032-1107)."
---

Complete syntax, wire metadata, and optional modifiers for **76 protocols** (`1032–1107` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

1032. **`ptp`** (UDP `319` Event / `320` General, dst `224.0.1.129`/`ff0e::181`): `ptp [msgtype <str>] [sync] [delayreq] [followup] [delayresp] [announce] [domain <u8>] [seqid <u16>] [clockid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `319` (`320` on `followup`/`delayresp`/`announce`), PTPv2 `sync`, `domain` `0`, `seqid` `1`.
1033. **`rtsp`** (TCP `554`, `transport tcp|udp|sctp|dccp|udplite` supported): `rtsp [options] [describe] [setup] [play] [teardown] [method <str>] [uri <str>] [cseq <u32>] [transporthdr <str>] [session <str>] [status <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `554` (or UDP `554`), `OPTIONS rtsp://localhost/live RTSP/1.0`, `cseq` `1` (`status` emits a response).
1034. **`rdp`** (TCP `3389`): `rdp [x224cr] [x224cc] [mcs] [msgtype <str>] [cookie <str>] [proto <u32>] [flags <u8>] [sessionid <u16>] [width <u16>] [height <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `3389`, TPKT + X.224 `x224cr` Connection Request, `proto` `2` (CredSSP/NLA), `width` `1024`, `height` `768`.
1035. **`vnc`** (TCP `5900`): `vnc [msgtype <str>] [version <str>] [securitytype <u8>] [width <u16>] [height <u16>] [desktop <str>] [key <u32>] [flags <u8>] [xpos <u16>] [ypos <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `5900`, `RFB 003.008\n` handshake (`msgtype` `"version"`), `securitytype` `1`, `width` `1024`, `height` `768`.
1036. **`irc`** (TCP `6667`): `irc [nick "<nick?>"] [join "<chan?>"] [privmsg "<text?>"] [ping] [pong] [quit] [cmd <str>] [prefix <str>] [channel <str>] [target <str>] [param <str>] [msg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `6667`, `NICK guest\r\n` (`nick`/`join`/`privmsg` work bare or with a double-quoted argument).
1037. **`srt`** (UDP `4200`, HSv5): `srt [handshake] [data] [ack] [nak] [keepalive] [shutdown] [sockid <u32>] [seqnum <u32>] [ts <u32>] [streamid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `4200`, HSv5 `handshake` (`0x8000`, magic `0x4a17`), `sockid` `1`, `seqnum` `1`, `ts` `1000`.
1038. **`gadugadu`** (TCP `8074`, Gadu-Gadu Binary Protocol (TCP 8074) — Gadu-Gadu IM Protocol): `gadugadu [pkttype <u32>] [uin <u32>] [hashtype <u8>] [loginhash "<hex>"] [clientstatus <u32>] [clientproto <u32>] [clientver <str>] [localip <ip>] [localport <u16>] [msgseq <u32>] [msgtext <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `pkttype` `0x0015`, `hashtype` `2`, `localip` `0.0.0.0`.
1039. **`gnutella`** (TCP `6346`, Gnutella v0.4 / v0.6 Protocol (TCP 6346) — Gnutella P2P Protocol): `gnutella [mode <str>] [version <str>] [descid "<hex>"] [desctype <u8>] [gttl <u8>] [hops <u8>] [pongport <u16>] [pongip <ip>] [files <u32>] [kbytes <u32>] [search <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `mode` `handshake`, `version` `0.6`, `descid` `00000000000000000000000000000000`, `gttl` `7`, `pongport` `6346`, `pongip` `10.0.0.1`.
1040. **`artnet`** (UDP `6454`, Artistic Licence Art-Net 4 — Art-Net (DMX512 over UDP)): `artnet [opcode <str>] [version <u16>] [seqno <u8>] [physical <u8>] [universe <u8>] [subnet <u8>] [net <u8>] [dmx "<hex>"] [channels <u16>] [shortname <str>] [longname <str>] [talktome <u8>] [priority <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `artdmx`, `version` `14`, `seqno` `1`, `physical` `0`, `universe` `0`, `subnet` `0`, `net` `0`, `dmx` `ff804000`.
1041. **`dis`** (UDP `3000`, IEEE 1278.1 / SISO-REF-010 — Distributed Interactive Simulation (DIS)): `dis [version <u8>] [exerciseid <u8>] [pdutype <str>] [family <u8>] [timestamp <u32>] [site <u16>] [appid <u16>] [entityid <u16>] [forceid <u8>] [kind <u8>] [domain <u8>] [country <u16>] [marking <str>] [padding <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `6`, `exerciseid` `1`, `pdutype` `entitystate`, `family` `1`, `timestamp` `0`, `site` `0`, `appid` `0`, `entityid` `0`.
1042. **`gvcp`** (UDP `3956`, AIA/EMVA GigE Vision 2.x (GenICam) — GigE Vision Control Protocol (GVCP)): `gvcp [key <u8>] [flags <u8>] [cmd <str>] [status <u16>] [reqid <u16>] [isack] [regaddr <u32>] [regval <u32>] [memcount <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `key` `66`, `flags` `17`, `cmd` `discovery`, `status` `0`, `reqid` `1`, `regaddr` `0`, `regval` `0`, `memcount` `4`.
1043. **`hislip`** (TCP `4880`, IVI-6.1 HiSLIP 1.x/2.0 — High-Speed LAN Instrument Protocol (HiSLIP)): `hislip [msgtype <str>] [ctrlcode <u8>] [clientver <u16>] [vendorid <u16>] [param <u32>] [subaddr <str>] [data <str>] [hexdata "<hex>"] [prologue <str>] [msgid <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `initialize`, `ctrlcode` `0`, `clientver` `1`, `vendorid` `0`, `param` `65536`, `subaddr` `inst0`, `prologue` `HS`, `msgid` `0`.
1044. **`rtmp`** (TCP `1935`, Adobe RTMP Specification 1.0 — Real-Time Messaging Protocol (RTMP)): `rtmp [fmt <u8>] [csid <u8>] [timestamp <u32>] [msgtype <str>] [streamid <u32>] [chunksize <u32>] [winacksize <u32>] [limittype <u8>] [seqno <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `fmt` `0`, `csid` `2`, `timestamp` `0`, `msgtype` `setchunksize`, `streamid` `0`, `chunksize` `4096`, `winacksize` `2500000`, `limittype` `2`.
1045. **`enttec`** (UDP `3333`, ENTTEC ESP Specification — ENTTEC DMX-over-Ethernet (ESP)): `enttec [head <str>] [universe <u8>] [startcode <u8>] [datatype <str>] [dmx "<hex>"] [replytype <u8>] [nodemac <str>] [nodetype <u16>] [version <u8>] [switches <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `head` `dmxdata`, `universe` `0`, `startcode` `0`, `datatype` `raw`, `dmx` `ff804000`, `replytype` `0`, `nodemac` `02:00:00:00:00:01`, `nodetype` `0`.
1046. **`ocp1`** (TCP/UDP `65000`, AES70-3 (OCP.1) — Open Control Protocol (OCP.1 / AES70)): `ocp1 [syncval <u8>] [version <u16>] [msgtype <str>] [msgcount <u16>] [heartbeat <u16>] [heartbeatms <u32>] [targetono <u32>] [methodlevel <u16>] [methodidx <u16>] [data "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `syncval` `59`, `version` `1`, `msgtype` `keepalive`, `msgcount` `1`, `heartbeat` `1000`, `heartbeatms` `0`, `targetono` `1`, `methodlevel` `1`.
1047. **`applemidi`** (UDP `5004`, RFC 6295 / Apple Network MIDI — Apple Network-MIDI Session Protocol (RTP-MIDI)): `applemidi [cmd <str>] [version <u32>] [token <u32>] [ssrc <u32>] [name <str>] [count <u8>] [ts1 <u64>] [ts2 <u64>] [ts3 <u64>] [rseqno <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `in`, `version` `2`, `token` `305419896`, `ssrc` `2864434397`, `name` `FA`, `count` `0`, `ts1` `0`, `ts2` `0`.
1048. **`mp2t`** (TCP/UDP `12340`, ISO/IEC 13818-1 (MPEG-TS) — MPEG-2 Transport Stream (ISO/IEC 13818-1)): `mp2t [syncbyte <u8>] [tei] [pusi] [prio] [pid <u16>] [scrambling <u8>] [afc <u8>] [cc <u8>] [fillbyte <u8>] [data "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `syncbyte` `71`, `pid` `8191`, `scrambling` `0`, `afc` `1`, `cc` `0`, `fillbyte` `255`.
1049. **`dsmcc`** (TCP/UDP `13819`, ISO/IEC 13818-6 — MPEG DSM-CC (Digital Storage Media Command & Control)): `dsmcc [discriminator <u8>] [dsctype <u8>] [msgid <u16>] [txid <u32>] [reserved <u8>] [adaptlen <u8>] [data "<hex>"] [moduleid <u16>] [modulever <u8>] [blocknum <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `discriminator` `17`, `dsctype` `3`, `msgid` `16384`, `txid` `1`, `reserved` `0`, `adaptlen` `0`, `moduleid` `0`, `modulever` `0`.
1050. **`ptpip`** (TCP `15740`, CIPA DC-005 / ISO 15740 — Picture Transfer Protocol over IP (PTP/IP)): `ptpip [pkttype <str>] [guid "<hex>"] [hostname <str>] [version <u32>] [sessionid <u32>] [connnum <u32>] [opcode <u16>] [txid <u32>] [dataphase <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pkttype` `initcmdreq`, `guid` `01010101010101010101010101010101`, `hostname` `FA`, `version` `65536`, `sessionid` `1`, `connnum` `1`, `opcode` `4097`, `txid` `1`.
1051. **`msmms`** (TCP/UDP `1755`, MS-MMSP (Microsoft Media Server) — Microsoft Media Server Protocol (MMS)): `msmms [rep <u32>] [signature <u32>] [protoid <u32>] [blocks <u32>] [seqno <u32>] [timestamp <u64>] [cmd <u16>] [cmddir <u16>] [data "<hex>"] [prefix <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `rep` `1`, `signature` `2953575118`, `protoid` `542330189`, `blocks` `2`, `seqno` `0`, `timestamp` `196609`, `cmd` `0`, `cmddir` `0`.
1052. **`msnms`** (TCP `1863`, MSNP (Microsoft Notification Protocol) — MSN Messenger Service (MSNP)): `msnms [cmd <str>] [trid <u32>] [args <str>] [dialect <str>] [locale <str>] [os <str>] [email <str>] [authmode <str>] [body <str>] [raw <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `VER`, `trid` `1`, `args` `MSNP18 CVR0`, `dialect` `MSNP18`, `locale` `0x0409`, `os` `linux`.
1053. **`rdpudp`** (UDP `3389`, MS-RDPEUDP (Microsoft RDP UDP Transport, UDP 3389) — UDP Remote Desktop Protocol (RDP-UDP)): `rdpudp [snsourceack <u32>] [uflags <u16>] [receivewin <u16>] [sninitial <u32>] [mtu <u16>] [downstreammtu <u16>] [fec] [synlossy] [version <u16>] [cookiehash "<hex>"] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `snsourceack` `4294967295`, `uflags` `1`, `version` `1`, `bodyhex` `00000000000000000000000000000000`.
1054. **`rdt`** (UDP `6970`, RealNetworks RDT Protocol (UDP 6970) — Real Data Transport (RDT)): `rdt [lengthincl] [needreliable] [streamid <u8>] [isreliable] [rdtseq <u16>] [backtoback] [slowdata] [asmrule <u8>] [timestamp <u32>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `rdtseq` `1`, `bodyhex` `0000000000000000`.
1055. **`xmpp`** (TCP `5222`, RFC 6120 / RFC 6121 (IANA TCP 5222) — Extensible Messaging and Presence Protocol (XMPP)): `xmpp [stanza <str>] [xmlns <str>] [jidto <str>] [jidfrom <str>] [stanzaid <str>] [stanzatype <str>] [xmppver <str>] [xmllang <str>] [bodytext <str>] [subject <str>] [show <str>] [statustext <str>] [saslmech <str>] [saslblob <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `stanza` `stream`, `xmlns` `jabber:client`, `jidto` `example.com`, `xmppver` `1.0`.
1056. **`dcc`** (UDP `6277`, Rhyolite DCC Anti-Spam Protocol (IANA UDP 6277) — Distributed Checksum Clearinghouse Protocol (DCC)): `dcc [dcclen <u16>] [dccver <u16>] [dccop <u8>] [dcctag <u8>] [dccflags <u8>] [clientid <u32>] [dccseq <u32>] [bodyck "<hex>"] [fuz1ck "<hex>"] [fuz2ck "<hex>"] [targetcnt <u32>] [brand <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `dcclen` `44`, `dccver` `1`, `dccop` `1`, `targetcnt` `1`.
1057. **`icq`** (UDP `4000`, Mirabilis ICQ v5 UDP Protocol (UDP 4000) — ICQ Classic UDP Protocol): `icq [icqver <u16>] [icqzero <u32>] [uin <u32>] [sessionid <u32>] [icqcmd <u16>] [icqseq1 <u16>] [icqseq2 <u16>] [checkcode <u32>] [clientport <u32>] [password <str>] [status <u32>] [msgtext <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `icqver` `5`.
1058. **`sametime`** (TCP `1533`, IBM/HCL Sametime VP Messaging Protocol (IANA TCP 1533) — Lotus / HCL Sametime Protocol): `sametime [stlen <u32>] [sttype <u16>] [stoptions <u16>] [channelid <u32>] [majorver <u16>] [minorver <u16>] [srvapp <u32>] [serviceid <u32>] [logintype <u16>] [userid <str>] [password <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `stlen` `16`, `sttype` `1`, `majorver` `30`, `minorver` `29`.
1059. **`ymsg`** (TCP `5050`, Yahoo! Messenger YMSG Binary-Header Protocol (TCP 5050) — Yahoo! Messenger Protocol (YMSG)): `ymsg [ymsgver <u16>] [vendor <u16>] [service <u16>] [status <u32>] [sessionid <u32>] [sender <str>] [recipient <str>] [msgtext <str>] [challenge <str>] [pairkey <u16>] [pairval <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `ymsgver` `16`, `service` `87`.
1060. **`slimp3`** (UDP `3483`, Logitech / Slim Devices SliMP3 Protocol (UDP 3483/1069) — SliMP3 / Squeezebox Streaming Protocol): `slimp3 [opcode <str>] [deviceid <u8>] [revision <u8>] [macaddr <mac>] [ircode <u32>] [irtime <u32>] [irformat <u8>] [displaytext <str>] [streamctrl <u8>] [dataseq <u16>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `hello`, `deviceid` `1`, `revision` `1`, `macaddr` `02:00:00:00:00:01`.
1061. **`xdmcp`** (UDP `177`, X Consortium XDMCP Specification v1.0 (IANA UDP 177) — X Display Manager Control Protocol (XDMCP)): `xdmcp [xdmcpver <u16>] [opcode <u16>] [authname <str>] [authdata "<hex>"] [displaynum <u16>] [hostname <str>] [statusmsg <str>] [sessionid <u32>] [dispclass <str>] [manufid <str>] [mproto <str>] [mdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xdmcpver` `1`, `opcode` `2`, `mproto` `MIT-MAGIC-COOKIE-1`.
1062. **`x11`** (TCP `6000`, X.Org X11 Core Protocol Specification (IANA TCP 6000-6063) — X Window System Protocol v11 (X11)): `x11 [opcode <u8>] [datafield <u8>] [reqwords <u16>] [winid <u32>] [parent <u32>] [drawable <u32>] [gcid <u32>] [xpos <i16>] [ypos <i16>] [width <u16>] [height <u16>] [atomname <str>] [bigendian] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `43`, `reqwords` `1`, `width` `1`, `height` `1`.
1063. **`raknet`** (UDP `19132`, RakNet / Minecraft Bedrock Edition UDP Protocol (UDP 19132) — RakNet / Minecraft Bedrock UDP Protocol): `raknet [msgid <u8>] [timestamp <u64>] [magic "<hex>"] [clientguid <u64>] [protover <u8>] [mtusize <u16>] [usesec] [serverid <str>] [cookie <u32>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgid` `1`, `timestamp` `12345678`, `magic` `00ffff00fefefefefdfdfdfd12345678`, `clientguid` `99`, `protover` `11`, `mtusize` `1400`.
1064. **`quake`** (UDP `26000`, id Software Quake 1 NetQuake Protocol (UDP 26000) — Quake 1 Network Protocol): `quake [netflags <u16>] [control] [reliable] [eom] [qcode <u8>] [gamename <str>] [qver <u8>] [qseq <u32>] [playeridx <u8>] [rulename <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `netflags` `32768`, `qcode` `1`, `gamename` `QUAKE`, `qver` `3`.
1065. **`quake2`** (UDP `27910`, id Software Quake II Protocol (UDP 27910) — Quake II Network Protocol): `quake2 [connectionless] [cmdtext <str>] [qseq <u32>] [qrel] [qack <u32>] [qackrel] [qport <u16>] [userinfo <str>] [challenge <u32>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cmdtext` `status`, `qseq` `1`, `qport` `12345`.
1066. **`quake3`** (UDP `27960`, id Tech 3 / Quake III Arena Protocol (UDP 27960, master 27950) — Quake III Arena Network Protocol): `quake3 [connectionless] [cmdtext <str>] [q3marker <u8>] [qseq <u32>] [qrel] [qack <u32>] [qackrel] [qport <u16>] [userinfo <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cmdtext` `getstatus`, `q3marker` `2`, `qseq` `1`, `qport` `12345`.
1067. **`quakeworld`** (UDP `27500`, id Software QuakeWorld Netcode (UDP 27500) — QuakeWorld Network Protocol): `quakeworld [connectionless] [svcbyte <u8>] [qseq <u32>] [qrel] [qack <u32>] [qackrel] [qport <u16>] [cmdtext <str>] [userinfo <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `svcbyte` `113`, `qseq` `1`, `qport` `12345`.
1068. **`steamihsdiscovery`** (UDP `27036`, Valve Steam Remote Play LAN Discovery Protocol (UDP 27036) — Steam In-Home Streaming Discovery Protocol): `steamihsdiscovery [signature "<hex>"] [msgtype <u32>] [clientid <u64>] [instanceid <u32>] [seqnum <u32>] [hostname <str>] [osname <str>] [connectport <u32>] [steamid <u64>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `signature` `ffffffff214c5fa0`, `msgtype` `1`, `clientid` `1`, `connectport` `27031`.
1069. **`tibia`** (TCP `7171`, CipSoft Tibia Login/Game TCP Protocol (TCP 7171-7172) — Tibia MMORPG Protocol): `tibia [cmd <u8>] [oscode <u16>] [clientver <u16>] [datsig <u32>] [sprsig <u32>] [picsig <u32>] [adler32 <u32>] [useadler] [account <str>] [charname <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `1`, `oscode` `512`, `clientver` `860`.
1070. **`ts2`** (UDP `8767`, TeamSpeak 2 Proprietary UDP Protocol (UDP 8767) — TeamSpeak 2 Voice Protocol): `ts2 [pktclass <u16>] [pkttype <u16>] [privkey <u32>] [pubkey <u32>] [pktcnt <u32>] [codec <u8>] [clientver <str>] [nickname <str>] [loginname <str>] [password <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pktclass` `62654`, `pkttype` `1`.
1071. **`synergy`** (TCP `24800`, Synergy / Barrier / Input Leap TCP Protocol (TCP 24800) — Synergy / Barrier KVM Sharing Protocol): `synergy [cmd <str>] [majorver <u16>] [minorver <u16>] [clientname <str>] [xpos <i16>] [ypos <i16>] [width <u16>] [height <u16>] [keyid <u16>] [keymask <u16>] [button <u8>] [clipdata <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `hello`, `majorver` `1`, `minorver` `6`, `width` `1920`, `height` `1080`, `button` `1`.
1072. **`edonkey`** (TCP/UDP `4661`, eDonkey2000 / eMule P2P Wire Protocol (TCP 4661-4663, UDP 4665/4672) — eDonkey2000 / eMule P2P Protocol): `edonkey [edproto <u8>] [msgtype <u8>] [userhash "<hex>"] [clientid <u32>] [clientport <u16>] [filehash "<hex>"] [nick <str>] [query <str>] [filename <str>] [serverip <ip>] [serverport <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `edproto` `227`, `msgtype` `1`, `clientport` `4662`, `serverip` `0.0.0.0`, `serverport` `4661`.
1073. **`slsk`** (TCP `2234`, SoulSeek Client-Server Binary Protocol (TCP 2234/2240/5534) — SoulSeek P2P Protocol): `slsk [msgcode <u32>] [username <str>] [password <str>] [clientver <u32>] [waitport <u32>] [roomname <str>] [chattext <str>] [token <u32>] [query <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgcode` `1`, `clientver` `160`, `waitport` `2234`, `token` `1`.
1074. **`a2s`** (UDP `27015`, Valve Developer Wiki Server Queries (https://developer.valvesoftware.com/wiki/Server_queries) — Valve Source Engine Query (A2S)): `a2s [pkttype <u8>] [payloadstr <str>] [challenge <i32>] [protocol <u8>] [hostname <str>] [mapname <str>] [players <u8>] [maxplayers <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `pkttype` `84`, `payloadstr` `Source Engine Query`, `challenge` `-1`, `protocol` `17`.
1075. **`acn`** (UDP `5568`, ANSI E1.17 ACN / E1.31 sACN (UDP 5568) — Architecture for Control Networks (sACN/SDT)): `acn [preamble <u16>] [postamble <u16>] [acnpid <str>] [flags <u8>] [pdulen <u16>] [vector <u32>] [cid "<hex>"] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `preamble` `16`, `acnpid` `ASC-E1.17`, `flags` `112`, `pdulen` `22`, `vector` `4`, `cid` `01010101010101010101010101010101`.
1076. **`aim`** (TCP `5190`, OSCAR / FLAP Protocol (TCP 5190) — AOL Instant Messenger (OSCAR/FLAP)): `aim [cmdstart <u8>] [channel <u8>] [seqno <u16>] [datalen <u16>] [version <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cmdstart` `42`, `channel` `1`, `datalen` `4`, `version` `1`.
1077. **`alc`** (UDP `42003`, RFC 5775 ALC / RFC 5651 LCT Multicast Transport — Asynchronous Layered Coding (LCT/ALC)): `alc [version <u8>] [psi <u8>] [hdrlen <u8>] [codepoint <u8>] [cci <u32>] [tsi <u32>] [toi <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `psi` `2`, `hdrlen` `4`, `codepoint` `1`, `tsi` `1`, `toi` `1`.
1078. **`armagetronad`** (UDP `4534`, Armagetron Advanced Network Protocol (UDP 4533-4534) — Armagetron Advanced Game Protocol): `armagetronad [descid <u16>] [msgid <u16>] [datalen <u16>] [senderid <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `descid` `1`.
1079. **`arubaerm`** (UDP `5555`, Aruba ERM PCAP-Type-0 Mirroring (UDP 5555) — Aruba Encapsulated Remote Mirroring): `arubaerm [tssec <u32>] [tsusec <u32>] [incllen <u32>] [origlen <u32>] [rawframe "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tssec` `1700000000`.
1080. **`btdht`** (UDP `6881`, BEP 5 BitTorrent Distributed Hash Table (Kademlia over UDP, bencode) — BitTorrent Mainline DHT Protocol): `btdht [msgtype <str>] [query <str>] [txid <str>] [nodeid <str>] [target "<hex>"] [infohash "<hex>"] [token <str>] [port <u16>] [impliedport] [errcode <u16>] [errmsg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `q`, `query` `ping`, `txid` `aa`, `nodeid` `abcdefghij0123456789`, `port` `6881`, `errcode` `201`.
1081. **`bttracker`** (UDP `6969`, BEP 15 BitTorrent UDP Tracker Protocol — BitTorrent UDP Tracker Protocol): `bttracker [protoid <u64>] [action <u32>] [txid <u32>] [connid <u64>] [infohash "<hex>"] [peerid "<hex>"] [downloaded <u64>] [left <u64>] [uploaded <u64>] [event <u32>] [peerip <ip>] [peerkey <u32>] [numwant <i32>] [peerport <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `protoid` `4497486125440`, `txid` `305419896`, `peerip` `0.0.0.0`, `numwant` `-1`, `peerport` `6881`.
1082. **`btutp`** (UDP `6881`, BEP 29 uTorrent Transport Protocol (uTP over UDP) — uTorrent Transport Protocol (uTP)): `btutp [utptype <u8>] [ver <u8>] [ext <u8>] [connid <u16>] [tsus <u32>] [tsdiffus <u32>] [wndsize <u32>] [seqnr <u16>] [acknr <u16>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `utptype` `4`, `ver` `1`, `connid` `1234`, `tsus` `1000`, `wndsize` `65536`, `seqnr` `1`.
1083. **`cast`** (TCP `4224`, Open CAST Client Control Protocol (TCP 4224) — CAST Client Control Protocol): `cast [datalen <u32>] [marker <u32>] [msgid <u32>] [version <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `datalen` `8`.
1084. **`dpnet`** (UDP `6073`, Microsoft DirectPlay 8 Networking Protocol (UDP 6073) — Microsoft DirectPlay 8 Protocol): `dpnet [lead <u8>] [cmd <u8>] [msgtype <u8>] [flags <u8>] [seqno <u8>] [nrseq <u8>] [appguid "<hex>"] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `2`.
1085. **`dtcpip`** (TCP `42012`, DTLA DTCP-IP Specification (TCP) — DTCP-IP Content Protection Protocol): `dtcpip [typeid <u8>] [length <u16>] [ctype <u8>] [category <u8>] [akeid <u8>] [subfunc <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `typeid` `1`, `length` `8`.
1086. **`gift`** (TCP `1213`, giFT Interface Protocol (Open Source spec, TCP 1213) — giFT Internet File Transfer): `gift [command <str>] [client <str>] [version <str>] [response] [arg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `ATTACH`, `client` `myclient`, `version` `1.0`.
1087. **`gvsp`** (UDP `20202`, AIA GigE Vision Standard 2.0 (GVSP, UDP 20202) — GigE Vision Streaming Protocol): `gvsp [status <u16>] [blockid <u16>] [format <u8>] [packetid <u32>] [payloadtype <u16>] [timestamp <u64>] [pixelformat <u32>] [sizex <u32>] [sizey <u32>] [offsetx <u32>] [offsety <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `blockid` `1`, `format` `1`, `payloadtype` `1`.
1088. **`idn`** (UDP `7255`, ILDA Digital Network Stream Specification (IDN-Hello, UDP 7255) — ILDA Digital Network): `idn [command <u8>] [flags <u8>] [sequence <u16>] [totalsize <u16>] [channelid <u8>] [chunktype <u8>] [timestamp <u32>] [serviceid <u8>] [servicemode <u8>] [unitname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `16`, `sequence` `1`.
1089. **`kermit`** (TCP `1649`, RFC 2839 / Columbia Kermit Spec (https://www.kermitproject.org/kproto.pdf) — Kermit File Transfer Protocol): `kermit [mark <u8>] [pktlen <u8>] [seqno <u8>] [pkttype <str>] [maxl <u8>] [timeo <u8>] [npad <u8>] [eol <u8>] [data <str>] [check <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `mark` `1`, `pktlen` `6`, `pkttype` `S`, `maxl` `94`, `timeo` `10`, `eol` `13`, `check` `#`.
1090. **`lsc`** (TCP/UDP `44110`, Time Warner / Pegasus Lightweight Stream Control (LSC, CableLabs) — Pegasus Lightweight Stream Control): `lsc [version <u8>] [transid <u8>] [opcode <u8>] [statuscode <u8>] [streamhandle <u32>] [startnpt <i32>] [stopnpt <i32>] [currentnpt <i32>] [scalenum <i16>] [scaledenum <u16>] [mode <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `transid` `1`, `opcode` `1`, `streamhandle` `100`, `scalenum` `1`, `scaledenum` `1`.
1091. **`lsd`** (UDP `6771`, BitTorrent BEP 14 (Local Service Discovery) — BitTorrent Local Service Discovery): `lsd [hosthdr <str>] [port <u16>] [infohash "<hex>"] [cookie <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `hosthdr` `239.192.152.143:6771`, `port` `6881`, `infohash` `0123456789abcdef0123456789abcdef01234567`.
1092. **`manolito`** (UDP `41170`, MANOLITO P2P Wire Protocol (UDP 41170) — Blubster/Piolet MANOLITO): `manolito [checksum <u32>] [seqno <u32>] [srcip <str>] [dstip <str>] [options <u32>] [text <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `seqno` `1`, `srcip` `10.0.0.1`, `dstip` `10.0.0.2`.
1093. **`oicq`** (UDP `8000`, Tencent OICQ/QQ wire spec (Wireshark packet-oicq.c) — Tencent OICQ / QQ Instant Messaging): `oicq [flag <u8>] [version <u16>] [command <u16>] [seqnum <u16>] [qqid <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `flag` `2`, `version` `1582`, `command` `34`, `seqnum` `1`, `qqid` `16909060`, `data` `00000000`.
1094. **`osc`** (TCP `45240`, Open Sound Control 1.0/1.1 Specification (opensoundcontrol.stanford.edu) — Open Sound Control (OSC 1.0/1.1)): `osc [length <u32>] [path <str>] [typetag <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `12`, `path` `/ping`, `typetag` `,`.
1095. **`pathport`** (UDP `3792`, Pathway Connectivity Pathport protocol (Wireshark packet-pathport.c) — Pathway Connectivity Pathport DMX-over-Ethernet): `pathport [prot <u16>] [resv <u8>] [version <u8>] [seqnum <u32>] [srcid <u32>] [dstid <u32>] [pdu <u16>] [len <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `prot` `60673`, `version` `1`, `srcid` `1`, `dstid` `2`, `data` `0000000000000000`.
1096. **`simple`** (UDP `45217`, NATO STANAG 5602 (Standard Interface for Multiple Platform Link Evaluation) — NATO STANAG 5602 SIMPLE): `simple [sync1 <u8>] [sync2 <u8>] [length <u16>] [seqnum <u16>] [srcnode <u8>] [srcsubnode <u8>] [dstnode <u8>] [dstsubnode <u8>] [pktsize <u8>] [pkttype <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `sync1` `73`, `sync2` `54`, `length` `16`, `srcnode` `1`, `dstnode` `1`, `data` `0000`.
1097. **`simulcrypt`** (TCP `8601`, ETSI TS 103 197 (DVB SimulCrypt Head-End Architecture & Synchronisation) — DVB SimulCrypt (ETSI TS 103 197)): `simulcrypt [version <u8>] [msgtype <u16>] [msglen <u16>] [paramtype <u16>] [paramlen <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `3`, `msgtype` `1`, `msglen` `5`, `paramtype` `14`, `paramlen` `1`, `data` `01`.
1098. **`skype`** (TCP `45231`, Legacy Skype wire format (Wireshark packet-skype.c) — Legacy Skype Protocol): `skype [somid <u16>] [somtype <u8>] [iv <u32>] [crc <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `somid` `258`, `somtype` `3`, `data` `0405060708090a0b0c`.
1099. **`spice`** (TCP `5910`, SPICE Protocol Specification (spice-space.org) — SPICE Remote Desktop Protocol): `spice [magic <str>] [majorver <u32>] [minorver <u32>] [msgsize <u32>] [connid <u32>] [channeltype <u8>] [channelid <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `REDQ`, `majorver` `2`, `minorver` `2`, `msgsize` `16`, `channeltype` `1`, `data` `000000000000000000000000`.
1100. **`srtcp`** (UDP `45230`, RFC 3711 (The Secure Real-time Transport Protocol - SRTCP) — Secure RTCP (RFC 3711 SRTCP)): `srtcp [encrypted] [index <u32>] [mki "<hex>"] [authtag "<hex>"] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `authtag` `00000000000000000000`, `data` `0000000000000000000000000000000000000000`.
1101. **`t124`** (TCP `3389`, ITU-T T.124 / MS-RDPBCGR — ITU-T T.124 Generic Conference Control (GCC)): `t124 [key "<hex>"] [h221 <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `key` `00147c0001`, `h221` `Duca`.
1102. **`t125`** (TCP `3389`, ITU-T T.125 / MS-RDPBCGR — ITU-T T.125 Multipoint Communication Service (MCS)): `t125 [callingdom <u8>] [calleddom <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `callingdom` `1`, `calleddom` `1`.
1103. **`tsdns`** (TCP `41144`, TeamSpeak 3 TSDNS Server Specification (TCP 41144) — TeamSpeak 3 DNS (TSDNS)): `tsdns [domain <str>] [response <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `domain` `voice.example.com`.
1104. **`turnchannel`** (UDP `3478`, RFC 5766 / RFC 8656 Section 12.4 (TURN ChannelData) — TURN ChannelData Framing (RFC 8656)): `turnchannel [channel <u16>] [length <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `channel` `16384`, `length` `4`, `data` `61626364`.
1105. **`vban`** (UDP `6980`, VB-Audio VBAN Protocol Spec (https://vb-audio.com/Services/support.htm#VBAN) — VB-Audio VBAN Audio-over-IP): `vban [magic <str>] [subproto <u8>] [srindex <u8>] [nbsamples <u8>] [nbchannels <u8>] [datafmt <u8>] [codec <u8>] [streamname <str>] [framecounter <u32>] [audiodata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `VBAN`, `srindex` `3`, `nbchannels` `1`, `datafmt` `1`, `streamname` `Stream1`, `framecounter` `1`, `audiodata` `00000000`.
1106. **`vsip`** (UDP `45225`, Verint/VSIP Video Surveillance Protocol (Wireshark packet-vsip.c) — Video Services over IP (VSIP)): `vsip [version <u8>] [flags <u8>] [msgtype <u16>] [msglen <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgtype` `1`, `msglen` `8`, `data` `0000000000000000`.
1107. **`wow`** (TCP `3724`, Blizzard WoW Auth/Grunt TCP 3724 (Wireshark packet-wow.c) — World of Warcraft Auth Protocol): `wow [cmd <u8>] [unknown <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `16`.
