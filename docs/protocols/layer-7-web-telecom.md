---
title: "Layer 7: Web, Cloud, VoIP & Telecom"
description: "Syntax, wire ports, defaults, bounds, and enums for FrameAssembly Layer 7 protocols 106–151 (46 web, cloud, proxy, remote access, media, IoT, VoIP, and 5G/LTE protocols)."
---

This page covers **46 Layer 7 protocols** (`106–151`) spanning web, cloud, RPC, proxy, remote access, media streaming, IoT, VoIP, and 4G/5G telecom signaling.

- **IP Hosts Required**: Pair two IPv4 hosts or two IPv6 hosts on every statement (never mix address families in one frame).
- **Zero Mandatory Modifiers**: Every protocol compiles with no extra fields (`a -> b <proto>`).
- **Universal L4 Carriers**: All 128 Layer 7 protocols accept `transport sctp`, `transport dccp`, and `transport udplite`. Dual-transport protocols in this group (`sip`, `rtsp`, `turn`, `h323`, `mgcp`, `matter`) also switch via `transport tcp|udp`. Native SCTP protocols (`ngap`, `s1ap`, `m3ua`, `xnap`, `f1ap`, `e1ap`, `x2ap`) default directly to SCTP with protocol-specific PPIDs; `diameter` defaults to TCP `3868` and uses PPID `46` with `transport sctp`.
- **Cross-Layer Wrappers**: Optional `wait`, L2/L3/L4 modifiers (`vlan`, `qinq`, `mpls`, `ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `srcport`, `dstport`, `transport`, `comment`, `fcs`, `badfcs`, `routeralert`, `badipchecksum`, `badchecksum`, `nochecksum`), and `payload`/`hexpayload` apply where valid. Omitted IPv4 TTL / IPv6 Hop Limit defaults to `64`.

## Web, Cloud, RPC & Discovery (`106–111`)

106. **`http`** (TCP `80`): `http [get|post|put|delete|head|options|patch|method <str>] [uri <str>] [version <str>] [hosthdr <str>] [useragent <str>] [contenttype <str>] [status <u16>] [reason <str>] [header <k> <v>]... [body <str>]`.
     - Repeatable: `header <key> <value>`; defaults: `method "GET"`, `uri "/"`, `version "1.1"`, `reason "OK"`. Always use `hosthdr` (never `host`).
107. **`http2`** (TCP `443`): `http2 [preface|settings|headers|data|windowupdate|ping|goaway] [streamid <u32>]`.
108. **`grpc`** (TCP `50051`): `grpc [service <str>] [method <str>] [grpcstatus <u32>]`.
     - Defaults: `service "grpc.Service"`, `method "Call"`.
109. **`websocket`** (TCP `80`): `websocket [text|binary|close|ping|pong|opcode <str>] [finbit <0|1>] [maskkey <u32>] [payload <str>]`.
     - Defaults: `finbit 1`, `maskkey 0x12345678`, opcodes `TEXT|BINARY|CLOSE|PING|PONG`.
110. **`doh`** (TCP `80`): `doh [query|response] [get|post|method <str>] [uri <str>] [hosthdr <str>] [useragent <str>] [status <u16>] [reason <str>] [txid <u16>] [flags <u16>] [qname <str>] [qtype <str>] [rdata <str>]... [rcode <u8>] [ansttl <u32>] [edns0] [udpsize <u16>] [dobit]`.
     - Shares `dns` `qtype` enum and domain label bounds (`1..=63` / `<= 253`), repeatable `rdata`; defaults: `method "POST"`, `uri "/dns-query"`, `status 200`, `reason "OK"`, `txid 0`.
111. **`wsdiscovery`** (UDP `3702`, default dst `239.255.255.250`/`ff02::c`): `wsdiscovery [probe|hello|msgtype <str>] [msgid <str>] [types <str>] [scopes <str>] [xaddrs <str>] [addr <str>]`.
     - Enum `msgtype`: `Probe`, `ProbeMatches`, `Hello`, `Bye`, `Resolve`, `ResolveMatches`.

## TLS, QUIC, Remote Access, File Transfer & Proxies (`112–123`)

112. **`tls`** (TCP `443`): `tls [clienthello|serverhello|certificate|finished|appdata|alert] [recordversion <u16>] [handshakeversion <u16>] [sni <str>] [ciphersuite <u16>] [alpn <str>]`.
     - Defaults: `recordversion 0x0303` (TLS 1.2), `ciphersuite 0x1301` (`TLS_AES_128_GCM_SHA256`).
113. **`dtls`** (UDP `4433`): `dtls [clienthello|helloverifyrequest|serverhello|certificate|finished|appdata|alert] [epoch <u16>] [seqnum <0..0xffffffffffff>] [cookie <hex>] [sni <str>] [ciphersuite <u16>] [alpn <str>]`.
     - Bounds & defaults: DTLS 1.2 (`0xfefd`), `clienthello`, `epoch 0`, `seqnum 0` (`0..=0xFFFFFFFFFFFF`), `ciphersuite 0xc02f`.
114. **`quic`** (UDP `443`): `quic [initial|zerortt|handshake|retry|short] [version <u32>] [dcid <u64|hex>] [scid <u64|hex>] [token <str>] [pktnum <u32>] [sni <str>] [alpn <str>]`.
     - Bounds & defaults: `dcid`/`scid` `0..=20` bytes (`0..=40` hex digits), `version 0x00000001`, `pktnum 1`.
115. **`ssh`** (TCP `22`): `ssh [banner <str>] [kexinit] [newkeys] [msgcode <u8>] [cookie <str>]`.
116. **`telnet`** (TCP `23`): `telnet [do <u8>] [dont <u8>] [will <u8>] [wont <u8>] [option <u8>] [data <str>]`.
117. **`tftp`** (UDP `69`): `tftp [rrq|wrq|data|ack|error|err] [filename <str>] [mode <str>] [block <u16>] [errcode <u16>] [errmsg <str>]`.
     - Defaults: `filename "boot.bin"`, `mode "octet"`, `block 1`, `errcode 1`, `errmsg "File not found"`.
118. **`ftp`** (TCP `21`): `ftp [cmd <str>] [arg <str>] [code <u16>] [reply <str>]`.
     - Defaults: `cmd "USER"`, `code 220`, `reply "Service ready"`.
119. **`whois`** (TCP `43`): `whois [query|response] [domain <str>] [registrar <str>]`.
     - Defaults: `domain "example.com"`, `registrar "IANA"`.
120. **`socks`** (TCP `1080`, SOCKS4/4a/5): `socks [greeting|reply] [connect|bind|udpassociate|cmd <str>] [version <4|5>] [method <str>] [status <u8>] [addr <str>] [targetport <u16>] [user <str>] [password <str>]`.
     - Enums & defaults: `method`: `NOAUTH|NONE`, `GSSAPI`, `USERPASS|PASSWORD`, `NOACCEPTABLE`; `cmd`: `CONNECT`, `BIND`, `UDPASSOCIATE`; `version 5` defaults `status 0`, `cmd "connect"`; `version 4` emits SOCKS4 (IPv4 `addr`) or SOCKS4a (domain `addr`, DSTIP `0.0.0.1`), `reply` defaults `status 90` (granted) or `91` (rejected).
121. **`rdp`** (TCP `3389`): `rdp [x224cr|x224cc|mcs] [msgtype <str>] [cookie <str>] [proto <u32>] [flags <u8>] [sessionid <u16>] [width <u16>] [height <u16>]`.
     - Enum `msgtype`: `x224cr|cr|connectrequest`, `x224cc|cc|connectconfirm`, `mcs|connectinitial`; defaults: `width 1024`, `height 768`, `cookie "WORKSTATION"`.
122. **`vnc`** (TCP `5900`): `vnc [msgtype <str>] [version <str>] [securitytype <u8>] [width <u16>] [height <u16>] [desktop <str>] [key <u32>] [flags <u8>] [xpos <u16>] [ypos <u16>]`.
     - Defaults: `msgtype "version"`, `securitytype 1`, `width 1024`, `height 768`, `desktop "FrameAssembly"`.
123. **`irc`** (TCP `6667`): `irc [prefix <str>] [nick [<str>]|join [<str>]|privmsg [<str>]|ping|pong|quit|cmd <str>] [channel <str>|target <str>] [param <str>] [msg <str>]`.

## VoIP, Media Streaming & NAT Traversal (`124–133`)

124. **`sip`** (UDP/TCP `5060`, default UDP): `sip [invite|ack|bye|cancel|register|options|method <str>|status <u16>] [reason <str>] [uri <str>] [from <str>] [to <str>] [callid <str>] [cseq <u32>] [via <str>] [contact <str>] [contenttype <str>] [header <str> <str>]... [body <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `method "INVITE"`, `uri "sip:service@pbx.local"`, `from "sip:alice@pbx"`, `to "sip:bob@pbx"`, `callid "call123@pbx"`, `cseq 1`, `reason "OK"`.
125. **`rtp`** (UDP `5004`): `rtp [pt <u8>] [seq <u16>] [timestamp <u32>] [ssrc <u32>] [marker <0|1>] [payload <str>]`.
     - Defaults: `marker 0`, `pt 0`, `seq 1`, `timestamp 160`, `ssrc 0x12345678`.
126. **`rtcp`** (UDP `5005`): `rtcp [sr|rr|sdes|bye|app|pt <200..204>] [ssrc <u32>] [timestamp <u32>] [packets <u32>] [octets <u32>] [fraction <u8>] [lost <0..16777215>] [jitter <u32>] [seqnum <u32>] [cname <str>] [reason <str>]`.
     - Keywords map `sr` (`200`), `rr` (`201`), `sdes` (`202`), `bye` (`203`), `app` (`204`); `lost` `0..=0xFFFFFF` (`0`), `ssrc 0x12345678`, `timestamp 160`, `packets 10`, `seqnum 1`.
127. **`rtsp`** (TCP `554`, `transport tcp|udp|sctp|dccp|udplite` supported): `rtsp [options|describe|setup|play|teardown|method <str>] [status <u16>] [uri <str>] [cseq <u32>] [session <str>] [transporthdr <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `method "OPTIONS"`, `uri "rtsp://localhost/live"`, `cseq 1`. Always use `transporthdr`.
128. **`stun`** (UDP `3478`): `stun [bindingrequest|bindingresponse|bindingerror] [txid <u32>] [xormappedaddr <ip> [<u16>]] [software <str>]`.
     - Defaults: `txid 0x11223344`, mapped port `12345`.
129. **`turn`** (UDP/TCP `3478`, default UDP): `turn [allocate|refresh|createpermission|channelbind|channeldata|sendindication|dataindication|msgtype <str>] [request|response|error] [txid <u32>] [channel <u16>] [lifetime <u32>] [requestedtransport <udp|tcp|u8>] [xormappedaddr <ip> [<u16>]] [xorrelayedaddr <ip> [<u16>]] [xorpeeraddr <ip> [<u16>]] [errcode <u16>] [software <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `msgtype`: `ALLOCATE`/`ALLOCATEREQUEST`/`ALLOCATERESPONSE`/`ALLOCATEERROR`, `REFRESH*`, `SEND`/`SENDINDICATION`, `DATA`/`DATAINDICATION`, `CREATEPERMISSION*`, `CHANNELBIND*`; defaults: `channel 0x4000`, `txid 0x11223344`.
130. **`ssdp`** (UDP `1900`, default dst `239.255.255.250`/`ff02::c`): `ssdp [msearch|notify] [hosthdr <str>] [man <str>] [mx <u32>] [st <str>] [nt <str>] [nts <str>] [location <str>] [usn <str>]`.
     - Defaults: `st "ssdp:all"`, `nt` matching `st`, `nts "ssdp:alive"`, `man "\"ssdp:discover\""`, `mx 3`.
131. **`h323`** (TCP `1720` H.225 / UDP `1719` RAS): `h323 [setup|callproceeding|alerting|connect|releasecomplete|grq|gcf|rrq|rcf|drq|dcf|msgtype <str>] [callref <u16>] [callingparty <str>] [calledparty <str>] [cause <u8>] [seqnum <u16>] [rasaddr <ip> [<u16>]] [transport tcp|udp|sctp|dccp|udplite]`.
     - RAS ops `GRQ|GCF|RRQ|RCF|DRQ|DCF` default to UDP `1719`; H.225 ops `SETUP|CALLPROCEEDING|PROC|ALERTING|CONNECT|INFORMATION|RELEASECOMPLETE|REL` default to TCP `1720`; defaults: `seqnum 1`, `callref 1`.
132. **`sccp`** (TCP `2000`): `sccp [register|registerack|keepalive|keepaliveack|offhook|onhook|keypadbutton|callstate|starttone|stoptone|openreceivechannel|openreceivechannelack|msgtype <str>] [version <u32>] [devicename <str>] [line <u32>] [callid <u32>] [state <u32>] [button <u32>] [tone <u32>] [addr <ip>] [mediaport <u16>]`.
     - Defaults: `version 0`, `line 1`, `callid 100`, `button 1`, `state 1`, `tone 0x21`, `mediaport 20000`, `devicename "SEP001122334455"`.
133. **`mgcp`** (UDP/TCP `2427`, default UDP): `mgcp [crcx|mdcx|dlcx|rqnt|ntfy|auep|aucx|rsip|method <str>] [txid <u32>] [endpoint <str>] [status <u16>] [reason <str>] [callid <str>] [connid <str>] [localopts <str>] [mode <str>] [body <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `txid 1`, `method "CRCX"`.

## 4G/5G Core, Proxy, Security & IoT (`134–151`)

134. **`gtpc`** (UDP `2123`): `gtpc [echorequest|echoreply|echoresponse|createsessionrequest|createsessionresponse|modifybearerrequest|modifybearerresponse|deletesessionrequest|deletesessionresponse|msgtype <str>] [teid <u32>] [seqnum <u32>] [cause <u8>] [imsi <str>] [apn <str>] [rat <u8>] [recovery <u8>] [addr <ip>]`.
     - Defaults: `seqnum 1` (`echorequest` uses TEID-less header, `createsessionrequest` sets `teid`).
135. **`pfcp`** (UDP `8805`): `pfcp [heartbeatrequest|heartbeatresponse|associationsetuprequest|associationsetupresponse|sessionestablishmentrequest|sessionestablishmentresponse|sessionmodificationrequest|sessionmodificationresponse|sessiondeletionrequest|sessiondeletionresponse|msgtype <str>] [seid <u64>] [seqnum <u32>] [cause <u8>] [nodeid <ip|str>] [recovery <u32>]`.
     - Defaults: `seqnum 1`.
136. **`diameter`** (TCP/SCTP `3868`, default TCP, SCTP PPID `46`): `diameter [cer|cea|dwr|dwa|ccr|cca] [request|response] [cmd|command <str|u32>] [flags <u8>] [appid <u32>] [hopid <u32>] [endid <u32>] [originhost <str>] [realm <str>] [dsthost <str>] [dstrealm <str>] [sessionid <str>] [resultcode <u32>] [user <str>] [transport sctp|dccp|udplite]`.
     - Defaults: `hopid 1`, `endid 1`, `realm "example.com"`.
137. **`ngap`** (SCTP-only `38412`, PPID `60`): `ngap [ngsetuprequest|ngsetupresponse|ngsetupfailure|initialuemessage|downlinknastransport|uplinknastransport|uecontextreleasecommand|uecontextreleasecomplete|errorindication] [msgtype <str>] [proccode <u8>] [criticality <reject|ignore|notify>] [amfueid <u64>] [ranueid <u32>] [plmn <str>] [gnbid <u32>] [tac <0..16777215>] [ranname <str>] [naspdu "<hex>"]`.
     - Bounds & defaults: `tac` `0..=0xFFFFFF` (`1`), `gnbid 1`, `amfueid 1`, `ranueid 1`, `ranname "amf"`.
138. **`s1ap`** (SCTP-only `36412`, PPID `18`): `s1ap [s1setuprequest|s1setupresponse|s1setupfailure|initialuemessage|downlinknastransport|uplinknastransport|uecontextreleasecommand|uecontextreleasecomplete|errorindication] [msgtype <str>] [proccode <u8>] [criticality <reject|ignore|notify>] [mmeueid <u32>] [enbueid <u32>] [plmn <str>] [enbid <u32>] [tac <u16>] [enbname <str>] [naspdu "<hex>"]`.
     - Bounds & defaults: `tac` `0..=65535` (`1`), `enbid 1`, `mmeueid 1`, `enbueid 1`.
139. **`icap`** (TCP `1344`): `icap [options|reqmod|respmod|response] [status <u16>] [uri <str>] [service <str>] [istag <str>]`.
     - Defaults: `options`, `uri "icap://proxy.local/avscan"`, `service "avscan"`, `istag "FA-ICAP-001"`, `status 200` (on `response`).
140. **`ocsp`** (TCP `80`): `ocsp [request|response] [certstatus <good|revoked|unknown>] [serial <hex>] [issuerkeyhash <hex>] [uri <str>] [hosthdr <str>]`.
     - Defaults: `request`, `certstatus "good"`, `uri "/ocsp"`, `hosthdr "ocsp.example.com"`.
141. **`p9`** (TCP `564`, 9P2000.L): `p9 [tversion|rversion|tattach|rattach|twalk|rwalk|treaddir] [tag <u16>] [fid <u32>] [msize <u32>] [version <str>] [uname <str>]`.
     - Defaults: `tversion`, `tag 0xFFFF`, `msize 8192` (`treaddir` count `4096`), `version "9P2000.L"`, `fid 1`, `uname "root"`.
142. **`srt`** (UDP `4200`, HSv5): `srt [handshake|data|ack|nak|keepalive|shutdown] [sockid <u32>] [seqnum <u32>] [ts <u32>] [streamid <str>]`.
     - Defaults: `handshake`, `sockid 1`, `seqnum 1`, `ts 1000`.
143. **`proxyproto`** (TCP `10080`, HAProxy PROXY v1/v2): `proxyproto [v1|v2] [local] [clientip <ip>] [serverip <ip>] [clientport <u16>] [serverport <u16>]`.
     - Defaults: `v2`, `serverport 80`, endpoint IPs from `host` or RFC 5737 test defaults.
144. **`zep`** (UDP `17754`, ZEPv2 802.15.4): `zep [ack] [channel <u8>] [deviceid <u16>] [lqi <u8>] [seqnum <u32>] [panid <u16>]`.
     - Defaults: ZEPv2 Data + 802.15.4 frame (`ack` emits Type 2 ACK), `channel 11`, `deviceid 1`, `lqi 200`, `seqnum 1`, `panid 0x1234`.
145. **`matter`** (UDP `5540`, `transport tcp|udp|sctp|dccp|udplite` supported): `matter [pbkdfparamreq|pbkdfparamresp|pasepake1|mrpack] [exchangeid <u16>] [msgcounter <u32>] [srcnodeid <u64>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `pbkdfparamreq`, `exchangeid 1`, `msgcounter 1`.
146. **`m3ua`** (SCTP-only `2905`, PPID `3`): `m3ua [aspup|aspupack|aspactive|aspactiveack|beat|beatack|data] [routingctx <u32>] [opc <u32>] [dpc <u32>]`.
     - Defaults: `aspup`, `opc 1`, `dpc 2`.
147. **`smpp`** (TCP `2775`, SMPP v3.4): `smpp [bindtransceiver|submitsm|deliversm|enquirelink|unbind] [response] [status <u32>] [seqnum <u32>] [systemid <str>] [srcaddr <str>] [dstaddr <str>] [message <str>]`.
     - Defaults: `status 0`, `seqnum 1`, `systemid "esme"`/`"smsc"`.
148. **`xnap`** (SCTP-only `38422`, PPID `61`): `xnap [xnsetupreq|xnsetupresp|handoverreq|ngreset] [gnbid <u32>] [mcc <str>] [mnc <str>]`.
     - Defaults: `xnsetupreq`, `gnbid 1`, `mcc "001"`, `mnc "01"`.
149. **`f1ap`** (SCTP-only `38472`, PPID `62`): `f1ap [f1setupreq|f1setupresp|reset|gnbduconfigupd] [transid <u8>] [gnbduid <u64>] [gnbduname <str>]`.
     - Defaults: `f1setupreq`, `transid 1`, `gnbduid 1`.
150. **`e1ap`** (SCTP-only `38462`, PPID `64`): `e1ap [e1setupreq|e1setupresp|reset|bearerctxsetupreq] [transid <u8>] [gnbcuupname <str>]`.
     - Defaults: `e1setupreq`, `transid 1`.
151. **`x2ap`** (SCTP-only `36422`, PPID `27`): `x2ap [x2setupreq|x2setupresp|handoverreq|reset] [enbid <u32>] [mcc <str>] [mnc <str>]`.
     - Defaults: `x2setupreq`, 20-bit `enbid 1`, `mcc "001"`, `mnc "01"`.

## Example: Web, VoIP & 5G Signaling

```frameassembly
host client { ip 192.0.2.10 }
host web    { ip 192.0.2.20 }
host pbx    { ip 192.0.2.30 }
host gnb    { ip 198.51.100.1 }
host amf    { ip 198.51.100.2 }

compile {
    client -> web tcp syn srcport 54321 dstport 443 win 64240 mss 1460 sackperm wait 1ms
    client <- web tcp syn ack win 64240 mss 1460 sackperm wait 1ms
    client -> web tcp ack wait 1ms
    client -> web tls clienthello sni "api.example.net" ciphersuite 0x1301 alpn "h2" wait 1ms
    client <- web tls serverhello ciphersuite 0x1301 alpn "h2" wait 1ms
    client -> web http get uri "/health" hosthdr "api.example.net" wait 1ms
    client <- web http status 200 reason "OK" body "ok" wait 2ms
    client -> pbx sip invite uri "sip:bob@pbx.example" from "sip:alice@pbx.example" to "sip:bob@pbx.example" wait 1ms
    client -> pbx rtp pt 0 seq 1 timestamp 160 ssrc 0x12345678 wait 2ms
    gnb    -> amf ngap ngsetuprequest plmn "00101" gnbid 42 tac 7 ranname "gnb-lab-01" wait 1ms
    gnb    <- amf ngap ngsetupresponse
}
```
