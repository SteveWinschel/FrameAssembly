---
title: "L7 Web, API, RPC & Security (100)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Web, API, RPC & Security protocols (#395-494)."
---

Complete syntax, wire metadata, and optional modifiers for **100 protocols** (`395–494` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

395. **`radius`** (UDP `1812` Auth / `1813` Acct / `3799` CoA-Disconnect, `transport tcp|udp|sctp|dccp|udplite` supported): `radius [accessrequest] [accessaccept] [accessreject] [accesschallenge] [accountingrequest] [accountingresponse] [disconnectrequest] [disconnectack] [disconnectnak] [coarequest] [coaack] [coanak] [code <str>] [id <u8>] [user <str>] [nasip <ip>] [servicetype <u32>] [framedip <ip>] [callingid <str>] [calledid <str>] [hostname <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `1812` (`1813` on accounting, `3799` on CoA/Disconnect), `accessrequest`, `id` `1`, `user` `"user"`; string AVPs `<= 253` B.
396. **`tacacs`** (TCP `49`, `transport sctp|dccp|udplite` supported): `tacacs [type <authen|author|acct>] [authen] [author] [acct] [seq <u8>] [flags <u8>] [sessionid <u32>] [data <str>] [user <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `49`, `authen` (`TAC_PLUS_AUTHEN`), `seq` `1`, `flags` `0x01` (unencrypted), `sessionid` `0x12345678`, `user` `"admin"`.
397. **`http`** (TCP `80`): `http [get] [post] [put] [delete] [head] [options] [patch] [method <str>] [uri <str>] [version <str>] [hosthdr <str>] [useragent <str>] [contenttype <str>] [status <u16>] [reason <str>] [body <str>] [header <name> <val>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `80`, `GET / HTTP/1.1` (`Host` from `hosthdr` or destination IP; setting `status` emits `HTTP/1.1 <status> <reason>`, default `reason` `"OK"`); `header <name> <val>` is repeatable.
398. **`http2`** (TCP `443`): `http2 [preface] [settings] [headers] [data] [windowupdate] [ping] [goaway] [streamid <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `443` (or `80`), `settings` frame (`streamid` `0`; `headers`/`data` default `streamid` `1`); combine `preface` to prepend the 24-byte `PRI * HTTP/2.0` connection preface.
399. **`grpc`** (TCP `50051`): `grpc [service <str>] [method <str>] [grpcstatus <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `50051`, HTTP/2 request `:path` `/{service}/{method}` with `service` `"grpc.Service"` and `method` `"Call"` (setting `grpcstatus` emits an HTTP/2 `grpc-status` trailer response).
400. **`websocket`** (TCP `80`): `websocket [text] [binary] [ping] [pong] [close] [opcode <str>] [finbit <0|1>] [maskkey <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `80`, `text` frame (`opcode=1`), `finbit` `1`, `maskkey` `0x12345678`.
401. **`tls`** (TCP `443`): `tls [clienthello] [serverhello] [certificate] [finished] [appdata] [alert] [recordversion <u16>] [handshakeversion <u16>] [sni <str>] [ciphersuite <u16>] [alpn <str>] [keyshare <x25519|x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768|mlkem1024>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `443`, TLS 1.3 `clienthello`, `recordversion` `0x0303`, `handshakeversion` `0x0303`, `ciphersuite` `0x1301` (`TLS_AES_128_GCM_SHA256`). `keyshare` accepts `x25519` (`0x001D`) and 5 RFC 10024 PQC named groups: `x25519mlkem768` (`0x11EC`), `secp256r1mlkem768` (`0x11EB`), `secp384r1mlkem1024` (`0x11ED`), `mlkem768` (`0x0201`), and `mlkem1024` (`0x0202`).
402. **`quic`** (UDP `443`): `quic [initial] [zerortt] [handshake] [retry] [short] [version <u32>] [dcid <u64|hex>] [scid <u64|hex>] [token <str>] [pktnum <u32>] [sni <str>] [alpn <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `443`, QUIC v1 (`version` `0x00000001`) `initial` Long Header carrying `CRYPTO` `ClientHello`, `pktnum` `1`, `alpn` `"h3"`; `dcid`/`scid` accept `<u64>` or even-length hex `<= 20` B (`40` hex chars).
403. **`stun`** (UDP `3478`): `stun [bindingrequest] [bindingresponse] [bindingerror] [txid <u32>] [xormappedaddr <ip> <port_u16?>] [software <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `3478`, `bindingrequest` (`0x0001`), magic cookie `0x2112a442`, `txid` `0x11223344` (`xormappedaddr` port defaults to `12345` when omitted).
404. **`kerberos`** (UDP/TCP `88`, default UDP): `kerberos [asreq] [asrep] [tgsreq] [tgsrep] [krberror] [realm <str>] [cname <str>] [sname <str>] [etype <i32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `88` (or 4-byte record-marked TCP `88` with `transport tcp`), `asreq`, `realm` `"CORP.LOCAL"`, `cname` `"user"`, `sname` `"krbtgt"`, `etype` `18` (`aes256-cts-hmac-sha1-96`).
405. **`ntlm`** (TCP `80`): `ntlm [negotiate] [challenge] [authenticate] [msgtype <str>] [domain <str>] [user <str>] [workstation <str>] [nonce <str>] [flags <u32>] [method <str>] [uri <str>] [hosthdr <str>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `80`, HTTP/1.1 `GET /` with `Authorization: NTLM` Type 1 `negotiate` (`challenge` emits `401` `WWW-Authenticate: NTLM`, `domain` `"CORP"`, `user` `"alice"`, `workstation` `"WS01"`).
406. **`socks`** (TCP `1080`, SOCKS4/4a/5): `socks [greeting] [reply] [connect] [bind] [udpassociate] [cmd <str>] [version <u8>] [method <str>] [status <u8>] [addr <str>] [targetport <u16>] [user <str>] [password <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `1080`, SOCKS5 (`version` `5`), `greeting` (`method` `0` no-auth) or `connect` to `addr` `"93.184.216.34"` `targetport` `80`, `status` `0`.
407. **`doh`** (TCP `80`): `doh [get] [post] [method <str>] [uri <str>] [hosthdr <str>] [useragent <str>] [status <u16>] [reason <str>] [query] [response] [txid <u16>] [qname <str>] [qtype <str>] [rdata <str>] [rcode <u8>] [ansttl <u32>] [edns0] [udpsize <u16>] [dobit] [flags <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `80`, RFC 8484 `POST /dns-query` (`application/dns-message`), `query`, `txid` `0`, `qname` `"example.com"`, `qtype` `"A"`, `status` `200`; `rdata` is repeatable.
408. **`diameter`** (TCP/SCTP `3868`, default TCP, SCTP PPID `46`): `diameter [cer] [cea] [dwr] [dwa] [ccr] [cca] [request] [response] [cmd <u32|str>] [command <u32|str>] [flags <u8>] [appid <u32>] [hopid <u32>] [endid <u32>] [originhost <str>] [realm <str>] [dsthost <str>] [dstrealm <str>] [sessionid <str>] [resultcode <u32>] [user <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `3868` (or SCTP PPID `46` with `transport sctp`), `cer` (`cmd=257`, `flags=0x80`), `appid` `0` (`4` on `ccr`/`cca`), `hopid` `1`, `endid` `1`, `realm` `"example.com"`.
409. **`turn`** (UDP/TCP `3478`, default UDP): `turn [allocate] [refresh] [createpermission] [channelbind] [channeldata] [sendindication] [dataindication] [msgtype <str>] [request] [response] [error] [txid <u32>] [channel <u16>] [lifetime <u32>] [requestedtransport <udp|tcp|u8>] [xormappedaddr <ip> <port_u16?>] [xorrelayedaddr <ip> <port_u16?>] [xorpeeraddr <ip> <port_u16?>] [errcode <u16>] [software <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `3478` (or TCP `3478`), `allocate` `request`, `txid` `0x11223344`, `channel` `0x4000`, `requestedtransport` `udp` (`17`); optional ports on `xormappedaddr`/`xorrelayedaddr`/`xorpeeraddr` default to `12345`/`49152`/`5004`.
410. **`ocsp`** (TCP `80`): `ocsp [request] [response] [certstatus <good|revoked|unknown>] [serial "<hex>"] [issuerkeyhash "<hex>"] [uri <str>] [hosthdr <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `80`, HTTP/1.1 `POST /ocsp` carrying DER `OCSPRequest` (`request`), `hosthdr` `"ocsp.example.com"`, `certstatus` `good` on `response`.
411. **`portmap`** (UDP/TCP `111`, default UDP): `portmap [nullval] [null] [set] [unset] [getport] [dump] [reply] [xid <u32>] [prog <u32>] [vers <u32>] [prot <u32>] [port <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `111` (or record-marked TCP `111` with `transport tcp`), `getport` Call (`3`), `xid` `0x12345678`, `prog` `100003` (NFS), `vers` `3`, `prot` `6` (TCP), `port` `0` (`2049` on `set`/`reply`).
412. **`dtls`** (UDP `4433`): `dtls [clienthello] [helloverifyrequest] [serverhello] [certificate] [finished] [appdata] [alert] [epoch <u16>] [seqnum <u48>] [cookie "<hex>"] [sni <str>] [ciphersuite <u16>] [alpn <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `4433`, DTLS 1.2 (`0xfefd`) `clienthello`, `epoch` `0` (`1` on `finished`/`appdata`), 48-bit `seqnum` `0`, `ciphersuite` `0xc02f`.
413. **`icap`** (TCP `1344`): `icap [options] [reqmod] [respmod] [response] [status <u16>] [uri <str>] [service <str>] [istag <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `1344`, `OPTIONS` request, `service` `"avscan"`, `status` `200`, `istag` `"FA-ICAP-001"`.
414. **`proxyproto`** (TCP `10080`, HAProxy PROXY v1/v2): `proxyproto [v1] [v2] [local] [clientip <ip>] [serverip <ip>] [clientport <u16>] [serverport <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `10080`, binary `v2` `PROXY` header (`v1` emits ASCII `PROXY TCP4/TCP6 ...\r\n`, `local` emits v2 `LOCAL`), `clientip`/`serverip` from hosts, `clientport` `54321`, `serverport` `80`.
415. **`acap`** (TCP `674`, RFC 2244 — Application Configuration Access Protocol (ACAP)): `acap [tag <str>] [command <str>] [capability] [login] [logout] [noop] [search] [store] [dataset <str>] [entry <str>] [attr <str>] [text <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `tag` `*`, `command` `ACAP`.
416. **`ardp`** (TCP/UDP `9955`, AllSeen Alliance AllJoyn ARDP Spec (UDP/TCP 9955) — AllJoyn Reliable Datagram Protocol (ARDP)): `ardp [flags <u8>] [synflag] [ackflag] [eakflag] [rstflag] [nulflag] [hdrlen <u8>] [datalen <u16>] [seqno <u32>] [ackno <u32>] [ttlval <u32>] [fcsbuf <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `flags` `0`, `hdrlen` `1`, `datalen` `0`, `seqno` `0`, `ackno` `0`, `ttlval` `0`, `fcsbuf` `0`.
417. **`beep`** (TCP `10288`, RFC 3080 (IANA TCP 10288) — Blocks Extensible Exchange Protocol (BEEP)): `beep [msgtype <str>] [channel <u32>] [msgno <u32>] [more <str>] [seqno <u32>] [size <u32>] [ansno <u32>] [windowsize <u32>] [mime <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `RPY`, `channel` `0`, `msgno` `0`, `more` `.`, `seqno` `0`, `size` `10`, `ansno` `0`, `windowsize` `4096`.
418. **`cldap`** (UDP `389`, RFC 1798 / RFC 3893 / MS-ADTS 6.3.3 — Connectionless LDAP (CLDAP)): `cldap [msgid <u32>] [searchreq] [searchres] [searchdone] [basedn <str>] [scope <u8>] [deref <u8>] [sizelimit <u32>] [timelimit <u32>] [typesonly] [filter <str>] [resultcode <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgid` `1`, `searchreq` `true`, `scope` `0`, `deref` `0`, `sizelimit` `0`, `timelimit` `0`, `filter` `objectclass`, `resultcode` `0`.
419. **`icp`** (UDP `3130`, RFC 2186 — Internet Cache Protocol): `icp [query] [hit] [miss] [err] [denied] [opcode <u8>] [version <u8>] [reqnum <u32>] [options <u32>] [optdata <u32>] [sender <ip>] [url <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `query` `True`, `opcode` `1`, `version` `2`, `reqnum` `1`, `sender` `10.0.0.1`, `url` `test`.
420. **`kink`** (UDP `910`, RFC 4430 — Kerberized Internet Negotiation of Key): `kink [create] [delete] [reply] [getsym] [ackmsg] [status] [msgtype <u8>] [version <u8>] [doi <u32>] [xid <u32>] [nextpayload <u8>] [ackreq] [transport sctp|dccp|udplite]`.
   - Defaults: `create` `True`, `msgtype` `1`, `version` `1`, `doi` `1`, `xid` `1`.
421. **`krb4`** (UDP `750`, RFC 1510 / MIT Kerberos v4 — Kerberos Version 4): `krb4 [kdcreq] [kdcreply] [apreq] [version <u8>] [littleendian] [msgtype <u8>] [name <str>] [instance <str>] [realm <str>] [sname <str>] [sinstance <str>] [lifetime <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `kdcreq` `True`, `version` `4`, `msgtype` `2`, `name` `user`, `realm` `REALM`, `sname` `krbtgt`, `sinstance` `REALM`, `lifetime` `120`.
422. **`lwres`** (UDP `921`, ISC BIND9 LWRES — BIND9 Lightweight Resolver): `lwres [noop] [gabn] [gnba] [grbn] [version <u16>] [pktflags <u16>] [serial <u32>] [opcode <u32>] [result <u32>] [recvlen <u32>] [authtype <u16>] [queryname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `noop` `True`, `serial` `1`, `recvlen` `4096`.
423. **`xti`** (TCP `19042`, Deutsche Börse T7 Enhanced Cash Trading Interface 10.0 (XTI) — Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI)): `xti [templateid <u16>] [bodylen <u32>] [msgseqnum <u32>] [networkmsgid "<hex>"] [sessionid <u32>] [applsubid <u32>] [partitionid <u16>] [applid <u8>] [heartbtint <u32>] [sendercompid <u32>] [clordid <u64>] [securityid <i64>] [transport sctp|dccp|udplite]`.
   - Defaults: `templateid` `10011`, `bodylen` `16`, `networkmsgid` `0000000000000000`, `heartbtint` `30000`.
424. **`ndps`** (TCP `3014`, Novell Distributed Print System / ONC RPC (TCP 3014, 3016-3019, 3369) — Novell Distributed Print System (NDPS)): `ndps [xid <u32>] [msgtype <u32>] [rpcver <u32>] [program <u32>] [progver <u32>] [proc <u32>] [lastfrag] [credflavor <u32>] [verfflavor <u32>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `1`, `rpcver` `2`, `program` `100000`, `progver` `1`, `lastfrag` `True`.
425. **`sane`** (TCP `6566`, SANE Network Protocol (saned, IANA TCP 6566) — Scanner Access Now Easy (SANE Network)): `sane [opcode <u32>] [sanever <u32>] [user <str>] [device <str>] [handle <u32>] [option <u32>] [action <u32>] [resource <str>] [status <u32>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `sanever` `16777219`, `user` `user`.
426. **`reloadframing`** (TCP `6084`, RFC 6940 Section 5.6 (RELOAD Framing, IANA TCP/UDP 6084) — RELOAD Framing Protocol (RFC 6940)): `reloadframing [frametype <u8>] [frameseq <u32>] [received <u32>] [datalen <u32>] [token <u32>] [overlay <u32>] [configseq <u16>] [hopttl <u8>] [fragflags <u32>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `frametype` `129`, `frameseq` `1`, `token` `3527756879`.
427. **`spdy`** (TCP `6121`, Chromium SPDY Protocol Draft 3 (IANA TCP 6121) — SPDY Framing Protocol (v3)): `spdy [control] [spdyver <u16>] [frametype <u16>] [flags <u8>] [pingid <u32>] [streamid <u32>] [statuscode <u32>] [delta <u32>] [associd <u32>] [priority <u8>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `control` `True`, `spdyver` `3`, `frametype` `6`, `pingid` `1`, `streamid` `1`.
428. **`cmp`** (TCP `829`, RFC 4210 / RFC 6712 (IANA TCP 829) — Certificate Management Protocol (PKIX-CMP)): `cmp [tcpmsgtype <u8>] [pvno <u8>] [bodytype <u8>] [senderdn <str>] [recipientdn <str>] [txid "<hex>"] [sendernonce "<hex>"] [recipnonce "<hex>"] [freetext <str>] [pkistatus <u8>] [pollref <u32>] [pkider "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pvno` `2`.
429. **`pkixtsp`** (TCP `80`, RFC 3161 (HTTP binding application/timestamp-query) — PKIX Time-Stamp Protocol (TSP)): `pkixtsp [hosthdr <str>] [uripath <str>] [hashalg <str>] [imprinthex "<hex>"] [tspver <u8>] [reqpolicy <str>] [tspnonce <u64>] [certreq] [isreply] [pkistatus <u8>] [statusstr <str>] [failinfo <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `hosthdr` `ts.example`, `uripath` `/ts`, `hashalg` `sha256`, `imprinthex` `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, `tspver` `1`.
430. **`nntp`** (TCP `119`, RFC 3977 / RFC 4643 (IANA TCP 119) — Network News Transfer Protocol (NNTP)): `nntp [cmd <str>] [newsgroup <str>] [articleid <str>] [listkw <str>] [authuser <str>] [authpass <str>] [range <str>] [headername <str>] [statuscode <u16>] [statustext <str>] [posting] [multiline <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `capabilities`.
431. **`roughtime`** (UDP `2002`, IETF draft-ietf-ntp-roughtime (UDP 2002-2003) — Roughtime Cryptographic Time Synchronization): `roughtime [ietf] [legacy] [nonce "<hex>"] [padlen <u32>] [verlist <str>] [srvhash "<hex>"] [numtags <u32>] [midpoint <u64>] [radius <u32>] [roothex "<hex>"] [sighex "<hex>"] [certhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `nonce` `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, `numtags` `1`, `radius` `1`.
432. **`winsrepl`** (TCP `42`, Microsoft [MS-WINSRA] (TCP 42) — WINS Replication Protocol): `winsrepl [wrsize <u32>] [wrop <u32>] [assocctx <u32>] [msgtype <u32>] [minorver <u16>] [majorver <u16>] [repmsg <u8>] [ownerip <ip>] [maxver <u64>] [minver <u64>] [nbname <str>] [recordip <ip>] [transport sctp|dccp|udplite]`.
   - Defaults: `wrsize` `20`, `wrop` `30720`, `minorver` `1`, `majorver` `1`, `ownerip` `10.0.0.1`, `recordip` `10.0.0.2`.
433. **`who`** (UDP `513`, BSD 4.2 rwhod Protocol (IANA UDP 513) — BSD Remote Who Protocol (rwho)): `who [whover <u8>] [whotype <u8>] [sendtime <u32>] [recvtime <u32>] [hostname <str>] [load1 <u32>] [load5 <u32>] [load15 <u32>] [boottime <u32>] [ttyline <str>] [username <str>] [idle <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `whover` `1`, `whotype` `1`, `sendtime` `1700000000`, `recvtime` `1700000000`, `hostname` `host1`, `boottime` `1699999999`.
434. **`xot`** (TCP `1998`, RFC 1613 (IANA TCP 1998) — X.25 over TCP (XOT)): `xot [xotver <u16>] [gfilgn <u8>] [lcn <u8>] [pti <u8>] [cause <u8>] [diag <u8>] [callreq] [clearreq] [restartreq] [x25data "<hex>"] [xotlen <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `gfilgn` `16`, `lcn` `1`, `pti` `19`, `xotlen` `5`.
435. **`acse`** (TCP `102`, ISO/IEC 8650-1 / ITU-T X.227 — ISO 8650-1 / X.227 ACSE): `acse [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
436. **`adb`** (TCP `5555`, Android ADB Wire Protocol (TCP 5555) — Android Debug Bridge Transport Protocol): `adb [cmd <str>] [arg0 <u32>] [arg1 <u32>] [datalen <u32>] [datacrc <u32>] [magic <u32>] [data <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `CNXN`, `arg0` `16777216`, `arg1` `4096`, `datalen` `7`, `magic` `2980557244`, `data` `host::\x00`.
437. **`adbcs`** (TCP `5037`, Android ADB Host Server ASCII Protocol (TCP 5037) — Android Debug Bridge Client-Server): `adbcs [hexlen <str>] [service <str>] [status <str>] [failreason <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `hexlen` `000c`, `service` `host:version`.
438. **`ajp13`** (TCP `8009`, Apache Tomcat AJP/1.3 Wire Protocol (TCP 8009) — Apache JServ Protocol v1.3): `ajp13 [magic <u16>] [length <u16>] [code <u8>] [method <u8>] [httpver <str>] [uri <str>] [remoteaddr <str>] [remotehost <str>] [servername <str>] [serverport <u16>] [isssl] [hdrcount <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `4660`, `length` `55`, `code` `2`, `method` `2`, `httpver` `HTTP/1.1`, `uri` `/`, `remoteaddr` `10.0.0.1`, `remotehost` `client`.
439. **`banana`** (TCP `42005`, Twisted Spread / Banana Binary Wire Protocol — Twisted Banana Binary Serialization): `banana [btype <u8>] [bval "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `btype` `129`, `bval` `01`.
440. **`cmip`** (TCP `102`, ITU-T X.711 / ISO/IEC 9596-1 — ITU-T X.711 CMIP): `cmip [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
441. **`comsat`** (UDP `512`, BSD 4.2 comsat(8) (https://man.openbsd.org/comsat.8) — BSD Comsat / Biff Notification): `comsat [user <str>] [offset <u64>] [mailbox <str>] [raw <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `user` `alice`, `mailbox` `/var/mail/alice`.
442. **`cotp`** (TCP `102`, ISO/IEC 8073 / ITU-T X.224 — ISO 8073 / X.224 COTP): `cotp [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
443. **`dbus`** (TCP `42002`, freedesktop.org D-Bus Specification v0.41 — D-Bus Wire Protocol): `dbus [endian <str>] [msgtype <u8>] [flags <u8>] [version <u8>] [bodylen <u32>] [serial <u32>] [fieldslen <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `endian` `l`, `msgtype` `1`, `version` `1`, `serial` `1`.
444. **`dictp`** (TCP `2628`, RFC 2229 (https://datatracker.ietf.org/doc/html/rfc2229) — Dictionary Server Protocol (DICT)): `dictp [command <str>] [database <str>] [word <str>] [strategy <str>] [client <str>] [status <u16>] [definition <str>] [msg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `DEFINE`, `database` `*`, `word` `packet`, `strategy` `.`.
445. **`drb`** (TCP `8787`, Ruby Standard Library DRb Wire Protocol (TCP 8787) — Distributed Ruby (DRb) Protocol): `drb [reftag "<hex>"] [msgid "<hex>"] [arglen "<hex>"] [block "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `reftag` `040830`, `msgid` `040830`, `arglen` `040830`, `block` `040830`.
446. **`etch`** (TCP `42016`, Apache Etch Wire Protocol — Apache Etch Binary RPC Protocol): `etch [signature <u32>] [msglength <u32>] [version <u8>] [typecode <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `signature` `3735928559`, `msglength` `6`, `version` `3`, `typecode` `1`, `body` `81`.
447. **`fc00`** (UDP `42017`, cjdns CryptoAuth Wire Protocol — cjdns CryptoAuth (fc00) Handshake): `fc00 [sessstate <u32>] [nonce "<hex>"] [authchal "<hex>"] [pubkey "<hex>"] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `nonce` `0000000000000000000000000000000000000000`, `authchal` `000000000000000000000000`, `pubkey` `0000000000000000000000000000000000000000000000000000000000000000`, `body` `00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
448. **`fcgi`** (TCP `9000`, FastCGI Specification v1.0 (TCP 9000) — FastCGI Web Server Protocol): `fcgi [version <u8>] [rectype <u8>] [reqid <u16>] [contentlen <u16>] [paddinglen <u8>] [reserved <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `rectype` `5`, `reqid` `1`.
449. **`findnd`** (UDP `1001`, FIND Device Identification Protocol (UDP 1001) — Find Identification of Network Devices): `findnd [opcode <u8>] [targethw "<hex>"] [targettype <str>] [targetpos <str>] [literalname <str>] [mfgcode <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `1`.
450. **`gdb`** (TCP `1234`, GNU GDB Remote Serial Protocol (Appendix E) — GDB Remote Serial Protocol): `gdb [ackchar <str>] [command <str>] [checksum <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `g`.
451. **`gemini`** (TCP `1965`, Project Gemini Specification (https://geminiprotocol.net/docs/specification.gmi) — Gemini Protocol (TLS 1.3 ALPN)): `gemini [sni <str>] [alpn <str>] [recordversion <u16>] [handshakeversion <u16>] [ciphersuite <u16>] [uri <str>] [status <u8>] [meta <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `sni` `gem.example.test`, `alpn` `gemini`, `recordversion` `769`, `handshakeversion` `771`, `ciphersuite` `4865`.
452. **`giop`** (TCP `2809`, OMG CORBA 3.x General Inter-ORB Protocol (IIOP TCP 2809) — CORBA GIOP): `giop [majorver <u8>] [minorver <u8>] [littleendian] [fragment] [ziop] [msgtype <u8>] [reqid <u32>] [operation <str>] [objkey "<hex>"] [replystatus <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `majorver` `1`, `minorver` `2`, `msgtype` `5`, `reqid` `1`.
453. **`gopherplus`** (TCP `70`, Gopher+ Specification (https://gopherproxy.meulie.net/gopher.floodgap.com/0/gopher/tech/Gopher+) — Gopher+ Extension Protocol): `gopherplus [selector <str>] [search <str>] [plusflag <str>] [itemtype <str>] [display <str>] [hosthdr <str>] [portnum <u16>] [admin <str>] [views <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `selector` `/doc`, `plusflag` `+`, `itemtype` `0`, `portnum` `70`.
454. **`gquic`** (UDP `443`, Google gQUIC Q039-Q046 Wire Format (legacy pre-RFC-9000) — Google QUIC (gQUIC)): `gquic [puflags <u8>] [cid <u64>] [version <str>] [pktnum <u32>] [reset] [nonce "<hex>"] [authhash "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `puflags` `9`, `cid` `72623859790382856`, `version` `Q046`, `pktnum` `1`.
455. **`icep`** (TCP/UDP `4061`, ZeroC Ice Protocol Specification (IceP, TCP/UDP 4061) — ZeroC IceP): `icep [protomajor <u8>] [protominor <u8>] [encmajor <u8>] [encminor <u8>] [msgtype <u8>] [compression <u8>] [reqid <u32>] [idname <str>] [operation <str>] [opmode <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `protomajor` `1`, `encmajor` `1`, `msgtype` `3`, `reqid` `1`.
456. **`jxta`** (TCP `9701`, Project JXTA 2.0 Protocols Specification (TCP 9701) — JXTA P2P): `jxta [dstaddr <str>] [pubaddr <str>] [peerid <str>] [noprop] [msgver <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `dstaddr` `urn:jxta:uuid-1`, `pubaddr` `urn:jxta:uuid-2`, `peerid` `urn:jxta:uuid-3`, `msgver` `3.0`.
457. **`lmtp`** (TCP `24`, RFC 2033 (https://datatracker.ietf.org/doc/html/rfc2033) — Local Mail Transfer Protocol (LMTP)): `lmtp [command <str>] [domain <str>] [mailfrom <str>] [rcptto <str>] [data <str>] [status <u16>] [message <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `LHLO`, `domain` `mail.example.test`.
458. **`miop`** (UDP `44113`, OMG CORBA Unreliable Multicast Inter-ORB Protocol (MIOP / UMIOP) — CORBA Unreliable Multicast GIOP (MIOP)): `miop [version <u8>] [flags <u8>] [pktnum <u32>] [numpkts <u32>] [uniqueid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `16`, `numpkts` `1`, `uniqueid` `id01`.
459. **`msp`** (TCP/UDP `18`, RFC 1312 (https://datatracker.ietf.org/doc/html/rfc1312) — Message Send Protocol 2 (MSP)): `msp [rev <str>] [recipient <str>] [reciptty <str>] [sender <str>] [sendtty <str>] [cookie <str>] [message <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `rev` `B`, `recipient` `alice`, `reciptty` `pts/0`, `sender` `bob`, `sendtty` `pts/1`, `message` `Hello!`.
460. **`msproxy`** (UDP `1745`, Microsoft WinSock Proxy Control Protocol (UDP 1745) — Microsoft Proxy Protocol): `msproxy [clientid <u32>] [version <u32>] [serverid <u32>] [serverack <u8>] [clientack <u8>] [seqnum <u8>] [command <u16>] [serveraddr <str>] [serverport <u16>] [bindport <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `clientid` `1`, `serveraddr` `0.0.0.0`.
461. **`nameserver`** (UDP `42`, IEN 116 (https://www.rfc-editor.org/ien/ien116.txt) — IEN 116 Host Name Server): `nameserver [opcode <u8>] [bytecount <u8>] [entrytype <str>] [hostname <str>] [hostaddr <ip>] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `1`, `bytecount` `12`, `entrytype` `!`, `hostname` `host.local`, `hostaddr` `10.0.0.2`.
462. **`netstat`** (TCP `15`, RFC 866 / IANA Service Port 15 (https://www.iana.org/assignments/service-names-port-numbers/) — Network Status (NETSTAT)): `netstat [response <str>] [proto <str>] [localaddr <str>] [remoteaddr <str>] [state <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `proto` `tcp`, `localaddr` `10.0.0.2:80`, `remoteaddr` `10.0.0.1:49152`, `state` `ESTABLISHED`.
463. **`nex`** (TCP `1900`, Nightfall Express (Nex) Spec (https://nightfall.city/nex/info/specification.txt) — Nex Protocol): `nex [selector <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `selector` `/index`.
464. **`ntalk`** (UDP `518`, BSD 4.3 ntalkd(8) (https://man.openbsd.org/talkd.8) — BSD New Talk (ntalk) Control Protocol): `ntalk [talkver <u8>] [msgtype <u8>] [answer <u8>] [idnum <u32>] [ansaddr <ip>] [ctladdr <ip>] [pid <u32>] [luser <str>] [ruser <str>] [rtty <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `talkver` `1`, `msgtype` `1`, `ansaddr` `10.0.0.1`, `ctladdr` `10.0.0.1`, `pid` `1000`, `luser` `alice`, `ruser` `bob`, `rtty` `pts/0`.
465. **`odmr`** (TCP `366`, RFC 2645 (https://datatracker.ietf.org/doc/html/rfc2645) — On-Demand Mail Relay (ODMR)): `odmr [command <str>] [domain <str>] [mechanism <str>] [authdata <str>] [status <u16>] [message <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `ATRN`, `domain` `example.test`.
466. **`osipres`** (TCP `102`, ISO/IEC 8823 / ITU-T X.226 — ISO 8823 / X.226 OSI Presentation): `osipres [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
467. **`osises`** (TCP `102`, ISO/IEC 8327-1 / ITU-T X.225 — ISO 8327-1 / X.225 OSI Session): `osises [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
468. **`pdutransport`** (UDP `45214`, AUTOSAR Specification of Socket Adaptor / PDU Transport — AUTOSAR PDU Transport): `pdutransport [pduid <u32>] [length <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pduid` `1`, `length` `4`, `data` `01020304`.
469. **`poppassd`** (TCP `106`, poppassd de facto RFC spec (https://www.ietf.org/archive/id/draft-gellens-password-00.txt) — Eudora POP Password Change Protocol): `poppassd [command <str>] [value <str>] [status <u16>] [message <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `user`, `value` `alice`.
470. **`proxy`** (TCP `45234`, HAProxy PROXY Protocol Specification v1 & v2 (haproxy.org/download/2.8/doc/proxy-protocol.txt) — HAProxy PROXY Protocol (v1/v2)): `proxy [version <u8>] [command <u8>] [family <u8>] [proto <u8>] [srcip <ip>] [dstip <ip>] [srcportnum <u16>] [dstportnum <u16>] [length <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `2`, `command` `1`, `family` `1`, `proto` `1`, `srcip` `10.0.0.1`, `dstip` `10.0.0.2`, `srcportnum` `12345`, `dstportnum` `80`.
471. **`qotd`** (TCP/UDP `17`, RFC 865 (https://datatracker.ietf.org/doc/html/rfc865) — Quote of the Day (QOTD)): `qotd [quote <str>] [crlf] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `quote` `Keep it simple.`, `crlf` `True`.
472. **`restconf`** (TCP `80`, RFC 8040 (https://datatracker.ietf.org/doc/html/rfc8040) — RESTCONF (YANG over HTTP)): `restconf [method <str>] [datastore <str>] [resource <str>] [hosthdr <str>] [mediatype <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `datastore` `data`, `resource` `ietf-interfaces:interfaces`, `hosthdr` `router.example.test`, `mediatype` `application/yang-data+json`.
473. **`rfc1413`** (TCP `113`, RFC 1413 (https://datatracker.ietf.org/doc/html/rfc1413) — Identification Protocol (IDENT/AUTH)): `rfc1413 [serverport <u16>] [clientport <u16>] [response] [resptype <str>] [ostype <str>] [userid <str>] [errortype <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `serverport` `49152`, `clientport` `22`, `resptype` `USERID`, `ostype` `UNIX`, `userid` `alice`, `errortype` `NO-USER`.
474. **`rje`** (TCP `5`, RFC 407 (https://datatracker.ietf.org/doc/html/rfc407) — Remote Job Entry (RJE)): `rje [command <str>] [argument <str>] [status <u16>] [text <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `USER`, `argument` `alice`.
475. **`ros`** (TCP `102`, ITU-T X.880 / X.229 — ITU-T X.880 / X.229 ROSE): `ros [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
476. **`rpcap`** (TCP `2002`, WinPcap/Npcap Remote Packet Capture Protocol (Wireshark packet-rpcap.c) — Remote Packet Capture (RPCAP)): `rpcap [version <u8>] [msgtype <u8>] [value <u16>] [length <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `2`.
477. **`rtse`** (TCP `102`, ITU-T X.228 — ITU-T X.228 RTSE Reliable Transfer): `rtse [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
478. **`rwhois`** (TCP `4321`, RFC 2167 (https://datatracker.ietf.org/doc/html/rfc2167) — Referral Whois (RWhois v1.5)): `rwhois [directive <str>] [query <str>] [objclass <str>] [autharea <str>] [limit <u32>] [status <str>] [referral <str>] [response <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `query` `10.0.0.0/24`.
479. **`sieve`** (TCP `4190`, RFC 5804 (https://datatracker.ietf.org/doc/html/rfc5804) — ManageSieve Mail Filter Management): `sieve [command <str>] [scriptname <str>] [script <str>] [mechanism <str>] [authdata <str>] [capability <str>] [status <str>] [respcode <str>] [msg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `CAPABILITY`.
480. **`spartan`** (TCP `300`, Spartan Protocol Specification (https://spartan.mozz.us/) — Spartan Protocol): `spartan [hosthdr <str>] [path <str>] [contentlen <u32>] [status <u8>] [meta <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `hosthdr` `example.test`, `path` `/`.
481. **`systat`** (TCP/UDP `11`, RFC 866 (https://datatracker.ietf.org/doc/html/rfc866) — Active Users (SYSTAT)): `systat [response <str>] [user <str>] [tty <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `response` `alice    pts/0   10.0.0.1\r\n`, `user` `alice`, `tty` `pts/0`.
482. **`talk`** (UDP `517`, BSD 4.2 talkd(8) (https://man.openbsd.org/talkd.8) — BSD Talk v1 Control Protocol): `talk [msgtype <u8>] [answer <u8>] [idnum <u32>] [ansaddr <ip>] [ctladdr <ip>] [pid <u32>] [luser <str>] [ruser <str>] [rtty <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `1`, `ansaddr` `10.0.0.1`, `ctladdr` `10.0.0.1`, `pid` `1000`, `luser` `alice`, `ruser` `bob`, `rtty` `pts/0`.
483. **`tpkt`** (TCP `102`, RFC 1006 — RFC 1006 TPKT ISO-on-TCP Header): `tpkt [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
484. **`userlog`** (UDP `45224`, H3C/Huawei UserLog binary NAT/flow export (Wireshark packet-userlog.c) — H3C/Huawei UserLog Telemetry): `userlog [version <u8>] [logtype <u8>] [count <u16>] [timestamp <u32>] [proto <u8>] [srcip <ip>] [dstip <ip>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `logtype` `1`, `count` `1`, `srcip` `0.0.0.0`, `dstip` `0.0.0.0`.
485. **`uucp`** (TCP `540`, IANA Port 540 / Taylor UUCP g-protocol spec (https://www.airs.com/ian/uucp-doc/) — UUCP Network Daemon (uucpd)): `uucp [shere] [system <str>] [protocol <str>] [login <str>] [password <str>] [command <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `shere` `True`, `system` `node1`, `protocol` `g`.
486. **`wtls`** (UDP `2949`, OMA/WAP WTLS Specification (WAP-261-WTLS, UDP 2949/9202-9203) — WAP Wireless Transport Layer Security (WTLS)): `wtls [rectype <u8>] [flags <u8>] [reclength <u16>] [recseq <u16>] [reccipher <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `rectype` `1`, `reclength` `4`, `data` `00000000`.
487. **`ziop`** (UDP `45228`, OMG CORBA ZIOP 1.0 Specification (formal/2011-11-04) — CORBA Zipped Inter-ORB Protocol (ZIOP)): `ziop [magic <str>] [giopmaj <u8>] [giopmin <u8>] [flags <u8>] [msgtype <u8>] [msgsize <u32>] [compid <u16>] [origlen <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `ZIOP`, `giopmaj` `1`, `giopmin` `2`, `msgsize` `12`.
488. **`zrtp`** (UDP `45229`, RFC 6189 (ZRTP: Media Path Key Agreement for Unicast SRTP) — ZRTP Media Path Key Negotiation (RFC 6189)): `zrtp [version <u8>] [sequence <u16>] [cookie <str>] [sourceid <u32>] [msgtype <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `sequence` `1`, `cookie` `ZRTP`, `data` `000000000000000000000000`.
489. **`ntske`** (TCP `4460`, RFC 8915 Network Time Security Key Establishment (NTS-KE)): `ntske [alpn <str>] [sni <str>] [rectype <u16>] [critical] [nextproto <u16>] [aead <u16>] [rawrecord] [transport sctp|dccp|udplite]`.
   - Defaults: TLS ALPN `ntske/1`, `rawrecord` `false` (`rectype` `1`, `critical` `true`, `nextproto` `0` NTPv4, `aead` `15` AES-SIV-CMAC-256).
490. **`bhttp`** (TCP `80`, RFC 9292 Binary Representation of HTTP Messages (`message/bhttp`)): `bhttp [indeterminate] [response] [method <str>] [scheme <str>] [authority <str>] [path <str>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `scheme` `https`, `authority` `example.com`, `path` `/hello.txt`, `status` `200`, `indeterminate` `false`, `response` `false`.
491. **`ohttp`** (TCP `80`, RFC 9458 Oblivious HTTP (`message/ohttp-req`)): `ohttp [keyid <u8>] [kem <u16>] [kdf <u16>] [aead <u16>] [enc <hex>] [response] [keyconfig] [transport sctp|dccp|udplite]`.
   - Defaults: `keyid` `1`, `kem` `0x0020` (DHKEM X25519), `kdf` `0x0001` (HKDF-SHA256), `aead` `0x0001` (AES-128-GCM), `response` `false`, `keyconfig` `false`.
492. **`masque`** (TCP/UDP `443`, default TCP, RFC 9298 / RFC 9484 / RFC 9297 MASQUE CONNECT-UDP/IP proxy): `masque [mode <str>] [target <str>] [targetport <u16>] [hosthdr <str>] [contextid <u64>] [capsule <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `mode` `udp`, `target` `192.0.2.1`, `targetport` `443`, `hosthdr` `proxy.example`, `contextid` `0`, `capsule` `0`.
493. **`cose`** (TCP `80`, RFC 9052 CBOR Object Signing and Encryption (`application/cose`)): `cose [msgtype <str>] [alg <u8>] [payloadbytes <hex>] [sig <hex>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `sign1`, `alg` `7` (`-7` ES256), `payloadbytes` `"test"`.
494. **`derp`** (TCP `3340`, Tailscale DERP Wire Protocol): `derp [frametype <u8>] [serverkey <hex>] [upgrade] [transport sctp|dccp|udplite]`.
   - Defaults: `frametype` `1` (ServerKey), `upgrade` `false` (set `upgrade` for HTTP/1.1 `Upgrade: derp` handshake).
