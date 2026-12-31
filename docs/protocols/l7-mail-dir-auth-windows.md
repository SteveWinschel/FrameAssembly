---
title: "L7 Mail, Directory, Auth & Windows (97)"
description: "FrameAssembly v4.0.0 field-by-field reference for L7 Mail, Directory, Auth & Windows protocols (#495-591)."
---

Complete syntax, wire metadata, and optional modifiers for **97 protocols** (`495–591` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

495. **`smtp`** (TCP `25`): `smtp [ehlo "<domain?>"] [helo "<domain?>"] [mailfrom "<addr?>"] [rcptto "<addr?>"] [data] [quit] [cmd <str>] [param <str>] [code <u16>] [reply <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `25`, `EHLO` command (or `<code_u16> <reply>` server response, default `reply` `"OK"`); `ehlo`/`helo`/`mailfrom`/`rcptto` work bare or with a double-quoted argument.
496. **`imap`** (TCP `143`): `imap [tag <str>] [cmd <str>] [arg <str>] [status <str>] [response <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `143`, tagged client command `tag` `"A01"` `cmd` `"NOOP"` (or server reply with `status`/`response`).
497. **`pop3`** (TCP `110`): `pop3 [cmd <str>] [arg <str>] [ok] [err] [response <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `110`, client `cmd` `"USER"` (or `+OK` / `-ERR` server reply when `ok`/`err`/`response` is set).
498. **`ldap`** (TCP `389`, `transport tcp|udp|sctp|dccp|udplite` supported): `ldap [msgid <i32>] [bindreq] [bindres] [searchreq] [searchentry] [searchdone] [unbindreq] [basedn <str>] [filter <str>] [resultcode <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `389` (or UDP `389`), `searchreq`, `msgid` `1`, `basedn` `"dc=corp,dc=local"`, `filter` `"objectClass"`, `resultcode` `0`.
499. **`smb`** (TCP `445`, SMB2/3): `smb [negotiate] [sessionsetup] [treeconnect] [create] [treedisconnect] [command <str>] [status <u32>] [treeid <u32>] [sessionid <u64>] [msgid <u64>] [share <str>] [filename <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `445`, SMB2/3 `negotiate`, `status` `0`, `msgid` `0`, `treeid` `0`, `sessionid` `0`, `share` `"\\\\localhost\\IPC$"`, `filename` `"file.txt"`.
500. **`dcerpc`** (TCP `135`): `dcerpc [bind] [bindack] [bindnak] [request] [response] [fault] [altercontext] [msgtype <str>] [uuid <str>] [vers <str>] [opnum <u16>] [callid <u32>] [ctxid <u16>] [flags <u8>] [status <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `135`, DCE/RPC v5 `bind` to Endpoint Mapper UUID v`3.0`, `callid` `1`, `ctxid` `0`, `opnum` `0`, `flags` `0x03` (`PFC_FIRST_FRAG|PFC_LAST_FRAG`).
501. **`kpasswd`** (UDP/TCP `464`, default UDP): `kpasswd [request] [reply] [version <u16>] [resultcode <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `464` (or record-marked TCP `464` with `transport tcp`), `request`, `version` `0x0001`, `resultcode` `0`.
502. **`acme`** (TCP `80`, RFC 8555 — ACME Certificate Automation): `acme [method <str>] [endpoint <str>] [hosthdr <str>] [nonce <str>] [alg <str>] [status <u16>] [jwsbody <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `endpoint` `new-order`, `hosthdr` `ca.example.test`, `alg` `ES256`.
503. **`atsvc`** (UDP `135`, MS-TSCH §3.2.5.2 — MS-TSCH Legacy AT Task Scheduler): `atsvc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `1ff70682-0a51-30e8-076d-740be8cee98b`, `ifver` `1.0`, `opnum` `2`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
504. **`caldav`** (TCP `80`, RFC 4791 — CalDAV Calendaring Extensions): `caldav [method <str>] [uri <str>] [hosthdr <str>] [depth <str>] [calendar <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `REPORT`, `uri` `/calendars/alice/home/`, `hosthdr` `cal.example.test`, `depth` `1`, `calendar` `home`.
505. **`carddav`** (TCP `80`, RFC 6352 — CardDAV vCard Extensions): `carddav [method <str>] [uri <str>] [hosthdr <str>] [depth <str>] [addressbook <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `REPORT`, `uri` `/addressbooks/alice/contacts/`, `hosthdr` `card.example.test`, `depth` `1`, `addressbook` `contacts`.
506. **`cdsclerk`** (UDP `135`, OSF DCE 1.1 Directory Services — DCE CDS Clerk Server Calls): `cdsclerk [ifuuid <str>] [ifver <str>] [opnum <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `257df1c9-c6d3-11ca-8554-08002b1c8f1f`, `ifver` `1.0`.
507. **`cdssolicit`** (UDP `135` — DCE CDS Solicitation Protocol): `cdssolicit [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `d5579459-8bca-11ca-b771-08002b1c8f1f`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
508. **`clusapi`** (UDP `135`, MS-CMRP — MS-CMRP Failover Cluster API): `clusapi [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `b97db8b2-4c63-11cf-bff6-08002be23f2f`, `ifver` `2.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
509. **`conv`** (UDP `135`, C706 — DCE/RPC Conversation Manager): `conv [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `333a2276-0000-0000-0d00-00809c000000`, `ifver` `3.0`, `opnum` `2`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
510. **`crl`** (TCP `80`, RFC 5280 §5 — X.509 Certificate Revocation List): `crl [method <str>] [uri <str>] [hosthdr <str>] [status <u16>] [crlder "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `uri` `/ca/root.crl`, `hosthdr` `crl.example.test`.
511. **`dap`** (TCP `102`, ITU-T X.511 / X.519 — ITU-T X.511 / X.519 DAP): `dap [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
512. **`dcomoxid`** (UDP `135`, MS-DCOM §3.1.2.5.2 — MS-DCOM OXID Resolver): `dcomoxid [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `99fcfec4-5260-101b-bbcb-00aa0021347a`, `ifver` `0.0`, `opnum` `5`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
513. **`disp`** (TCP `102`, ITU-T X.525 / X.519 — ITU-T X.525 / X.519 DISP): `disp [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
514. **`dnscrypt`** (UDP `8443`, DNSCrypt v2 Protocol): `dnscrypt [magic "<hex>"] [clientpk "<hex>"] [nonce "<hex>"] [boxdata "<hex>"] [esversion <u16>] [serialno <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `322e646e73637279`, 32-byte `clientpk` (`00..1f`), 12-byte `nonce` (`00..0b`), 16-byte zero `boxdata` (`esversion` `1`, `serialno` `0` when cert trailer is set).
515. **`dnsserverrpc`** (UDP `135`, MS-DNSP — MS-DNSP DNS Server Management RPC): `dnsserverrpc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `50abc2a4-574d-40b3-9d66-ee4fd5fba076`, `ifver` `5.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
516. **`dop`** (TCP `102`, ITU-T X.501 / X.519 — ITU-T X.501 / X.519 DOP): `dop [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
517. **`doq`** (UDP `853`, RFC 9250 — DNS over QUIC): `doq [quicver <u32>] [dcid "<hex>"] [scid "<hex>"] [pktnum <u32>] [sni <str>] [alpn <str>] [qname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `quicver` `1`, `dcid` `0102030405060708`, `alpn` `doq`.
518. **`dot`** (TCP `853`, RFC 7858 — DNS over TLS): `dot [sni <str>] [alpn <str>] [recordversion <u16>] [handshakeversion <u16>] [ciphersuite <u16>] [qname <str>] [qtype <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `sni` `dns.example.test`, `alpn` `dot`, `recordversion` `769`, `handshakeversion` `771`, `ciphersuite` `4865`.
519. **`drsuapi`** (UDP `135`, MS-DRSR — MS-DRSR Active Directory Replication): `drsuapi [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `e3514235-4b06-11d1-ab04-00c04fc2dcd2`, `ifver` `4.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
520. **`dsp`** (TCP `102`, ITU-T X.518 / X.519 — ITU-T X.518 / X.519 DSP): `dsp [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
521. **`dssetup`** (UDP `135`, MS-DSSP — MS-DSSP Directory Services Setup): `dssetup [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `3919286a-b10c-11d0-9ba8-00c04fd92ef5`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
522. **`dtpt`** (TCP `5721`, Microsoft ActiveSync DTPT Protocol — Microsoft DeskTop PassThrough Protocol): `dtpt [version <u8>] [msgtype <u8>] [flags <u16>] [sessionid <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgtype` `9`.
523. **`dvcs`** (TCP `80`, RFC 3029 — Data Validation & Certification Server): `dvcs [method <str>] [uri <str>] [hosthdr <str>] [status <u16>] [reqder "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/dvcs`, `hosthdr` `dvcs.example.test`, `reqder` `3005020101020100`.
524. **`efsrpc`** (UDP `135`, MS-EFSR — MS-EFSR Encrypting File System RPC): `efsrpc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `c681d488-d850-11d0-8c52-00c04fd90f7e`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
525. **`emsmdb`** (UDP `135`, MS-OXCRPC — MS-OXCRPC Exchange Store): `emsmdb [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `a4f1db00-ca47-1067-b31f-00dd010662da`, `ifver` `0.81`, `opnum` `1`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
526. **`epm`** (UDP `135`, C706 / MS-RPCE — DCE/RPC Endpoint Mapper v3): `epm [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `e1af8308-5d1f-11c9-91a4-08002b14a0fa`, `ifver` `3.0`, `opnum` `5`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
527. **`epm4`** (UDP `135`, C706 / MS-RPCE — DCE/RPC Endpoint Mapper v4): `epm4 [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `e1af8308-5d1f-11c9-91a4-08002b14a0fa`, `ifver` `4.0`, `opnum` `5`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
528. **`est`** (TCP `80`, RFC 7030 — Enrollment over Secure Transport): `est [method <str>] [op <str>] [label <str>] [hosthdr <str>] [contenttype <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `op` `cacerts`, `hosthdr` `est.example.test`.
529. **`eventlog`** (UDP `135`, MS-EVEN — MS-EVEN Windows Event Log): `eventlog [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `82273fdc-e32a-18c3-3f78-827929dc23ea`, `ifver` `0.0`, `opnum` `2`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
530. **`eventlog6`** (UDP `135`, MS-EVEN6 — MS-EVEN6 Windows Event Log v6): `eventlog6 [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `f6beaff7-1e19-4fbb-9f8f-b89e2018337c`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
531. **`fortinetsso`** (UDP `8000`, Fortinet FSSO Collector Agent Protocol — Fortinet Single Sign-On): `fortinetsso [length <u16>] [timestamp <u32>] [clientip <ip>] [payloadlen <u16>] [userstr <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `28`, `timestamp` `1700000000`, `clientip` `10.0.0.1`, `payloadlen` `16`, `userstr` `user/domain/grp`.
532. **`frsapi`** (UDP `135`, MS-FRS1 — MS-FRS1 File Replication API): `frsapi [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `d049b186-814f-11d1-9a3c-00c04fc9b232`, `ifver` `1.1`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
533. **`frsrpc`** (UDP `135`, MS-FRS1 — MS-FRS1 File Replication Service): `frsrpc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `f5cc59b4-4264-101a-8c59-08002b2f8426`, `ifver` `1.1`, `opnum` `3`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
534. **`frstrans`** (UDP `135`, MS-FRS2 — MS-FRS2 DFS Replication Transport): `frstrans [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `897e2e5f-93f3-4376-9c9c-fd2277495c27`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
535. **`fsrvp`** (UDP `135`, MS-FSRVP — MS-FSRVP File Server Remote VSS): `fsrvp [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `a8e0653c-2744-4389-a61d-7373df8b2292`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
536. **`hkp`** (TCP `11371`, draft-shaw-openpgp-hkp-00 — OpenPGP HTTP Keyserver Protocol): `hkp [method <str>] [op <str>] [search <str>] [options <str>] [fingerprint] [hosthdr <str>] [status <u16>] [keytext <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `op` `get`, `search` `0x0123456789ABCDEF`, `hosthdr` `keys.example.test`.
537. **`icpr`** (UDP `135`, MS-ICPR — MS-ICPR Certificate Enrollment RPC): `icpr [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `91ae6020-9e3c-11cf-8d7c-00aa00c091be`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
538. **`idispatch`** (UDP `135`, MS-OAUT — MS-OAUT DCOM IDispatch): `idispatch [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `00020400-0000-0000-c000-000000000046`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
539. **`initshutdown`** (UDP `135`, MS-RSP §3.1.4.2 — MS-RSP InitShutdown Interface): `initshutdown [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `894de0c0-0d5b-11d2-a932-0080c713ef82`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
540. **`iprovclass`** (UDP `135`, MS-DCOM — MS-DCOM IProvideClassInfo): `iprovclass [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `b196b283-bab4-101a-b69c-00aa00341d07`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
541. **`iremotewinspool`** (UDP `135`, MS-PAR, UUID 76f03f96-cdfd-44fc-a22c-64950a001209 — MS-PAR IRemoteWinspool Print Spooler): `iremotewinspool [ifuuid <str>] [ifver <str>] [opnum <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `76f03f96-cdfd-44fc-a22c-64950a001209`, `ifver` `1.0`.
542. **`iremunknown`** (UDP `135`, MS-DCOM §3.1.1.5.6 — MS-DCOM IRemUnknown): `iremunknown [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `00000131-0000-0000-c000-000000000046`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
543. **`iremunknown2`** (UDP `135`, MS-DCOM §3.1.1.5.7 — MS-DCOM IRemUnknown2): `iremunknown2 [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `00000143-0000-0000-c000-000000000046`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
544. **`isystemactivator`** (UDP `135`, MS-DCOM — DCOM ISystemActivator Resolver): `isystemactivator [ifuuid <str>] [ifver <str>] [opnum <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `000001a0-0000-0000-c000-000000000046`, `ifver` `0.0`.
545. **`itypeinfo`** (UDP `135`, MS-OAUT — MS-OAUT DCOM ITypeInfo): `itypeinfo [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `00020401-0000-0000-c000-000000000046`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
546. **`iwbem`** (UDP `135`, MS-WMI §3.1.4.1 — MS-WMI IWbemLevel1Login): `iwbem [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `f309ad18-d86a-11d0-a075-00c04fb68820`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
547. **`iwbemcid`** (UDP `135`, MS-WMI — MS-WMI IWbemLoginClientID): `iwbemcid [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `d4781cd6-e5d3-44df-ad94-930efe48a887`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
548. **`iwbemcidx`** (UDP `135`, MS-WMI — MS-WMI IWbemLoginClientIDEx): `iwbemcidx [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `9f6c78ef-fce5-42fa-abea-3e7df91921dc`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
549. **`iwbemservices`** (UDP `135`, MS-WMI §3.1.4.3 — MS-WMI IWbemServices): `iwbemservices [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `9556dc99-828c-11cf-a37e-00aa003240c7`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
550. **`jmap`** (TCP `80`, RFC 8620 — JSON Meta Application Protocol): `jmap [method <str>] [uri <str>] [hosthdr <str>] [using <str>] [callname <str>] [callid <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/jmap/`, `hosthdr` `jmap.example.test`, `using` `urn:ietf:params:jmap:core`, `callname` `Core/echo`, `callid` `c1`.
551. **`lsarpc`** (UDP `135`, MS-LSAD — MS-LSAD Local Security Authority): `lsarpc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `12345778-1234-abcd-ef00-0123456789ab`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
552. **`mapi`** (UDP `135`, MS-OXCRPC, UUID a4f1db00-ca47-1067-b31f-00dd010662da — Microsoft Exchange MAPI): `mapi [ifuuid <str>] [ifver <str>] [opnum <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `a4f1db00-ca47-1067-b31f-00dd010662da`, `ifver` `0.0`.
553. **`mdssvc`** (UDP `135`, Samba MDSSVC / Spotlight RPC — MS-WSP Spotlight Metadata Search RPC): `mdssvc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `885d85fb-c754-4062-a0e7-6872ce0064f4`, `ifver` `2.0`, `opnum` `3`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
554. **`messenger`** (UDP `135` — MS-MSRP Messenger Service RPC): `messenger [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `5a7b91f8-ff00-11d0-a9b2-00c04fb6e6fc`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
555. **`mgmt`** (UDP `135`, C706 / MS-RPCE — DCE/RPC Remote Management): `mgmt [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `afa8bd80-7d8a-11c9-bef4-08002b102989`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
556. **`netdfs`** (UDP `135`, MS-DFSNM — MS-DFSNM DFS Namespace Management): `netdfs [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4fc742e0-4a10-11cf-8273-00aa004ae64f`, `ifver` `3.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
557. **`netlogon`** (UDP `135`, MS-NRPC — MS-NRPC Netlogon Remote Protocol): `netlogon [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `12345678-1234-abcd-ef00-01234567cffb`, `ifver` `1.0`, `opnum` `4`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
558. **`nspi`** (UDP `135`, MS-OXNSPI — MS-OXNSPI Exchange Address Book): `nspi [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `f5cc5a18-4264-101a-8c59-08002b2f8426`, `ifver` `56.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
559. **`odoh`** (TCP `80`, RFC 9230 — Oblivious DNS over HTTPS): `odoh [method <str>] [uri <str>] [hosthdr <str>] [msgtype <u8>] [keyid "<hex>"] [encrypted "<hex>"] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/dns-query`, `hosthdr` `odoh.example.test`, `msgtype` `1`, `keyid` `01020304`, `encrypted` `aabbccdd`.
560. **`opsi`** (TCP `4002` — Open Policy Service Interface): `opsi [major <u8>] [minor <u8>] [opcode <u8>] [hook <u8>] [length <u16>] [sessionid <u16>] [username <str>] [nasip <ip>] [transport sctp|dccp|udplite]`.
   - Defaults: `major` `1`, `opcode` `1`, `length` `8`, `nasip` `0.0.0.0`.
561. **`pnp`** (UDP `135`, MS-PNPR — MS-PNPR Plug and Play RPC): `pnp [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `8d9f4e40-a03d-11ce-8f69-08003e30051b`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
562. **`radsec`** (TCP `2083`, RFC 6614 — RADIUS over TLS): `radsec [sni <str>] [alpn <str>] [recordversion <u16>] [handshakeversion <u16>] [ciphersuite <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `sni` `aaa.example.test`, `alpn` `radius/tls`, `recordversion` `769`, `handshakeversion` `771`, `ciphersuite` `4865`.
563. **`rdaclif`** (UDP `135` — DCE Directory ACL Interface): `rdaclif [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `47b33331-8000-0000-0d00-01dc6c000000`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
564. **`remact`** (UDP `135`, MS-DCOM §3.1.2.5.3 — MS-DCOM IRemoteActivation): `remact [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4d9f4ab8-7d1c-11cf-861e-0020af6e7c57`, `ifver` `0.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
565. **`rexec`** (TCP `512`, BSD rexec Protocol — BSD Remote Process Execution Protocol): `rexec [stderrport <str>] [username <str>] [password <str>] [command <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `stderrport` `0`, `username` `alice`, `password` `secret`, `command` `id`.
566. **`rfr`** (UDP `135`, MS-OXCRPC / MS-OXDSCLI — MS-OXCRPC Exchange Referral): `rfr [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `1544f5e0-613c-11d1-93df-00c04fd7bd09`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
567. **`rpcecho`** (UDP `135`, Samba librpc/idl/echo.idl — Samba RPC Echo Test Interface): `rpcecho [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `60a15ec5-4de8-11d7-a637-005056a20182`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
568. **`rras`** (UDP `135`, MS-RRASM — MS-RRASM Routing & Remote Access RPC): `rras [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `20610036-fa22-11cf-9823-00a0c911e5df`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
569. **`rsacct`** (UDP `135`, OSF DCE Security Registry — DCE Registry Server Account): `rsacct [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4c878280-2000-0000-0d00-028714000000`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
570. **`rsmisc`** (UDP `135`, OSF DCE Security Registry — DCE Registry Server Misc): `rsmisc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4c878280-5000-0000-0d00-028714000000`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
571. **`rspgo`** (UDP `135`, OSF DCE Security Registry — DCE Registry Server PGO): `rspgo [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4c878280-3000-0000-0d00-028714000000`, `ifver` `1.0`, `opnum` `2`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
572. **`rsplcy`** (UDP `135`, OSF DCE Security Registry — DCE Registry Server Policy): `rsplcy [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4c878280-4000-0000-0d00-028714000000`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
573. **`samr`** (UDP `135`, MS-SAMR — MS-SAMR Security Account Manager): `samr [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `12345778-1234-abcd-ef00-0123456789ac`, `ifver` `1.0`, `opnum` `1`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
574. **`scep`** (TCP `80`, RFC 8894 — Simple Certificate Enrollment Protocol): `scep [method <str>] [operation <str>] [message <str>] [hosthdr <str>] [contenttype <str>] [status <u16>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `operation` `GetCACaps`, `hosthdr` `scep.example.test`.
575. **`scim`** (TCP `80`, RFC 7644 — SCIM 2.0 Identity Provisioning): `scim [method <str>] [resource <str>] [scimid <str>] [resfilter <str>] [hosthdr <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `resource` `Users`, `hosthdr` `idp.example.test`.
576. **`scvp`** (TCP `80`, RFC 5055 — Server-Based Certificate Validation Protocol): `scvp [method <str>] [uri <str>] [hosthdr <str>] [contenttype <str>] [status <u16>] [reqder "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/scvp`, `hosthdr` `scvp.example.test`, `contenttype` `application/scvp-cv-request`, `reqder` `3005020101020100`.
577. **`spoolss`** (UDP `135`, MS-RPRN — MS-RPRN Print Spooler Service): `spoolss [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `12345678-1234-abcd-ef00-0123456789ab`, `ifver` `1.0`, `opnum` `29`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
578. **`srvsvc`** (UDP `135`, MS-SRVS — MS-SRVS Server Service): `srvsvc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4b324fc8-1670-01d3-1278-5a47bf6ee188`, `ifver` `3.0`, `opnum` `21`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
579. **`svcctl`** (UDP `135`, MS-SCMR — MS-SCMR Service Control Manager): `svcctl [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `367abb81-9844-35f1-ad32-98f038001003`, `ifver` `2.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
580. **`tacacsudp`** (UDP `49`, RFC 1492 — Classic TACACS): `tacacsudp [version <u8>] [type <u8>] [nonce <u16>] [userlen <u8>] [passlen <u8>] [response <u8>] [reason <u8>] [destaddr <ip>] [destport <u16>] [username <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `0`, `type` `1`, `nonce` `1`, `destaddr` `10.0.0.1`, `response` `1`, `reason` `1`, `destport` `0`.
581. **`tapi`** (UDP `135`, MS-TRP — MS-TRP Telephony API RPC): `tapi [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `2f5f6520-ca46-1067-b319-00dd010662da`, `ifver` `1.0`, `opnum` `2`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
582. **`trksvr`** (UDP `135`, MS-DLTM — MS-DLTM Distributed Link Tracking Server): `trksvr [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `4da1c422-943d-11d1-acae-00c04fc2aa3f`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
583. **`tsch`** (UDP `135`, MS-TSCH §3.2.5.4 — MS-TSCH Task Scheduler Service): `tsch [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `86d35949-83c9-4044-b424-db363231fd0c`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
584. **`webdav`** (TCP `80`, RFC 4918 — WebDAV HTTP Extensions): `webdav [method <str>] [uri <str>] [hosthdr <str>] [depth <str>] [destination <str>] [overwrite <str>] [locktoken <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `PROPFIND`, `uri` `/dav/`, `hosthdr` `dav.example.test`, `depth` `1`.
585. **`winreg`** (UDP `135`, MS-RRP — MS-RRP Windows Remote Registry): `winreg [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `338cd001-2244-31f1-aaaa-900038001003`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
586. **`witness`** (UDP `135`, MS-SWN — MS-SWN SMB Witness Service): `witness [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `ccd8c074-d0e5-4a40-92b4-d074faa6ba28`, `ifver` `1.1`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
587. **`wkssvc`** (UDP `135`, MS-WKST — MS-WKST Workstation Service): `wkssvc [ifuuid <str>] [ifver <str>] [opnum <u16>] [ptype <u8>] [flags1 <u8>] [flags2 <u8>] [actid <str>] [objid <str>] [seqnum <u32>] [stubhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ifuuid` `6bffd098-a112-3610-9833-46c3f87e345a`, `ifver` `1.0`, `flags1` `32`, `actid` `11111111-2222-3333-4444-555555555555`, `objid` `00000000-0000-0000-0000-000000000000`, `seqnum` `1`.
588. **`x400p1`** (TCP `102`, ITU-T X.411 / X.419 — ITU-T X.411 X.400 P1 MTS Transfer): `x400p1 [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
589. **`x400p22`** (TCP `102`, ITU-T X.420 — ITU-T X.420 X.400 P22 IPM Object): `x400p22 [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
590. **`x400p3`** (TCP `102`, ITU-T X.411 / X.419 — ITU-T X.411 X.400 P3 MTS Access): `x400p3 [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
591. **`x400p7`** (TCP `102`, ITU-T X.413 / X.419 — ITU-T X.413 X.400 P7 MS Access): `x400p7 [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
