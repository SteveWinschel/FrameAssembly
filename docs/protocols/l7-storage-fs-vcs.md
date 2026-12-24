---
title: "L7 Storage, Filesystems & VCS (101)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Storage, Filesystems & VCS protocols (#592-692)."
---

Complete syntax, wire metadata, and optional modifiers for **101 protocols** (`592–692` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

592. **`nfs`** (TCP/UDP `2049`, default TCP): `nfs [compound] [xid <u32>] [vers <u32>] [proc <str>] [tag <str>] [path <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `2049` (or UDP `2049`), ONC-RPC Call `xid` `0x12345678`, NFS `vers` `4` (`compound` / `proc` `"lookup"`).
593. **`nbns`** (UDP `137`): `nbns [query] [register] [release] [refresh] [response] [group] [opcode <str>] [txid <u16>] [qname <str>] [nbtype <u8>] [qtype <str>] [scope <str>] [rdata <str>] [rcode <0..15>] [ansttl <u32>] [flags <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `137`, `query`, `txid` `0x1337`, `qname` `"WORKSTATION"`, `nbtype` `0x00`, `qtype` `0x0020` (`NB`), `ansttl` `300`.
594. **`rocev2`** (UDP `4791`): `rocev2 [read] [write] [opcode <str>] [pkey <u16>] [destqp <0..16777215>] [ackreq] [seqnum <0..16777215>] [addr <u64>] [key <u32>] [count <u32>] [status <u8>] [msgid <0..16777215>] [crc <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `4791`, `write` (`RC_RDMA_WRITE_ONLY`), `pkey` `0xffff`, `destqp` `2`, `seqnum` `1`, `addr` `0x1000`, `key` `0x1234`, auto-computed IBTA ICRC.
595. **`iscsi`** (TCP `3260`): `iscsi [login] [logout] [read] [write] [nop] [response] [data] [text] [cmd <str>] [opcode <u8>] [initiator <str>] [target <str>] [lun <u16>] [itt <u32>] [cmdsn <u32>] [statsn <u32>] [status <u8>] [flags <u8>] [offset <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `3260`, `login` BHS (48 B), `itt` `1`, `cmdsn` `1`, `statsn` `0`, `lun` `0`, `status` `0`.
596. **`nvmetcp`** (TCP `4420`): `nvmetcp [icreq] [icresp] [read] [write] [response] [h2cdata] [c2hdata] [r2t] [msgtype <str>] [cmd <str>] [opcode <u8>] [nsid <u32>] [qid <u16>] [reqid <u16>] [flags <u8>] [status <u16>] [offset <u32>] [count <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `4420`, `icreq` (or CapsuleCmd `read` when `opcode`/`nsid` is set), `reqid` `1`, `nsid` `1`, `qid` `1`, `count` `8`.
597. **`nbss`** (TCP `139`, RFC 1001/1002): `nbss [sessionreq] [posresp] [negresp] [retarget] [keepalive] [message] [calledname <str>] [callingname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `139`, `sessionreq` (`0x81`), `calledname` `"SERVER"`, `callingname` `"CLIENT"`.
598. **`nbdgm`** (UDP `138`, RFC 1001/1002): `nbdgm [directunique] [directgroup] [broadcast] [error] [queryreq] [dgmid <u16>] [srcname <str>] [dstname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `138`, `directunique`, `dgmid` `1`, `srcname` `"WORKSTATION"`, `dstname` `"SERVER"`.
599. **`smb1`** (TCP `445`, CIFS): `smb1 [negotiate] [sessionsetup] [treeconnect] [echo] [trans2] [response] [ntstatus <u32>] [tid <u16>] [uid <u16>] [mid <u16>] [dialect <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `445`, `negotiate`, `ntstatus` `0`, `tid` `0`, `uid` `0`, `mid` `1`, `dialect` `"NT LM 0.12"`.
600. **`cql`** (TCP `9042`, Cassandra CQL v4): `cql [options] [supported] [startup] [ready] [result] [authresponse] [streamid <u16>] [query "<cql?>"] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `9042`, CQL v4 `options` (`query` works bare or with a double-quoted CQL string, default `"SELECT * FROM system.local"`), `streamid` `0`.
601. **`drda`** (TCP `446`, IBM Db2 DDM/EBCDIC): `drda [excsat] [excsatrd] [accsec] [secchk] [accrdb] [correlid <u16>] [srvnam <str>] [rdbnam <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `446`, `excsat` (`0x1041`), `correlid` `1`, EBCDIC `rdbnam` `"SAMPLE"`.
602. **`p9`** (TCP `564`, 9P2000.L): `p9 [tversion] [rversion] [tattach] [rattach] [twalk] [rwalk] [treaddir] [tag <u16>] [fid <u32>] [msize <u32>] [version <str>] [uname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `564`, `tversion` (`tag` `0xffff`; `1` on other messages), `msize` `8192`, `version` `"9P2000.L"`, `fid` `1`, `uname` `"root"`.
603. **`isns`** (TCP `3205`, `transport tcp|udp|sctp|dccp|udplite` supported): `isns [devattrreg] [devattrqry] [devgetnext] [scn] [response] [txid <u16>] [iscsiname <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `3205` (or UDP `3205`), `devattrqry`, `txid` `1`, `iscsiname` `"iqn.2026-01.org.example:target1"`.
604. **`bjnp`** (UDP `8611`, Canon BJNP Protocol (UDP 8611-8614) — Canon BJNP Printing/Scanning Protocol): `bjnp [magic <str>] [devtype <u8>] [cmdcode <u8>] [discover] [printjob] [getstatus] [response] [seqno <u16>] [sessionid <u16>] [paylen <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `BJNP`, `devtype` `2`, `cmdcode` `1`, `seqno` `0`, `sessionid` `1`, `paylen` `0`.
605. **`cvspserver`** (TCP `2401`, CVS Client/Server Protocol Spec (TCP 2401) — CVS Password Server Protocol (cvspserver)): `cvspserver [command <str>] [auth] [verify] [root <str>] [username <str>] [password <str>] [validresp <str>] [directory <str>] [entry <str>] [argument <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `BEGIN AUTH REQUEST`.
606. **`artemis`** (TCP `5445`, Apache ActiveMQ Artemis Core Wire Protocol (TCP 5445) — Apache ActiveMQ Artemis Core Protocol): `artemis [length <u32>] [pkttype <u8>] [ping] [channelid <u64>] [ttlval <u64>] [sessionname <str>] [queue <str>] [username <str>] [password <str>] [clientid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `9`, `pkttype` `0x47`, `channelid` `0`, `ttlval` `0`.
607. **`dlsw`** (TCP/UDP `2065`, RFC 1795 / RFC 2166 (DLSw v1/v2) — Data Link SWitching): `dlsw [version <u8>] [hdrlen <u8>] [remotedlc <u32>] [remotedlcpid <u32>] [msgtype <u8>] [flowctrl <u8>] [protoid <u8>] [hdrnum <u8>] [largestframe <u8>] [sspflags <u8>] [priority <u8>] [targetmac <mac>] [originmac <mac>] [originsap <u8>] [targetsap <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `version` `49`, `hdrlen` `72`, `targetmac` `00:00:00:00:00:00`, `originmac` `00:00:00:00:00:00`.
608. **`dlm3`** (TCP `21064`, Linux Kernel DLM v3 (TCP/SCTP 21064) — Linux Distributed Lock Manager v3): `dlm3 [majorver <u16>] [minorver <u16>] [lockspace <u32>] [nodeid <u32>] [cmd <u8>] [pad <u8>] [msgtype <u32>] [dstnodeid <u32>] [pid <u32>] [lkid <u32>] [remid <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `majorver` `3`, `lockspace` `1`, `nodeid` `1`, `cmd` `1`, `msgtype` `1`, `dstnodeid` `2`.
609. **`gdsdb`** (TCP `3050`, Firebird / InterBase Wire Protocol (TCP 3050) — Firebird SQL Database Remote Protocol): `gdsdb [opcode <u32>] [protocolver <u32>] [arch <u32>] [conntype <u32>] [objhandle <u32>] [path <str>] [username <str>] [dialect <u32>] [sqltext <str>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `3`, `protocolver` `10`, `arch` `4`, `conntype` `2`, `dialect` `3`.
610. **`epmd`** (TCP `4369`, Erlang/OTP EPMD Distribution Protocol (TCP 4369) — Erlang Port Mapper Daemon): `epmd [msgtype <u8>] [result <u8>] [portno <u16>] [nodetype <u8>] [protocol <u8>] [disthigh <u16>] [distlow <u16>] [nodename <str>] [creation <u16>] [edata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `110`, `nodetype` `77`, `disthigh` `5`, `distlow` `5`, `creation` `1`.
611. **`jdwp`** (TCP `9009`, Oracle JDWP Spec — Java Debug Wire Protocol): `jdwp [handshake] [cmdpkt] [replypkt] [id <u32>] [cmdset <u8>] [cmd <u8>] [errcode <u16>] [data "<hex>"] [flags <u8>] [versioncmd] [transport sctp|dccp|udplite]`.
   - Defaults: `handshake` `True`, `id` `1`, `cmdset` `1`, `cmd` `1`.
612. **`kt`** (TCP `1978`, Kyoto Tycoon Binary Wire Protocol — Kyoto Tycoon Binary Protocol): `kt [replication] [playscript] [setbulk] [removebulk] [getbulk] [magic <u8>] [flags <u32>] [ts <u64>] [sid <u32>] [key <str>] [value <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `replication` `True`, `magic` `177`.
613. **`ndmp`** (TCP `10000`, SNIA NDMP v4 Specification — Network Data Management Protocol (NDMP)): `ndmp [ndmpver <u32>] [msgtype <u32>] [message <u32>] [ndmpseq <u32>] [timestamp <u32>] [replyseq <u32>] [error <u32>] [reason <u32>] [lastfrag] [textreason <str>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ndmpver` `4`, `message` `1282`, `ndmpseq` `1`, `timestamp` `1700000000`, `lastfrag` `True`.
614. **`nbd`** (TCP `10809`, NBD Protocol Specification (IANA TCP 10809) — Network Block Device (NBD)): `nbd [mode <str>] [hsflags <u16>] [optcode <u32>] [reqtype <u16>] [cmdflags <u16>] [handle <u64>] [offset <u64>] [datalen <u32>] [error <u32>] [exportname <str>] [datahex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `mode` `newstyle`, `hsflags` `1`, `optcode` `1`, `handle` `1`.
615. **`dsi`** (TCP `548`, Apple Filing Protocol Reference — DSI Framing (TCP 548) — Apple Data Stream Interface (DSI)): `dsi [dsiflags <u8>] [dsicmd <u8>] [reqid <u16>] [erroff <u32>] [totallen <u32>] [reserved <u32>] [attnquantum <u32>] [serverquantum <u32>] [bodyhex "<hex>"] [reply] [transport sctp|dccp|udplite]`.
   - Defaults: `dsicmd` `3`, `reqid` `1`.
616. **`afp`** (TCP `548`, Apple Filing Protocol Specification v3.4 (over DSI TCP 548) — Apple Filing Protocol (AFP over DSI)): `afp [afpcmd <u8>] [afppad <u8>] [dsiflags <u8>] [dsicmd <u8>] [reqid <u16>] [erroff <u32>] [volid <u16>] [did <u32>] [fork <u16>] [bitmap <u16>] [bodyhex "<hex>"] [reply] [transport sctp|dccp|udplite]`.
   - Defaults: `afpcmd` `16`, `dsicmd` `2`, `reqid` `1`.
617. **`ncp`** (TCP `524`, Novell NetWare Core Protocol (NCP-over-TCP, IANA 524) — NetWare Core Protocol (NCP over TCP)): `ncp [magic <str>] [ncpver <u32>] [replybuf <u32>] [ncptype <u16>] [ncpseq <u8>] [connlo <u8>] [task <u8>] [connhi <u8>] [func <u8>] [subfunc <u8>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `req`, `ncpver` `1`, `replybuf` `4096`, `ncptype` `4369`, `connlo` `255`, `connhi` `255`.
618. **`rsync`** (TCP `873`, rsync daemon protocol (IANA TCP 873) — RSYNC File Synchroniser Protocol): `rsync [kind <str>] [major <u32>] [minor <u32>] [module <str>] [motd <str>] [challenge <str>] [digest <str>] [errtext <str>] [user <str>] [crlf] [transport sctp|dccp|udplite]`.
   - Defaults: `kind` `greeting`, `major` `31`.
619. **`git`** (TCP `9418`, Git Pack Protocol / pkt-line (IANA TCP 9418) — Git Smart Protocol (git://)): `git [service <str>] [repo <str>] [targethost <str>] [gitver <u8>] [pktline <str>] [flush] [delim] [respend] [oid "<hex>"] [caps <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `service` `git-upload-pack`, `repo` `/repo.git`, `targethost` `example.com`, `gitver` `2`.
620. **`distcc`** (TCP `3632`, distcc Wire Protocol v1-v3 (IANA TCP 3632) — distcc Distributed Compiler Protocol): `distcc [distver <u32>] [cdir <str>] [argc <u32>] [argv <str>] [arg1 <str>] [arg2 <str>] [doti <str>] [response] [status <u32>] [serr <str>] [sout <str>] [doto "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `distver` `1`, `cdir` `/tmp`, `argc` `1`, `argv` `gcc`, `doti` `abcd`.
621. **`bzr`** (TCP `4155`, Bazaar (bzr) Smart Server Protocol v3 (IANA TCP 4155) — Bazaar Smart Protocol): `bzr [banner <str>] [headers <str>] [bodykind <str>] [arg <str>] [branch <str>] [bzrver <u8>] [isresp] [bytelen <u32>] [bodydata "<hex>"] [endmarker] [transport sctp|dccp|udplite]`.
   - Defaults: `banner` `bzr message 3 (bzr 1.6)`, `headers` `de`, `bodykind` `o`, `arg` `1`, `bzrver` `3`, `endmarker` `True`.
622. **`rx`** (UDP `7000`, Transarc/OpenAFS Rx RPC Specification (IANA UDP 7000-7009, 7021) — AFS/Rx RPC Protocol): `rx [epoch <u32>] [cid <u32>] [callnum <u32>] [rxseq <u32>] [serial <u32>] [rxtype <u8>] [rxflags <u8>] [userstatus <u8>] [secindex <u8>] [serviceid <u16>] [bufspace <u16>] [reason <u8>] [abortcode <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `epoch` `1`, `cid` `4`, `callnum` `1`, `serial` `1`, `rxtype` `4`, `bufspace` `10`, `reason` `1`.
623. **`afs`** (UDP `7003`, OpenAFS / Transarc AFS-3 RPC Specification (UDP 7000-7009, 7021) — Andrew File System (AFS over Rx)): `afs [opcode <u32>] [serviceid <u16>] [volid <u32>] [voltype <u32>] [epoch <u32>] [cid <u32>] [callnum <u32>] [rxseq <u32>] [serial <u32>] [rxflags <u8>] [secindex <u8>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `503`, `serviceid` `52`, `volid` `536870912`, `epoch` `1694498817`, `cid` `4`, `callnum` `1`, `rxseq` `1`, `serial` `1`.
624. **`uftp4`** (UDP `1044`, UFTP v4 Protocol Specification (IANA UDP 1044) — UFTP v4 Multicast File Transfer): `uftp4 [func <u8>] [uftpseq <u16>] [srcid <u32>] [groupid <u32>] [groupinst <u8>] [grtt <u8>] [groupsize <u16>] [hlen <u8>] [flags <u8>] [robust <u8>] [cctype <u8>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `func` `1`, `uftpseq` `16`, `srcid` `167772161`, `groupid` `1`, `hlen` `10`, `robust` `20`.
625. **`uftp5`** (UDP `1044`, UFTP v5 Protocol Specification (IANA UDP 1044) — UFTP v5 Multicast File Transfer): `uftp5 [func <u8>] [uftpseq <u16>] [srcid <u32>] [groupid <u32>] [groupinst <u8>] [grtt <u8>] [groupsize <u16>] [hlen <u8>] [flags <u8>] [robust <u8>] [cctype <u8>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `func` `1`, `uftpseq` `16`, `srcid` `167772161`, `groupid` `1`, `hlen` `10`, `robust` `20`.
626. **`dblsp`** (TCP `17500`, Dropbox LAN Sync Protocol v1 (TCP 17500) — Dropbox LAN Sync Protocol): `dblsp [msgtype <u8>] [magic <u16>] [reclen <u16>] [major <u8>] [minor <u8>] [handshake] [appdata] [alert] [ccs] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `22`, `magic` `768`, `reclen` `16`, `major` `3`, `handshake` `True`, `bodyhex` `00000000000000000000000000000000`.
627. **`opafe`** (TCP `3245`, Intel Omni-Path Architecture Fabric Executive (TCP 3245-3248) — Intel Omni-Path Fabric Executive Header): `opafe [hdrver <u32>] [msglen <u32>] [oobmagic <u32>] [basever <u8>] [mgmtclass <u8>] [classver <u8>] [method <u8>] [status <u16>] [attrid <u16>] [attrmod <u32>] [tid <u64>] [madhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `hdrver` `65536`, `msglen` `128`.
628. **`cups`** (UDP `631`, CUPS Browsing Protocol (IANA UDP 631) — CUPS Browsing Protocol): `cups [ptype <u32>] [state <u8>] [uri <str>] [location <str>] [info <str>] [makemodel <str>] [lease <u32>] [jobcount <u32>] [accepting] [shared] [transport sctp|dccp|udplite]`.
   - Defaults: `ptype` `6`, `state` `3`, `uri` `ipp://10.0.0.1:631/printers/lp`, `location` `Lab`, `info` `Test Printer`, `makemodel` `Generic PostScript`, `accepting` `True`, `shared` `True`.
629. **`gearman`** (TCP `4730`, Gearman Binary Protocol Specification (IANA TCP 4730) — Gearman Job Server Protocol): `gearman [req] [res] [pkttype <u32>] [cando] [cantdo] [submitjob] [grabjob] [jobassign] [workcomplete] [workerid <str>] [funcname <str>] [jobhandle <str>] [uniqueid <str>] [errcode <str>] [datalen <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `pkttype` `1`, `funcname` `echo`, `datalen` `4`.
630. **`couchbase`** (TCP `11210`, Couchbase Server Data Service Binary Protocol (TCP 11210) — Couchbase Binary Protocol (Memcached Extended)): `couchbase [magic <u8>] [opcode <u8>] [keyname <str>] [valuebytes "<hex>"] [extrashex "<hex>"] [datatype <u8>] [vbucket <u16>] [statuscode <u16>] [opaque <u32>] [cas <u64>] [expiration <u32>] [docflags <u32>] [keylen <u16>] [bodylen <u32>] [selectbucket] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `128`, `keyname` `foo`, `opaque` `1`, `keylen` `3`, `bodylen` `3`.
631. **`aerospike`** (TCP `3000`, Aerospike Wire Protocol Docs (https://github.com/aerospike/aerospike-server) — Aerospike Wire Protocol): `aerospike [asver <u8>] [astype <u8>] [info <str>] [hdrsz <u8>] [info1 <u8>] [info2 <u8>] [resultcode <u8>] [namespace <str>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `asver` `2`, `astype` `1`, `info` `version`, `hdrsz` `22`.
632. **`beanstalkd`** (TCP `11300`, Beanstalkd Protocol Spec (https://raw.githubusercontent.com/beanstalkd/beanstalkd/master/doc/protocol.txt) — Beanstalkd Work Queue Protocol): `beanstalkd [command <str>] [tube <str>] [priority <u32>] [delay <u32>] [ttr <u32>] [jobid <u64>] [status <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `put`, `tube` `default`, `ttr` `60`, `jobid` `1`, `body` `hello`.
633. **`beegfs`** (TCP `8008`, BeeGFS Open-Source NetMessage Header (https://git.beegfs.com/pub/v7) — BeeGFS NetMessage Protocol): `beegfs [msglen <u32>] [msgtype <u16>] [targetid <u16>] [flags <u8>] [protomaj <u8>] [sequence <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msglen` `16`, `msgtype` `1`, `protomaj` `1`, `sequence` `1`.
634. **`bolt`** (TCP `7687`, Neo4j Bolt Protocol v5 Spec (https://neo4j.com/docs/bolt/current/bolt/) — Neo4j Bolt Graph Database Protocol): `bolt [magic <u32>] [ver1 <u32>] [ver2 <u32>] [ver3 <u32>] [ver4 <u32>] [sigbyte <u8>] [cypher <str>] [useragent <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `1616949271`, `ver1` `1029`, `ver2` `5`, `ver3` `4`.
635. **`bootparams`** (UDP `41012`, Sun Diskless Boot / IANA RPC 100026 — ONC-RPC Boot Parameters (bootparamd)): `bootparams [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100026`, `vers` `1`.
636. **`ceph`** (TCP `6789`, Ceph msgr1 Monitor/OSD Wire Protocol (TCP 6789/6800+) — Ceph Messenger v1 Protocol): `ceph [banner <str>] [tag <u8>] [nodeid <u64>] [nodetype <u8>] [nonce <u32>] [connectseq <u32>] [globalseq <u32>] [features <u64>] [hosttype <u32>] [serveraddr "<hex>"] [clientaddr "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `banner` `ceph v027\n`, `nodetype` `1`.
637. **`clickhouse`** (TCP `9000`, ClickHouse Native Protocol Docs (https://clickhouse.com/docs/en/native-protocol/basics) — ClickHouse Native TCP Protocol): `clickhouse [pktcode <u8>] [clientname <str>] [vermajor <u8>] [verminor <u8>] [revision <u32>] [database <str>] [user <str>] [password <str>] [sql <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `clientname` `clickhouse`, `vermajor` `23`, `verminor` `8`, `revision` `54412`, `database` `default`, `user` `default`.
638. **`ctdb`** (TCP `4379`, Samba CTDB Cluster Messaging Protocol (TCP 4379) — Samba Cluster TDB Protocol): `ctdb [length <u32>] [magic <u32>] [version <u32>] [generation <u32>] [opcode <u32>] [destnode <u32>] [srcnode <u32>] [reqid <u32>] [immediate <u32>] [dbid <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `44`, `magic` `1129595970`, `version` `1`, `reqid` `1`.
639. **`dblspdisc`** (UDP `17500`, Dropbox LAN Sync Discovery Protocol (UDP 17500 JSON) — Dropbox LAN Sync Discovery Protocol): `dblspdisc [hostint <u64>] [version <str>] [displayname <str>] [syncport <u16>] [namespaces <str>] [rawjson <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `hostint` `1`, `version` `1,8`, `syncport` `17500`, `namespaces` `1`.
640. **`fmp`** (UDP `41020`, EMC Celerra/VNX FMP Spec — ONC-RPC File Mapping Protocol (FMP)): `fmp [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `1001911`, `vers` `1`.
641. **`ftam`** (TCP `102`, ISO 8571 — ISO 8571 FTAM): `ftam [srcref <u16>] [dstref <u16>] [tpdusize <u8>] [srctsap "<hex>"] [dsttsap "<hex>"] [spdu <u8>] [appctx <str>] [abssyn <str>] [apduhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcref` `1`, `tpdusize` `10`, `srctsap` `0100`, `dsttsap` `0102`, `spdu` `13`.
642. **`glustercbk`** (TCP `24007`, GlusterFS XDR/ONC-RPC Spec — GlusterFS Callback RPC): `glustercbk [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `52743234`, `vers` `1`.
643. **`glusterdump`** (TCP `24007`, GlusterFS XDR/ONC-RPC Spec — GlusterFS Dump RPC): `glusterdump [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `123451501`, `vers` `1`, `proc` `1`.
644. **`glusterfs`** (TCP `24007`, GlusterFS XDR/ONC-RPC Spec — GlusterFS RPC Protocol): `glusterfs [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `1298437`, `vers` `330`.
645. **`glusterhnd`** (TCP `24007`, GlusterFS XDR/ONC-RPC Spec — GlusterFS Handshake RPC): `glusterhnd [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `14398633`, `vers` `1`.
646. **`glustermgmt`** (TCP `24007`, GlusterFS XDR/ONC-RPC Spec — GlusterD Management RPC): `glustermgmt [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `1238433`, `vers` `1`.
647. **`glusterpmap`** (TCP `24007`, GlusterFS XDR/ONC-RPC Spec — GlusterFS Portmap RPC): `glusterpmap [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `34123456`, `vers` `1`.
648. **`hdfs`** (TCP `8020`, Apache Hadoop IPC / HDFS NameNode RPC Protocol (TCP 8020) — Apache Hadoop HDFS RPC): `hdfs [version <u8>] [authtype <u8>] [seqno <u32>] [method <str>] [filename <str>] [owner <str>] [group <str>] [blocksize <u64>] [replication <u16>] [hostname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `4`.
649. **`hdfsdata`** (TCP `50010`, Apache Hadoop HDFS DataTransferProtocol (TCP 50010) — Apache Hadoop HDFS Data Transfer): `hdfsdata [version <u16>] [cmd <u8>] [blockid <u64>] [genstamp <u64>] [startoffset <u64>] [blocklen <u64>] [clientid <str>] [status <u16>] [checksumtype <u8>] [chunksize <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `17`, `cmd` `81`, `blockid` `1`, `genstamp` `1`, `blocklen` `4`, `clientid` `cli1`.
650. **`ifcp`** (TCP `3420`, RFC 4172 (TCP port 3420) — Internet Fibre Channel Protocol (iFCP)): `ifcp [sof <u32>] [eof <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `sof` `774778414`, `eof` `1094795585`.
651. **`ignite`** (TCP `10800`, Apache Ignite Binary Client Protocol (https://ignite.apache.org/docs/latest/thin-clients/binary-client-protocol) — Apache Ignite Thin Client Protocol): `ignite [optype <u8>] [vermajor <u16>] [verminor <u16>] [verpatch <u16>] [clientcode <u8>] [opcode <u16>] [reqid <u64>] [user <str>] [passwd <str>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `optype` `1`, `vermajor` `1`, `verminor` `7`, `clientcode` `2`.
652. **`influxline`** (TCP/UDP `8086`, InfluxDB v2/v3 Line Protocol (https://docs.influxdata.com/influxdb/v2/reference/syntax/line-protocol/) — InfluxDB Line Protocol (HTTP/UDP)): `influxline [method <str>] [org <str>] [bucket <str>] [precision <str>] [measurement <str>] [tags <str>] [fields <str>] [timestamp <u64>] [hosthdr <str>] [status <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `org` `acme`, `bucket` `metrics`, `precision` `s`, `measurement` `cpu`, `tags` `host=srv1`, `fields` `usage=42.5`, `timestamp` `1700000000`.
653. **`iwarpmpa`** (TCP `44120`, RFC 5044 (Marker PDU Aligned Framing for TCP Specification) — iWARP MPA): `iwarpmpa [isreply] [marker] [crc] [rejected] [enhanced] [revision <u8>] [ird <u16>] [ord <u16>] [privdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `revision` `1`.
654. **`klm`** (UDP `41009`, Sun KLM / IANA RPC 100020 — ONC-RPC Kernel Lock Manager (KLM)): `klm [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100020`, `vers` `1`.
655. **`laplink`** (TCP/UDP `1547`, Laplink Gold/PCsync Wire Protocol (IANA TCP/UDP 1547) — Laplink): `laplink [ident <u32>] [hostname <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `ident` `4278764032`.
656. **`nats`** (TCP `4222`, NATS Protocol Specification (https://docs.nats.io/reference/reference-protocols/nats-protocol) — NATS Client Protocol): `nats [command <str>] [subject <str>] [replyto <str>] [queue <str>] [sid <str>] [maxmsgs <u64>] [infojson <str>] [msgdata <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `PUB`, `subject` `orders.new`, `sid` `1`, `msgdata` `hello`.
657. **`netdump`** (UDP `6666`, Red Hat Linux Netdump Crash Dump Protocol (UDP 6666) — Linux Netdump Protocol): `netdump [magic <u64>] [seqnr <u32>] [command <u32>] [fromval <u32>] [toval <u32>] [code <u32>] [info <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `1234605616436508552`, `seqnr` `1`.
658. **`netsync`** (TCP `5253`, Monotone Netsync Wire Protocol (TCP 5253) — Monotone Netsync): `netsync [version <u8>] [command <u8>] [size <u32>] [role <u8>] [collection <str>] [keyname <str>] [errmsg <str>] [level <u32>] [compressed] [checksum <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `4`.
659. **`nfsacl`** (UDP `2049`, Sun Solaris NFSACL / IANA RPC 100227 — ONC-RPC NFS POSIX ACL (NFSACL)): `nfsacl [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100227`, `vers` `3`.
660. **`nfsauth`** (TCP `41014`, Sun Solaris NFSAUTH / IANA RPC 100231 — ONC-RPC NFS Authentication (NFSAUTH)): `nfsauth [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100231`, `vers` `1`.
661. **`nfsmount`** (UDP `41003`, RFC 1813 Appendix I / IANA RPC 100005 — ONC-RPC NFS Mount Service (mountd)): `nfsmount [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100005`, `vers` `3`.
662. **`nisplus`** (UDP `41019`, Sun ONC+ NIS+ / IANA RPC 100300 — ONC-RPC NIS+ Directory Service): `nisplus [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100300`, `vers` `3`.
663. **`nispluscb`** (UDP `41026`, Sun ONC+ NIS+ / IANA RPC 100301 — ONC-RPC NIS+ Callback): `nispluscb [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100301`, `vers` `1`.
664. **`nlm`** (UDP `41010`, RFC 1813 / Open Group XNFS NLM4 — ONC-RPC Network Lock Manager (NLMv4)): `nlm [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100021`, `vers` `4`.
665. **`nng`** (TCP `5557`, nanomsg SP TCP Transport RFC (https://raw.githubusercontent.com/nanomsg/nanomsg/master/rfc/sp-tcp-mapping-01.txt) — NNG / nanomsg Scalability Protocols (SP)): `nng [spmagic "<hex>"] [spproto <u16>] [spreserved <u16>] [msglen <u64>] [msgdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `spmagic` `00535000`, `spproto` `48`.
666. **`nsm`** (UDP `41011`, Open Group XNFS NSM / IANA RPC 100024 — ONC-RPC Network Status Monitor (statd)): `nsm [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100024`, `vers` `1`, `proc` `1`.
667. **`ocfs2`** (TCP `7777`, Linux kernel fs/ocfs2/cluster/tcp_internal.h (O2NET TCP 7777) — Oracle Cluster File System 2 (O2NET)): `ocfs2 [magic <u16>] [datalen <u16>] [msgtype <u16>] [pad <u16>] [sysstatus <u32>] [status <u32>] [key <u32>] [msgnum <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `64085`, `msgtype` `1`.
668. **`pcnfsd`** (UDP `41016`, Sun PC-NFS v2 / IANA RPC 150001 — ONC-RPC PC-NFS Daemon (pcnfsd)): `pcnfsd [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `150001`, `vers` `2`.
669. **`pulsar`** (TCP `6650`, Apache Pulsar Binary Protocol Spec (https://pulsar.apache.org/docs/developing-binary-protocol/) — Apache Pulsar Binary Protocol): `pulsar [totalsize <u32>] [cmdsize <u32>] [cmdtype <u8>] [protoversion <u32>] [clientver <str>] [topic <str>] [reqid <u64>] [seqid <u64>] [cmdpb "<hex>"] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `totalsize` `12`, `cmdsize` `8`, `cmdtype` `2`, `protoversion` `20`, `reqid` `1`, `cmdpb` `080212041a023130`.
670. **`rethinkdb`** (TCP `28015`, RethinkDB Driver Protocol Spec (https://rethinkdb.com/docs/writing-drivers/) — RethinkDB V1_0 Wire Protocol): `rethinkdb [magic <u32>] [protoversion <u8>] [authmethod <str>] [user <str>] [token <u64>] [queryjson <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `885177795`, `authmethod` `SCRAM-SHA-256`, `user` `admin`.
671. **`rexd`** (TCP `41025`, RFC 5531 / Sun rexd / IANA RPC 100017 — ONC-RPC Remote Execution (rexd)): `rexd [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100017`, `vers` `1`.
672. **`rquota`** (UDP `41007`, RFC 5531 / IANA RPC 100011 — ONC-RPC Remote Disk Quota (rquotad)): `rquota [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100011`, `vers` `1`, `proc` `1`.
673. **`rstat`** (UDP `41001`, RFC 5531 / IANA RPC 100001 — ONC-RPC Remote Statistics (rstatd)): `rstat [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100001`, `vers` `3`, `proc` `1`.
674. **`rusers`** (UDP `41024`, RFC 5531 / Sun rusersd / IANA RPC 100002 — ONC-RPC Remote Users (rusersd)): `rusers [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100002`, `vers` `2`, `proc` `2`.
675. **`rwall`** (UDP `41005`, RFC 5531 / IANA RPC 100008 — ONC-RPC Remote Wall (rwalld)): `rwall [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100008`, `vers` `1`, `proc` `2`.
676. **`sadmind`** (UDP `41015`, Sun Solstice Admin / IANA RPC 100232 — ONC-RPC Solstice Admin Daemon (sadmind)): `sadmind [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100232`, `vers` `10`.
677. **`serf`** (UDP `7946`, HashiCorp Serf / Memberlist Wire Spec (https://github.com/hashicorp/memberlist/blob/master/net.go) — HashiCorp Serf / Consul SWIM Gossip): `serf [msgtype <u8>] [seqno <u32>] [node <str>] [incarnation <u32>] [portnum <u16>] [raw "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `seqno` `1`, `node` `node1`, `incarnation` `1`, `portnum` `7946`.
678. **`sgimount`** (UDP `41018`, SGI IRIX Mount RPC — ONC-RPC SGI Mount Service): `sgimount [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `391004`, `vers` `1`.
679. **`slurm`** (TCP `6817`, Slurm Open-Source Protocol (https://github.com/SchedMD/slurm/blob/master/src/common/slurm_protocol_pack.c) — Slurm Workload Manager RPC Header): `slurm [version <u16>] [flags <u16>] [msgtype <u16>] [bodylen <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `9728`, `msgtype` `1008`.
680. **`solr`** (TCP `8983`, Apache Solr Reference Guide (https://solr.apache.org/guide/solr/latest/query-guide/common-query-parameters.html) — Apache Solr HTTP Query/Update API): `solr [method <str>] [core <str>] [handler <str>] [query <str>] [rows <u32>] [start <u32>] [wt <str>] [hosthdr <str>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `core` `gettingstarted`, `handler` `select`, `query` `*:*`, `rows` `10`, `wt` `json`, `hosthdr` `solr.example.test:8983`.
681. **`spray`** (UDP `41008`, RFC 5531 / IANA RPC 100012 — ONC-RPC Spray Benchmark (sprayd)): `spray [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100012`, `vers` `1`.
682. **`statnotify`** (UDP `41017`, Open Group XNFS NSM Callback — ONC-RPC NSM Callback (statnotify)): `statnotify [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `200048`, `vers` `1`.
683. **`stomp`** (TCP `61613`, STOMP 1.2 Specification (https://stomp.github.io/stomp-specification-1.2.html) — STOMP 1.2 Messaging Protocol): `stomp [command <str>] [destination <str>] [subid <str>] [ackmode <str>] [msgid <str>] [contenttype <str>] [acceptver <str>] [hosthdr <str>] [receipt <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `SEND`, `destination` `/queue/events`, `contenttype` `text/plain`, `body` `hello`.
684. **`tarantool`** (TCP `3301`, Tarantool IPROTO Spec (https://www.tarantool.io/en/doc/latest/reference/internals/iproto/) — Tarantool IPROTO Binary Protocol): `tarantool [reqtype <u8>] [sync <u64>] [schemaid <u32>] [spaceid <u32>] [indexid <u32>] [limit <u32>] [offset <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `reqtype` `64`, `sync` `1`.
685. **`udt`** (UDP `45223`, UDT Protocol Specification (draft-gg-udt-03) — UDP-based Data Transfer (UDT v4)): `udt [iscontrol] [type <u16>] [seqno <u32>] [addinfo <u32>] [msgno <u32>] [timestamp <u32>] [dstsockid <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `iscontrol` `True`, `type` `1`, `data` `000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000`.
686. **`usbip`** (TCP `3240`, Linux kernel Documentation/usb/usbip_protocol.rst (TCP 3240) — Linux USB/IP Protocol): `usbip [version <u16>] [operation <u16>] [status <u32>] [busid <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `273`, `operation` `32773`.
687. **`ypbind`** (UDP `41004`, Sun NIS/YP Spec / IANA RPC 100007 — ONC-RPC NIS/YP Binder (ypbind)): `ypbind [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100007`, `vers` `2`, `proc` `1`.
688. **`yppasswd`** (UDP `41006`, Sun NIS/YP Spec / IANA RPC 100009 — ONC-RPC NIS Password Daemon (yppasswdd)): `yppasswd [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100009`, `vers` `1`.
689. **`ypserv`** (UDP `41002`, Sun NIS/YP Spec / IANA RPC 100004 — ONC-RPC NIS/YP Server (ypserv)): `ypserv [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100004`, `vers` `2`, `proc` `1`.
690. **`ypxfr`** (TCP `41013`, Sun NIS/YP Spec / IANA RPC 100069 — ONC-RPC NIS Map Transfer (ypxfrd)): `ypxfr [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `100069`, `vers` `1`.
691. **`zookeeper`** (TCP `2181`, Apache ZooKeeper Jute Spec (https://zookeeper.apache.org/doc/current/zookeeperInternals.html) — Apache ZooKeeper Jute Protocol): `zookeeper [pktlen <u32>] [xid <i32>] [opcode <i32>] [protover <i32>] [lastzxid <i64>] [timeout <i32>] [sessionid <i64>] [path <str>] [watch] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pktlen` `45`, `timeout` `30000`.
692. **`rdmap`** (TCP `4210`, RFC 5040 / RFC 5041 / RFC 5044 iWARP MPA/DDP/RDMAP): `rdmap [tagged] [last] [ddpver <u8>] [opcode <u8>] [qn <u32>] [msn <u32>] [mo <u32>] [stag <u32>] [offset <u64>] [crc] [transport sctp|dccp|udplite]`.
   - Defaults: `tagged` `false`, `last` `true`, `ddpver` `1`, `opcode` `3` (Send), `qn` `0`, `msn` `1`, `mo` `0`, `crc` `true` (Castagnoli CRC-32C).
