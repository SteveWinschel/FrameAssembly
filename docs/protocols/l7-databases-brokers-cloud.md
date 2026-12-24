---
title: "L7 Databases, Brokers & Cloud (28)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Databases, Brokers & Cloud protocols (#693-720)."
---

Complete syntax, wire metadata, and optional modifiers for **28 protocols** (`693–720` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

693. **`redis`** (TCP `6379`): `redis [get] [set] [cmd <str>] [key <str>] [args <str>] [replytype <str>] [value <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `6379`, RESP command array (`cmd` `"SET"`, or server reply when `replytype` is set, default `value` `"OK"`).
694. **`memcached`** (UDP/TCP `11211`, default TCP): `memcached [get] [set] [cmd <str>] [key <str>] [value <str>] [flags <u32>] [exptime <u32>] [opcode <u8>] [opaque <u32>] [cas <u64>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `11211` (or UDP `11211`), ASCII `get` `key` `"key"` (`set` when `value`/`flags`/`exptime` is given; 24-byte Binary Protocol when `opcode`/`opaque`/`cas` is set).
695. **`mysql`** (TCP `3306`): `mysql [greeting] [login] [query] [sql <str>] [ok] [err] [eof] [user <str>] [serverversion <str>] [db <str>] [errcode <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `3306`, `query` (`COM_QUERY` `sql` `"SELECT 1"`; `greeting` emits Protocol v10 `serverversion` `"8.0.35"`, `user` `"root"`, `errcode` `1045`).
696. **`postgres`** (TCP `5432`): `postgres [startup] [query] [sql <str>] [readyforquery] [commandcomplete] [errorresponse] [authok] [user <str>] [db <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `5432`, PostgreSQL v3.0 `query` (`sql` `"SELECT version()"`; `startup` uses `user` `"postgres"` and `db` `"postgres"`).
697. **`mqtt`** (TCP `1883`, `transport tcp|udp|sctp|dccp|udplite` supported): `mqtt [connect] [connack] [publish] [puback] [subscribe] [suback] [pingreq] [pingresp] [disconnect] [pkttype <str>] [clientid <str>] [topic <str>] [qos <u8>] [retain] [pktid <u16>] [keepalive <u16>] [returncode <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `1883`, MQTT `connect`, `clientid` `"client-01"`, `keepalive` `60`, `topic` `"test/topic"`, `qos` `0` (`1` when `pktid` is set), `returncode` `0` (`retain` works bare or `retain <0|1>`).
698. **`amqp`** (TCP `5672`, AMQP 0-9-1 & 1.0): `amqp [version <u8>] [protocolheader] [connectionstart] [channelopen] [basicpublish] [basicdeliver] [heartbeat] [channel <u16>] [exchange <str>] [routingkey <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `5672`, AMQP 0-9-1 (`version` `1` selects AMQP 1.0), `protocolheader` / `basicpublish`, `channel` `0` (`1` on channel/publish).
699. **`mssql`** (TCP `1433`, `transport tcp|udp|sctp|dccp|udplite` supported): `mssql [prelogin] [login] [query] [ok] [err] [attention] [response] [pkttype <u8|str>] [user <str>] [db <str>] [sql <str>] [errcode <u32>] [spid <u16>] [pktid <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `1433`, MS-TDS v7.4 `query` (`SQLBatch` `0x01`, `sql` `"SELECT 1"`), `user` `"sa"`, `db` `"master"`, `spid` `0`, `pktid` `1`.
700. **`kafka`** (TCP `9092`, `transport tcp|udp|sctp|dccp|udplite` supported): `kafka [apiversions] [metadata] [produce] [fetch] [heartbeat] [response] [apikey <i16|str>] [version <u16>] [correlationid <i32>] [clientid <str>] [group <str>] [acks <i16>] [topic <str>] [partition <i32>] [offset <u64>] [key <str>] [value <str>] [errcode <i16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `9092`, `apiversions` (`apikey` `18`), `version` `0`, `correlationid` `1`, `clientid` `"frameassembly"`, `topic` `"test-topic"`, `partition` `0`, `acks` `1`.
701. **`mongodb`** (TCP `27017`): `mongodb [ping] [query] [response] [ok] [err] [cmd <str>] [collection <str>] [db <str>] [filter <str>] [reqid <u32>] [responseto <u32>] [flags <u32>] [errcode <u16>] [errmsg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `27017`, `OP_MSG` (`2013`) `ping` (or `find` when `collection`/`filter` is set), `db` `"admin"`, `reqid` `1`, `flags` `0`.
702. **`tns`** (TCP `1521`): `tns [connect] [accept] [refuse] [redirect] [data] [marker] [msgtype <str>] [version <u16>] [service <str>] [sid <str>] [sql <str>] [flags <u16>] [errcode <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `1521`, `connect` (or `data` when `sql` is set), `version` `314`, `service` `"ORCL"`, `flags` `0x0c41`.
703. **`elasticsearch`** (TCP `9300`, Elasticsearch Transport Protocol v6+ (TCP 9300) — Elasticsearch Binary Transport): `elasticsearch [reqid <u64>] [statusflags <u8>] [isresponse] [iserror] [version <u32>] [hdrlen <u32>] [clustername <str>] [nodename <str>] [nodeid <str>] [action <str>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `reqid` `1`, `version` `6030000`.
704. **`aeron`** (UDP `40123`, Real Logic Aeron Binary Wire Protocol (UDP 40123) — Aeron Reliable UDP Messaging Transport): `aeron [framelen <i32>] [version <u8>] [flags <u8>] [hdrtype <u16>] [termoffset <i32>] [sessionid <u32>] [streamid <u32>] [termid <u32>] [reserved <i64>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `framelen` `32`, `flags` `192`, `hdrtype` `1`, `sessionid` `1`, `streamid` `1`, `termid` `1`.
705. **`compstatus`** (UDP `2960`, RSerPool / RSPLIB Component Status Protocol (UDP 2960) — RSerPool Component Status Protocol): `compstatus [msgtype <u8>] [flags <u8>] [length <u16>] [version <u32>] [senderid <u64>] [senderts <u64>] [interval <u64>] [location <str>] [status <str>] [workload <u16>] [assoccount <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `1`, `length` `288`, `version` `512`.
706. **`corosync`** (UDP `5405`, Corosync Totemnet Security Header Protocol (UDP 5404-5405) — Corosync Totemnet Cluster Transport): `corosync [hashdigest "<hex>"] [salt "<hex>"] [cryptotype <u8>] [cryptokey <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `hashdigest` `0000000000000000000000000000000000000000`, `salt` `00000000000000000000000000000000`, `cryptotype` `1`.
707. **`erldp`** (TCP `42014`, Erlang/OTP Distribution Protocol (TCP dynamic via EPMD) — Erlang Distribution Protocol): `erldp [length <u16>] [tag <str>] [version <u16>] [flags <u32>] [nodename <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `16`, `tag` `n`, `version` `5`, `nodename` `node@host`.
708. **`hpfeeds`** (TCP `10000`, Honeynet Project HPFEEDS Wire Protocol (TCP 10000) — HPFEEDS Honeypot Feeds Protocol): `hpfeeds [opcode <u8>] [server <str>] [nonce "<hex>"] [ident <str>] [channel <str>] [secret "<hex>"] [errmsg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `opcode` `1`, `server` `srv1`, `nonce` `01020304`.
709. **`hzlcst`** (TCP `5701`, Hazelcast Binary Wire Protocol Specification (TCP 5701) — Hazelcast Wire Protocol): `hzlcst [keylen <u32>] [vallen <u32>] [version <u8>] [operation <u8>] [blockid <u32>] [threadid <u32>] [flags <u32>] [callid <i64>] [mapname <str>] [resptype <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `operation` `1`.
710. **`lbmr`** (UDP `12965`, Informatica Ultra Messaging (29West) LBMR Wire Protocol (UDP 12965) — 29West LBM Topic Resolution): `lbmr [version <u8>] [msgtype <u8>] [opts] [tqrs <u8>] [tirs <u16>] [qqrs <u8>] [qirs <u16>] [topic <str>] [sessionid <u32>] [txport <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`.
711. **`lbmsrs`** (TCP `44122`, Informatica Ultra Messaging SRS (RSocket framing over TCP) — 29West LBM Stateful Resolution Service): `lbmsrs [streamid <u32>] [frametype <u8>] [flags <u16>] [msgid <u16>] [clientid <u64>] [domainid <u32>] [lastpos <u64>] [metadata <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `frametype` `3`.
712. **`lbtrm`** (UDP `14400`, Informatica Ultra Messaging LBT-RM Wire Protocol (UDP 14400) — 29West LBT Reliable Multicast): `lbtrm [version <u8>] [msgtype <u8>] [nexthdr <u8>] [ucastport <u16>] [sessionid <u32>] [sqn <u32>] [trailsqn <u32>] [leadsqn <u32>] [fectype <u8>] [transport sctp|dccp|udplite]`.
713. **`lbtru`** (UDP `14360`, Informatica Ultra Messaging LBT-RU Wire Protocol (UDP 14360-14389) — 29West LBT Reliable Unicast): `lbtru [version <u8>] [msgtype <u8>] [nexthdr <u8>] [flags <u16>] [sqn <u32>] [trailsqn <u32>] [leadsqn <u32>] [sessionid <u32>] [transport sctp|dccp|udplite]`.
714. **`mq`** (TCP `1414`, IBM MQ Transmission Segment Header (TSH, TCP 1414) — IBM WebSphere MQ): `mq [structid <str>] [byteorder <u8>] [segtype <u8>] [cflags1 <u8>] [cflags2 <u8>] [luwid "<hex>"] [encoding <u32>] [ccsid <i16>] [convid <u32>] [reqid <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `structid` `TSH `, `byteorder` `1`, `segtype` `1`, `cflags1` `1`, `luwid` `0000000000000000`.
715. **`openwire`** (TCP `61616`, Apache ActiveMQ OpenWire v12 Wire Format Specification — Apache ActiveMQ OpenWire): `openwire [length <u32>] [command <u8>] [magic <str>] [version <u32>] [cmdid <u32>] [respreq] [corrid <u32>] [tight] [cache] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `12`, `command` `1`, `magic` `ActiveMQ`, `version` `12`.
716. **`riemann`** (TCP `5555`, Riemann Protobuf Wire Protocol (riemann.io, TCP 5555) — Riemann Event Stream Protocol): `riemann [length <u32>] [ok] [error <str>] [evhost <str>] [service <str>] [state <str>] [metric <str>] [evttl <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `2`, `ok` `True`, `evttl` `60.0`, `data` `1001`.
717. **`scylla`** (TCP `45201`, ScyllaDB Seastar RPC Wire Format (Wireshark packet-scylla.c) — ScyllaDB Internal Seastar RPC): `scylla [verb <u32>] [msgid <u64>] [timeout <u32>] [length <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `verb` `4`.
718. **`vmwarehb`** (UDP `902`, VMware vSphere/ESXi Heartbeat UDP 902 (Wireshark packet-vmware-hb.c) — VMware ESXi Heartbeat): `vmwarehb [magic <u32>] [buildnum <u32>] [serverid <u32>] [hostkey "<hex>"] [changegen <u32>] [specgen <u32>] [bundlever <u32>] [hbcounter <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `1`.
719. **`yami`** (TCP `45227`, YAMI4 Core Messaging Specification (inspirel.com/yami4) — YAMI4 Messaging Protocol): `yami [msgid <u32>] [framenum <u32>] [hdrsize <u32>] [paylen <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgid` `1`, `hdrsize` `1`.
720. **`zmtp`** (TCP `45202`, ZeroMQ RFC 23/37 (ZMTP 3.0/3.1) — ZeroMQ Message Transport Protocol (ZMTP 3.x)): `zmtp [sigprefix <u8>] [sigsuffix <u8>] [major <u8>] [minor <u8>] [mechanism <str>] [asserver] [flags <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `sigprefix` `255`, `sigsuffix` `127`, `major` `3`, `mechanism` `NULL`.
