---
title: "Layer 7: Mail, Auth, Storage & Databases"
description: "Syntax, wire ports, defaults, bounds, and enums for FrameAssembly Layer 7 protocols 152–180 (29 mail, authentication, storage, fabrics, databases, brokers, and P2P protocols)."
---

This page covers **29 Layer 7 protocols** (`152–180`) spanning email, directory and Windows authentication, file and block storage, RDMA fabrics, SQL/NoSQL databases, message brokers, and P2P protocols.

- **IP Hosts Required**: Pair two IPv4 hosts or two IPv6 hosts on every statement (never mix address families in one frame).
- **Zero Mandatory Modifiers**: Every protocol compiles with no extra fields (`a -> b <proto>`).
- **Universal L4 Carriers**: All 128 Layer 7 protocols accept `transport sctp`, `transport dccp`, and `transport udplite`. Dual-transport protocols in this group (`kerberos`, `ldap`, `nfs`, `memcached`, `mssql`, `mqtt`, `coap`, `kafka`, `isns`) also switch via `transport tcp|udp`.
- **Cross-Layer Wrappers**: Optional `wait`, L2/L3/L4 modifiers (`vlan`, `qinq`, `mpls`, `ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `srcport`, `dstport`, `transport`, `comment`, `fcs`, `badfcs`, `routeralert`, `badipchecksum`, `badchecksum`, `nochecksum`), and `payload`/`hexpayload` apply where valid. Omitted IPv4 TTL / IPv6 Hop Limit defaults to `64`.

## Mail, Auth, Directory & File Sharing (`152–160`)

152. **`smtp`** (TCP `25`): `smtp [ehlo [<str>]|helo [<str>]|mailfrom [<str>]|rcptto [<str>]|data|quit|cmd <str>] [param <str>] [code <u16>] [reply <str>] [body <str>]`.
     - Default `reply "OK"`.
153. **`imap`** (TCP `143`): `imap [tag <str>] [cmd <str>] [arg <str>] [status <str>] [response <str>]`.
     - Defaults: `tag "A01"`/`"*"`, `cmd "NOOP"`, `response "Completed"`.
154. **`pop3`** (TCP `110`): `pop3 [cmd <str>] [arg <str>] [ok|err] [response <str>]`.
     - Defaults: `cmd "USER"`, `response "OK"`/`"Error"`.
155. **`kerberos`** (UDP/TCP `88`, default UDP): `kerberos [asreq|asrep|tgsreq|tgsrep|krberror] [realm <str>] [cname <str>] [sname <str>] [etype <i32>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `realm "CORP.LOCAL"`, `cname "user"`, `sname "krbtgt"`, `etype 18`.
156. **`ldap`** (TCP `389`, `transport tcp|udp|sctp|dccp|udplite` supported): `ldap [bindreq|bindres|searchreq|searchentry|searchdone|unbindreq] [msgid <i32>] [basedn <str>] [filter <str>] [resultcode <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `msgid 1`, `resultcode 0`, `basedn "dc=corp,dc=local"`, `filter "objectClass"`.
157. **`ntlm`** (TCP `80`): `ntlm [negotiate|challenge|authenticate|msgtype <str>] [domain <str>] [user <str>] [workstation <str>] [nonce <str>] [flags <u32>] [method <str>] [uri <str>] [hosthdr <str>] [status <u16>]`.
     - Defaults: `domain "CORP"`, `user "alice"`, `workstation "WS01"`.
158. **`dcerpc`** (TCP `135`): `dcerpc [bind|bindack|bindnak|altercontext|request|response|fault|msgtype <str>] [uuid <str>] [vers <str>] [opnum <u16>] [callid <u32>] [ctxid <u16>] [flags <u8>] [status <u32>]`.
     - Defaults: `callid 1`, `ctxid 0`, `flags 0x03`, `opnum 0`.
159. **`smb`** (TCP `445`, SMB2/3): `smb [negotiate|sessionsetup|treeconnect|treedisconnect|create|command <str|u16>] [msgid <u64>] [sessionid <u64>] [treeid <u32>] [status <u32>] [share <str>] [filename <str>]`.
     - Defaults: `status 0`, `msgid 0`, `share "\\\\localhost\\IPC$"`, `filename "file.txt"`.
160. **`nfs`** (TCP/UDP `2049`, default TCP): `nfs [vers <3|4>] [xid <u32>] [compound] [proc <str>] [tag <str>] [path <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `proc`: `NULL`, `GETATTR`, `COMPOUND`, `SETATTR`, `LOOKUP`, `ACCESS`, `READLINK`, `READ`, `WRITE`, `CREATE`, `MKDIR`, `SYMLINK`, `MKNOD`, `REMOVE`, `RMDIR`, `RENAME`, `LINK`, `READDIR`, `READDIRPLUS`, `FSSTAT`, `FSINFO`, `PATHCONF`, `COMMIT`; defaults: `vers 4`, `xid 0x12345678`, `proc "lookup"`.

## Block Storage, Fabrics, Caches & Databases (`161–170`)

161. **`iscsi`** (TCP `3260`): `iscsi [login|logout|read|write|nop|response|data|text|cmd <str>] [opcode <u8>] [initiator <str>] [target <str>] [lun <u16>] [itt <u32>] [cmdsn <u32>] [statsn <u32>] [status <u8>] [flags <u8>] [offset <u32>]`.
     - Defaults: `itt 1`, `cmdsn 1`, `statsn 0`, `lun 0`, `target "All"`.
162. **`nvmetcp`** (TCP `4420`): `nvmetcp [icreq|icresp|read|write|response|h2cdata|c2hdata|r2t|msgtype <str>|cmd <str>] [opcode <u8>] [nsid <u32>] [qid <u16>] [reqid <u16>] [flags <u8>] [status <u16>] [offset <u32>] [count <u32>]`.
     - Defaults: `reqid 1`, `nsid 1`, `qid 1`, `count 8`.
163. **`rocev2`** (UDP `4791`): `rocev2 [read|write|opcode <str|u8>] [pkey <u16>] [destqp <0..16777215>] [ackreq] [seqnum <0..16777215>] [addr <u64>] [key <u32>] [count <u32>] [status <u8>] [msgid <0..16777215>] [crc <u32>]`.
     - Enum `opcode`: `SENDFIRST`, `SENDMIDDLE`, `SENDLAST`, `SENDLASTIMM`, `SENDONLY`, `SEND`, `SENDONLYIMM`, `RDMAWRITEFIRST`, `RDMAWRITEMIDDLE`, `RDMAWRITELAST`, `RDMAWRITELASTIMM`, `RDMAWRITE`, `RDMAWRITEONLY`, `WRITE`, `RDMAWRITEIMM`, `RDMAWRITEONLYIMM`, `RDMAREAD`, `RDMAREADREQ`, `RDMAREADREQUEST`, `READ`, `RDMAREADFIRST`, `RDMAREADMIDDLE`, `RDMAREADLAST`, `RDMAREADRESP`; bounds & defaults: `destqp`/`seqnum`/`msgid` `0..=0xFFFFFF` (`2`/`1`/`1`), `opcode "rdmawrite"`, `pkey 0xFFFF`, `addr 0x1000`, `key 0x1234`.
164. **`redis`** (TCP `6379`): `redis [get|set|cmd <str>] [key <str>] [args <str>] [value <str>] [replytype <str>]`.
     - Defaults: `cmd "SET"`, `value "OK"`.
165. **`memcached`** (UDP/TCP `11211`, default TCP): `memcached [get|set|cmd <str>] [key <str>] [value <str>] [flags <u32>] [exptime <u32>] [opcode <u8>] [opaque <u32>] [cas <u64>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `cmd`: `GET`, `SET`, `ADD`, `REPLACE`, `DELETE`, `INCREMENT`/`INCR`, `DECREMENT`/`DECR`, `QUIT`, `FLUSH`/`FLUSHALL`, `NOOP`, `VERSION`, `APPEND`, `PREPEND`, `STAT`/`STATS`; defaults: `key "key"`, `flags 0`, `exptime 0`.
166. **`mysql`** (TCP `3306`): `mysql [greeting|login|query|ok|err|eof] [serverversion <str>] [user <str>] [db <str>] [sql <str>] [errcode <u16>]`.
     - Defaults: `serverversion "8.0.35"`, `user "root"`, `errcode 1045`, `sql "SELECT 1"`.
167. **`postgres`** (TCP `5432`): `postgres [startup|query|authok|readyforquery|commandcomplete|errorresponse] [user <str>] [db <str>] [sql <str>]`.
     - Defaults: `user "postgres"`, `db "postgres"`, `sql "SELECT 1"`.
168. **`mssql`** (TCP `1433`, `transport tcp|udp|sctp|dccp|udplite` supported): `mssql [prelogin|login|query|ok|err|attention] [response] [pkttype <str|u8>] [user <str>] [db <str>] [sql <str>] [errcode <u32>] [spid <u16>] [pktid <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `pkttype`: `prelogin` (18), `login`/`login7` (16), `reply`/`response`/`ok`/`err` (4), `attention` (6), `batch`/`query` (1); defaults: `spid 0`, `pktid 1`, `user "sa"`, `db "master"`, `errcode 18456`.
169. **`mongodb`** (TCP `27017`): `mongodb [ping|query|response|ok|err] [cmd <str>] [collection <str>] [db <str>] [filter <str>] [reqid <u32>] [responseto <u32>] [flags <u32>] [errcode <u16>] [errmsg <str>]`.
     - Defaults: `reqid 1`, `collection "items"`, `db "admin"`, `errcode 1`.
170. **`tns`** (TCP `1521`): `tns [connect|accept|refuse|redirect|data|marker|msgtype <str>] [version <u16>] [service <str>] [sid <str>] [sql <str>] [flags <u16>] [errcode <u16>]`.
     - Enum `msgtype`: `CONNECT`, `ACCEPT`, `ACK`, `REFUSE`, `REDIRECT`, `DATA`, `NULL`, `ABORT`, `RESEND`, `MARKER`, `ATTENTION`; defaults: `version 314`, `flags 0x0C41`, `errcode 12514`.

## Brokers, P2P, DDS & Additional Storage/DB (`171–180`)

171. **`mqtt`** (TCP `1883`, `transport tcp|udp|sctp|dccp|udplite` supported): `mqtt [connect|connack|publish|puback|subscribe|suback|pingreq|pingresp|disconnect|pkttype <str>] [clientid <str>] [topic <str>] [payload <str>] [qos <0..2>] [retain] [pktid <u16>] [keepalive <u16>] [returncode <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Bounds & defaults: `qos` `0..=2`, `topic "test/topic"`, `pktid 1`, `returncode 0`.
172. **`coap`** (UDP `5683`, `transport tcp|udp|sctp|dccp|udplite` supported): `coap [con|non|ack|rst|msgtype <str>] [get|post|put|delete|created|changed|notfound|code <str>] [msgid <0..65535>] [token <u64|hex>] [uripath <str>] [contentformat <u16>] [payload <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enums & bounds: `msgtype`: `CON` (`0`), `NON` (`1`), `ACK` (`2`), `RST` (`3`); `code`: `EMPTY` (`0.00`), `GET` (`0.01`), `POST` (`0.02`), `PUT` (`0.03`), `DELETE` (`0.04`), `CREATED` (`2.01`), `DELETED` (`2.02`), `VALID` (`2.03`), `CHANGED` (`2.04`), `CONTENT` (`2.05`), `NOTFOUND` (`4.04`), or `"c.dd"` / numeric; `token` `0..=8` bytes; `msgid` `0..=65535` (default `0x1234`).
173. **`amqp`** (TCP `5672`, AMQP 0-9-1 & 1.0): `amqp [version <0|1>] [protocolheader|connectionstart|channelopen|basicpublish|basicdeliver|heartbeat] [channel <u16>] [exchange <str>] [routingkey <str>] [payload <str>]`.
     - Defaults: AMQP 0-9-1 (`channel 0`, `exchange ""`, `routingkey ""`); `version 1` emits AMQP 1.0 protocol header (`AMQP\x00\x01\x00\x00`) or 8-byte AMQP 1.0 `heartbeat` frame.
174. **`kafka`** (TCP `9092`, `transport tcp|udp|sctp|dccp|udplite` supported): `kafka [apiversions|metadata|produce|fetch|heartbeat] [response] [apikey <str|u16>] [version <u16>] [correlationid <i32>] [clientid <str>] [topic <str>] [partition <i32>] [offset <u64>] [key <str>] [value <str>] [group <str>] [errcode <-32768..32767>] [acks <-32768..32767>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `apikey`: `produce` (`0`), `fetch` (`1`), `metadata` (`3`), `heartbeat` (`12`), `apiversions` (`18`), or numeric; bounds: `errcode`/`acks` `-32768..=32767`; defaults: `version 0`, `correlationid 1`, `clientid "frameassembly"`, `topic "test-topic"`, `partition 0`, `acks 1`.
175. **`bittorrent`** (TCP `6881`): `bittorrent [handshake|keepalive|choke|unchoke|interested|have|request|piece] [infohash <hex>] [peerid <hex>] [pieceindex <u32>]`.
     - Defaults: `handshake`, 20-byte `infohash`/`peerid`, `pieceindex 0`.
176. **`smb1`** (TCP `445`, CIFS): `smb1 [negotiate|sessionsetup|treeconnect|echo|trans2] [response] [ntstatus <u32>] [tid <u16>] [uid <u16>] [mid <u16>] [dialect <str>]`.
     - Defaults: `negotiate`, `ntstatus 0`, `tid 0`, `uid 0`, `mid 1`, `dialect "NT LM 0.12"`.
177. **`rtps`** (UDP `7400`, DDS-RTPS): `rtps [data|heartbeat|acknack|gap|infots|infodst] [guidprefix <hex>] [readerid <u32>] [writerid <u32>] [seqnum <u64>]`.
     - Bounds & defaults: `guidprefix` exact 12-byte hex (24 hex digits), `data`, `seqnum 1`.
178. **`cql`** (TCP `9042`, Cassandra CQL v4): `cql [options|supported|startup|ready|query [<str>]|result|authresponse] [streamid <u16>]`.
     - Defaults: `options`, `streamid 0`, `query "SELECT * FROM system.local"`.
179. **`drda`** (TCP `446`, IBM Db2 DDM/EBCDIC): `drda [excsat|excsatrd|accsec|secchk|accrdb] [correlid <u16>] [srvnam <str>] [rdbnam <str>]`.
     - Defaults: `excsat`, `correlid 1`, `rdbnam "SAMPLE"`.
180. **`isns`** (TCP `3205`, `transport tcp|udp|sctp|dccp|udplite` supported): `isns [devattrreg|devattrqry|devgetnext|scn] [response] [txid <u16>] [iscsiname <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `devattrreg`, `txid 1`, `iscsiname "iqn.2026-01.org.example:target1"`.

## Example: Auth, SMB, Database & Broker Traffic

```frameassembly
host app    { ip 192.0.2.15 }
host dc     { ip 192.0.2.20 }
host db     { ip 192.0.2.30 }
host broker { ip 192.0.2.40 }

compile {
    app -> dc     kerberos asreq realm "LAB.EXAMPLE" cname "svcapp" sname "krbtgt" wait 1ms
    app -> dc     ldap searchreq basedn "dc=lab,dc=example" filter "objectClass" wait 1ms
    app -> dc     smb treeconnect share "\\\\dc.lab.example\\data" wait 1ms
    app -> db     postgres query user "appuser" db "inventory" sql "SELECT id FROM items" wait 1ms
    app -> db     redis set key "session:1" value "active" wait 1ms
    app -> broker mqtt publish clientid "sensor-01" topic "lab/temp" payload "22.5" qos 1 wait 1ms
    app -> broker kafka produce topic "events" key "node1" value "ready" partition 0
}
```
