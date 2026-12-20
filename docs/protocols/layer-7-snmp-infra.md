---
title: "Layer 7 SNMP & Infrastructure Protocols (79–105)"
description: "Complete FrameAssembly v3.7.0 syntax, ports, defaults, SNMPv3 USM specs, and bounds for all 27 SNMP, naming, time, AAA, telemetry, and discovery protocols."
---

FrameAssembly covers **27 Layer 7 SNMP and infrastructure protocols** across SNMPv1/v2c/v3 (`79–81`) and naming, time, AAA, telemetry, NetBIOS, and discovery (`82–105`) — part of the `128` native Layer 7 protocols (`206` total).

- **IP hosts required**: Both endpoints must declare `ip` (IPv4 or IPv6, never mixed in one statement).
- **Transport defaults**: Default TCP/UDP ports are listed on each entry. `snmp1`, `snmp2`, `snmp3`, `dns`, `llmnr`, `ntp`, `radius`, `syslog`, `twamp`, `portmap`, `agentx`, `kpasswd`, and `slp` switch via `transport tcp|udp`. Every one of these 27 Layer 7 protocols also accepts the universal L4 carriers `transport sctp`, `transport dccp`, and `transport udplite`.
- **Zero mandatory modifiers**: Every protocol compiles as `a -> b <proto>` with no required fields.
- **Built-in casing & wrappers**: Built-in keywords are strictly lowercase `[a-z0-9]+`. Omitted `ttl` defaults to `64` unless noted otherwise (`1` for `llmnr`). Client source ports assigned by `dhcp` (`68`/`546`) and `mdns` (`5353`) stay isolated to their own protocol and do not leak across other UDP flows.

## SNMPv1, SNMPv2c & SNMPv3 USM (`79–81`)

- **`varbind <oid> <type> <val>`** is repeatable with 9 ASN.1 BER value types: `string "<str>"` (never `str`), `int <i32>`, `oidval <oid>`, `ipval <ipv4>`, `counter32 <u32>`, `gauge32 <u32>`, `timeticks <u32>`, `counter64 <u64>`, `null` (canonical keyword; `nullval` is accepted as an alias).
- **Port & transport defaults**: `trap`, `inform`, and `report` default to port `162`; `get`, `getnext`, `getbulk`, `set`, and `response` default to port `161`. All three versions support `transport tcp|udp|sctp|dccp|udplite`.

79. **`snmp1`**: `snmp1 [get|getnext|set|response|trap] [community <str>] [reqid <u32>] [enterprise <oid>] [agentip <ipv4>] [gentrap <0..6>] [spectrap <u32>] [sysuptime <u32>] [oid <oid>] [varbind ...] [transport tcp|udp|sctp|dccp|udplite]`.
    - Bounds & RFC rules: `gentrap` `0..=6` (auto-mapping generic trap OIDs `1.3.6.1.6.3.1.1.5.1`..`.6` to `0..=5`); falls back IPv6 `agent-addr` to `0.0.0.0` per RFC 3584 §3.2 unless overridden by `agentip`; rejects `getbulk`, `inform`, and `report`.
80. **`snmp2`**: `snmp2 [get|getnext|getbulk|set|response|trap|inform|report] [community <str>] [reqid <u32>] [nonrepeaters <u32>] [maxrepetitions <u32>] [sysuptime <u32>] [oid <oid>] [varbind ...] [transport tcp|udp|sctp|dccp|udplite]`.
81. **`snmp3`**: `snmp3 [get|getnext|getbulk|set|response|trap|inform|report] [user <str>] [engineid <hex_str>] [engineboots <u32>] [enginetime <u32>] [contextname <str>] [auth <md5|sha|sha256|sha384|sha512> <pass>] [priv <des|aes> <pass>] [reqid <u32>] [nonrepeaters <u32>] [maxrepetitions <u32>] [sysuptime <u32>] [oid <oid>] [varbind ...] [transport tcp|udp|sctp|dccp|udplite]`.
    - USM Crypto Specs: non-empty even-length hex `engineid` (default `"8000000001"`); `auth` HMAC tag lengths: `md5` `12`B (`HMAC-MD5-96`), `sha` `12`B (`HMAC-SHA-96`), `sha256` `24`B (`HMAC-SHA-256-192`), `sha384` `32`B (`HMAC-SHA-384-256`), `sha512` `48`B (`HMAC-SHA-512-384`); `priv` ciphers: `des` (`8`B key, `8`B IV, DES-CBC), `aes` (`16`B key, `16`B IV `[engineboots(4B) || enginetime(4B) || salt(8B)]`, CFB128-AES-128).

## Infrastructure, Naming, Time, AAA, Monitoring, NetBIOS & Discovery (`82–105`)

82. **`dns`** (UDP/TCP `53`, default UDP): `dns [query|response] [txid <u16>] [flags <u16>] [qname <str>] [qtype <str>] [rdata <str>]... [rcode <u8>] [ansttl <u32>] [edns0] [udpsize <u16>] [dobit] [transport tcp|udp|sctp|dccp|udplite]`.
    - Enum `qtype`: `"A"` (`1`), `"NS"` (`2`), `"CNAME"` (`5`), `"SOA"` (`6`), `"PTR"` (`12`), `"MX"` (`15`), `"TXT"` (`16`), `"AAAA"` (`28`), `"SRV"` (`33`), `"AXFR"` (`252`), `"ANY"` (`255`), or numeric `u16` string; repeatable `rdata`; RFC 1035 domain label `1..=63` octets / total `<= 253` octets; defaults: `txid 0x1234`, `qname "example.com"`, `ansttl 300`, `udpsize 4096`.
83. **`mdns`** (UDP `5353`, default dst `224.0.0.251`/`ff02::fb`): `mdns [query|response] [txid <u16>] [flags <u16>] [qname <str>] [qtype <str>] [rdata <str>]... [rcode <u8>] [ansttl <u32>] [edns0] [udpsize <u16>] [dobit]`.
    - Shares `dns` `qtype` enum, repeatable `rdata`, and domain label bounds (`txid` default `0x0000`); client port `5353` stays isolated to `mdns`.
84. **`llmnr`** (UDP/TCP `5355`, default `ttl 1`, dst `224.0.0.252`/`ff02::1:3`): `llmnr [query|response] [txid <u16>] [qname <str>] [qtype <str>] [rdata <str>]... [rcode <0..15>] [ansttl <u32>] [flags <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
    - Repeatable `rdata`; bounds: `rcode` `0..=15`, domain label `1..=63` / `<= 253`; defaults: `txid 0x1234`, `qname "fileserver"`, `ansttl 30`.
85. **`nbns`** (UDP `137`): `nbns [query|register|release|refresh] [response] [opcode <str>] [txid <u16>] [qname <str>] [nbtype <u8>] [qtype <str>] [scope <str>] [rdata <str>] [rcode <0..15>] [ansttl <u32>] [flags <u16>] [group]`.
    - Enum `opcode`: `query`, `register`, `registration`, `release`, `wack`, `refresh`; `qtype`: `nb`, `nbstat`; bounds: `rcode` `0..=15`; defaults: `txid 0x1337`, `qname "WORKSTATION"`, `nbtype 0x00`, `ansttl 300`.
86. **`dhcp`** (UDP `68->67` v4 / `546->547` v6): `dhcp [discover|solicit|offer|advertise|request|ack|reply|release] [xid <u32>] [ciaddr <ip>] [yiaddr <ip>] [siaddr <ip>] [chaddr <mac>] [subnetmask <ipv4>] [router <ipv4>] [dnsserver <ip>] [leasetime <u32>] [hostname <str>]`.
    - Targets & isolation: `discover`/`request` default broadcast `255.255.255.255` (v4) / `ff02::1:2` (v6); defaults: `xid 0x12345678` (v4) / `0x123456` (v6), default `chaddr` uses sender MAC, `leasetime 3600`; client port `68`/`546` does not leak across different UDP protocols.
87. **`ntp`** (UDP `123`, `transport tcp|udp|sctp|dccp|udplite` supported): `ntp [li <u8>] [vn <1..4>] [mode <1..7>] [stratum <u8>] [poll <i8>] [precision <-128..127>] [refid <str>] [txtimestamp <u64>] [transport tcp|udp|sctp|dccp|udplite]`.
    - Defaults & bounds: `vn 4`, `mode 3`, `stratum 0`, `poll 4`, `precision` `-128..=127` (`-6`).
88. **`ptp`** (UDP `319` Event / `320` General, dst `224.0.1.129`/`ff0e::181`): `ptp [sync|delayreq|followup|delayresp|announce|msgtype <str>] [domain <u8>] [seqid <u16>] [clockid <str>]`.
    - Enum `msgtype`: `SYNC`, `DELAYREQ` (port `319`), `FOLLOWUP`, `DELAYRESP`, `ANNOUNCE` (port `320`); defaults: `domain 0`, `seqid 1`.
89. **`radius`** (UDP `1812` Auth / `1813` Acct / `3799` CoA-Disconnect, `transport tcp|udp|sctp|dccp|udplite` supported): `radius [accessrequest|accessaccept|accessreject|accesschallenge|accountingrequest|accountingresponse|disconnectrequest|disconnectack|disconnectnak|coarequest|coaack|coanak|code <u8|str>] [id <u8>] [user <str>] [nasip <ipv4>] [servicetype <u32>] [framedip <ipv4>] [callingid <str>] [calledid <str>] [hostname <str>] [transport tcp|udp|sctp|dccp|udplite]`.
    - Enum `code`: `ACCESSREQUEST` (1), `ACCESSACCEPT` (2), `ACCESSREJECT` (3), `ACCOUNTINGREQUEST` (4), `ACCOUNTINGRESPONSE` (5), `ACCESSCHALLENGE` (11), `DISCONNECTREQUEST` (40), `DISCONNECTACK` (41), `DISCONNECTNAK` (42), `COAREQUEST` (43), `COAACK` (44), `COANAK` (45); defaults: `id 1`, `user "user"`.
90. **`tacacs`** (TCP `49`, `transport sctp|dccp|udplite` supported): `tacacs [authen|author|acct|type <u8|str>] [seq <u8>] [flags <u8>] [sessionid <u32>] [user <str>] [data <str>]`.
    - Defaults: `seq 1`, `flags 0x01`, `sessionid 0x12345678`, `user "admin"`, `data ""`.
91. **`syslog`** (UDP/TCP `514`, default UDP): `syslog [facility <0..23>] [severity <0..7>] [pri <0..191>] [hostname <str>] [app <str>] [procid <str>] [msgid <str>] [msg <str>] [transport tcp|udp|sctp|dccp|udplite]`.
    - Defaults & bounds: `facility` `0..=23` (`1`), `severity` `0..=7` (`6`), `app "app"`, `procid "-"`, `msgid "-"`, `msg "System notification"`.
92. **`netflow`** (UDP `2055`): `netflow [srcip <ipv4>] [dstip <ipv4>] [srcport <u16>] [dstport <u16>] [proto <u8>] [packets <u32>] [octets <u32>]`.
    - Defaults: default `srcip` and `dstip` use endpoint IPs, ports `0`, `proto 6`, `packets 1`, `octets 64`.
93. **`ipfix`** (UDP `4739`): `ipfix [domainid <u32>] [srcip <ip>] [dstip <ip>] [srcport <u16>] [dstport <u16>] [proto <u8>] [packets <u32>] [octets <u32>]`.
    - Defaults: `domainid 0`, default `srcip` and `dstip` use endpoint IPs, `proto 6`, `packets 1`, `octets 64`.
94. **`sflow`** (UDP `6343`): `sflow [agentip <ip>] [subagentid <u32>] [seq <u32>] [uptime <u32>] [samples <u32>]`.
    - Defaults: default `agentip` uses sender IP, `subagentid 0`, `seq 1`, `uptime 1000`, `samples 1`.
95. **`ipmi`** (UDP `623`): `ipmi [ping|pong|msgtype <str>] [version <u8>] [request|response] [netfn <u8>] [cmd <u8>] [lun <u8>] [rqseq <u8>] [sessionid <u32>] [seqnum <u32>] [status <u8>]`.
    - Enum `msgtype`: `OPENSESSION`, `OPENSESSIONRESP`, `RAKP1`, `RAKP2`, `RAKP3`, `RAKP4` (plus `ping`/`pong`); defaults: `cmd 0x01`, `lun 0`, `sessionid 0`, `seqnum 0`, `status 0`.
96. **`netconf`** (TCP `830`): `netconf [hello|rpc|rpcreply|reply|notification|msgtype <str>] [msgid <str>] [sessionid <u32>] [operation <str>] [capability <str>] [chunked] [body <str>]`.
    - Enum `operation`: `getconfig`, `get`, `editconfig`, `lock`, `unlock`, `closesession`; defaults: `msgid "101"`, `operation "get-config"`, `body "<ok/>"`.
97. **`twamp`** (UDP `862` default, `transport tcp|udp|sctp|dccp|udplite` supported): `twamp [sender|reflector|stamp|greeting|setupresponse|serverstart|requestsession|acceptsession|startsessions|startack|stopsessions|msgtype <str>] [seqnum <u32>] [timestamp <u64>] [errorestimate <u16>] [senderttl <u8>] [ssid <u16>] [tlvtype <u8>] [tlvflags <u8>] [tlvvalue <hex>] [mode <u32>] [count <u32>] [status <u8>] [port <u16>] [padding <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
    - Defaults: `mode 1`, `status 0`, `port 862`, `padding 27`, `seqnum 1`; `stamp` emits RFC 8762/8972 STAMP test packets with optional `ssid` and TLV extensions (`tlvtype`, `tlvflags`, `tlvvalue`).
98. **`portmap`** (UDP/TCP `111`, default UDP): `portmap [null|nullval|set|unset|getport|dump] [reply] [xid <u32>] [prog <u32>] [vers <u32>] [prot <u32>] [port <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
    - Defaults: `getport`, `xid 1`, `prog 100003` (NFS), `vers 3`, `prot 6` (`TCP`), `port 0`.
99. **`zabbix`** (TCP `10050` Agent / `10051` Server): `zabbix [request|response|activechecks|senderdata] [key <str>] [hostname <str>] [value <str>]`.
    - Port switches & defaults: `request`/`response` default to TCP `10050` (`key "agent.ping"`); `activechecks`/`senderdata` default to TCP `10051` (`hostname "host1"`).
100. **`nbss`** (TCP `139`, RFC 1001/1002): `nbss [sessionreq|posresp|negresp|retarget|keepalive|message] [calledname "<str>"] [callingname "<str>"]`.
     - Defaults: `sessionreq`, `calledname "SERVER"`, `callingname "CLIENT"`.
101. **`nbdgm`** (UDP `138`, RFC 1001/1002): `nbdgm [directunique|directgroup|broadcast|error|queryreq] [dgmid <u16>] [srcname "<str>"] [dstname "<str>"]`.
     - Defaults: `directunique`, `dgmid 1`, `srcname "WORKSTATION"`, `dstname "SERVER"`.
102. **`collectd`** (UDP `25826`): `collectd [hostname "<str>"] [plugin "<str>"] [type "<str>"] [gauge|counter] [value <str>] [interval <u64>]`.
     - Defaults: `hostname "localhost"`, `plugin "cpu"`, `type "gauge"`, `gauge` IEEE-754 `f64` (`value "1"`), `interval 10`.
103. **`agentx`** (TCP/UDP `705`, default TCP): `agentx [open|close|register|notify|ping|response] [sessionid <u32>] [transid <u32>] [pktid <u32>] [oid <oid>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `open`, `sessionid 1`, `transid 1`, `pktid 1`, `oid 1.3.6.1.4.1`.
104. **`kpasswd`** (UDP/TCP `464`, default UDP): `kpasswd [request|reply] [version <u16>] [resultcode <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `request`, `version 1`, `resultcode 0`; `transport tcp` prepends the 4-byte RFC 3244 TCP record mark.
105. **`slp`** (UDP/TCP `427`, default UDP): `slp [srvrqst|srvrply|srvreg|attrrqst|srvtyperqst] [xid <u16>] [srvtype <str>] [url <str>] [scopelist <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `srvrqst`, `xid 1`, `srvtype "service:test"`, `url "service:test://192.0.2.10"`, `scopelist "DEFAULT"`.

## Example

Standalone encrypted SNMPv3 USM trap, DNS query/response, syslog, IPFIX export, RADIUS CoA, and TWAMP STAMP probe over `transport sctp`:

```frameassembly
host core_sw   { ip 10.30.0.1 mac 00:1a:2b:3c:4d:01 }
host collector { ip 10.30.0.50 mac 00:1a:2b:3c:4d:50 }

compile {
    core_sw -> collector vlan 100 snmp3 trap user "ops_admin" engineid "80001f888011223344" engineboots 4 enginetime 900 auth sha256 "AuthPass1234!" priv aes "PrivPass1234!" oid 1.3.6.1.6.3.1.1.5.3 varbind 1.3.6.1.2.1.1.3.0 timeticks 42000 varbind 1.3.6.1.2.1.2.2.1.8.1 int 2 wait 2ms
    core_sw -> collector dns query txid 0x2001 qname "nms.example.net" qtype "A" edns0 wait 1ms
    core_sw <- collector dns response txid 0x2001 qname "nms.example.net" qtype "A" rdata "10.30.0.50" ansttl 300 wait 1ms
    core_sw -> collector vlan 100 syslog facility 16 severity 3 hostname "core-sw-01" app "link" msg "Gi0/1 linkDown" wait 2ms
    core_sw -> collector ipfix domainid 100 srcip 10.30.1.15 dstip 198.51.100.20 srcport 51422 dstport 443 proto 6 packets 45 octets 38400 wait 2ms
    collector -> core_sw radius coarequest id 9 user "contractor01" nasip 10.30.0.1 wait 2ms
    collector -> core_sw twamp stamp seqnum 1 ssid 42 transport sctp
}
```
