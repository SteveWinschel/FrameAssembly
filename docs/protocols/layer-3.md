---
title: "Layer 3 Protocols (35–73)"
description: "Complete FrameAssembly v3.7.0 syntax, IP protocol numbers, tunnel defaults, routing options, and bounds for all 39 native Layer 3 protocols."
---

FrameAssembly includes **39 native Layer 3 protocols** (entries `35–73` of `206`).

- **IP hosts required**: Every Layer 3 statement requires `ip` declarations on both endpoints and must not mix IPv4 and IPv6 in one statement.
- **Transport defaults**: Protocols ride directly over IPv4/IPv6 (`icmp`, `ndp`, `igmp`, `mld`, `gre`, `ipip`, `srv6`, `erspan`, `ipsec`, `esp`, `ah`, `ospf`, `pim`, `vrrp`, `rsvp`, `eigrp`, `nhrp`), UDP (`vxlan`, `geneve`, `ikev2`, `wireguard`, `rip`, `hsrp`, `glbp`, `bfd`, `lisp`, `gtpu`, `babel`, `capwap`, `lspping`, `teredo`, and `l2tp` v2), TCP (`bgp`, `openflow`, `bmp`, `rpkirtr`, `pcep`), or dual `transport tcp|udp` (`ldp` defaulting to TCP `646`, `openvpn` defaulting to UDP `1194`). `l2tp` v3 defaults to IP protocol `115` and switches to UDP `1701` via `transport udp`.
- **TTL / Hop Limit defaults**: Omitted `ttl` defaults to `64` unless noted otherwise (`255` for `ndp`, `vrrp`, `bfd`, and IPv6 `rip`; `2` for `eigrp`; `1` for `igmp`, `mld`, `ospf`, `pim`, `hsrp`, `glbp`, `babel`, and IPv4 `rip`).
- **Zero mandatory modifiers**: Every protocol compiles as `a -> b <proto>` with no required fields.
- **Built-in casing & wrappers**: Built-in keywords are strictly lowercase `[a-z0-9]+`. Optional cross-layer modifiers (`ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `routeralert`, `badipchecksum`, `nextheader`, `vlan`, `qinq`, `mpls`, `wait`, `comment`, `fcs`, `badfcs`, `badchecksum`, `nochecksum`, `payload`, `hexpayload`) apply where valid.

## Layer 3 Protocols (`35–73`)

35. **`icmp`** (IP proto `1` v4 / NextHdr `58` v6): `icmp [echorequest|echoreply|destunreach|timeexceeded|redirect|type <u8|str>] [code <u8|str>] [id <u16>] [seq <u16>] [gateway <ipv4>]`.
    - Defaults: `echorequest` (`8` v4 / `128` v6), `code 0`, `id 0x1234`, `seq 1`.
36. **`ndp`** (IPv6-only, ICMPv6 `133..137`, default `ttl 255`): `ndp [routersolicit|routeradvert|neighborsolicit|neighboradvert|redirect] [target <ip>] [slla <mac>] [tlla <mac>] [routerlifetime <u16>]`.
    - Defaults & targets: `neighborsolicit` (`135`) dst solicited-node multicast `ff02::1:ffXX:XXXX`; `routersolicit` (`133`) dst `ff02::2`; default `tlla` uses sender MAC, `routerlifetime 1800`.
37. **`igmp`** (IPv4-only, IP proto `2`, default `ttl 1`, Router Alert): `igmp [v1|v2|v3|version <1..3>] [query|report|leave] [group <ipv4>] [maxresp <u8>]`.
    - Defaults & targets: `report` (`239.1.1.1`), `query` (`224.0.0.1`), `leave` (`224.0.0.2`), `maxresp 100`.
38. **`mld`** (IPv6-only, ICMPv6 `130..132`/`143`, default `ttl 1`, Hop-by-Hop Router Alert): `mld [query|report|done] [multicastaddr <ipv6>] [maxrespdelay <u16>]`.
    - Defaults & targets: `report` (`ff02::1`), `query` (`ff02::1`), `done` (`ff02::2`), `maxrespdelay 0`.
39. **`gre`** (IP proto `47`): `gre [checksum] [grekey|key <u32>] [greseq <u32>] [greproto <u16>]`.
    - Defaults: `greproto 0x0800` (set `greproto 0x88b5` when carrying raw non-IP test payloads).
40. **`vxlan`** (UDP `4789`): `vxlan [vni|vnid <0..16777215>]`.
    - Defaults & bounds: `vni 4096` (`0..=0xFFFFFF`), inner Ethernet+IPv4+ICMP stub.
41. **`geneve`** (UDP `6081`): `geneve [vni|vnid <0..16777215>] [optclass <u16>] [opttype <u8>] [protocoltype <u16>]`.
    - Defaults & bounds: `vni 4096` (`0..=0xFFFFFF`), `protocoltype 0x6558` (Transparent Ethernet), `opttype 0`.
42. **`ipip`** (IP proto `4` v4 / `41` v6): `ipip [v4|v6|version <4|6>] [srcip <ip>] [dstip <ip>] [innerttl <u8>] [innerdscp <0..63>] [proto <u8>]`.
    - Defaults & bounds: `version` `4..=6`, `innerttl 64`, `innerdscp` `0..=63` (`0`).
43. **`srv6`** (IPv6-only, NextHdr `43` Routing Header Type `4`): `srv6 [nextheader <u8>] [segleft <u8>] [flags <u8>] [tag <u16>] [sid <ipv6>]...`.
    - Repeatable: `sid` is repeatable for SID lists; defaults: `flags 0`, `tag 0`.
44. **`erspan`** (GRE `0x88be` v2 / `0x22eb` v3, IP proto `47`): `erspan [v2|v3|version <2|3>] [sessionid <0..1023>] [vid <0..4095>] [cos <0..7>] [greseq <u32>] [index <0..1048575>] [timestamp <u32>] [direction <0|1>]`.
    - Defaults & bounds: `version` `2..=3` (`2`), `sessionid` `0..=1023` (`1`), `vid` `0..=4095` (`0`), `cos` `0..=7` (`0`), `greseq 1`, `index` `0..=0xFFFFF` (`0`), `timestamp 0`, `direction` `0..=1` (`0`).
45. **`ipsec`** (IP proto `50`, ESP alias): `ipsec [spi <u32>] [seq <u32>] [iv "<hex>"] [icv "<hex>"] [nextheader <u8>]`.
    - Defaults: `spi 0x1000`, `seq 1`, `nextheader 59` (No Next Header).
46. **`esp`** (IP proto `50`, Encapsulating Security Payload): `esp [spi <u32>] [seq <u32>] [iv "<hex>"] [icv "<hex>"] [nextheader <u8>]`.
    - Defaults: `spi 0x1000`, `seq 1`, `nextheader 59`.
47. **`ah`** (IP proto `51`, Authentication Header): `ah [spi <u32>] [seq <u32>] [icv "<hex>"] [nextheader <u8>]`.
    - Defaults: `spi 0x2000`, `seq 1`, `nextheader 59`.
48. **`ikev2`** (UDP `500`): `ikev2 [initiatorspi <u64>] [responderspi <u64>] [exchange sainit|auth|createchildsa|informational] [flags <u8>] [msgid <u32>] [nextheader|nextpayload <u8>]`.
    - Defaults: `initiatorspi 0x0102030405060708`, `responderspi 0`, `exchange sainit`, `flags 0x08` (`Initiator`), `msgid 0`, `nextpayload`/`nextheader 0`.
49. **`wireguard`** (UDP `51820`): `wireguard [initiation|response|cookie|data|type <u8|str>] [sender <u32>] [receiver <u32>] [counter <u64>]`.
    - Defaults: `initiation`, `sender 1`, `receiver 2` (or `1` on response/cookie/data), `counter 0`.
50. **`ospf`** (IP proto `89`, default `ttl 1`, dst `224.0.0.5`/`ff02::5`): `ospf [hello|dbd|lsr|lsu|lsack] [routerid <ipv4>] [areaid <ipv4|u32>] [hellointerval <u16>] [deadinterval <u32>] [priority <u8>]`.
    - Defaults: `hello`, `areaid 0`, `priority 1`, `hellointerval 10`, `deadinterval 40`.
51. **`bgp`** (TCP `179`): `bgp [open|update|keepalive|notification] [asn <u32>] [holdtime <u16>] [bgpid <ipv4>] [prefix|nlri "<cidr>"] [withdraw <str>] [nexthop <ip>] [community <str>]...`.
    - Defaults: `asn 65001`, `holdtime 180`, default `nexthop` uses sender IP.
52. **`rip`** (UDP `520` v4 `ttl 1` dst `224.0.0.9` / UDP `521` v6 `ttl 255` dst `ff02::9`): `rip [request|response|reply|command <u8|str>] [prefix <ip>] [metric <u32>] [nexthop <ip>] [tag <u16>]`.
    - Defaults: `response`, `metric 1`, `tag 0`.
53. **`pim`** (IP proto `103`, default `ttl 1`, dst `224.0.0.13`/`ff02::d`): `pim [hello|joinprune|register] [holdtime <u16>] [group <ip>] [source <ip>] [rp <ip>] [drpriority <u32>]`.
    - Defaults: `holdtime 210` (Hello) / `105`, `drpriority 1`.
54. **`vrrp`** (IP proto `112`, default `ttl 255`, dst `224.0.0.18`/`ff02::12`): `vrrp [version <2|3>] [vrid <1..255>] [priority <u8>] [advint <u16>] [vip <ip>]`.
    - Defaults & bounds: `version 3` (`2..=3`), `vrid 1..=255` (`1`), `priority 100`, `advint 1` (v2 s) / `100` (v3 cs), default `vip` uses sender IP. Computes strict RFC 5798 VRRPv3 pseudo-header checksum (note stock Wireshark defaults `vrrp.v3_checksum_as_in_v2: TRUE`).
55. **`hsrp`** (UDP `1985` v1 / `2029` v2, default `ttl 1`, dst `224.0.0.2` v1 / `ff02::66` v6): `hsrp [group <u16>] [priority <u8>] [state <u8>] [hellotime <0..255>] [holdtime <0..255>] [vip <ip>] [auth <str>]`.
    - Defaults & bounds: `hellotime`/`holdtime` `0..=255` (`3`/`10`), `state 16` (`Active`), `priority 100`, `group 1`, `auth "cisco"`.
56. **`glbp`** (UDP `3222`, default `ttl 1`, dst `224.0.0.102`/`ff02::66`): `glbp [hello|request|response] [version <u8>] [group <0..1023>] [ownerid <mac>] [state <u8>] [priority <u8>] [weight <u8>] [forwarder <u8>] [hellotime <u32>] [holdtime <u32>] [redirect <u16>] [timeout <u16>] [vip <ip>] [vmac <mac>] [auth <str>]`.
    - Defaults & bounds: `group` `0..=1023` (`1`), `version 1`, `priority 100`, `state 0x20`, `hellotime 3000`, `holdtime 10000`, `redirect 600`, `timeout 14400`.
57. **`bfd`** (UDP `3784` / S-BFD `7784`, default `ttl 255`): `bfd [sbfd] [diag <0..31>] [state <0..3>] [flags <u8>] [mydisc <u32>] [yourdisc <u32>] [mintx <u32>] [minrx <u32>] [mult <u8>]`.
    - Defaults & bounds: `state` `0..=3` (`3` Up), `diag` `0..=31` (`0`), `mult 3`, `mydisc 1`, `yourdisc 0`, `mintx`/`minrx 1000000` (1s in us); `sbfd` selects Seamless BFD (RFC 7880/7881) on UDP `7784`.
58. **`openflow`** (TCP `6653`): `openflow [hello|featuresreq|featuresreply|packetin|packetout|flowmod|echorequest|echoreq|echoreply|type <u8|str>] [version <u8>] [xid <u32>] [dpid <u64>] [tableid <u8>] [priority <u16>]`.
    - Defaults: `version 4` (`OpenFlow 1.3`), `xid 1`, `dpid 0x0000000000000001` (or `0`), `tableid 254`/`0`, `priority 100`/`0`; `echoreq` is an alias for `echorequest` accepted on `openflow`.
59. **`rsvp`** (IP proto `46`): `rsvp [path|resv|patherr|resverr|pathtear|resvtear|resvconf|hello] [tunnelid <u16>] [lspid <u16>] [label <0..1048575>] [refresh <u32>] [srcip <ip>] [dstip <ip>] [errcode <u8>]`.
    - Defaults & bounds: `path`, `label` `0..=0xFFFFF`, `refresh 30000`, `errcode 2`.
60. **`ldp`** (TCP `646` default, `transport udp` supported): `ldp [hello|init|keepalive|notification|labelmapping|labelrequest|labelwithdraw|labelrelease] [lsrid <ipv4>] [labelspace <u16>] [msgid <u32>] [holdtime <u16>] [label <0..1048575>] [prefix "<cidr>"] [status <u32>] [transport tcp|udp]`.
    - Defaults & bounds: `labelspace 0`, `msgid 1`, `holdtime 15`/`45`, `status 0`, `label 16` (`0..=0xFFFFF`).
61. **`bmp`** (TCP `1790`): `bmp [routemon|statsreport|peerdown|peerup|initiation|termination] [version <u8>] [peertype <u8>] [flags <u8>] [peerip <ip>] [asn <u32>] [bgpid <ipv4>] [sysname <str>] [sysdesc <str>] [reason <u16>]`.
    - Defaults: `version 3`, `peertype 0`, `asn 65001`, default `peerip` uses destination IP.
62. **`rpkirtr`** (TCP `323`): `rpkirtr [serialnotify|serialquery|resetquery|cacheresponse|ipv4prefix|ipv6prefix|endofdata|cachereset|errorreport] [version <0|1>] [sessionid <u16>] [serial <u32>] [announce|withdraw|flags <u8>] [prefix "<cidr>"] [maxlen <0..128>] [asn <u32>] [refresh <u32>] [retry <u32>] [expire <u32>] [errcode <u16>] [errmsg <str>]`.
    - Defaults & bounds: `version 1`, `sessionid 1`, `serial 1`, `flags 1`, `maxlen` `0..=128`, `asn 65001`, `refresh 3600`, `retry 600`, `expire 7200`.
63. **`l2tp`** (v2 UDP `1701`, v3 IP proto `115` unless `transport udp` uses UDP `1701`): `l2tp [v2|v3|version <2|3>] [hello|sccrq|sccrp|scccn|stopccn|data|msgtype <str|u16>] [tunnelid <u32>] [sessionid <u32>] [ns <u16>] [nr <u16>] [flags <u16>] [transport udp]`.
    - String enum `msgtype`: `SCCRQ`, `SCCRP`, `SCCCN`, `STOPCCN`, `HELLO`, `OCRQ`, `OCRP`, `OCCN`, `ICRQ`, `ICRP`, `ICCN`, `CDN`, `WEN`, `SLI`, or hex `0x...`; defaults: `version 2`, `tunnelid 1`.
64. **`lisp`** (UDP `4341` Data / `4342` Control): `lisp [data|maprequest|mapreply|mapregister|mapnotify|ecm] [flags <u8>] [iid <0..16777215>] [nonce <u64>] [eid "<cidr>"] [rloc <ip>] [priority <u8>] [weight <u8>]`.
    - Defaults & bounds: `iid` `0..=0xFFFFFF` (`0`), `priority 1`, `weight 100`.
65. **`gtpu`** (UDP `2152`): `gtpu [gpdu|echorequest|echoreply|errorindication|endmarker] [teid <u32>] [flags <u8>] [seqnum <u16>] [npdu <u8>] [qfi <0..63>]`.
    - Defaults & bounds: `gpdu`, `teid 1` (`gpdu`/`endmarker`) or `0` (`echorequest`/`echoreply`/`errorindication`), `qfi` `0..=63` (`1`).
66. **`eigrp`** (IP proto `88`, default `ttl 2`, dst `224.0.0.10`/`ff02::a`): `eigrp [hello|update|query|reply|ack] [asnum <u32>] [seq <u32>] [acknum <u32>] [k1 <u8>] [holdtime <u16>]`.
    - Defaults: `hello`, `asnum 100`, `k1 1`, `holdtime 15`.
67. **`pcep`** (TCP `4189`): `pcep [open|keepalive|pcreq|pcrep|pcinitiate|pcupd|pcrpt|close] [sid <u8>] [keepalive <u8>] [deadtimer <u8>]`.
    - Defaults: `open`, `sid 0`, `keepalive 30`, `deadtimer 120`.
68. **`nhrp`** (GRE `0x2001` IP proto `47`, or IP proto `54` via `directip`): `nhrp [resolutionreq|resolutionrep|registrationreq|registrationrep|purgereq|trafficind] [directip] [reqid <u32>] [nbma <ip>] [protoaddr <ip>]`.
    - Defaults: `resolutionreq`, `reqid 1`.
69. **`babel`** (UDP `6696`, default `ttl 1`, dst `224.0.0.111`/`ff02::1:6`): `babel [hello|ihu|update|routereq|seqnoreq] [seqno <u16>] [interval <u16>] [metric <u16>] [prefix <ip>] [plen <u8>]`.
    - Defaults: `hello`, `seqno 1`, `interval 400`, `metric 96`, `plen 24`/`64`.
70. **`capwap`** (UDP `5246` ctrl / `5247` `data`): `capwap [discoveryreq|discoveryresp|joinreq|joinresp|echoreq|echoresp|data] [msgtype <u32>] [seqnum <u8>] [wtpname <str>]`.
    - Defaults: `discoveryreq`, `seqnum 1`.
71. **`openvpn`** (UDP `1194` default, `transport tcp|udp` supported): `openvpn [hardresetclientv2|hardresetserverv2|controlv1|ackv1|datav1|datav2] [keyid <0..7>] [sessionid <u64>] [pktid <u32>] [peerid <u32>] [transport tcp|udp]`.
    - Defaults & bounds: `hardresetclientv2`, `keyid` `0..=7` (`0`), `sessionid 1`, `pktid 1`.
72. **`lspping`** (UDP `3503`, RFC 8029): `lspping [request|reply] [replymode <u8>] [returncode <u8>] [handle <u64>] [seqnum <u32>] [fec <ip>]`.
    - Defaults: `request`, `replymode 2`, `returncode 0`, `handle 1`, `seqnum 1`, `fec 10.1.1.0` (LDP IPv4/IPv6 Target FEC Stack).
73. **`teredo`** (UDP `3544`, RFC 4380): `teredo [auth|origin] [clientport <u16>] [clientip <ip>] [inneripv6 <ip>]`.
    - Defaults: `clientport 12345`, default `clientip` uses sender IP, `inneripv6 2001:db8::1`; `auth` adds 13B Authentication header, `origin` adds 8B Origin Indication.

## Example

Standalone routing, overlay, VPN, IPv6 NDP, and SRv6 segment-list capture:

```frameassembly
host rtr_a    { ip 172.16.0.1 mac 00:50:56:01:00:01 }
host rtr_b    { ip 172.16.0.2 mac 00:50:56:01:00:02 }
host leaf_v6  { ip 2001:db8:cafe::1 mac 00:1c:73:00:00:01 }
host spine_v6 { ip 2001:db8:cafe::2 mac 00:1c:73:00:00:02 }

compile {
    rtr_a -> rtr_b ospf hello routerid 1.1.1.1 areaid 0 hellointerval 10 deadinterval 40 wait 1ms
    rtr_a -> rtr_b bgp update asn 65001 prefix "198.51.100.0/24" nexthop 172.16.0.1 wait 1ms
    rtr_a -> rtr_b bfd sbfd state 3 mydisc 101 yourdisc 202 mintx 50000 minrx 50000 mult 3 wait 1ms
    rtr_a -> rtr_b vxlan vni 10100 wait 1ms
    rtr_a -> rtr_b wireguard initiation sender 0x01020304 wait 1ms
    leaf_v6 -> spine_v6 ndp neighborsolicit target 2001:db8:cafe::2 slla 00:1c:73:00:00:01 wait 1ms
    leaf_v6 -> spine_v6 srv6 segleft 1 sid 2001:db8:1::1 sid 2001:db8:2::1 nextheader 59
}
```
