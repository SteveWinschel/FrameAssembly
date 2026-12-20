---
title: "Layer 2 Protocols (1–34)"
description: "Complete FrameAssembly v3.7.0 syntax, EtherTypes, LLC/SNAP IDs, defaults, and bounds for all 34 native Layer 2 protocols."
---

FrameAssembly includes **34 native Layer 2 protocols** (entries `1–34` of `206`).

- **MAC-only hosts supported**: Declare endpoints with `host sw1 { mac 00:1c:73:00:00:01 }` for all 34 Layer 2 protocols (`profinet` and `ethercat` require `ip` when using `transport udp`).
- **Transport defaults**: Native Ethernet II EtherType or IEEE 802.3 LLC/SNAP encapsulation with no Layer 4 header unless `profinet` or `ethercat` overrides with `transport udp` (UDP `34964` / `34980`).
- **Zero mandatory modifiers**: Every protocol compiles as `a -> b <proto>` with no required fields.
- **Built-in casing & wrappers**: Built-in keywords are strictly lowercase `[a-z0-9]+`. Optional cross-layer modifiers (`wait`, `srcmac`, `dstmac`, `ethertype`, `vlan`, `pcp`, `dei`, `qinq`, `innervlan`, `mpls`, `exp`, `tc`, `bos`, `mplsttl`, `comment`, `fcs`, `badfcs`, `payload`, `hexpayload`) apply where valid.

## Layer 2 Protocols (`1–34`)

1. **`arp`** (EtherType `0x0806`): `arp [request|reply] [gratuitous|garp] [sha|sendermac <mac>] [spa|senderip <ipv4>] [tha|targetmac <mac>] [tpa|targetip <ipv4>]`.
   - Defaults: opcode `request` (`1`); `reply` (`2`); `gratuitous`/`garp` sets matching `spa` and `tpa` and broadcast dst; omitted request targets `ff:ff:ff:ff:ff:ff` (default `sha` uses sender MAC); IPv6 hosts use `ttl 255` when L3 metadata applies.
2. **`vlan`** (EtherType `0x8100`): `vlan [<0..4095>] [pcp <0..7>] [dei <0|1>] [ethertype <u16>] [payload "<str>"] [hexpayload "<hex>"]`.
   - Bounds: VID `0..=4095`, `pcp` `0..=7`, `dei` `0..=1`; cannot be combined with `qinq` on one frame.
3. **`qinq`** (EtherType `0x88a8` outer + `0x8100` inner): `qinq [<0..4095>] [innervlan <0..4095>] [pcp <0..7>] [dei <0|1>] [ethertype <u16>]`.
   - Bounds: outer VID & `innervlan` `0..=4095`, `pcp` `0..=7`, `dei` `0..=1`; cannot be combined with `vlan`.
4. **`lldp`** (EtherType `0x88cc`, default dst `01:80:c2:00:00:0e`): `lldp [chassisid <str>] [portid <str>] [ttl <0..65535>] [sysname <str>] [sysdesc <str>] [addr <ip>]`.
   - Defaults & bounds: `ttl` `0..=65535` (default `120`), `portid` `"eth0"`.
5. **`stp`** (802.3 LLC `0x424203`, default dst `01:80:c2:00:00:00`): `stp [rstp] [rootid <str>] [bridgeid <str>] [cost <u32>] [portid <u16>] [maxage <u16>] [hellotime <u16>] [forwarddelay <u16>] [flags <u8>]`.
   - Defaults: `flags 0`, `cost 0`, `portid 0x8001`, `maxage 20`, `hellotime 2`, `forwarddelay 15`.
6. **`lacp`** (EtherType `0x8809`, default dst `01:80:c2:00:00:02`): `lacp [actorsys <mac>] [actorkey <u16>] [actorport <u16>] [actorstate <u8>] [partnersys <mac>] [partnerkey <u16>] [partnerport <u16>] [partnerstate <u8>]`.
   - Defaults: `actorsys` and `partnersys` from endpoint MACs, keys/ports `1`, `actorstate`/`partnerstate` `0x3D`.
7. **`eapol`** (EtherType `0x888e`, default dst `01:80:c2:00:00:03`): `eapol [version <u8>] [start|logoff|key|eappacket|type <u8|str>] [eapcode <u8>] [eapid <u8>] [eapmethod <u8>] [identity <str>]`.
   - Defaults: `version 1`, packet type `eappacket`, `eapcode 1`, `eapid 1`, `eapmethod 1`.
8. **`mpls`** (EtherType `0x8847`): `mpls [<0..1048575>|label <0..1048575>] [exp|tc <0..7>] [bos <0|1>] [mplsttl <0..255>]` — **repeatable** for label stacks (`mpls 100 mpls 200`).
   - Bounds: label `0..=1048575` (`0xFFFFF`), `exp`/`tc` `0..=7`, `bos` `0..=1`, `mplsttl` `0..=255`.
9. **`cdp`** (802.3 LLC/SNAP `0x2000`, default dst `01:00:0c:cc:cc:cc`): `cdp [version <u8>] [ttl <u8>] [deviceid <str>] [addr <ip>] [portid <str>] [capabilities <u32>] [swversion <str>] [platform <str>] [nativevlan <0..4095>]`.
   - Defaults & bounds: `version 2`, `ttl 180`, `deviceid "switch1"`, `portid "GigabitEthernet0/1"`, `capabilities 0x28`, `swversion "Cisco IOS Software"`, `platform "cisco WS-C3750"`, `nativevlan` `0..=4095`.
10. **`isis`** (802.3 LLC `0xfefe03`, L1 dst `01:80:c2:00:00:14`, L2 dst `01:80:c2:00:00:15`): `isis [l1iih|hello|l2iih|p2piih|l1lsp|l2lsp|l1csnp|l2csnp|l1psnp|l2psnp|type <str|u8>] [sysid <str>] [area <str>] [holdtime <u16>] [priority <0..127>] [lanid <str>] [circuittype <1..3>] [lifetime <u16>] [seqnum <u32>] [hostname <str>]`.
    - Defaults & bounds: `l1iih`, `holdtime 30`, `priority 64` (`0..=127`), `circuittype` `1..=3`, `lifetime 1200`, `seqnum 1`.
11. **`macsec`** (EtherType `0x88e5`): `macsec [tci <u8>] [an <0..3>] [sl <0..63>] [pn <u32>] [sci <u64>] [icv "<hex>"]`.
    - Defaults & bounds: `tci 0x2C`, `an` `0..=3` (`0`), `sl` `0..=63` (`0`), `pn 1`.
12. **`pfc`** (EtherType `0x8808` op `0x0101`, default dst `01:80:c2:00:00:01`): `pfc [enable <u16>] [quanta <u16>] [q0 <u16>] [q1 <u16>] [q2 <u16>] [q3 <u16>] [q4 <u16>] [q5 <u16>] [q6 <u16>] [q7 <u16>]`.
    - Defaults: `quanta 0xFFFF`; individual per-priority timers `q0`, `q1`, `q2`, `q3`, `q4`, `q5`, `q6`, `q7` populate classes `0..=7`.
13. **`pppoe`** (EtherType `0x8863` Discovery / `0x8864` Session): `pppoe [padi|pado|padr|pads|padt|session|type <str|u8>] [sessionid <u16>] [servicename <str>] [acname <str>] [hostuniq "<hex>"] [accookie "<hex>"] [pppproto <u16>]`.
    - Defaults: stage `padi`, `pppproto 0xC021` (LCP).
14. **`nsh`** (EtherType `0x894f`): `nsh [version <0..3>] [oam] [ttl <0..63>] [mdtype <0..15>] [nextproto <u8|ethernet|ipv4|ipv6|nsh|mpls>] [spi <0..16777215>] [si <u8>] [context "<hex>"]`.
    - Defaults & bounds: `version` `0..=3` (`0`), `ttl` `0..=63` (`63`), `mdtype` `0..=15` (`1`), `nextproto 0x03`, `spi` `0..=0xFFFFFF` (`1`), `si 255`.
15. **`profinet`** (EtherType `0x8892`, or UDP `34964` with `transport udp`): `profinet [frameid <u16>] [cycle <u16>] [datastatus <u8>] [transferstatus <u8>] [service <str>] [xid <u32>] [request|response|read|write|get|set|release|connect] [transport udp]`.
    - Defaults: `frameid 0x8000`, `cycle 1`, `datastatus 0x35`, `transferstatus 0x00`, `xid 1`; `transport udp` requires IP hosts.
16. **`goose`** (EtherType `0x88b8`, default dst `01:0c:cd:01:00:01`): `goose [appid <u16>] [gocbref <str>] [timetolive <u32>] [datset <str>] [goid <str>] [stnum <u32>] [sqnum <u32>] [simulation] [confrev <u32>] [ndscom] [numdatsetentries <u32>]`.
    - Defaults: `appid 0x1000`, `gocbref "IED1/LLN0$GO$gcb01"`, `timetolive 2000`, `datset "IED1/LLN0$ds01"`, `goid "gcb01"`, `stnum 1`, `sqnum 0`, `confrev 1`.
17. **`sv`** (EtherType `0x88ba`, default dst `01:0c:cd:04:00:01`): `sv [appid <u16>] [svid <str>] [datset <str>] [smpcnt <u16>] [confrev <u32>] [smpsynch <0|1|2>] [smprate <u16>] [simulation]`.
    - Defaults: `appid 0x4000`, `svid "IED1MU01"`, `smpcnt 0`, `confrev 1`, `smpsynch 2`.
18. **`ethercat`** (EtherType `0x88a4`, or UDP `34980` with `transport udp`): `ethercat [cmd <str>|nop|read|write] [idx <u8>] [adp <u16>] [ado <u16>] [addr <u32>] [offset <u16>] [irq <u16>] [wkc <u16>] [transport udp]`.
    - Defaults: `cmd "APRD"`, `idx 0`, `adp 0`, `ado 0`, `irq 0`, `wkc 0`; `transport udp` requires IP hosts.
19. **`cfm`** (EtherType `0x8902`, default dst `01:80:c2:00:00:30`): `cfm [ccm|lbm|lbr|ltm|ltr|dmm|dmr|raps] [mdlevel <0..7>] [mepid <u16>] [maid <str>] [seqnum <u32>]`.
    - Defaults & bounds: `ccm`, `mdlevel` `0..=7` (`0`), `mepid 1`, `maid "MAID1"`, `seqnum 1`.
20. **`hsr`** (EtherType `0x892f`): `hsr [pathid <0..15>] [seqnum <u16>] [netid <0..7>] [innerethertype <u16>]`.
    - Defaults & bounds: `pathid` `0..=15`, `netid` `0..=7`, `seqnum 1`, `innerethertype 0x88b5`.
21. **`prp`** (EtherType `0x88fb`, default dst `01:15:4e:00:01:00`): `prp [duplicateaccept|duplicatediscard] [seqnum <u16>] [macaddress <mac>]`.
    - Defaults: `duplicatediscard` (TLV `20` vs `21` `duplicateaccept`), `seqnum 1`, default `macaddress` uses sender MAC.
22. **`mrp`** (EtherType `0x88e3`, default dst `01:15:4e:00:00:01`): `mrp [test|topologychange|linkdown|linkup] [prio <u16>] [sa <mac>] [portrole <u16>] [ringstate <u16>] [seqid <u16>]`.
    - Defaults: `test`, `prio 0x8000`, default `sa` uses sender MAC, `portrole 0x0000`, `ringstate 0x0001`, `seqid 1`.
23. **`epl`** (EtherType `0x88ab`, default dst `01:11:1e:00:00:01`): `epl [soc|preq|pres|soa|asnd] [dstnode <u8>] [srcnode <u8>]`.
    - Defaults: `soc` (`0x01`), `dstnode` `255` (`1` for `preq`, `240` for `asnd`), `srcnode` `240` (`1` for `pres`/`asnd`).
24. **`sercosiii`** (EtherType `0x88cd`, default dst `01:80:c2:00:00:0e`): `sercosiii [mst|mdt|at] [phase <0..4>] [cyclecnt <u16>]`.
    - Defaults & bounds: `mst` (`0x20`), `phase` `0..=4` (`4`), `cyclecnt 0`.
25. **`gptp`** (EtherType `0x88f7`, default dst `01:80:c2:00:00:0e`): `gptp [sync|followup|pdelayreq|pdelayresp|announce] [domain <u8>] [seqid <u16>] [clockid <u64>]`.
    - Defaults: IEEE 802.1AS majorSdoId `0x1`, `sync` (`0x10`), `domain 0`, `seqid 1`, default clock ID.
26. **`rtag`** (EtherType `0xf1c1`): `rtag [seqnum <u16>] [innerethertype <u16>]`.
    - Defaults: IEEE 802.1CB FRER 6-byte tag (`seqnum 1`, `innerethertype 0x88b5`).
27. **`avtp`** (EtherType `0x22f0`, default dst `91:e0:f0:01:00:00`): `avtp [aaf|iec61883|cvf|ntcf|tscfa|maap] [streamid <u64>] [seqnum <u8>] [avtptime <u32>]`.
    - Defaults: `aaf` (`0x02`), `streamid 1`, `seqnum 1`, `avtptime 0`.
28. **`mka`** (EtherType `0x888e` EAPOL v3 Type `5`, default dst `01:80:c2:00:00:03`): `mka [prio <u8>] [ckn "<hex>"] [mi "<hex>"] [mn <u32>]`.
    - Defaults: `prio 16`, `mn 1`, 12-byte Actor `mi`, 4-byte-padded `ckn`.
29. **`efmoam`** (EtherType `0x8809` Subtype `0x03`, default dst `01:80:c2:00:00:02`): `efmoam [info|event|varreq|varresp|loopback] [flags <u16>] [revision <u16>]`.
    - Defaults: `info` (`0x00`), `flags 0x0050`, `revision 1`.
30. **`fcoe`** (EtherType `0x8906`, default dst `0e:fc:00:<did>`): `fcoe [sof <u8>] [eof <u8>] [did <0..16777215>] [sid <0..16777215>] [oxid <u16>]`.
    - Defaults & bounds: `sof 0x2e` (`SOFi3`), `eof 0x42` (`EOFt`), `did`/`sid` `0..=0xFFFFFF` (`0x010101`/`0x020202`), `oxid 0x1234`.
31. **`fip`** (EtherType `0x8914`, default dst `01:10:18:01:00:01`): `fip [vlanreq|vlanrep|sol|adv|flogi] [fcfmac <mac>] [vlanid <0..4095>]`.
    - Defaults & bounds: `vlanreq`, default `fcfmac` uses sender MAC, `vlanid` `0..=4095` (`100`).
32. **`udld`** (802.3 LLC/SNAP `00:00:0C:0x0111`, default dst `01:00:0c:cc:cc:cc`): `udld [probe|echo|flush] [deviceid "<str>"] [portid "<str>"]`.
    - Defaults: `probe` (`0x01`), `deviceid "switch1"`, `portid "GigabitEthernet0/1"`.
33. **`vtp`** (802.3 LLC/SNAP `00:00:0C:0x2003`, default dst `01:00:0c:cc:cc:cc`): `vtp [summaryadv|subsetadv|advreq|join] [domain "<str>"] [revision <u32>]`.
    - Defaults: `summaryadv` (`0x01`), `domain "CORP"`, `revision 1`.
34. **`dtp`** (802.3 LLC/SNAP `00:00:0C:0x2004`, default dst `01:00:0c:cc:cc:cc`): `dtp [domain "<str>"] [trunkstatus <u8>] [trunktype <u8>] [neighbor <mac>]`.
    - Defaults: `domain "CORP"`, `trunkstatus 0x81`, `trunktype 0xa5`, default `neighbor` uses sender MAC.

## Example

Standalone campus, industrial TSN, VLAN/QinQ, MPLS label-stack, and FCS trailer capture:

```frameassembly
host access_sw { mac 00:1b:21:aa:00:01 }
host core_sw   { mac 00:1b:21:bb:00:02 }
host gw_v4     { ip 10.0.10.1 mac 00:1b:21:cc:00:01 }
host host_v4   { ip 10.0.10.25 mac 00:1b:21:cc:00:25 }

compile {
    access_sw -> core_sw stp rstp rootid "32768:00:1b:21:aa:00:01" cost 20000 hellotime 2 wait 2ms
    access_sw -> core_sw lldp chassisid "access-sw-01" portid "Gi1/0/48" ttl 120 sysname "access-sw-01" wait 2ms
    access_sw -> core_sw lacp actorkey 10 actorport 48 actorstate 0x3d partnerkey 10 partnerport 1 wait 2ms
    access_sw -> core_sw cfm ccm mdlevel 3 mepid 42 maid "MA1" seqnum 7 wait 1ms
    access_sw -> core_sw gptp sync domain 0 seqid 10 wait 1ms
    access_sw -> core_sw hsr pathid 1 seqnum 42 netid 3 wait 1ms
    access_sw -> core_sw goose appid 0x1000 gocbref "IED1/LLN0$GO$gcb01" stnum 1 sqnum 1 wait 1ms
    host_v4   -> gw_v4   arp request senderip 10.0.10.25 targetip 10.0.10.1 vlan 10 pcp 3 fcs wait 1ms
    access_sw -> core_sw qinq 500 innervlan 100 pcp 6 payload "metro-svlan" badfcs wait 1ms
    access_sw -> core_sw mpls 16000 mpls 24000 exp 5 bos 1 mplsttl 64 payload "pw-data"
}
```
