---
title: "Recipes"
description: "Standalone-compilable .frasm v4.0.0 recipes for SNMPv3 USM, Shadow IT/NDR, VLAN/QinQ, routing/SRv6, config/iterate/sweep/stdlib, universal L4 carriers, OT/SCADA, and 5G RAN/core."
---

Every `.frasm` snippet on this page compiles standalone under `v4.0.0` (preview first with `frameassembly show <file>.frasm`, then compile with `frameassembly <file>.frasm -o <out.pcap>`).

## 1. SNMPv3 `authPriv` Trap & Syslog Alert (Checkmk, Zabbix)

Test NMS alerting and RADIUS CoA rules without reconfiguring switch agents or pulling lab cables:

```frameassembly
host core_sw   { ip 10.30.0.1 mac 00:1a:2b:3c:4d:01 }
host collector { ip 10.30.0.50 mac 00:1a:2b:3c:4d:50 }

compile {
    core_sw -> collector vlan 100 snmp3 trap user "ops_admin" engineid "80001f888011223344" engineboots 4 enginetime 900 auth sha256 "AuthPass1234!" priv aes "PrivPass1234!" oid 1.3.6.1.6.3.1.1.5.3 varbind 1.3.6.1.2.1.1.3.0 timeticks 42000 varbind 1.3.6.1.2.1.2.2.1.8.1 int 2 wait 2ms
    core_sw -> collector vlan 100 syslog facility 16 severity 3 hostname "core-sw-01" app "link" msg "Gi0/1 linkDown" wait 2ms
    core_sw -> collector ipfix domainid 100 srcip 10.30.1.15 dstip 198.51.100.20 srcport 51422 dstport 443 proto 6 packets 45 octets 38400 wait 2ms
    collector -> core_sw radius coarequest id 9 user "contractor01" nasip 10.30.0.1
}
```

## 2. Shadow IT, PQC TLS 1.3, NDR & IDS Rules (Suricata, Zeek, Snort)

Generate deterministic DNS refusal, post-quantum TLS 1.3 (`keyshare "x25519mlkem768"`), QUIC Initial, mDNS, and SSDP frames instead of downloading unknown third-party dumps:

```frameassembly
host workstation { ip 10.40.5.25 mac 00:50:56:40:05:25 }
host rogue_iot   { ip 10.40.5.99 mac 00:50:56:40:05:99 }
host sec_gateway { ip 10.40.5.1  mac 00:1c:73:40:05:01 }
host mdns_group  { ip 224.0.0.251 }

flow shadow_it_audit(ws, iot, gw, mcast) {
    ws  -> gw    dns query txid 0x4401 qname "shadow-ai-upload.example.net" qtype "a" wait 1ms
    ws  <- gw    dns response txid 0x4401 qname "shadow-ai-upload.example.net" qtype "a" rcode 5 wait 2ms
    ws  -> gw    tcp syn srcport 53443 dstport 443 win 65535 mss 1460 wait 1ms
    ws  <- gw    tcp syn ack win 65535 mss 1460 wait 1ms
    ws  -> gw    tcp ack wait 1ms
    ws  -> gw    tls clienthello sni "shadow-ai-upload.example.net" ciphersuite 4866 alpn "h2" keyshare "x25519mlkem768" wait 2ms
    ws  <- gw    tls alert payload "BLOCKED_BY_SNI_POLICY" wait 2ms
    ws  -> gw    quic initial version 1 dcid "a1b2c3d4" scid "e5f60708" pktnum 1 payload "QUIC_SHADOW_SAAS" wait 2ms
    iot -> mcast mdns query qname "_airplay._tcp.local" qtype "ptr" wait 2ms
    iot -> gw    ssdp msearch st "ssdp:all"
}

compile { shadow_it_audit(workstation, rogue_iot, sec_gateway, mdns_group) }
```

## 3. Layer 2 Switching, VLAN/QinQ, MPLS Stack, TSN & Bad FCS

MAC-only hosts cover `217` of the `221` L2 protocols by default (`221` total including `sixlowpaneth`, `xip`, `ipxspx`, and `xnsspp`; excluding IP-encapsulated `hperm`, `llcudp`, `pwcesopsn`, and `pwsatopcw`) without assigning fake IP addresses:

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

## 4. Routing, Overlays, IPv6 SRv6 & WireGuard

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

## 5. Nested `flow`, `iterate`, TCP Options & Universal L4 Carriers

```frameassembly
host cli { ip 10.50.0.11 }
host srv { ip 10.50.0.22 }
host noc { ip 10.50.0.250 }

flow tcp_open(c, s) {
    c -> s tcp syn srcport 54000 dstport 8443 win 65535 mss 1460 wscale 7 sackperm tsval 100 tsecr 0 tcpao "aabbccddeeff001122334455" wait 1ms
    c <- s tcp syn ack win 65535 mss 1460 wscale 7 sackperm tsval 500 tsecr 100 wait 1ms
    c -> s tcp ack mptcp "0000" wait 1ms
}

flow carrier_probe(c, s) {
    tcp_open(c, s)
    iterate 2 {
        c -> s dns query txid 0x1001 qname "svc.example.com" qtype "a" transport udplite wait 1ms
        c -> s ntp vn 4 mode 3 transport dccp wait 1ms
    }
    c -> s udplite srcport 55000 dstport 9000 coverage 12 payload "partial-crc" wait 1ms
    c -> s dccp request srcport 55001 dstport 9001 servicecode 0x48545450 ccval 2 wait 1ms
    s -> noc syslog severity 6 msg "carrier probe complete" transport sctp
}

compile {
    carrier_probe(cli, srv)
}
```

## 6. Industrial OT, Substation & Smart Grid

```frameassembly
host eng_ws { ip 192.168.100.10 }
host plc_01 { ip 192.168.100.50 }

compile {
    eng_ws -> plc_01 modbus readholdingregisters txid 10 unitid 1 addr 40001 count 4 wait 1ms
    eng_ws -> plc_01 s7comm rosctr "job" szl pduref 201 wait 1ms
    eng_ws -> plc_01 opcua msgtype "HEL" chunktype "F" endpointurl "opc.tcp://192.168.100.50:4840" wait 1ms
    eng_ws -> plc_01 iec104 startdt ca 1 ioa 1001 real 49.98 wait 1ms
    eng_ws -> plc_01 dnp3 read src 1 dst 10 group 30 variation 1 wait 1ms
    eng_ws -> plc_01 dlms getrequest obis "1.0.1.8.0.255" wait 1ms
    eng_ws -> plc_01 bacnet complexack invokeid 1 objecttype 0 objectinstance 1 propertyid 85 real 21.5
}
```

## 7. VoIP, QUIC, Fronthaul eCPRI & 5G Core

```frameassembly
host client  { ip 10.20.30.10 mac 00:50:56:aa:00:01 }
host gateway { ip 10.20.30.20 mac 00:50:56:aa:00:02 }

compile {
    client -> gateway ecpri owdelay revision 1 measid 17 transport udp wait 1ms
    client -> gateway quic initial version 1 dcid "a1b2c3d4" scid "e5f60708" pktnum 1 wait 1ms
    client -> gateway sip invite uri "sip:noc@pbx.example.net" callid "call-901" cseq 1 wait 1ms
    client -> gateway gtpc createsessionrequest teid 0x1000 seqnum 1 imsi "001010123456789" apn "internet" wait 1ms
    client -> gateway pfcp sessionestablishmentrequest seid 0x01 seqnum 1 nodeid 10.20.30.10 wait 1ms
    client -> gateway ngap initialuemessage amfueid 100 ranueid 200 plmn "00101" tac 1 naspdu "7e005b01"
}
```
