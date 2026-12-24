---
title: "L7 Telemetry, Management & Observability (46)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Telemetry, Management & Observability protocols (#721-766)."
---

Complete syntax, wire metadata, and optional modifiers for **46 protocols** (`721–766` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

721. **`snmp1`** (TCP/UDP `161`): `snmp1 [community "<str>"] [sysuptime <u32>] [agentip <ip>] [gentrap <0..6>] [spectrap <u32>] [reqid <u32>] [trap] [get] [set] [response] [getnext] [oid <oid>] [enterprise <oid>] [varbind <oid> <null|string|int|timeticks|ipval|oidval|counter32|gauge32> <val>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `162` on default `trap` (UDP `161` on `get`/`set`/`response`/`getnext`), `community` `"public"` (quotes required), `enterprise` `1.3.6.1.4.1`, `gentrap` `6`, `spectrap` `1`, `reqid` `1`; `varbind` is repeatable (`null` takes no `<val>`, `string` requires `"<str>"`; `counter64`/`getbulk`/`inform`/`report` are rejected in SNMPv1).
722. **`snmp2`** (TCP/UDP `161`): `snmp2 [community "<str>"] [sysuptime <u32>] [nonrepeaters <u32>] [maxrepetitions <u32>] [reqid <u32>] [trap] [get] [set] [response] [inform] [getnext] [getbulk] [report] [oid <oid>] [varbind <oid> <null|string|int|timeticks|ipval|oidval|counter32|gauge32|counter64> <val>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `162` on default `trap`/`inform` (UDP `161` on `get`/`set`/`response`/`getnext`/`getbulk`/`report`), `community` `"public"` (quotes required), `oid` `1.3.6.1.6.3.1.1.5.3`, `reqid` `1`, `nonrepeaters` `0`, `maxrepetitions` `10`; `varbind` is repeatable (`null` takes no `<val>`, `string` requires `"<str>"`).
723. **`snmp3`** (TCP/UDP `161`): `snmp3 [user <str>] [sysuptime <u32>] [engineid "<hex>"] [engineboots <u32>] [enginetime <u32>] [contextname "<str>"] [nonrepeaters <u32>] [maxrepetitions <u32>] [reqid <u32>] [trap] [get] [set] [response] [inform] [getnext] [getbulk] [report] [oid <oid>] [varbind <oid> <null|string|int|timeticks|ipval|oidval|counter32|gauge32|counter64> <val>] [auth <md5|sha|sha256|sha384|sha512> "<pass>"] [priv <des|aes> "<pass>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `162` on default `trap`/`inform` (UDP `161` on requests), USM `noAuthNoPriv` unless `auth`/`priv` are set, `user` `"admin"`, `engineid` `"8000000001"` (quoted even-length hex), `contextname` `""`, `reqid` `1`; `priv` requires `auth` (`noAuthPriv` is invalid), `community` is rejected, and `varbind` is repeatable.
724. **`netflow`** (UDP `2055`): `netflow [srcip <ip>] [dstip <ip>] [proto <u8>] [packets <u32>] [octets <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `2055`, NetFlow v5 on IPv4 (NetFlow v9 on IPv6), `srcip`/`dstip` from hosts, `proto` `6` (TCP), `packets` `1`, `octets` `64`.
725. **`ipfix`** (UDP `4739`): `ipfix [srcip <ip>] [dstip <ip>] [proto <u8>] [packets <u32>] [octets <u32>] [domainid <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `4739`, IPFIX v10 (`0x000a`), `srcip`/`dstip` from hosts, `proto` `6`, `packets` `1`, `octets` `64`, `domainid` `0`.
726. **`sflow`** (UDP `6343`): `sflow [agentip <ip>] [subagentid <u32>] [uptime <u32>] [samples <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `6343`, sFlow v5, `agentip` source IP, `subagentid` `0`, `uptime` `1000`, `samples` `1` (`<= 64`).
727. **`ipmi`** (UDP `623`): `ipmi [ping] [pong] [msgtype <str>] [version <u8>] [request] [response] [netfn <u8>] [cmd <u8>] [lun <u8>] [rqseq <u8>] [sessionid <u32>] [seqnum <u32>] [status <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `623`, RMCP + IPMI v1.5 (`version` `2` selects RMCP+ v2.0), `netfn` `0x06` (App), `cmd` `0x01` (Get Device ID), `rqseq` `1`.
728. **`twamp`** (UDP `862` default, `transport tcp|udp|sctp|dccp|udplite` supported): `twamp [sender] [reflector] [greeting] [setupresponse] [serverstart] [requestsession] [acceptsession] [startsessions] [startack] [stopsessions] [msgtype <str>] [seqnum <u32>] [timestamp <u64>] [errorestimate <u16>] [senderttl <u8>] [mode <u32>] [count <u32>] [status <u8>] [port <u16>] [padding <u16>] [stamp] [ssid <u16>] [tlvtype <u8>] [tlvflags <u8>] [tlvvalue "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `862` (`sender` TWAMP-Test; TCP `862` `greeting` with `transport tcp`), `seqnum` `1`, `errorestimate` `0x8001`, `senderttl` `255`, `padding` `27`.
729. **`netconf`** (TCP `830`): `netconf [hello] [rpc] [rpcreply] [reply] [notification] [msgtype <str>] [msgid <str>] [sessionid <u32>] [operation <str>] [capability <str>] [chunked] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `830`, `<hello>` with base:1.0 capability and `]]>]]>` framing (`chunked` selects RFC 6242 `#len` framing), `msgid` `"101"`, `operation` `"get-config"`.
730. **`zabbix`** (TCP `10050` Agent / `10051` Server): `zabbix [request] [response] [activechecks] [senderdata] [key <str>] [hostname <str>] [value <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `10050` (`10051` on `activechecks`/`senderdata`), `ZBXD\x01` `request`, `key` `"agent.ping"`, `value` `"1"`.
731. **`collectd`** (UDP `25826`): `collectd [hostname <str>] [plugin <str>] [type <str>] [gauge] [counter] [value <str>] [interval <u64>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `25826`, `hostname` `"localhost"`, `plugin` `"cpu"`, `type` `"gauge"` (`gauge`), `value` `"1"`, `interval` `10`.
732. **`agentx`** (TCP/UDP `705`, default TCP): `agentx [open] [close] [register] [notify] [ping] [response] [sessionid <u32>] [transid <u32>] [pktid <u32>] [oid <oid>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `705` (or UDP `705`), `open` PDU, `sessionid` `1`, `transid` `1`, `pktid` `1`, `oid` `1.3.6.1.4.1`.
733. **`slp`** (UDP/TCP `427`, default UDP): `slp [srvrqst] [srvrply] [srvreg] [attrrqst] [srvtyperqst] [xid <u16>] [srvtype <str>] [url <str>] [scopelist <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `427` (or TCP `427`), SLPv2 `srvrqst`, `xid` `1`, `srvtype` `"service:test"`, `scopelist` `"DEFAULT"`.
734. **`ipdr`** (TCP `4737`, TM Forum IPDR/SP 2.0 — Internet Protocol Detail Record (IPDR/SP)): `ipdr [keepalive] [connect] [connectresp] [disconnect] [sessionstart] [sessionstop] [template] [dataack] [version <u8>] [msgid <u8>] [sessionid <u8>] [flags <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `keepalive` `True`, `version` `2`, `msgid` `64`.
735. **`lmp`** (UDP `701`, RFC 4204 — Link Management Protocol (GMPLS)): `lmp [hello] [config] [configack] [confignack] [beginverify] [endverify] [linksummary] [version <u8>] [flags <u8>] [msgtype <u8>] [txseq <u32>] [rcvseq <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `hello` `True`, `version` `1`, `msgtype` `7`, `txseq` `1`, `rcvseq` `1`.
736. **`pktc`** (UDP `1293`, PacketCable PKT-SP-SEC — PacketCable Key Management): `pktc [kmmid <u8>] [doi <u8>] [version <u8>] [errcode <u16>] [wakeup] [apreq] [aprep] [rekey] [err] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `kmmid` `7`, `doi` `1`, `version` `16`, `errcode` `1`, `err` `True`.
737. **`pktcmtafqdn`** (UDP `2246`, PacketCable PKT-SP-SEC — PacketCable MTA FQDN Exchange): `pktcmtafqdn [apptag <u8>] [apreq] [aprep] [fqdn <str>] [realm <str>] [mtaip <ip>] [mtamac <mac>] [corrid <u32>] [krbbytes "<hex>"] [msgver <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `apptag` `106`, `apreq` `True`, `krbbytes` `00`, `msgver` `1`.
738. **`iperf3`** (TCP/UDP `5201`, ESnet iPerf3 Protocol — iPerf3 Speed Test Control): `iperf3 [cookie <str>] [state <u8>] [teststart] [testrunning] [testend] [paramexchg] [createstrm] [exchgresults] [displayres] [iperfdone] [jsonparams <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `cookie` `012345678901234567890123456789012345`.
739. **`ipvs`** (UDP `8848`, Linux Netfilter IPVS Sync v0/v1 — Linux IPVS Sync Daemon): `ipvs [syncid <u8>] [version <u8>] [nrconns <u8>] [v4entry] [clientip <ip>] [vip <ip>] [rip <ip>] [vport <u16>] [rport <u16>] [proto <u8>] [state <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `syncid` `1`, `version` `1`, `clientip` `10.0.0.10`, `vip` `10.0.0.100`, `rip` `10.0.0.20`, `vport` `80`, `rport` `80`, `proto` `6`.
740. **`kdp`** (UDP `19948`, Kontiki KDP — Kontiki Delivery Protocol): `kdp [version <u8>] [xmlbody <str>] [encrypted] [flags <u8>] [frag <u16>] [seqnum <u32>] [acknum2 <u32>] [body "<hex>"] [channelid <str>] [nodeid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `xmlbody` `<kdp/>`.
741. **`kismet`** (TCP `2501`, Kismet Classic Text Protocol — Kismet Client/Server Protocol): `kismet [banner] [time] [proto] [status] [clientcmd] [tag <str>] [text <str>] [cmdid <u32>] [version <str>] [epoch <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `banner` `True`, `tag` `KISMET`, `text` `0.0`, `version` `0.0`, `epoch` `1700000000`.
742. **`knet`** (TCP/UDP `2345`, kNet Specification — kNet Binary Networking Protocol): `knet [flags <u8>] [pktid <u32>] [msgid <u16>] [contentid <u16>] [inorder] [reliable] [ping] [pong] [disconnect] [body "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
743. **`lsdp`** (UDP `11430`, Lenbrook/BluOS LSDP — Lenbrook Service Discovery Protocol (LSDP)): `lsdp [hdrlen <u8>] [version <u8>] [msgtype <str>] [count <u8>] [classid <u16>] [nodeid <str>] [addr <str>] [txtkey <str>] [txtval <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `hdrlen` `6`, `version` `1`, `msgtype` `query`, `count` `0`, `classid` `1`.
744. **`njack`** (UDP `5264`, 3Com Network Jack NJ200 — 3Com Network Jack (NJ200)): `njack [magic <str>] [msgtype <u8>] [tlvtype <u8>] [tlvlen <u8>] [tlvdata "<hex>"] [devname <str>] [version <str>] [portidx <u8>] [vlanid <u16>] [flags <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `NJ200`, `msgtype` `0`, `tlvtype` `0`, `tlvlen` `0`, `tlvdata` `0000000000000000000000000000000000000000`, `portidx` `0`, `vlanid` `0`, `flags` `0`.
745. **`omapi`** (TCP `7911`, ISC DHCP OMAPI — ISC OMAPI (Object Management API)): `omapi [version <u32>] [hdrlen <u32>] [authid <u32>] [authlen <u32>] [opcode <str>] [handle <u32>] [tid <u32>] [rid <u32>] [objname <str>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `100`, `hdrlen` `24`, `authid` `0`, `authlen` `0`, `opcode` `status`, `handle` `0`, `tid` `0`, `rid` `0`.
746. **`pmcd`** (TCP `44321`, Performance Co-Pilot (PCP) PDU Protocol — Performance Co-Pilot Daemon (PCP pmcd)): `pmcd [pdutype <str>] [fromid <u32>] [pmid <u32>] [errorcode <i32>] [credcount <u32>] [credtype <u8>] [credver <u8>] [features <u16>] [context <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pdutype` `descreq`, `fromid` `0`, `pmid` `4194305`, `errorcode` `-12361`, `credcount` `1`, `credtype` `0`, `credver` `0`, `features` `0`.
747. **`pmproxy`** (TCP `44322`, Performance Co-Pilot pmproxy Protocol — Performance Co-Pilot Proxy (pmproxy)): `pmproxy [role <str>] [version <u8>] [targethost <str>] [targetport <u16>] [crlf] [banner <str>] [secure] [authuser <str>] [raw <str>] [extras <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `role` `server`, `version` `1`, `targetport` `44321`.
748. **`smux`** (TCP `199`, RFC 1227 (SNMP MUX Protocol and MIB, IANA TCP 199) — SNMP Multiplex Protocol (SMUX)): `smux [pdu <str>] [reason <u8>] [smuxver <u8>] [identity <str>] [descr <str>] [passwd <str>] [subtree <str>] [priority <i32>] [operation <u8>] [commit] [reqid <i32>] [transport sctp|dccp|udplite]`.
   - Defaults: `pdu` `close`, `identity` `1.3.6.1.4.1`, `subtree` `1.3.6.1.2.1`, `priority` `-1`, `operation` `2`, `commit` `True`, `reqid` `1`.
749. **`tivoconnect`** (UDP `2190`, TiVoConnect Automatic Machine Discovery Protocol (IANA UDP/TCP 2190) — TiVoConnect Discovery Protocol): `tivoconnect [version <u8>] [method <str>] [platform <str>] [machine <str>] [identity <str>] [services <str>] [swversion <str>] [crlf] [tcp] [extra <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `method` `broadcast`, `platform` `pc`, `machine` `host`, `identity` `123456`, `services` `TiVoMediaServer:80/http`.
750. **`tpcp`** (UDP `3121`, Alteon WebSystems / Radware TPCP (UDP 3121) — Alteon Transparent Proxy Cache Protocol (TPCP)): `tpcp [tpcpver <u8>] [tpcptype <u8>] [flags <u16>] [ident <u16>] [cliport <u16>] [cliip <ip>] [srvip <ip>] [srvport <u16>] [vport <u16>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tpcpver` `1`, `tpcptype` `1`, `cliport` `1`, `cliip` `10.0.0.1`, `srvip` `10.0.0.2`, `srvport` `80`.
751. **`tpm`** (TCP `2321`, TCG TPM 2.0 Library Specification Part 3 (TCP 2321-2322) — TPM 2.0 Command/Response Protocol): `tpm [tag <u16>] [paramsize <u32>] [cmdcode <u32>] [startup <u16>] [bytesreq <u16>] [cap <u32>] [prop <u32>] [propcount <u32>] [response] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tag` `32769`, `paramsize` `12`, `cmdcode` `324`.
752. **`tzsp`** (UDP `37008`, Tazmen Sniffer Protocol v1 (MikroTik/Network Sensors, UDP 37008) — Tazmen Sniffer Protocol (TZSP)): `tzsp [tzspver <u8>] [tzsptype <u8>] [encap <u16>] [rssi <i8>] [snr <u8>] [rate <u8>] [timestamp <u32>] [channel <u8>] [fcsstatus <u8>] [sensormac <mac>] [innerhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tzspver` `1`, `encap` `1`.
753. **`sebek`** (UDP `1101`, Honeynet Project Sebek v2/v3 Wire Protocol (UDP 1101) — Sebek Kernel Data Capture Protocol v3): `sebek [magic <u32>] [sbkver <u16>] [sbktype <u16>] [counter <u32>] [timesec <u32>] [timeusec <u32>] [parentpid <u32>] [pid <u32>] [uid <u32>] [fd <u32>] [inode <u32>] [comm <str>] [data <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `3737844653`, `sbkver` `3`, `counter` `1`, `timesec` `1700000000`, `parentpid` `1`, `pid` `100`, `inode` `1`, `comm` `bash`.
754. **`dlt`** (TCP/UDP `3490`, AUTOSAR R20-11 Diagnostic Log and Trace (DLT) (UDP/TCP 3490) — AUTOSAR Diagnostic Log and Trace): `dlt [htyp <u8>] [mcnt <u8>] [length <u16>] [ecuid <str>] [sessionid <u32>] [timestamp <u32>] [msin <u8>] [noar <u8>] [appid <str>] [ctxid <str>] [body "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `htyp` `53`, `length` `26`, `ecuid` `ECU1`, `sessionid` `1`, `timestamp` `100`, `msin` `65`, `noar` `1`, `appid` `APP1`.
755. **`fluentd`** (TCP `24224`, Fluentd Forward Protocol v1 Spec (https://github.com/fluent/fluentd/wiki/Forward-Protocol-Specification-v1) — Fluentd Forward Protocol v1): `fluentd [mode <str>] [tag <str>] [evtime <u32>] [record <str>] [chunk <str>] [rawmp "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `mode` `message`, `tag` `app.test`, `evtime` `1700000000`, `record` `hi`.
756. **`forces`** (TCP `42018`, RFC 5810 Forwarding and Control Element Separation — IETF ForCES Protocol): `forces [version <u8>] [msgtype <u8>] [lenwords <u16>] [srcid <u32>] [dstid <u32>] [correlator <u64>] [flags <u32>] [tlvtype <u16>] [tlvlen <u16>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgtype` `6`, `lenwords` `7`, `srcid` `1`, `dstid` `2`, `correlator` `1`, `tlvtype` `1`, `tlvlen` `4`.
757. **`gnmi`** (TCP `9339`, OpenConfig gNMI Spec v0.10 (https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md) — gNMI (gRPC Network Management Interface)): `gnmi [rpc <str>] [path <str>] [encoding <str>] [submode <str>] [interval <u64>] [streamid <u32>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `rpc` `Capabilities`, `encoding` `JSON_IETF`, `submode` `STREAM`, `streamid` `1`.
758. **`graphite`** (TCP/UDP `2003`, Graphite Feeding Your Data Spec (https://graphite.readthedocs.io/en/latest/feeding-carbon.html) — Graphite Carbon Plaintext Protocol): `graphite [metric <str>] [value <str>] [timestamp <u64>] [tags <str>] [raw <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `metric` `app.cpu.usage`, `value` `42.5`, `timestamp` `1700000000`.
759. **`loki`** (TCP `3100`, Grafana Loki HTTP API Spec (https://grafana.com/docs/loki/latest/reference/loki-http-api/) — Grafana Loki HTTP Push/Query API): `loki [method <str>] [uri <str>] [hosthdr <str>] [tenantid <str>] [labels <str>] [logline <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/loki/api/v1/push`, `hosthdr` `loki.example.test:3100`, `labels` `app=demo`, `logline` `ok`.
760. **`opentsdb`** (TCP `4242`, OpenTSDB Telnet API Spec (http://opentsdb.net/docs/build/html/api_telnet/index.html) — OpenTSDB Telnet Put Protocol): `opentsdb [command <str>] [metric <str>] [timestamp <u64>] [value <str>] [tags <str>] [raw <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `put`, `metric` `sys.cpu.user`, `timestamp` `1700000000`, `value` `42.5`, `tags` `host=web01`.
761. **`otlp`** (TCP `4318`, OpenTelemetry OTLP Specification (https://opentelemetry.io/docs/specs/otlp/) — OpenTelemetry Protocol (OTLP/HTTP)): `otlp [signal <str>] [method <str>] [uri <str>] [hosthdr <str>] [contenttype <str>] [status <u16>] [traceid <str>] [spanid <str>] [spanname <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `signal` `traces`, `method` `POST`, `uri` `/v1/traces`, `hosthdr` `otel.example.test:4318`, `contenttype` `application/json`, `body` `{"resourceSpans":[]}`.
762. **`ovsdb`** (TCP `6640`, RFC 7047 (https://datatracker.ietf.org/doc/html/rfc7047) — Open vSwitch Database Management (OVSDB)): `ovsdb [rpcid <u64>] [method <str>] [dbname <str>] [params <str>] [result <str>] [error <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `rpcid` `1`, `method` `list_dbs`, `dbname` `Open_vSwitch`, `params` `[]`.
763. **`prometheus`** (TCP `9100`, OpenMetrics 1.0 / RFC 9308-style Text Format (https://github.com/OpenObservability/OpenMetrics/blob/main/specification/OpenMetrics.md) — Prometheus / OpenMetrics Text Exposition): `prometheus [method <str>] [uri <str>] [hosthdr <str>] [status <u16>] [metric <str>] [mtype <str>] [labels <str>] [value <str>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `uri` `/metrics`, `hosthdr` `node.example.test:9100`, `mtype` `counter`.
764. **`statsd`** (UDP `8125`, Etsy StatsD Metric Specification (https://github.com/statsd/statsd/blob/master/docs/metric_types.md) — StatsD Metrics Protocol): `statsd [metric <str>] [value <str>] [mtype <str>] [samplerate <str>] [tags <str>] [raw <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `metric` `http.requests`, `value` `1`, `mtype` `c`.
765. **`syslogtls`** (TCP `6514`, RFC 5425 (https://datatracker.ietf.org/doc/html/rfc5425) — Syslog over TLS): `syslogtls [sni <str>] [alpn <str>] [recordversion <u16>] [handshakeversion <u16>] [ciphersuite <u16>] [pri <u8>] [msg <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `sni` `log.example.test`, `alpn` `syslog`, `recordversion` `769`, `handshakeversion` `771`, `ciphersuite` `4865`.
766. **`zipkin`** (TCP `9411`, Zipkin API v2 OpenAPI Spec (https://zipkin.io/zipkin-api/) — Zipkin HTTP v2 JSON Spans): `zipkin [method <str>] [uri <str>] [hosthdr <str>] [traceid <str>] [spanid <str>] [parentid <str>] [spanname <str>] [service <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `uri` `/api/v2/spans`, `hosthdr` `zipkin.example.test:9411`, `traceid` `0000000000000001`, `spanid` `0000000000000002`, `spanname` `get`.
