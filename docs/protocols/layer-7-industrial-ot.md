---
title: "Layer 7: Industrial OT, Utility & Aviation"
description: "Syntax, wire ports, defaults, bounds, and enums for FrameAssembly Layer 7 protocols 181–206 (26 industrial OT, substation, utility, building, automotive, and aviation protocols)."
---

This page covers **26 Layer 7 protocols** (`181–206`) spanning industrial automation, PLC/RTU telemetry, substation control, smart metering, building automation, automotive diagnostics, and aviation surveillance.

- **IP Hosts Required**: Pair two IPv4 hosts or two IPv6 hosts on every statement (never mix address families in one frame).
- **Zero Mandatory Modifiers**: Every protocol compiles with no extra fields (`a -> b <proto>`).
- **Universal L4 Carriers**: All 128 Layer 7 protocols accept `transport sctp`, `transport dccp`, and `transport udplite`. Dual-transport protocols in this group (`modbus`, `dnp3`, `ethernetip`, `synchrophasor`, `hartip`, `fins`, `melsec`, `someip`, `doip`, `c1222`, `rocplus`, `bsap`, `ams`, `dlms`, `asterix`) also switch via `transport tcp|udp`.
- **Cross-Layer Wrappers**: Optional `wait`, L2/L3/L4 modifiers (`vlan`, `qinq`, `mpls`, `ttl`, `dscp`, `ecn`, `flowlabel`, `ipid`, `df`, `mf`, `fragoffset`, `srcport`, `dstport`, `transport`, `comment`, `fcs`, `badfcs`, `routeralert`, `badipchecksum`, `badchecksum`, `nochecksum`), and `payload`/`hexpayload` apply where valid. Omitted IPv4 TTL / IPv6 Hop Limit defaults to `64`.

## Core ICS, SCADA & Substation Protocols (`181–190`)

181. **`modbus`** (TCP/UDP `502`, default TCP): `modbus [txid <u16>] [protoid <u16>] [unitid <u8>] [func <str>|readcoils|readdiscreteinputs|readholdingregisters|readinputregisters|writesinglecoil|writesingleregister|writemultipleregisters] [addr <u16>] [count <u16>] [value <u16>] [errcode <u8>] [isresponse] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `func`: `READCOILS` (1), `READDISCRETEINPUTS` (2), `READHOLDINGREGISTERS` (3, default), `READINPUTREGISTERS` (4), `WRITESINGLECOIL` (5), `WRITESINGLEREGISTER` (6), `READEXCEPTIONSTATUS` (7), `DIAGNOSTICS` (8), `GETCOMMEVENTCOUNTER` (11), `GETCOMMEVENTLOG` (12), `WRITEMULTIPLECOILS` (15), `WRITEMULTIPLEREGISTERS` (16), `REPORTSERVERID` (17), `READFILERECORD` (20), `WRITEFILERECORD` (21), `MASKWRITEREGISTER` (22), `READWRITEMULTIPLEREGISTERS` (23), `READFIFOQUEUE` (24), `ENCAPSULATEDINTERFACETRANSPORT`/`MEI` (43), or numeric; defaults: `txid 1`, `protoid 0`, `unitid 1`, `count 1`, `addr 0`.
182. **`bacnet`** (UDP `47808`, broadcast supported): `bacnet [whois|iam|readproperty|writeproperty|complexack] [invokeid <u8>] [objecttype <u16>] [objectinstance <u32>] [propertyid <u16>] [value <u32>] [real <f32>]`.
     - Defaults: `invokeid 1`, `objecttype 8`, `objectinstance 1234`, `propertyid 85`.
183. **`dnp3`** (TCP/UDP `20000`, default TCP, CRC-16): `dnp3 [confirm|read|write|select|operate|directoperate|unsolicitedresponse|response|func <str>] [src <u16>] [dst <u16>] [group <u8>] [variation <u8>] [crc <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `func`: `CONFIRM` (0), `READ` (1, default), `WRITE` (2), `SELECT` (3), `OPERATE` (4), `DIRECTOPERATE` (5), `RESPONSE` (129), `UNSOLICITEDRESPONSE` (130), or hex/u8; defaults: `src 1`, `dst 10`, `group 60`, `variation 1`.
184. **`s7comm`** (TCP `102`): `s7comm [setupcomm|readvar|writevar|plccontrol|szl|func <str>] [rosctr <str>] [pduref <u16>] [area <u8|str>] [dbnum <u16>] [offset <u16>] [count <u16>]`.
     - Enums: `rosctr`: `"job"` (0x01), `"ack"` (0x02), `"ackdata"`/`"response"` (0x03), `"userdata"` (0x07); `func`: `SETUPCOMM` (0xF0), `READVAR` (0x04), `WRITEVAR` (0x05), `PLCCONTROL` (0x28), `SZL`/`USERDATA` (0x00); `area`: `0..=255` or `PE`/`I`, `PA`/`Q`, `MK`/`M`, `DB`, `CT`/`C`, `TM`/`T`; defaults: `pduref 1`, `count 1`, `dbnum 1`, `offset 0`.
185. **`s7commplus`** (TCP `102`): `s7commplus [version <1..3>] [opcode <u8|str>] [response|isresponse] [func <str|u16>] [seqnum <u16>] [sessionid <u32>] [id <u32>] [flags <u8>]`.
     - Enum `func`: `EXPLORE`, `CREATEOBJECT`, `DELETEOBJECT`, `SETVARIABLE`, `GETLINK`, `BEGINSEQUENCE`, `ENDSEQUENCE`, `INVOKE`, `GETMULTIVARIABLES`, `SETMULTIVARIABLES`, `GETVARSUBSTREAMED`, `SETVARSUBSTREAMED`; bounds & defaults: `version` `1..=3` (`1`), `func "createobject"`, `seqnum 1`, `sessionid 0`, `id 0`.
186. **`ethernetip`** (TCP `44818` / UDP `2222`): `ethernetip [nop|listservices|listidentity|listinterfaces|registersession|unregistersession|sendrrdata|sendunitdata|cmd <u16>] [sessionhandle <u32>] [status <u32>] [context <u64>] [cipservice <u8>] [cipclass <u16>] [cipinstance <u16>] [cipattr <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `cmd`: `NOP`, `LISTSERVICES`, `LISTIDENTITY`, `LISTINTERFACES`, `REGISTERSESSION`, `UNREGISTERSESSION`, `SENDRRDATA`, `SENDUNITDATA`, or numeric/hex; defaults: `cipclass 1`, `cipinstance 1`, `cipservice 0x0E`, `sessionhandle 0`.
187. **`opcua`** (TCP `4840`): `opcua [msgtype <str>] [chunktype <str>] [endpointurl <str>] [securechannelid <u32>] [tokenid <u32>] [seqnum <u32>] [reqid <u32>] [nodeid <str>]`.
     - Enums & defaults: `msgtype`: `"HEL"` (default), `"ACK"`, `"OPN"`, `"CLO"`, `"MSG"`, `"ERR"`; `chunktype`: single char `'F'` (default), `'C'`, `'A'`; `reqid 1`, `securechannelid 1`, `tokenid 1`, `seqnum 1`.
188. **`iec104`** (TCP `2404`): `iec104 [startdt|stopdt|testfr|sframe|msgtype <str>] [confirm] [txseq <0..32767>] [rxseq <0..32767>] [typeid <1..255>] [cot <0..63|str>] [ca <u16>] [ioa <0..16777215>] [value <u32>] [real <f32>]`.
     - Enums & bounds: `msgtype`: `I`/`IFRAME`, `S`/`SFRAME`, `STARTDT`/`STARTDTACT`, `STARTDTCON`, `STOPDT`/`STOPDTACT`, `STOPDTCON`, `TESTFR`/`TESTFRACT`, `TESTFRCON`; `cot` `0..=63` or `per`/`periodic`/`cyc` (1), `back`/`background` (2), `spont`/`spontaneous` (3), `init` (4), `req`/`request` (5), `act`/`activation` (6), `actcon`/`activationconfirm` (7), `deact`/`deactivation` (8), `deactcon`/`deactivationconfirm` (9), `actterm`/`activationtermination` (10), `interrog`/`interro`/`inrogen` (20); `txseq`/`rxseq` `0..=32767` (`0`), `typeid` `1..=255` (`100`), `ioa` `0..=0xFFFFFF`, `ca 1`.
189. **`mms`** (TCP `102`): `mms [init|initack|getnamelist|read|write|report|conclude|service <str>] [response|isresponse] [invokeid <u32>] [domain <str>] [item <str>] [value <u32>]`.
     - Enum `service`: `INIT`/`INITIATE`/`INITIATEREQ`/`INITIATERESP`/`INITACK`, `getnamelist`, `read`, `write`, `report`, `conclude`.
190. **`synchrophasor`** (TCP/UDP `4712`, default TCP): `synchrophasor [msgtype <str>] [version <1..15>] [id <u16>] [timestamp <u32>] [fracsec <u32>] [cmd <u16|str>] [status <u16>] [station <str>] [crc <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `msgtype`: `DATA` (0), `HEADER`/`HDR` (1), `CFG1` (2), `CFG2` (3), `CMD`/`COMMAND` (4), `CFG3` (5); bounds & defaults: `version` `1..=15` (`1`), `id 1`, `cmd 5`, `station "PMU_1"`.

## Process Automation, Automotive, Utility & Aviation (`191–206`)

191. **`hartip`** (UDP/TCP `5094`, default UDP): `hartip [init|close|keepalive|msgid <u8|str>] [version <u8>] [msgtype <u8|str>] [response|isresponse] [status <u8>] [txid <u16>] [mode <u8>] [holdtime <u32>] [addr <0..63>] [cmd <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `msgtype`: `REQ`/`REQUEST`/`0`, `RESP`/`RESPONSE`/`1`, `PUB`/`PUBLISH`/`BURST`/`2`, `NAK`/`ERROR`/`3`; bounds & defaults: `addr` `0..=63` (`0`), `version 1`, `txid 1`, `cmd 0`.
192. **`fins`** (UDP/TCP `9600`, default UDP): `fins [read|write|cmd <str|u16>] [response|isresponse] [icf <u8>] [dna <u8>] [da1 <u8>] [da2 <u8>] [sna <u8>] [sa1 <u8>] [sa2 <u8>] [sid <u8>] [area <str|u8>] [addr <u16>] [count <u16>] [value <u16>] [errcode <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enums: `cmd`: `READ`/`MEMORYAREAREAD` (0x0101, default), `WRITE`/`MEMORYAREAWRITE` (0x0102), `CONTROLLERDATAREAD` (0x0501), `CONTROLLERSTATUSREAD` (0x0601), `RUN` (0x0401), `STOP` (0x0402), or hex; `area`: `0..=255` or `dm` (`0x82`, default), `cio` (`0xB0`), `wr` (`0xB1`), `hr` (`0xB2`), `ar` (`0xB3`), `dmbit` (`0x02`), `ciobit` (`0x30`), `wrbit` (`0x31`), `hrbit` (`0x32`), `arbit` (`0x33`).
193. **`melsec`** (TCP/UDP `5000`, default TCP): `melsec [read|write|cmd <str|u16>] [response|isresponse] [subcmd <u16>] [network <u8>] [pc <u8>] [io <u16>] [station <u8>] [timer <u16>] [device <str|u8>] [addr <0..16777215>] [count <u16>] [value <u16>] [endcode|errcode <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enums & bounds: `cmd`: `READ`/`BATCHREAD` (0x0401, default), `WRITE`/`BATCHWRITE` (0x1401), `READRANDOM` (0x0403), `WRITERANDOM` (0x1402), `RUN`/`REMOTERUN` (0x1001), `STOP`/`REMOTESTOP` (0x1002); `device`: `0..=255` or `D` (`0xA8`, default), `M` (0x90), `X` (0x9C), `Y` (0x9D), `W` (0xB4), `R` (0xAF), `B` (0xA0), `L` (0x92), `ZR` (0xB0), `SD` (0xA9), `SM` (0x91); `addr` `0..=0xFFFFFF` (`0`); defaults: `count 1`, `timer 0x0010`.
194. **`someip`** (UDP/TCP `30490`, default UDP): `someip [findservice|offerservice|subscribe|subscribeack|request|requestnoreply|notification|response|error|msgtype <str|u8>] [serviceid <u16>] [methodid <u16>] [clientid <u16>] [sessionid <u16>] [protover <u8>] [ifacever <u8>] [returncode <u8>] [flags <u8>] [sdservice <u16>] [instanceid <u16>] [majorver <u8>] [sdttl <u32>] [minorver <u32>] [endpointip <ip>] [endpointport <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `msgtype`: `REQUEST`, `REQUESTNOREPLY`, `NOTIFICATION`, `RESPONSE`, `ERROR`, plus SD ops `FINDSERVICE`, `OFFERSERVICE`, `SUBSCRIBE`, `SUBSCRIBEEVENTGROUP`, `SUBSCRIBEACK`, `SUBSCRIBEEVENTGROUPACK`; defaults: `protover 1`, `ifacever 1`, `sessionid 1`.
195. **`doip`** (TCP/UDP `13400`, default TCP): `doip [routingreq|routingresp|diagnostic|diagack|diagnack|vehicleid|vehicleeid|vehiclevin|announcement|alivecheckreq|alivecheckresp|nack|msgtype <str|u16>] [version <u8>] [invversion <u8>] [src <u16>] [dst <u16>] [code <u8>] [vin <str>] [eid <mac|hex>] [gid <mac|hex>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `msgtype`: `NACK`/`GENERICNACK`, `VEHICLEID`/`VEHICLEREQ`, `VEHICLEEID`, `VEHICLEVIN`, `ANNOUNCEMENT`/`VEHICLERESP`, `ROUTINGREQ`/`ROUTINGACTIVATIONREQ`, `ROUTINGRESP`/`ROUTINGACTIVATIONRESP`, `ALIVECHECKREQ`, `ALIVECHECKRESP`, `ENTITYSTATUSREQ`, `ENTITYSTATUSRESP`, `POWERMODEREQ`, `POWERMODERESP`, `DIAGNOSTIC`/`DIAG`, `DIAGACK`, `DIAGNACK`; defaults: `version 0x02`, `invversion 0xFD`, `src 0x00E0`.
196. **`c1222`** (UDP/TCP `1153`, default UDP): `c1222 [read|write|identify|logon|logoff|terminate|response|ok|service <str|u8>] [callingap <oid>] [calledap <oid>] [callingid <u32>] [calledid <u32>] [epsemctrl <u8>] [edclass <u32>] [tableid <u16>] [value <u16>] [errcode <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `service`: `OK`, `RESPONSE`, `ERR`, `IDENTIFY`, `TERMINATE`, `READ` (default), `FULLREAD`, `WRITE`, `FULLWRITE`, `LOGON`, `SECURITY`, `LOGOFF`, `NEGOTIATE`, `WAIT`, or hex; defaults: `tableid 1`, `epsemctrl 0x00`.
197. **`gesrtp`** (TCP `18245`): `gesrtp [init|initack|request|response|read|write|type <str>] [seqnum <u16>] [func <str|u8>] [area <str|u8>] [addr <u16>] [count <u16>] [value <u32>] [status <u16>]`.
     - Enums: `type`: `INIT` (0x00), `INITACK` (0x01), `REQUEST`/`REQ` (0x02), `RESPONSE`/`RESP` (0x03); `func`: `ID`/`PLCID`/`RETURNPLCID` (0x00), `PROGRAMNAME`/`RETURNPROGRAMNAME` (0x03), `READSYSMEM`/`READ` (0x04), `READTASKMEM` (0x05), `WRITESYSMEM`/`WRITE` (0x07), `WRITETASKMEM` (0x08), `GETPRIV`/`RETURNPRIV` (0x20), `SETPRIV`/`CHANGEPRIV` (0x21), `CPUCTRL` (0x23), `SETTIME` (0x4F); `area`: `0..=255` or `R`/`%R` (`0x08`, default), `AI` (0x10), `AQ` (0x12), `T` (0x14), `I` (0x16), `Q` (0x18), `G` (0x1E), `M` (0x4C).
198. **`rocplus`** (TCP/UDP `4000`, default TCP): `rocplus [read|write|error|opcode <str|u8>|func <str|u8>] [dst <u8>] [group <u8>] [src <u8>] [type <u8>] [addr <u8>] [param <u8>] [value <u32>] [isresponse] [crc <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `opcode`: `LOGIN`, `SECURITY`, `SETTIME`/`CLOCK`, `READCONFIG`/`CONFIG`, `STORECONFIG`/`WRITECONFIG`, `READPARAMS`, `WRITEPARAMS`, `READ`/`READTLP`, `WRITE`/`WRITETLP`, `ERROR`; defaults: `dst 1`, `group 2`, `src 3`, `opcode "read"`, `type 7`, `param 14`.
199. **`bsap`** (TCP/UDP `1234`, default UDP): `bsap [read|write|poll|func <str|u8>] [dst <u16>] [src <u16>] [seqnum <u8>] [addr <u16>] [count <u8>] [value <u32>] [isresponse] [transport tcp|udp|sctp|dccp|udplite]`.
     - Enum `func`: `READ`/`RDB`/`READDATABLOCK`, `WRITE`/`WDB`/`WRITEDATABLOCK`, `READLIST`/`RDLIST`, `WRITELIST`/`WRLIST`, `POLL`, `IDENT`, `STATUS`; defaults: `dst 1`, `src 2`, `func "read"`, `seqnum 1`, `count 1`.
200. **`knxnetip`** (UDP `3671`, broadcast supported): `knxnetip [connect|connack|disconnect|service <str|u16>] [channel <u8>] [seqnum <u8>] [status <u8>] [src <u16>] [dst <u16>] [read|write] [value <u32>]`.
     - Enum `service`: `SEARCHREQ`/`SEARCHREQUEST`/`SEARCH`, `SEARCHRESP`/`SEARCHRESPONSE`, `DESCREQ`/`DESCRIPTIONREQUEST`, `DESCRESP`/`DESCRIPTIONRESPONSE`, `CONNECT`/`CONNECTREQ`/`CONNECTREQUEST`, `CONNACK`/`CONNECTRESP`/`CONNECTRESPONSE`, `CONNSTATEREQ`/`CONNECTIONSTATEREQUEST`, `CONNSTATERESP`/`CONNECTIONSTATERESPONSE`, `DISCONNECT`/`DISCONNECTREQ`/`DISCONNECTREQUEST`, `DISCONNECTRESP`/`DISCONNECTRESPONSE`; defaults: `channel 1`, `seqnum 0`, `src 0x1101`, `dst 0x0801`, `value 1`.
201. **`ams`** (TCP `48898`, TwinCAT ADS/AMS, `transport tcp|udp|sctp|dccp|udplite` supported): `ams [readdeviceinfo|read|write|readstate|writectrl|readwrite] [response] [targetnetid <str>] [srcnetid <str>] [dstamsport <u16>] [srcamsport <u16>] [indexgroup <u32>] [indexoffset <u32>] [invokeid <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `read`, `targetnetid "10.0.0.2.1.1"`, `srcnetid "10.0.0.1.1.1"`, `dstamsport 851`, `srcamsport 32905`, `indexgroup 0x4020`, `indexoffset 0`, `invokeid 1`.
202. **`dlms`** (TCP `4059`, DLMS/COSEM IEC 62056-47, `transport tcp|udp|sctp|dccp|udplite` supported): `dlms [aarq|aare|getrequest|getresponse|setrequest|actionrequest] [clientwport <u16>] [serverwport <u16>] [invokeid <u8>] [obis <str>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `getrequest`, `clientwport 1`, `serverwport 1`, `invokeid 0xC1`, `obis "1.0.1.8.0.255"`.
203. **`rgoose`** (UDP `102`, IEC 61850-90-5 R-GOOSE/R-SV): `rgoose [sv] [spduid <u32>] [gocbref <str>] [datset <str>] [goid <str>] [stnum <u32>] [sqnum <u32>]`.
     - Defaults: R-GOOSE (`sv` switches to R-SV), `spduid 1`, `gocbref "IED1/LLN0$GO$gcb01"`, `datset "IED1/LLN0$ds01"`, `goid "gcb01"`, `stnum 1`, `sqnum 0`.
204. **`pcom`** (TCP `20256`, Unitronics PCOM): `pcom [ascii|binary] [transid <u16>] [unitid <u8>] [command <str>]`.
     - Defaults: ASCII `"ID"`, `transid 1`, `unitid 0`.
205. **`lon`** (UDP `1628`, CEA-852 LonTalk/CNIP): `lon [data|config|statusreq|statusresp] [sessionid <u32>] [subnet <u8>] [node <u8>]`.
     - Defaults: `data`, `sessionid 1`, `subnet 1`, `node 2`.
206. **`asterix`** (UDP `8600`, EUROCONTROL ASTERIX, `transport tcp|udp|sctp|dccp|udplite` supported): `asterix [cat <u8>] [sac <u8>] [sic <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
     - Defaults: `cat 48`, `sac 1`, `sic 2`.

## Example: OT, Substation, Automotive & Aviation

```frameassembly
host hmi   { ip 192.0.2.50 }
host plc   { ip 192.0.2.60 }
host rtu   { ip 192.0.2.70 }
host radar { ip 198.51.100.50 }
host atc   { ip 198.51.100.60 }

compile {
    hmi   -> plc   modbus readholdingregisters unitid 1 addr 100 count 4 wait 1ms
    hmi   -> plc   s7comm readvar area "DB" dbnum 1 offset 0 count 2 wait 1ms
    hmi   -> plc   opcua msgtype "HEL" endpointurl "opc.tcp://plc.example:4840" wait 1ms
    hmi   -> rtu   dnp3 read src 1 dst 10 group 60 variation 1 wait 1ms
    hmi   -> rtu   iec104 startdt wait 1ms
    hmi   -> rtu   bacnet whois wait 1ms
    hmi   -> plc   someip offerservice serviceid 0x1234 instanceid 1 endpointip 192.0.2.60 endpointport 30500 wait 1ms
    hmi   -> plc   doip routingreq src 0x0e00 wait 1ms
    radar -> atc   asterix cat 48 sac 1 sic 2
}
```
