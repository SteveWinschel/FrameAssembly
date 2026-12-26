---
title: "L7 Industrial OT, Grid & Automotive (89)"
description: "FrameAssembly v3.9.0 field-by-field reference for L7 Industrial OT, Grid & Automotive protocols (#872-960)."
---

Complete syntax, wire metadata, and optional modifiers for **89 protocols** (`872–960` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

872. **`modbus`** (TCP/UDP `502`, default TCP): `modbus [readcoils] [readdiscreteinputs] [readholdingregisters] [readinputregisters] [writesinglecoil] [writesingleregister] [writemultipleregisters] [txid <u16>] [protoid <u16>] [unitid <u8>] [func <str>] [addr <u16>] [count <u16>] [value <u16>] [errcode <u8>] [isresponse] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `502` (or UDP `502`), `readholdingregisters` (`0x03`), `txid` `1`, `protoid` `0`, `unitid` `1`, `addr` `0`, `count` `1`, `value` `0`.
873. **`bacnet`** (UDP `47808`, broadcast supported): `bacnet [whois] [iam] [readproperty] [writeproperty] [complexack] [invokeid <u8>] [objecttype <u16>] [objectinstance <u32>] [propertyid <u32>] [value <u32>] [real <f32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `47808` (`0xbac0`), `whois` (`readproperty` when object/property fields are set), `invokeid` `1`, `objecttype` `8` (Device), `objectinstance` `1234`, `propertyid` `85` (Present_Value).
874. **`dnp3`** (TCP/UDP `20000`, default TCP, IEEE 1815 CRC-16 `0xA6BC`): `dnp3 [confirm] [read] [write] [select] [operate] [directoperate] [unsolicitedresponse] [response] [func <str>] [src <u16>] [dst <u16>] [group <u8>] [variation <u8>] [crc <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `20000` (or UDP `20000`), `read`, `src` `1`, `dst` `10`, `group` `60`, `variation` `1`. Default `read` emits IEEE 1815 object header `3c 02 06` (Class 1/2/3/0 scan) with reflected CRC-16 `0xA6BC`.
875. **`s7comm`** (TCP `102`): `s7comm [setupcomm] [readvar] [writevar] [plccontrol] [szl] [rosctr <str>] [pduref <u16>] [func <str>] [area <u8|db|mk|pe|pa|ct|tm>] [dbnum <u16>] [offset <u32>] [count <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `102` (ISO-on-TCP TPKT + COTP), `rosctr` `"job"`, `readvar`, `pduref` `1`, `area` `db` (`0x84`), `dbnum` `1`, `offset` `0`, `count` `1`.
876. **`ethernetip`** (TCP `44818` / UDP `2222`): `ethernetip [nop] [listidentity] [listinterfaces] [listservices] [registersession] [unregistersession] [sendrrdata] [sendunitdata] [cmd <str>] [status <u32>] [sessionhandle <u32>] [context <u64>] [cipservice <u8>] [cipclass <u16>] [cipinstance <u16>] [cipattr <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `44818` (or UDP `2222`), `listidentity` (or `sendrrdata` with `cipservice` `0x0e` Get_Attribute_Single, `cipclass` `1`, `cipinstance` `1`), `status` `0`, `sessionhandle` `0`.
877. **`opcua`** (TCP `4840`): `opcua [msgtype <str>] [chunktype <str>] [securechannelid <u32>] [tokenid <u32>] [seqnum <u32>] [reqid <u32>] [endpointurl <str>] [nodeid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `4840`, UACP `HEL` (`chunktype` `"F"`), `securechannelid` `1`, `tokenid` `1`, `seqnum` `1`, `reqid` `1`.
878. **`iec104`** (TCP `2404`): `iec104 [startdt] [stopdt] [testfr] [sframe] [confirm] [msgtype <str>] [txseq <0..32767>] [rxseq <0..32767>] [typeid <1..255>] [cot <0..63|spont|act|actcon|interrog>] [ca <u16>] [ioa <0..16777215>] [value <u32>] [real <f32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `2404`, `startdt` U-frame (or I-frame with `typeid` `100` `C_IC_NA_1`, `cot` `6` `act`, `ca` `1`, `txseq`/`rxseq` `0`).
879. **`mms`** (TCP `102`): `mms [init] [initack] [getnamelist] [read] [write] [report] [conclude] [isresponse] [response] [service <str>] [invokeid <u32>] [domain <str>] [item <str>] [value <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `102` (TPKT + OSI stack + BER MMS), `init` (`read` when `domain`/`item` is set), `invokeid` `1`, `domain` `"IED1"`.
880. **`s7commplus`** (TCP `102`): `s7commplus [isresponse] [response] [version <1..3>] [opcode <u8|request|response|notification>] [func <str>] [seqnum <u16>] [sessionid <u32>] [id <u32>] [flags <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `102`, S7commPlus `0x72` `version` `1`, `opcode` `0x31` (`request`), `func` `"createobject"`, `seqnum` `1`, `flags` `0x36`.
881. **`synchrophasor`** (TCP/UDP `4712`, default TCP): `synchrophasor [msgtype <str>] [version <1..15>] [id <u16>] [timestamp <u32>] [fracsec <u32>] [cmd <u16|dataoff|dataon|sendhdr|sendcfg1|sendcfg2|sendcfg3|extended>] [status <u16>] [station <str>] [crc <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `4712` (or UDP `4712`), IEEE C37.118 `data` frame, `version` `1`, `id` `1`, `timestamp` `1700000000`, `station` `"PMU_1"`, auto-computed CRC-CCITT.
882. **`hartip`** (UDP/TCP `5094`, default UDP): `hartip [init] [close] [keepalive] [isresponse] [response] [version <u8>] [msgtype <0..3|request|response|publish|burst|nak|error>] [msgid <u8|init|close|keepalive|passthrough|direct|discovery>] [status <u8>] [txid <u16>] [mode <u8>] [holdtime <u32>] [addr <0..63>] [cmd <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `5094` (or TCP `5094`), `version` `1`, `init` `request`, `txid` `1`, `mode` `1`, `holdtime` `60000` ms.
883. **`fins`** (UDP/TCP `9600`, default UDP): `fins [read] [write] [response] [isresponse] [cmd <str>] [icf <u8>] [dna <u8>] [da1 <u8>] [da2 <u8>] [sna <u8>] [sa1 <u8>] [sa2 <u8>] [sid <u8>] [area <u8|dm|cio|wr|hr|ar|dmbit|ciobit|wrbit|hrbit|arbit>] [addr <u16>] [count <u16>] [value <u16>] [errcode <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `9600` (or FINS/TCP `9600`), `read` (`0x0101`), `icf` `0x80`, `sid` `1`, `area` `0x82` (`dm`), `addr` `0`, `count` `1`.
884. **`melsec`** (TCP/UDP `5000`, default TCP): `melsec [read] [write] [response] [isresponse] [cmd <str>] [subcmd <u16>] [network <u8>] [pc <u8>] [io <u16>] [station <u8>] [timer <u16>] [device <u8|d|m|x|y|w|r|b|l|zr|sd|sm>] [addr <0..16777215>] [count <u16>] [value <u16>] [endcode <u16>] [errcode <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `5000` (or UDP `5000`), SLMP 3E `read` (`0x0401`), `pc` `0xff`, `io` `0x03ff`, `timer` `0x0010`, `device` `0xa8` (`d`), `addr` `0`, `count` `1`.
885. **`someip`** (UDP/TCP `30490`, default UDP): `someip [findservice] [offerservice] [subscribe] [subscribeack] [request] [requestnoreply] [notification] [response] [error] [msgtype <str>] [serviceid <u16>] [methodid <u16>] [clientid <u16>] [sessionid <u16>] [protover <u8>] [ifacever <u8>] [returncode <u8>] [flags <u8>] [sdservice <u16>] [instanceid <u16>] [majorver <u8>] [sdttl <u32>] [minorver <u32>] [endpointip <ip>] [endpointport <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `30490` (or TCP `30490`), `request` (`serviceid` `1`, `methodid` `1`; SOME/IP-SD uses `0xffff`/`0x8100`), `sessionid` `1`, `protover` `1`, `ifacever` `1`, `returncode` `0`.
886. **`doip`** (TCP/UDP `13400`, default TCP): `doip [routingreq] [routingresp] [diagnostic] [diagack] [diagnack] [vehicleid] [vehicleeid] [vehiclevin] [announcement] [alivecheckreq] [alivecheckresp] [nack] [msgtype <str>] [version <u8>] [invversion <u8>] [src <u16>] [dst <u16>] [code <u8>] [vin <str>] [eid <mac>] [gid <mac>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `13400` (or UDP `13400`), ISO 13400-2 `version` `0x02` (`invversion` `0xfd`), `routingreq` (or `vehicleid` over UDP), `src` `0x0e00`, `dst` `0x00e0`, `vin` `"WBA00000000000001"`; `eid`/`gid` accept `<mac>`, `"<12hex>"`, or 48-bit integer.
887. **`c1222`** (UDP/TCP `1153`, default UDP): `c1222 [read] [write] [identify] [logon] [logoff] [terminate] [response] [ok] [service <str>] [callingap <oid>] [calledap <oid>] [callingid <u32>] [calledid <u32>] [epsemctrl <u8>] [edclass <u32>] [tableid <u16>] [value <u16>] [errcode <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `1153` (or TCP `1153`), `read` (`0x30`), `calledap` `2.16.840.1.114416.1`, `callingap` `2.16.840.1.114416.2`, `tableid` `1`, `value` `0`.
888. **`gesrtp`** (TCP `18245`): `gesrtp [init] [initack] [request] [response] [type <str>] [read] [write] [func <str>] [seqnum <u16>] [area <u8|r|ai|aq|t|i|q|g|m>] [addr <u16>] [count <u16>] [value <u32>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `18245`, 56-byte GE-SRTP `request` + `read` (`readsysmem`), `area` `0x08` (`%R`), `addr` `0`, `count` `1`.
889. **`rocplus`** (TCP/UDP `4000`, default TCP): `rocplus [read] [write] [error] [opcode <str>] [func <str>] [dst <u8>] [group <u8>] [src <u8>] [type <u8>] [addr <u8>] [param <u8>] [value <u32>] [isresponse] [crc <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `4000` (or UDP `4000`), `read`, `dst` `1`, `group` `2`, `src` `3`, `type` `7`, `addr` `0`, `param` `14`, auto-computed CRC-16.
890. **`bsap`** (TCP/UDP `1234`, default UDP): `bsap [read] [write] [poll] [func <str>] [dst <u16>] [src <u16>] [seqnum <u8>] [addr <u16>] [count <u8>] [value <u32>] [isresponse] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `1234` (or TCP `1234`), `read`, `dst` `1`, `src` `2`, `seqnum` `1`, `addr` `0`, `count` `1`, `value` `0`.
891. **`ams`** (TCP `48898`, TwinCAT ADS/AMS, `transport tcp|udp|sctp|dccp|udplite` supported): `ams [readdeviceinfo] [read] [write] [readstate] [writectrl] [readwrite] [response] [targetnetid <str>] [srcnetid <str>] [dstamsport <u16>] [srcamsport <u16>] [indexgroup <u32>] [indexoffset <u32>] [invokeid <u32>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `48898` (or UDP `48898`), `read`, `targetnetid` `"10.0.0.2.1.1"`, `srcnetid` `"10.0.0.1.1.1"`, `dstamsport` `851`, `srcamsport` `32905`, `indexgroup` `0x4020`, `indexoffset` `0`, `invokeid` `1`.
892. **`dlms`** (TCP `4059`, DLMS/COSEM IEC 62056-47, `transport tcp|udp|sctp|dccp|udplite` supported): `dlms [aarq] [aare] [getrequest] [getresponse] [setrequest] [actionrequest] [clientwport <u16>] [serverwport <u16>] [invokeid <u8>] [obis <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `4059` (or UDP `4059`), WPDU `getrequest`, `clientwport` `1`, `serverwport` `1`, `invokeid` `0xc1`, `obis` `"1.0.1.8.0.255"`.
893. **`rgoose`** (UDP `102`, IEC 61850-90-5 R-GOOSE/R-SV): `rgoose [sv] [spduid <u32>] [gocbref <str>] [datset <str>] [goid <str>] [stnum <u32>] [sqnum <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `102`, IEC 61850-90-5 R-GOOSE (`sv` switches to R-SV), `spduid` `1`, `gocbref` `"IED1/LLN0$GO$gcb01"`, `datset` `"IED1/LLN0$ds01"`, `stnum` `1`, `sqnum` `0`.
894. **`pcom`** (TCP `20256`, Unitronics PCOM): `pcom [ascii] [binary] [transid <u16>] [unitid <u8>] [command <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `20256`, `ascii` mode (`101`; `binary` selects `102`), `transid` `1`, `unitid` `0`, `command` `"ID"`.
895. **`lon`** (UDP `1628`, CEA-852 LonTalk/CNIP): `lon [data] [config] [statusreq] [statusresp] [sessionid <u32>] [subnet <u8>] [node <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `1628`, CEA-852 CNIP `data`, `sessionid` `1`, `subnet` `1`, `node` `2`.
896. **`ff`** (TCP/UDP `1090`, FF-588 / IEC 61158-6-5 — FOUNDATION Fieldbus HSE): `ff [version <u8>] [opts <u8>] [protoid <u8>] [msgclass <u8>] [confirmed] [service <u8>] [fdaaddr <u32>] [msgnum <u32>] [invokeid <u32>] [timestamp <u64>] [extctrl <u32>] [padlen <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `opts` `0xc0`, `protoid` `3`, `confirmed` `true`, `service` `3`, `fdaaddr` `1`, `msgnum` `1`, `invokeid` `1`.
897. **`egd`** (UDP `18246` — GE Fanuc Ethernet Global Data): `egd [pdutype <u8>] [version <u8>] [requestid <u16>] [producerid <ip>] [exchangeid <u32>] [sec <u32>] [nsec <u32>] [status <u32>] [configsig <u32>] [reserved <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pdutype` `13`, `version` `1`, `requestid` `1`, `producerid` `10.0.0.1`, `exchangeid` `1`, `sec` `1700000000`, `status` `1`, `data` `00000000`.
898. **`esio`** (UDP `6060` — SAIA Ether-S-I/O): `esio [tlgtype <u16>] [version <u16>] [esiolen <u16>] [txid <u16>] [tlgid <u32>] [srcstation <u32>] [nbrtransfers <u8>] [flags <u8>] [transferid <u32>] [dststation <u32>] [iodata "<hex>"] [riostatus <u8>] [riolost <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `tlgtype` `1`, `esiolen` `26`, `txid` `1`, `tlgid` `1`, `srcstation` `1`, `nbrtransfers` `1`, `dststation` `65536`, `iodata` `0002`.
899. **`sbus`** (UDP `5050` — SAIA Ether-S-Bus): `sbus [version <u8>] [proto <u8>] [seqnum <u16>] [attr <u8>] [dstaddr <u8>] [cmd <u8>] [cmdext <u8>] [rcount <u8>] [wcount <u8>] [baseaddr <u16>] [blocktype <u8>] [blocknr <u16>] [nakcode <u16>] [badcrc] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `seqnum` `1`, `dstaddr` `1`, `cmd` `2`, `rcount` `7`.
900. **`elcom`** (TCP `5997` — ELCOM-90 Communication Protocol): `elcom [pdutype <u8>] [response] [reason <u8>] [result <u8>] [version <u8>] [grouptype <u8>] [groupnum <u8>] [groupprio <u8>] [groupsize <u8>] [groupidx1 <u16>] [groupidx2 <u16>] [oid <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `pdutype` `0x20`, `version` `1`, `grouptype` `1`, `groupnum` `1`, `groupsize` `1`, `groupidx1` `1`, `groupidx2` `1`.
901. **`trdp`** (UDP `17224`, IEC 61375-2-3 — Train Realtime Data Protocol): `trdp [seqnum <u32>] [version <u16>] [msgtype <str>] [comid <u32>] [etbtopo <u32>] [opertopo <u32>] [replycomid <u32>] [replyip <ip>] [replystatus <i32>] [sessionid "<hex>"] [replytimeout <u32>] [srcuri <str>] [dsturi <str>] [dataset "<hex>"] [badheaderfcs] [transport sctp|dccp|udplite]`.
   - Defaults: `seqnum` `1`, `version` `0x0100`, `msgtype` `pd`, `comid` `1001`, `replyip` `0.0.0.0`, `sessionid` `00000000000000000000000000000000`, `replytimeout` `100000`, `dataset` `00000000`.
902. **`opensafetyudp`** (UDP `9877`, IEC 61784-3 / EPSG DS 309 — openSAFETY over UDP): `opensafetyudp [version <u8>] [cyclic] [counter <u16>] [sender <u32>] [datapoint <u16>] [saddr <u16>] [domain <u16>] [msgtype <u8>] [ct <u16>] [udid "<hex>"] [safetydata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cyclic` `true`, `counter` `1`, `sender` `1`, `datapoint` `1`, `saddr` `1`, `domain` `1`, `msgtype` `0x30`, `udid` `000000000000`.
903. **`ecmp`** (TCP/UDP `6160` — Emerson Control Techniques ECMP): `ecmp [dstscheme <u8>] [srcscheme <u8>] [txid <u8>] [chunks <u8>] [maxresp <u16>] [command <u8>] [isresponse] [option <u8>] [attrcount <u8>] [menu <u16>] [param <u16>] [slot <u8>] [linknum <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `6160` (or UDP `6160`), `dstscheme` `0`, `srcscheme` `0`, `txid` `0`, `chunks` `0`, `maxresp` `0`, `command` `0`, `isresponse` `false`, `option` `0`, `attrcount` `0`, `linknum` `0`.
904. **`dof`** (UDP `3567`, OpenDOF / Panasonic DOF Network Protocol — OpenDOF Protocol Stack): `dof [flagpresent] [dnpversion <u8>] [dnpflags <u8>] [dnpseq <u32>] [srcdnpport <u32>] [dstdnpport <u32>] [dppversion <u8>] [appid <u16>] [opcode <u8>] [padding "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `flagpresent` `true`, `dppversion` `2`, `padding` `00000000000000`.
905. **`gryphon`** (TCP `7000`, DG Technologies Gryphon Communication Protocol — Dearborn Group Gryphon Protocol): `gryphon [srcunit <u8>] [srcchan <u8>] [dstunit <u8>] [dstchan <u8>] [frametype <u8>] [reserved <u8>] [command <u8>] [context <u8>] [status <u32>] [priority <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcunit` `1`, `dstunit` `2`, `frametype` `1`, `command` `1`, `body` `0000`.
906. **`h1`** (TCP `102` — Siemens SINEC H1 Protocol): `h1 [h1len <u8>] [opcode <u8>] [org <u8>] [dbnr <u8>] [dwnr <u16>] [dlen <i16>] [resvalue <u8>] [tpduref <u8>] [eot] [reqblocktype <u8>] [h1data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `h1len` `16`, `opcode` `3`, `org` `1`, `dbnr` `1`, `dlen` `2`, `eot` `true`, `reqblocktype` `3`.
907. **`hiqnet`** (TCP/UDP `3804` — Harman HiQnet Pro-Audio Control): `hiqnet [hello] [discoinfo] [reqaddr] [multiparamset] [multiparamget] [version <u8>] [msgid <u16>] [flags <u16>] [hops <u8>] [seqnum <u16>] [srcaddr "<hex>"] [dstaddr "<hex>"] [body "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `hello` `true`, `version` `2`, `msgid` `8`, `hops` `5`, `seqnum` `1`, `srcaddr` `000100000001`, `dstaddr` `000200000001`.
908. **`llrp`** (TCP `5084`, GS1 EPCglobal LLRP v1.0.1 — EPCglobal Low Level Reader Protocol): `llrp [keepalive] [keepaliveack] [getreadercaps] [getreaderconf] [setreaderconf] [addrospec] [enablerospec] [startrospec] [stoprospec] [readernotify] [roaccessrpt] [version <u8>] [msgtype <u16>] [msgid <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `keepalive` `true`, `version` `1`, `msgtype` `62`, `msgid` `1`.
909. **`lls`** (UDP `4937`, ATSC A/331 — ATSC 3.0 Low Level Signalling): `lls [slt] [rrt] [systime] [aeat] [onscreen] [tableid <u8>] [groupid <u8>] [groupcount <u8>] [tablever <u8>] [xmlbody <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `slt` `true`, `tableid` `1`, `groupid` `1`, `tablever` `1`, `xmlbody` `<SLT/>`.
910. **`sickcolaa`** (TCP `2111` — SICK CoLA A): `sickcolaa [cmdtype <str>] [command <str>] [args <str>] [index <u16>] [stx <u8>] [etx <u8>] [faultcode <u16>] [userlevel <u8>] [passwordhash "<hex>"] [raw <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmdtype` `srn`, `command` `LMDscandata`, `index` `0`, `stx` `2`, `etx` `3`, `faultcode` `0`, `userlevel` `0`.
911. **`sickcolab`** (TCP `2112` — SICK CoLA B): `sickcolab [cmdtype <str>] [command <str>] [args "<hex>"] [badxor] [index <u16>] [userlevel <u8>] [passwordhash "<hex>"] [faultcode <u16>] [raw "<hex>"] [checksumxor <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmdtype` `srn`, `command` `LMDscandat`, `index` `0`, `userlevel` `0`, `faultcode` `0`, `checksumxor` `0`.
912. **`s101`** (TCP `9000` — S101): `s101 [slot <u8>] [msgtype <str>] [cmd <str>] [version <u8>] [flags <u8>] [dtd <u8>] [appminor <u8>] [appmajor <u8>] [glow "<hex>"] [badcrc] [transport sctp|dccp|udplite]`.
   - Defaults: `slot` `0`, `msgtype` `ember`, `cmd` `keepalivereq`, `version` `1`, `flags` `192`, `dtd` `1`, `appminor` `1`, `appmajor` `2`.
913. **`z21`** (UDP `21105`, v1.13 — Roco Z21 LAN Digital Command Control Protocol): `z21 [z21cmd <u16>] [xheader <u8>] [xdb0 <u8>] [locoaddr <u16>] [speed <u8>] [direction] [funcnum <u8>] [funcstate <u8>] [turnoutaddr <u16>] [bcastflags <u32>] [serialno <u32>] [bodyhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `z21cmd` `16`, `locoaddr` `3`, `turnoutaddr` `1`.
914. **`adwin`** (UDP `6543`, Jager ADwin Real-Time DAQ UDP Protocol — ADwin Communication Protocol): `adwin [pkttype <u32>] [status <u32>] [pktindex <u32>] [val1 <u32>] [val2 <u32>] [val3 <u32>] [blocksize <u32>] [address <u32>] [count <u32>] [fifono <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `6543`, `pkttype` `0`, `status` `0`, `pktindex` `0`, `val1` `0`, `val2` `0`, `val3` `0`, `blocksize` `0`, `address` `0`.
915. **`autosarnm`** (UDP `42004` — AUTOSAR UDP Network Management): `autosarnm [nodeid <u8>] [cbv <u8>] [userdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `nodeid` `1`, `userdata` `000000000000`.
916. **`busmirroring`** (UDP `30511` — AUTOSAR Bus Mirroring Protocol): `busmirroring [version <u8>] [seqno <u8>] [sec <u64>] [nsec <u32>] [datalen <u16>] [nettype <u8>] [netid <u8>] [canid <u32>] [dlc <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `seqno` `1`.
917. **`caneth`** (UDP `11898`, CANETH / ISO 11898 CAN-over-UDP Tunnel — Controller Area Network over Ethernet): `caneth [magic <str>] [version <u8>] [frames <u8>] [options <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magic` `ISO11898`, `version` `1`.
918. **`cannelloni`** (UDP `20000` — Cannelloni CAN-over-UDP): `cannelloni [canver <u8>] [opcode <u8>] [seqno <u8>] [count <u16>] [canid <u32>] [canlen <u8>] [canflags <u8>] [candata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `canver` `2`, `seqno` `1`, `count` `1`, `canid` `291`, `canlen` `4`, `candata` `deadbeef`.
919. **`cia3093`** (TCP `30000`, v3.0.0 — CiA 309-3 CANopen ASCII Gateway): `cia3093 [seqno <u32>] [netnum <u16>] [nodeid <u8>] [command <str>] [index <u16>] [subindex <u8>] [datatype <str>] [value <str>] [response <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `seqno` `1`, `nodeid` `1`, `command` `read`, `index` `4096`, `datatype` `u32`.
920. **`cp2179`** (TCP `42009` — CP2179 SCADA Protocol): `cp2179 [rtuaddr <u8>] [func <u8>] [masteraddr <u8>] [reqframe] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `rtuaddr` `1`, `func` `2`, `masteraddr` `0`, `reqframe` `false`, `data` `00000000`.
921. **`dlt645`** (TCP `10002`, DL/T 645-2007 — DL/T 645-2007 Smart Electricity Meter): `dlt645 [fepreamble <u8>] [meteraddr "<hex>"] [ctrl <u8>] [dataid <u32>] [data "<hex>"] [checksum <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `fepreamble` `4`, `meteraddr` `010000000000`, `ctrl` `17`.
922. **`dnp3sa`** (TCP `20000`, IEEE Std 1815-2012 Clause 7 — DNP3 Secure Authentication v5): `dnp3sa [srcaddr <u16>] [dstaddr <u16>] [appfunc <u8>] [savar <u8>] [challengeseq <u32>] [usrnum <u16>] [macalg <u8>] [reason <u8>] [macdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `srcaddr` `2`, `dstaddr` `1`, `appfunc` `129`, `savar` `1`, `challengeseq` `1`, `usrnum` `1`, `macalg` `4`, `reason` `1`.
923. **`dtps`** (TCP `8567`, OpenDOF Tunnel Protocol v0 — DOF Tunnel Protocol Stack): `dtps [version <u8>] [length <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `length` `2`, `data` `0000`.
924. **`echonetlite`** (UDP `3610`, v1.14 — ECHONET Lite Smart Home/Energy): `echonetlite [ehd1 <u8>] [ehd2 <u8>] [tid <u16>] [seoj "<hex>"] [deoj "<hex>"] [esv <u8>] [opc <u8>] [epc <u8>] [pdc <u8>] [edt "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ehd1` `16`, `ehd2` `129`, `tid` `1`, `seoj` `05ff01`, `deoj` `0ef001`, `esv` `98`, `opc` `1`, `epc` `128`.
925. **`fivecolegacy`** (TCP/UDP `7010` — FiveCo Legacy Register Access Protocol): `fivecolegacy [fct <u8>] [regid <u8>] [header "<hex>"] [datalen <u16>] [data "<hex>"] [checksum <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `fct` `1`, `header` `000100000000`, `checksum` `65534`.
926. **`haystack`** (TCP `80` — Project Haystack 4 HTTP API): `haystack [method <str>] [op <str>] [uri <str>] [hosthdr <str>] [hver <str>] [expr <str>] [status <u16>] [zincbody <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `POST`, `op` `read`, `uri` `/haystack/read`, `hosthdr` `bms.example.test`, `hver` `3.0`, `expr` `point and temp`.
927. **`hcrt`** (UDP `47000`, Wireshark HCrt Dissector Spec — Hotline Command-Response Transaction): `hcrt [tag <u8>] [msgtype <u8>] [addrmode <u8>] [discop] [firsten <u8>] [lasten <u8>] [respcode <u8>] [adl <u8>] [lastmsg] [addr <u64>] [data <u64>] [transport sctp|dccp|udplite]`.
   - Defaults: `tag` `1`, `lastmsg` `true`.
928. **`hsfz`** (TCP/UDP `6801`, BMW HSFZ Automotive Diagnostic Transport — BMW High-Speed Fahrzeugzugang): `hsfz [ctrlword <u16>] [srcaddr <u8>] [targetaddr <u8>] [udsdata "<hex>"] [idstr <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `ctrlword` `1`, `srcaddr` `244`, `targetaddr` `16`, `udsdata` `3e00`.
929. **`hsms`** (TCP `5001`, SEMI E37 — High-Speed SECS Message Services; override with `dstport 5000` if needed): `hsms [sessionid <u16>] [wbit] [streamnum <u8>] [function <u8>] [ptype <u8>] [stype <u8>] [systembytes <u32>] [secsdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `stype` `5`, `systembytes` `1`.
930. **`iec101`** (TCP `44105`, FT1.2 over TCP — IEC 60870-5-101): `iec101 [ctrl <u8>] [linkaddr <u16>] [typeid <u8>] [vsq <u8>] [cot <u16>] [commonaddr <u16>] [ioa <u32>] [qoi <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `ctrl` `73`, `linkaddr` `1`, `typeid` `100`, `vsq` `1`, `cot` `6`, `commonaddr` `1`, `qoi` `20`.
931. **`iec103`** (TCP `44106`, FT1.2 over TCP — IEC 60870-5-103): `iec103 [ctrl <u8>] [linkaddr <u8>] [typeid <u8>] [vsq <u8>] [cot <u8>] [asduaddr <u8>] [functype <u8>] [infonum <u8>] [scn <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `ctrl` `73`, `linkaddr` `1`, `typeid` `7`, `vsq` `129`, `cot` `9`, `asduaddr` `1`, `functype` `255`.
932. **`ieee20305`** (TCP `80`, IEEE Std 2030.5-2018 — IEEE 2030.5): `ieee20305 [method <str>] [uri <str>] [hosthdr <str>] [mediatype <str>] [sfdi <str>] [pollrate <u32>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `uri` `/dcap`, `hosthdr` `der.example.test`, `mediatype` `application/sep+xml`.
933. **`iso15118`** (TCP/UDP `15118`, ISO 15118-2:2014 — ISO 15118 V2GTP & SDP): `iso15118 [v2gver <u8>] [invver <u8>] [paytype <u16>] [paylen <u32>] [secproto <u8>] [transproto <u8>] [seccip <ip>] [seccport <u16>] [exidata "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `v2gver` `1`, `invver` `254`, `paytype` `36864`, `paylen` `2`, `secproto` `16`, `seccip` `fe80::1`, `seccport` `15118`.
934. **`lg8979`** (TCP `44108` — Landis & Gyr Telegyr 8979): `lg8979 [header <u8>] [flags <u8>] [rtuaddr <u8>] [lastblock] [funccode <u8>] [startpt <u16>] [stoppt <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `header` `255`, `rtuaddr` `1`.
935. **`lifx`** (UDP `56700`, LIFX LAN Protocol): `lifx [origin <u8>] [tagged] [addressable] [protocol <u16>] [source <u32>] [target "<hex>"] [resreq] [ackreq] [seqno <u8>] [msgtype <u16>] [msgdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tagged` `true`, `addressable` `true`, `protocol` `1024`, `source` `1`, `target` `0000000000000000`, `seqno` `1`, `msgtype` `2`.
936. **`lorapktfwd`** (UDP `1700`, Semtech GWMP v2 Spec — Semtech LoRaWAN UDP Packet Forwarder): `lorapktfwd [protover <u8>] [token <u16>] [ident <u8>] [gweui "<hex>"] [jsondata <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `protover` `2`, `token` `4660`, `gweui` `aa555a0000000001`, `jsondata` `{"stat":{"rxnb":1}}`.
937. **`mbrtu`** (TCP/UDP `44112`, Modbus Serial Line Protocol v1.02, RTU CRC-16 over TCP/UDP — Modbus RTU over TCP/UDP): `mbrtu [unitid <u8>] [func <u8>] [addr <u16>] [count <u16>] [isresponse] [errcode <u8>] [crc16 <u16>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `unitid` `1`, `func` `3`, `count` `2`.
938. **`mbus`** (TCP `10001`, EN 13757-2 — Wired M-Bus over TCP): `mbus [frametype <str>] [ctrl <u8>] [addr <u8>] [ci <u8>] [ident <u32>] [manuf <u16>] [mbusver <u8>] [devtype <u8>] [accessno <u8>] [status <u8>] [userdata "<hex>"] [checksum <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `frametype` `long`, `ctrl` `8`, `addr` `1`, `ci` `114`, `ident` `305419896`, `manuf` `4517`, `mbusver` `1`, `devtype` `7`.
939. **`mtconnect`** (TCP `5001`, v2 — MTConnect Manufacturing Telemetry): `mtconnect [method <str>] [endpoint <str>] [path <str>] [fromseq <u64>] [count <u32>] [hosthdr <str>] [instanceid <u64>] [sender <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `endpoint` `current`, `hosthdr` `cnc.example.test`.
940. **`ocpi`** (TCP `80`, EVRoaming Foundation OCPI 2.2.1 — Open Charge Point Interface): `ocpi [method <str>] [ocpiversion <str>] [module <str>] [country <str>] [partyid <str>] [reqid <str>] [token <str>] [hosthdr <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `method` `GET`, `ocpiversion` `2.2.1`, `module` `locations`, `reqid` `1`, `token` `exampletoken`, `hosthdr` `cpo.example.test`.
941. **`ocpp`** (TCP `8080`, Open Charge Alliance OCPP 1.6J / 2.0.1 — Open Charge Point Protocol): `ocpp [ocppver <str>] [msgtype <u8>] [msguniqid <str>] [action <str>] [errcode <str>] [errdesc <str>] [chargebox <str>] [connectorid <u32>] [idtag <str>] [jsonbody <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `ocppver` `1.6`, `msgtype` `2`, `msguniqid` `19223201`, `action` `BootNotification`, `jsonbody` `{"chargePointVendor":"Vendor","chargePointModel":"M1"}`.
942. **`openadr`** (TCP `80` — OpenADR 2.0b / 3.0): `openadr [version <str>] [method <str>] [uri <str>] [hosthdr <str>] [oadrmsg <str>] [reqid <str>] [venid <str>] [vtnid <str>] [eventid <str>] [status <u16>] [body <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `2.0b`, `method` `POST`, `uri` `/OpenADR2/Simple/2.0b/EiEvent`, `hosthdr` `vtn.example.test`, `oadrmsg` `oadrRequestEvent`, `reqid` `1`, `venid` `ven01`.
943. **`optommp`** (UDP `2001` — Opto 22 OptoMMP Memory Map Protocol): `optommp [destid <u16>] [tl <u8>] [tcode <u8>] [srcid <u16>] [dstoffset <u64>] [datalen <u16>] [rcode <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `tcode` `5`, `rcode` `0`, `dstoffset` `4294963248` (`0xfffff030`), empty `data`.
944. **`osdp`** (TCP `4401`, SIA OSDP v2.2 / IEC 60839-11-5 — Open Supervised Device Protocol): `osdp [som <u8>] [addr <u8>] [pktlen <u16>] [seqno <u8>] [usecrc] [scb] [cmd <u8>] [cmddata "<hex>"] [checkval <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `som` `83`, `pktlen` `8`, `usecrc` `true`, `cmd` `96`.
945. **`pdc`** (TCP `45232`, BPA PDCstream Protocol — PDC): `pdc [li <u16>] [mpducode <u8>] [cdt <u8>] [state <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `li` `258`, `mpducode` `3`, `cdt` `4`, `state` `5`, `data` `060708`.
946. **`rsp`** (UDP `664`, DMTF Alert Standard Format 2.0 RSP — RMCP Security-Extensions Protocol): `rsp [sessionid <u32>] [sequence <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `sessionid` `0`, `sequence` `0`, `data` `00000000`.
947. **`rsv`** (UDP `102` — IEC 61850-90-5 Routable Sampled Values): `rsv [li <u8>] [ti <u8>] [si <u8>] [spduseq <u32>] [vernum <u16>] [timeofkey <u32>] [timetonext <u16>] [secflags <u16>] [keyid <u32>] [svid <str>] [smpcnt <u16>] [confrev <u32>] [smpsynch <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `li` `1`, `ti` `64`, `si` `162`, `spduseq` `1`, `vernum` `1`, `svid` `SV01`, `smpcnt` `1`, `confrev` `1`.
948. **`selfm`** (TCP `45216` — SEL Fast Meter Protocol): `selfm [msgtype <u16>] [length <u8>] [funccode <u8>] [padbyte <u8>] [checksum <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `42310`, `length` `14`, `data` `0000000000000000`.
949. **`sml`** (UDP `45218` — Smart Message Language): `sml [esc <u32>] [version <u32>] [txid <str>] [groupno <u8>] [crc <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `esc` `454761243`, `version` `16843009`.
950. **`socketcand`** (TCP `29536`, Linux-CAN socketcand TCP Daemon): `socketcand [cmd <str>] [iface <str>] [args <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `cmd` `open`, `iface` `can0`.
951. **`vicp`** (TCP `1861` — Teledyne LeCroy VICP): `vicp [operation <u8>] [version <u8>] [sequence <u8>] [unused <u8>] [length <u32>] [data <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `operation` `129`, `version` `1`, `sequence` `1`, `length` `5`, `data` `*IDN?`.
952. **`vsomeip`** (UDP `30491` — COVESA vSomeIP Internal Routing IPC): `vsomeip [magicstart <u32>] [command <u8>] [version <u8>] [client <u16>] [size <u32>] [magicend <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `magicstart` `1731685639`, `version` `1`, `client` `1`, `magicend` `124598119`, `data` `00`.
953. **`vxi11async`** (TCP `41022` — VXI-11 Asynchronous Abort Channel): `vxi11async [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `395184`, `vers` `1`, `proc` `1`.
954. **`vxi11core`** (TCP `41021` — VXI-11 Core Instrument Channel): `vxi11core [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `395183`, `vers` `1`, `proc` `10`.
955. **`vxi11intr`** (TCP `41023` — VXI-11 Interrupt Channel): `vxi11intr [xid "<hex>"] [msgtype <u32>] [rpcvers <u32>] [prog <u32>] [vers <u32>] [proc <u32>] [credflavor <u32>] [argshex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `xid` `12345678`, `rpcvers` `2`, `prog` `395185`, `vers` `1`, `proc` `30`.
956. **`zenoh`** (TCP/UDP `7447` — Eclipse Zenoh v1 Wire Protocol): `zenoh [msgid <u8>] [flags <u8>] [seqnum <u32>] [zid "<hex>"] [whatami <u8>] [exprid <u32>] [keyexpr <str>] [encoding <u8>] [payloaddata "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `msgid` `4` (`1` when `whatami`/`zid` set), `flags` `1`, `seqnum` `1`, `whatami` `2`, `payloaddata` `68656c6c6f`.
957. **`someipsd`** (UDP `30490`, Message ID `0xFFFF8100` — AUTOSAR SOME/IP Service Discovery): `someipsd [entrytype <u8>] [serviceid <u16>] [instanceid <u16>] [majorver <u8>] [ttl <u32>] [minorver <u32>] [flags <u8>] [endpointip <ip>] [endpointport <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `entrytype` `0` (Find), `serviceid` `0x1234`, `instanceid` `0xFFFF`, `majorver` `1`, `ttl` `0xFFFFFF`, `minorver` `0xFFFFFFFF`, `flags` `0xC0`, `endpointport` `30509`.
958. **`uds`** (TCP/UDP `13400`, default TCP, ISO 14229-1 / ISO 13400-2 — Unified Diagnostic Services over DoIP): `uds [sid <u8>] [subfunc <u8>] [sa <u16>] [ta <u16>] [data <hex>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `sid` `0x10` (DiagnosticSessionControl), `subfunc` `0x01`, `sa` `0x0E80`, `ta` `0x0001`.
959. **`xcp`** (TCP/UDP `5555`, default UDP, ASAM MCD-1 XCP on Ethernet v1.4): `xcp [counter <u16>] [cmd <u8>] [mode <u8>] [data <hex>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `counter` `0`, `cmd` `0xFF` (CONNECT), `mode` `0x00`.
960. **`mavlink`** (UDP `14550`, magic `0xFD` — MAVLink v2 Wire Protocol): `mavlink [seq <u8>] [sysid <u8>] [compid <u8>] [msgid <u32>] [incompat <u8>] [compat <u8>] [mavtype <u8>] [autopilot <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `seq` `0`, `sysid` `1`, `compid` `1`, `msgid` `0` (HEARTBEAT), `incompat` `0`, `compat` `0`, `mavtype` `2` (QUADROTOR), `autopilot` `3` (ARDUPILOTMEGA).
