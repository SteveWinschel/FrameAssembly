---
title: "L7 Telecom, 3GPP, SIGTRAN & VoIP (105)"
description: "FrameAssembly v3.8.0 field-by-field reference for L7 Telecom, 3GPP, SIGTRAN & VoIP protocols (#767-871)."
---

Complete syntax, wire metadata, and optional modifiers for **105 protocols** (`767–871` of `1,175`). Every protocol compiles with zero mandatory modifiers (`a -> b <proto>`).

767. **`sip`** (UDP/TCP `5060`, default UDP): `sip [invite] [ack] [bye] [cancel] [register] [options] [method <str>] [uri <str>] [from <str>] [to <str>] [callid <str>] [cseq <u32>] [via <str>] [contact <str>] [contenttype <str>] [status <u16>] [reason <str>] [body <str>] [header <name> <val>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `5060` (or TCP `5060`), `INVITE sip:service@pbx.local SIP/2.0`, `cseq` `1`, `callid` `"call123@pbx"` (setting `status` emits `SIP/2.0 <status> <reason>`); `header <name> <val>` is repeatable.
768. **`rtp`** (UDP `5004`): `rtp [pt <0..127>] [timestamp <u32>] [ssrc <u32>] [marker <0|1>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `5004`, RTP v2, `pt` `0` (PCMU), `marker` `0`, `seq` `1` (`0..65535`), `timestamp` `160`, `ssrc` `0x12345678`.
769. **`gtpc`** (UDP `2123`): `gtpc [echorequest] [echoreply] [echoresponse] [createsessionrequest] [createsessionresponse] [modifybearerrequest] [modifybearerresponse] [deletesessionrequest] [deletesessionresponse] [msgtype <str>] [teid <u32>] [seqnum <u32>] [cause <u8>] [imsi <str>] [apn <str>] [rat <u8>] [recovery <u8>] [addr <ip>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `2123`, GTPv2-C `echorequest` (or `createsessionrequest` when session IEs are set), `seqnum` `1`.
770. **`pfcp`** (UDP `8805`): `pfcp [heartbeatrequest] [heartbeatresponse] [associationsetuprequest] [associationsetupresponse] [sessionestablishmentrequest] [sessionestablishmentresponse] [sessionmodificationrequest] [sessionmodificationresponse] [sessiondeletionrequest] [sessiondeletionresponse] [msgtype <str>] [seid <u64>] [seqnum <u32>] [cause <u8>] [nodeid <str>] [recovery <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `8805`, PFCP v1 `heartbeatrequest` (`S=0`; `S=1` with 64-bit `seid` on session messages), `seqnum` `1`.
771. **`ngap`** (SCTP-only `38412`, PPID `60`): `ngap [ngsetuprequest] [ngsetupresponse] [ngsetupfailure] [initialuemessage] [downlinknastransport] [uplinknastransport] [uecontextreleasecommand] [uecontextreleasecomplete] [errorindication] [msgtype <str>] [proccode <u8>] [criticality <str>] [amfueid <u64>] [ranueid <u32>] [plmn <str>] [gnbid <u32>] [tac <0..16777215>] [ranname <str>] [naspdu "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: SCTP `38412` (PPID `60`), APER `ngsetuprequest` (`proccode` `21`), `plmn` `"00101"`, `gnbid` `1`, `tac` `1`, `amfueid` `1`, `ranueid` `1` (`ranname`/`naspdu` `<= 16,383` B).
772. **`s1ap`** (SCTP-only `36412`, PPID `18`): `s1ap [s1setuprequest] [s1setupresponse] [s1setupfailure] [initialuemessage] [downlinknastransport] [uplinknastransport] [uecontextreleasecommand] [uecontextreleasecomplete] [errorindication] [msgtype <str>] [proccode <u8>] [criticality <str>] [mmeueid <u32>] [enbueid <u32>] [plmn <str>] [enbid <u32>] [tac <u16>] [enbname <str>] [naspdu "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: SCTP `36412` (PPID `18`), APER `s1setuprequest` (`proccode` `17`), `plmn` `"00101"`, `enbid` `1`, `tac` `1`, `mmeueid` `1`, `enbueid` `1` (`enbname`/`naspdu` `<= 16,383` B).
773. **`rtcp`** (UDP `5005`): `rtcp [sr] [rr] [sdes] [bye] [pt <u8>] [ssrc <u32>] [timestamp <u32>] [packets <u32>] [octets <u32>] [fraction <u8>] [lost <0..16777215>] [jitter <u32>] [seqnum <u32>] [cname <str>] [reason <str>] [app] [transport sctp|dccp|udplite]`.
   - Defaults: UDP `5005`, `sr` (`PT=200`), `ssrc` `0x12345678`, `timestamp` `160`, `packets` `10`, `octets` `1600`, `seqnum` `1`.
774. **`h323`** (TCP `1720` H.225 / UDP `1719` RAS): `h323 [setup] [callproceeding] [alerting] [connect] [releasecomplete] [grq] [gcf] [rrq] [rcf] [drq] [dcf] [msgtype <str>] [callref <u16>] [callingparty <str>] [calledparty <str>] [cause <u8>] [seqnum <u16>] [rasaddr <ip> <port_u16?>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: TCP `1720` TPKT + Q.931 `setup` (`callref` `1`; RAS messages `grq`..`dcf` use UDP `1719`, `seqnum` `1`; optional `rasaddr` port defaults to `1719`).
775. **`sccp`** (TCP `2000`): `sccp [register] [registerack] [keepalive] [keepaliveack] [offhook] [onhook] [keypadbutton] [callstate] [starttone] [stoptone] [openreceivechannel] [openreceivechannelack] [msgtype <str>] [version <u32>] [devicename <str>] [line <u32>] [callid <u32>] [state <u32>] [button <u32>] [tone <u32>] [addr <ip>] [mediaport <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `2000`, `register`, `devicename` `"SEP001122334455"`, `line` `1`, `callid` `100`, `mediaport` `20000`.
776. **`mgcp`** (UDP/TCP `2427`, default UDP): `mgcp [crcx] [mdcx] [dlcx] [rqnt] [ntfy] [auep] [aucx] [rsip] [method <str>] [txid <u32>] [endpoint <str>] [status <u16>] [reason <str>] [callid <str>] [connid <str>] [localopts <str>] [mode <str>] [body <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: UDP `2427`, `CRCX` command, `txid` `1`, `endpoint` `"aaln/1@gw1.example.com"` (`status` emits a response).
777. **`m3ua`** (SCTP-only `2905`, PPID `3`): `m3ua [aspup] [aspupack] [aspactive] [aspactiveack] [beat] [beatack] [data] [routingctx <u32>] [opc <u32>] [dpc <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: SCTP `2905` (PPID `3`), ASPSM `aspup`, `opc` `1`, `dpc` `2`.
778. **`smpp`** (TCP `2775`, SMPP v3.4): `smpp [bindtransceiver] [submitsm] [deliversm] [enquirelink] [unbind] [response] [status <u32>] [seqnum <u32>] [systemid <str>] [srcaddr <str>] [dstaddr <str>] [message <str>] [transport sctp|dccp|udplite]`.
   - Defaults: TCP `2775`, SMPP v3.4 `bindtransceiver`, `status` `0`, `seqnum` `1`, `systemid` `"esme"` (`"smsc"` on `response`).
779. **`xnap`** (SCTP-only `38422`, PPID `61`): `xnap [xnsetupreq] [xnsetupresp] [handoverreq] [ngreset] [gnbid <u32>] [mcc <str>] [mnc <str>] [transport sctp|dccp|udplite]`.
   - Defaults: SCTP `38422` (PPID `61`), APER `xnsetupreq`, `gnbid` `1`, `mcc` `"001"`, `mnc` `"01"`.
780. **`f1ap`** (SCTP-only `38472`, PPID `62`): `f1ap [f1setupreq] [f1setupresp] [reset] [gnbduconfigupd] [transid <u8>] [gnbduid <u64>] [gnbduname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: SCTP `38472` (PPID `62`), APER `f1setupreq`, `transid` `1`, `gnbduid` `1` (`gnbduname` `<= 16,383` B).
781. **`e1ap`** (SCTP-only `38462`, PPID `64`): `e1ap [e1setupreq] [e1setupresp] [reset] [bearerctxsetupreq] [transid <u8>] [gnbcuupname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: SCTP `38462` (PPID `64`), APER `e1setupreq`, `transid` `1` (`gnbcuupname` `<= 16,383` B).
782. **`x2ap`** (SCTP-only `36422`, PPID `27`): `x2ap [x2setupreq] [x2setupresp] [handoverreq] [reset] [enbid <u32>] [mcc <str>] [mnc <str>] [transport sctp|dccp|udplite]`.
   - Defaults: SCTP `36422` (PPID `27`), APER `x2setupreq`, `enbid` `1`, `mcc` `"001"`, `mnc` `"01"`.
783. **`cmpp`** (TCP `7890`, China Mobile CMPP v2.0/v3.0 (TCP 7890) — China Mobile Point-to-Point SMS Protocol (CMPP)): `cmpp [totallen <u32>] [commandid <u32>] [connect] [submit] [deliver] [activetest] [terminate] [seqid <u32>] [srcaddr <str>] [version <u8>] [serviceid <str>] [content <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `totallen` `12`, `commandid` `8`, `seqid` `1`, `version` `0x20`.
784. **`enrp`** (UDP `9901`, RFC 5353 (RSerPool ENRP) — Endpoint Handlespace Redundancy Protocol): `enrp [msgtype <u8>] [flags <u8>] [replyreq] [senderid <u32>] [receiverid <u32>] [paramtype <u16>] [ipv4addr <ip>] [transportport <u16>] [transportuse <u16>] [causecode <u16>] [causeinfo "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `1`, `senderid` `1`, `receiverid` `2`, `ipv4addr` `0.0.0.0`.
785. **`m2pa`** (SCTP `3565`, PPID `5`, RFC 4165 — MTP2 Peer-to-Peer Adaptation Layer): `m2pa [linkstatus] [userdata] [alignment] [provingnormal] [provingemergency] [ready] [procoutage] [procrecovered] [busy] [oos] [version <u8>] [bsn <u32>] [fsn <u32>] [priority <u8>] [statuscode <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `linkstatus` `True`, `ready` `True`, `version` `1`, `bsn` `16777215`, `fsn` `16777215`, `statuscode` `4`.
786. **`m2ua`** (SCTP `2904`, PPID `2`, RFC 3331 — MTP2 User Adaptation Layer): `m2ua [aspup] [aspupack] [aspdown] [aspdownack] [beat] [beatack] [aspactive] [aspactiveack] [version <u8>] [msgclass <u8>] [msgtype <u8>] [spare <u8>] [aspid <u32>] [infostr <str>] [iid <u32>] [data] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgclass` `3`, `msgtype` `1`.
787. **`sua`** (SCTP `14001`, PPID `4`, RFC 3868 — SCCP User Adaptation Layer): `sua [aspup] [aspupack] [aspdown] [aspdownack] [beat] [beatack] [aspactive] [aspactiveack] [version <u8>] [msgclass <u8>] [msgtype <u8>] [spare <u8>] [aspid <u32>] [infostr <str>] [routingctx <u32>] [cldt] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgclass` `3`, `msgtype` `1`.
788. **`iua`** (SCTP `9900`, PPID `1`, RFC 4233 — ISDN Q.921-User Adaptation Layer): `iua [aspup] [aspupack] [aspdown] [aspdownack] [beat] [beatack] [aspactive] [aspactiveack] [version <u8>] [msgclass <u8>] [msgtype <u8>] [spare <u8>] [aspid <u32>] [infostr <str>] [iid <u32>] [dlci <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgclass` `3`, `msgtype` `1`.
789. **`v5ua`** (SCTP `5675`, PPID `6`, RFC 3807 — V5.2-User Adaptation Layer): `v5ua [aspup] [aspupack] [aspdown] [aspdownack] [beat] [beatack] [aspactive] [aspactiveack] [version <u8>] [msgclass <u8>] [msgtype <u8>] [spare <u8>] [aspid <u32>] [infostr <str>] [iid <u32>] [efaddr <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgclass` `3`, `msgtype` `1`.
790. **`dua`** (SCTP PPID `10`, RFC 4129 — DPNSS/DASS2-User Adaptation Layer): `dua [aspup] [aspupack] [aspdown] [aspdownack] [beat] [beatack] [aspactive] [aspactiveack] [version <u8>] [msgclass <u8>] [msgtype <u8>] [spare <u8>] [aspid <u32>] [infostr <str>] [iid <u32>] [dlci <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgclass` `3`, `msgtype` `1`.
791. **`bicc`** (SCTP PPID `8`, ITU-T Q.1901 — Bearer Independent Call Control): `bicc [cic <u32>] [rlc] [rel] [acm] [anm] [iam] [cpg] [msgtype <u8>] [cause <u8>] [optptr <u8>] [params "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cic` `1`, `rlc` `True`, `msgtype` `16`, `cause` `16`.
792. **`hnbap`** (SCTP `29169`, PPID `20`, 3GPP TS 25.469 — Home Node B Application Part): `hnbap [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [hnbid <str>] [plmn <str>] [cellid <u32>] [lac <u16>] [rac <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `proccode` `1`, `criticality` `reject`.
793. **`rua`** (SCTP `29169`, PPID `19`, 3GPP TS 25.468 — RANAP User Adaptation): `rua [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [cndomain <str>] [contextid <u32>] [directxfer] [disconnect] [connless] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `proccode` `1`, `criticality` `reject`, `cndomain` `cs`, `contextid` `1`.
794. **`sbcap`** (SCTP `29168`, PPID `24`, 3GPP TS 29.168 — SBc Application Part): `sbcap [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [writereplace] [stopwarning] [pwscancel] [pwsrestart] [msgid <u16>] [serialnum <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `criticality` `reject`.
795. **`sabp`** (UDP `3452`, 3GPP TS 25.419 — Service Area Broadcast Protocol): `sabp [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [writereplace] [kill] [loadstatus] [msgstatus] [restart] [failure] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `criticality` `reject`.
796. **`m2ap`** (SCTP `36443`, PPID `43`, 3GPP TS 36.443 — LTE eMBMS M2 Application Protocol): `m2ap [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [sessionstart] [sessionstop] [schedinfo] [m2setup] [enbupd] [mceupd] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `criticality` `reject`.
797. **`m3ap`** (SCTP `36444`, PPID `44`, 3GPP TS 36.444 — LTE eMBMS M3 Application Protocol): `m3ap [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [sessionstart] [sessionstop] [sessionupdate] [m3setup] [mceupd] [tmgi "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `criticality` `reject`.
798. **`lcsap`** (SCTP `9082`, PPID `29`, 3GPP TS 29.171 — LCS Application Protocol): `lcsap [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [locreq] [locabort] [conoriented] [conless] [corrid <u8>] [imsi <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `criticality` `reject`.
799. **`nbap`** (SCTP PPID `25`, 3GPP TS 25.433 — UMTS Node B Application Part): `nbap [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [cellsetup] [audit] [rlsetup] [rlreconf] [rldelete] [resstatus] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `proccode` `19`, `criticality` `reject`.
800. **`e2ap`** (SCTP `37464`, PPID `70`, O-RAN.WG3.E2AP — O-RAN E2 Application Protocol): `e2ap [initiating] [success] [unsuccess] [proccode <u8>] [criticality <str>] [reset] [errorind] [setup] [setupresp] [iebytes "<hex>"] [e2setup] [ricsub] [ricind] [ricctrl] [ricreqid <u16>] [ranfuncid <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `initiating` `True`, `proccode` `1`, `criticality` `reject`, `e2setup` `True`.
801. **`sgsap`** (SCTP `29118`, 3GPP TS 29.118 — SGs Application Part): `sgsap [status] [pagingreq] [pagingrej] [servreq] [luareq] [resetind] [resetack] [dlunitdata] [ulunitdata] [msgtype <u8>] [cause <u8>] [imsi <str>] [mmename <str>] [vlrname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `status` `True`, `msgtype` `29`, `cause` `1`.
802. **`gtpprime`** (TCP/UDP `3386`, 3GPP TS 32.295 — GPRS Tunneling Protocol Prime): `gtpprime [echorequest] [echoreply] [versionnotsup] [nodealive] [nodealiveresp] [redirectreq] [redirectresp] [datarecordreq] [datarecordresp] [version <u8>] [flags <u8>] [msgtype <u8>] [seqnum <u16>] [nodeaddr <ip>] [cause <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `echorequest` `True`, `version` `2`, `flags` `78`, `msgtype` `1`, `seqnum` `1`, `cause` `128`.
803. **`gprsns`** (UDP `2157`, 3GPP TS 48.016 — GPRS Network Service): `gprsns [unitdata] [nsreset] [nsresetack] [nsblock] [nsblockack] [nsunblock] [nsunblockack] [nsstatus] [nsalive] [nsaliveack] [pdutype <u8>] [sductrl <u8>] [bvci <u16>] [nsei <u16>] [cause <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `unitdata` `True`, `bvci` `2`, `cause` `5`.
804. **`gsmipa`** (TCP `3002`, Osmocom / ip.access A-bis/IP — Osmocom ip.access A-bis Multiplex): `gsmipa [ping] [pong] [idget] [idresp] [idack] [rsl] [oml] [osmoext] [sccp] [streamid <u8>] [ccmtype <u8>] [extproto <u8>] [unitname <str>] [serialnum <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `ping` `True`, `streamid` `254`, `ccmtype` `1`.
805. **`gsmtap`** (UDP `4729`, Osmocom GSMTAP v2 — GSM Radiotap UDP Encapsulation): `gsmtap [version <u8>] [hdrlen <u8>] [taptype <u8>] [timeslot <u8>] [arfcn <u16>] [uplink] [signaldbm <i8>] [snr <i8>] [framenum <u32>] [subtype <u8>] [antenna <u8>] [subslot <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `2`, `hdrlen` `4`, `taptype` `1`, `arfcn` `1`, `signaldbm` `-70`, `snr` `20`, `framenum` `100`, `subtype` `1`.
806. **`cbsp`** (TCP `48049`, 3GPP TS 48.049 — Cell Broadcast Service Protocol): `cbsp [reset] [resetcomplete] [keepalive] [keepalivecomp] [writereplace] [kill] [loadquery] [msgstatus] [restart] [failure] [msgtype <u8>] [repperiod <u8>] [msgid <u16>] [serialnum <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `resetcomplete` `True`, `msgtype` `17`, `repperiod` `10`.
807. **`uma`** (TCP `14001`, 3GPP TS 44.318 — Unlicensed Mobile Access (GAN)): `uma [regrequest] [regaccept] [regreject] [deregister] [keepalive] [discovreq] [discovacc] [pd <u8>] [skip <u8>] [msgtype <u8>] [ies "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `regaccept` `True`, `pd` `1`, `msgtype` `17`.
808. **`a11`** (UDP `699`, 3GPP2 A.S0009 / RFC 3344 — 3GPP2 A11 Signaling): `a11 [regreq] [regrep] [regupd] [regack] [sessupd] [sessack] [flags <u8>] [lifetime <u16>] [homeaddr <ip>] [homeagent <ip>] [coa <ip>] [ident <u64>] [code <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `regreq` `True`, `lifetime` `600`, `homeaddr` `10.0.0.1`, `homeagent` `10.0.0.2`, `coa` `10.0.0.1`, `ident` `1`.
809. **`a21`** (UDP `23272`, 3GPP2 A.S0008 — 3GPP2 A21 Signaling): `a21 [airlink] [a21ack] [eventnotif] [msgtype <u8>] [corrid <u32>] [mnid "<hex>"] [cause <u8>] [eventid <u8>] [sectorid "<hex>"] [pilotpn <u16>] [serviceopt <u16>] [ies "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `a21ack` `True`, `msgtype` `2`, `corrid` `1`, `eventid` `1`.
810. **`wimaxasncp`** (UDP `2231`, WiMAX Forum NWG Stage 3 — WiMAX ASN Control Plane): `wimaxasncp [version <u8>] [flags <u8>] [functype <u8>] [opid <u8>] [msgtype <u8>] [msid <mac>] [tid <u16>] [tlvs "<hex>"] [req] [resp] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `functype` `1`, `opid` `1`, `msgtype` `1`, `msid` `00:00:00:00:00:01`, `req` `True`.
811. **`dectmitelrfp`** (TCP `16321`, Mitel/Aastra RFP/OMM Protocol — Mitel DECT RFP/OMM Control): `dectmitelrfp [nack] [ctrlack] [heartbeat] [msgtype <u16>] [callid <u16>] [rejectreason <u32>] [rfpid <u32>] [body "<hex>"] [msglen <u16>] [version <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `nack` `True`, `msgtype` `2`, `msglen` `2`.
812. **`ulp`** (TCP/UDP `7275`, OMA SUPL v2.0 (ULP) — OMA UserPlane Location Protocol (SUPL)): `ulp [major <u8>] [minor <u8>] [servind <u8>] [suplinit] [suplstart] [suplresp] [suplposinit] [suplpos] [suplend] [sessionid <u16>] [msisdn <str>] [imsi <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `major` `2`, `suplinit` `True`.
813. **`ilp`** (TCP `7276`, OMA ILP v2.0 — OMA Internal Location Protocol): `ilp [major <u8>] [minor <u8>] [servind <u8>] [preq] [pres] [pinit] [ppos] [pend] [sessionid <u16>] [pdubytes "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `major` `2`, `preq` `True`.
814. **`sigcomp`** (TCP/UDP `5555`, RFC 3320 — Signaling Compression (RFC 3320)): `sigcomp [tbit] [statelen <u8>] [codelen <u16>] [dest <u8>] [stateid "<hex>"] [bytecode "<hex>"] [feedback "<hex>"] [compmsg "<hex>"] [tcpdelim] [msgtype2] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `msgtype2` `True`.
815. **`ucp`** (TCP `8010`, CMG/Logica EMI/UCP v4.x — EMI/UCP SMSC Protocol): `ucp [trn <u8>] [optype <str>] [ot <u8>] [adc <str>] [oadc <str>] [pid <str>] [msg <str>] [resack] [nack] [errcode <u8>] [username <str>] [password <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `trn` `1`, `optype` `O`, `ot` `31`, `adc` `1234`, `pid` `0539`.
816. **`cimd`** (TCP `9971`, Nokia CIMD 2.0 — Nokia CIMD SMSC Protocol): `cimd [login] [logout] [submitmsg] [delivermsg] [alive] [opcode <u8>] [pktnum <u8>] [user <str>] [pass <str>] [destaddr <str>] [origaddr <str>] [text <str>] [omitck] [transport sctp|dccp|udplite]`.
   - Defaults: `login` `True`, `opcode` `1`, `pktnum` `1`, `user` `user`, `pass` `pass`.
817. **`megaco`** (TCP/UDP `2944`, RFC 3525 / ITU-T H.248.1 — MEGACO / H.248 Text Encoding): `megaco [auditvalue] [modify] [add] [subtract] [servicechange] [notify] [reply] [version <u8>] [mid <str>] [txid <u32>] [ctx <str>] [termid <str>] [mode <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `auditvalue` `True`, `version` `1`, `mid` `[10.0.0.1]:2944`, `txid` `1`, `ctx` `-`, `termid` `ROOT`, `mode` `sendreceive`.
818. **`h248`** (TCP/UDP `2945`, ITU-T H.248.1 Binary — H.248 / MEGACO Binary BER Encoding): `h248 [version <u8>] [midip <ip>] [midport <u16>] [txid <u32>] [ctxid <u32>] [txreq] [txreply] [txpending] [txack] [errcode <u16>] [errtext <str>] [termid <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `midip` `10.0.0.1`, `midport` `2945`, `txid` `1`, `txreq` `True`.
819. **`iax2`** (UDP `4569`, RFC 5456 — Inter-Asterisk eXchange v2): `iax2 [poke] [newcall] [accept] [hangup] [ackframe] [ping] [pong] [regreq] [mini] [srccall <u16>] [dstcall <u16>] [timestamp <u32>] [oseqno <u8>] [iseqno <u8>] [frametype <u8>] [subclass <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `poke` `True`, `srccall` `1`, `timestamp` `1000`, `frametype` `6`, `subclass` `30`.
820. **`cops`** (TCP `3288`, RFC 2748 — Common Open Policy Service): `cops [ka] [req] [dec] [rpt] [drq] [ssq] [opn] [cat] [cc] [ssc] [version <u8>] [flags <u8>] [opcode <u8>] [clienttype <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `ka` `True`, `version` `1`, `opcode` `9`.
821. **`msrp`** (TCP `2855`, RFC 4975 — Message Session Relay Protocol): `msrp [send] [report] [auth] [status <u16>] [reason <str>] [txid <str>] [topath <str>] [frompath <str>] [msgid <str>] [contenttype <str>] [body <str>] [contflag <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `send` `True`, `reason` `OK`, `txid` `d93m`, `topath` `msrp://bob.example:2855/s;tcp`, `frompath` `msrp://alice.example:2855/s;tcp`, `msgid` `1234`, `contenttype` `text/plain`, `body` `hello`.
822. **`mrcpv2`** (TCP `6075`, RFC 6787 — Media Resource Control Protocol v2): `mrcpv2 [stop] [speak] [recognize] [definegrammar] [getparams] [setparams] [bargein] [method <str>] [reqid <u32>] [channelid <str>] [contenttype <str>] [body <str>] [status <u16>] [transport sctp|dccp|udplite]`.
   - Defaults: `stop` `True`, `method` `STOP`, `reqid` `1`, `channelid` `1@speechrecog`.
823. **`rtpproxy`** (TCP/UDP `22222`, Sippy RTPproxy Wire Protocol — Sippy RTPproxy Control Protocol): `rtpproxy [versioncmd] [update] [lookup] [delete] [info] [record] [query] [cookie <str>] [cmd <str>] [callid <str>] [mediaip <ip>] [mediaport <u16>] [fromtag <str>] [totag <str>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `versioncmd` `True`, `cookie` `12345`, `cmd` `V`.
824. **`ipdc`** (TCP `6668`, Bellcore/Telcordia IPDC — IP Device Control (SS7 over IP)): `ipdc [recvseq <u8>] [sendseq <u8>] [transid <u32>] [msgcode <u16>] [protid <u8>] [version <u8>] [tags "<hex>"] [keepalive] [arq] [rel] [transport sctp|dccp|udplite]`.
825. **`q931`** (SCTP PPID `13`, ITU-T Q.931 / IANA SCTP PPID 13 — ITU-T Q.931 over SCTP): `q931 [pd <u8>] [callref <u16>] [crflag] [release] [setup] [callproc] [alerting] [connect] [disconnect] [relcomp] [msgtype <u8>] [cause <u8>] [ies "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pd` `8`, `callref` `1`, `release` `True`, `msgtype` `77`, `cause` `16`.
826. **`rtcdc`** (SCTP PPID `50`, RFC 8832 — WebRTC DataChannel Establishment Protocol): `rtcdc [openreq] [openack] [msgtype <u8>] [chantype <u8>] [priority <u16>] [reliability <u32>] [label <str>] [subproto <str>] [ordered] [unordered] [transport sctp|dccp|udplite]`.
   - Defaults: `openreq` `True`, `msgtype` `3`, `label` `test`, `ordered` `True`.
827. **`realmrsip`** (TCP/UDP `4555`, RFC 3102 / RFC 3103 — Realm Specific IP Protocol): `realmrsip [version <u8>] [msgtype <u8>] [regreq] [regresp] [deregreq] [assignreq] [freereq] [extendreq] [clientid <u32>] [params "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `msgtype` `1`.
828. **`mikey`** (TCP/UDP `2269`, RFC 3830 — Multimedia Internet KEYing (MIKEY)): `mikey [version <u8>] [datatype <str>] [nextpayload <u8>] [vbit] [prffunc <u8>] [csbid <u32>] [cscount <u8>] [csmaptype <u8>] [data "<hex>"] [ssrccount <u8>] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `version` `1`, `datatype` `psk`, `nextpayload` `0`, `prffunc` `0`, `csbid` `305419896`, `cscount` `0`, `csmaptype` `0`, `ssrccount` `0`.
829. **`pana`** (UDP `716`, RFC 5191 (PANA) — PANA (Protocol for Carrying Authentication for Network Access)): `pana [flags <u16>] [request] [start] [complete] [auth] [ping] [msgtype <str>] [sessionid <u32>] [seqno <u32>] [avps "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `flags` `32768`, `request` `true`, `msgtype` `pci`, `sessionid` `0`, `seqno` `1`.
830. **`bfcp`** (TCP/UDP `5070`, RFC 8855 Binary Floor Control Protocol (UDP/TCP 5070) — Binary Floor Control Protocol): `bfcp [ver <u8>] [rbit] [fbit] [primitive <u8>] [pdulen <u16>] [confid <u32>] [txnid <u16>] [userid <u16>] [attrs "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `ver` `1`, `primitive` `1`, `confid` `1`, `txnid` `1`, `userid` `1`.
831. **`cattp`** (UDP `42007`, ETSI TS 102 127 CAT-TP Transport Protocol — ETSI Card Application Toolkit Transport): `cattp [flags <u8>] [hlen <u8>] [csport <u16>] [cdport <u16>] [datalen <u16>] [seqno <u16>] [ackno <u16>] [winsize <u16>] [checksum <u16>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `flags` `8`, `hlen` `18`, `csport` `1000`, `cdport` `1000`, `checksum` `61469`.
832. **`csta`** (TCP `4721`, ECMA-354 / ECMA-323 (https://www.ecma-international.org/publications-and-standards/standards/ecma-354/) — ECMA-269/323/354 CSTA XML over TCP): `csta [cstaversion <u16>] [invokeid <str>] [xmlbody <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `invokeid` `0001`, `xmlbody` `<StartApplicationSession xmlns="ecma-354"/>`.
833. **`fpmux`** (UDP `42019`, Huawei Iub/FP Multiplexing Header over UDP — Huawei FP Multiplexing Header): `fpmux [uid <u16>] [extflag] [length <u8>] [body "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `uid` `257`, `length` `1`, `body` `aa`.
834. **`ged125`** (TCP `42027`, Cisco ICM GED-125 VRU/PG Interface Specification — Cisco GED-125 Protocol): `ged125 [msgval <u32>] [invokeid <u32>] [dialogueid <u32>] [sendseqno <u32>] [status <u32>] [version <u32>] [idletimeout <u32>] [causecode <u32>] [serviceid <u32>] [callid <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgval` `5`, `invokeid` `1`.
835. **`gmr1bcch`** (UDP `4729`, ETSI TS 101 376-4-8 — GMR-1 Satellite BCCH (via GSMTAP)): `gmr1bcch [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `subtype` `1`, `framenum` `100`.
836. **`gprsllc`** (UDP `4729`, 3GPP TS 44.064 — GPRS Gb LLC (via GSMTAP)): `gprsllc [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `framenum` `100`.
837. **`gprssndcp`** (UDP `4729`, 3GPP TS 44.065 — GPRS Gb SNDCP (via GSMTAP)): `gprssndcp [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `framenum` `100`.
838. **`gsmrlp`** (UDP `4729`, 3GPP TS 24.022 — GSM Radio Link Protocol (via GSMTAP)): `gsmrlp [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `framenum` `100`.
839. **`gsmsim`** (UDP `4729`, 3GPP TS 11.11 / ISO 7816-4 — GSM SIM APDU ISO 7816-4 (via GSMTAP)): `gsmsim [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `framenum` `100`.
840. **`gsmtaplapd`** (UDP `4729`, ITU-T Q.921 — E1/T1 LAPD (via GSMTAP)): `gsmtaplapd [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `subtype` `1`, `framenum` `100`.
841. **`gsmtaplog`** (UDP `4729`, libosmocore GSMTAP_TYPE_OSMOCORE_LOG — Osmocom GSMTAP Log): `gsmtaplog [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `framenum` `100`.
842. **`gsup`** (TCP `4222`, Osmocom GSUP Specification (TCP 4222 over IPA osmo-proto 0x05) — Osmocom GSUP): `gsup [msgtype <u8>] [imsi <str>] [cause <u8>] [cndomain <u8>] [sessionid <u32>] [sessionstate <u8>] [msgclass <u8>] [sourcename <str>] [destname <str>] [rat <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `msgtype` `8`.
843. **`h223`** (TCP `44102`, ITU-T Recommendation H.223 (Annex A/B) — ITU-T H.223 Multiplex): `h223 [syncflag <u16>] [mc <u8>] [mpl <u8>] [vc <u16>] [al2seq <u8>] [transport sctp|dccp|udplite]`.
   - Defaults: `syncflag` `57677`, `mpl` `1`.
844. **`h245`** (TCP/UDP `44103`, ITU-T Recommendation H.245 (Control Protocol for Multimedia Communication) — ITU-T H.245 Multimedia Control): `h245 [pdutype <u8>] [msgchoice <u8>] [decision <u8>] [tpkt] [perbytes "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `pdutype` `1`, `msgchoice` `1`, `tpkt` `True`, `perbytes` `2100`.
845. **`h501`** (TCP/UDP `2099`, ITU-T Recommendation H.501 (Annex G) — ITU-T H.501 Mobility): `h501 [msgtype <u8>] [seqnum <u16>] [annexgver <u8>] [hopcount <u8>] [replyaddr <str>] [nonstandard] [perbytes "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `annexgver` `3`, `perbytes` `0003000000000000`.
846. **`lapd`** (UDP `44101`, ITU-T Recommendation Q.921 (LAPD carried over UDP) — ITU-T Q.921 LAPD over UDP): `lapd [sapi <u8>] [cr] [tei <u8>] [ftype <u8>] [sendseq <u8>] [nr <u8>] [pf] [l3bytes "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cr` `True`, `ftype` `1`.
847. **`lapdm`** (UDP `4729`, 3GPP TS 44.006 — GSM LAPDm Air Interface (via GSMTAP)): `lapdm [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `subtype` `6`, `framenum` `100`.
848. **`lct`** (UDP `44121`, ITU-T Recommendation H.283 (LCT over UDP) — ITU-T H.283 Logical Channel Transport): `lct [version <u8>] [hdrlen <u8>] [flags <u16>] [ts <u32>] [seqnum <u32>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`.
849. **`li5g`** (TCP/UDP `44109`, ETSI TS 103 221-2 (Internal Network Interface X2/X3 for 5G LI) — ETSI 5G Lawful Interception (X2/X3)): `li5g [version <u16>] [pdutype <u16>] [payloadfmt <u16>] [direction <u16>] [xid "<hex>"] [cid <u64>] [seqnum <u16>] [domainid "<hex>"] [nfid "<hex>"] [transport tcp|udp|sctp|dccp|udplite]`.
   - Defaults: `version` `2`, `pdutype` `1`, `xid` `00000000000000000000000000000000`.
850. **`linxtcp`** (TCP `44130`, ENEA LINX Open-Source IPC Protocol over TCP (BSD/GPL) — ENEA LINX over TCP): `linxtcp [oob <u32>] [version <u32>] [msgtype <u32>] [srcaddr <u32>] [dstaddr <u32>] [rlnhname <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `version` `1`.
851. **`ltenas`** (UDP `4729`, 3GPP TS 24.301 — LTE NAS-EPS (via GSMTAP)): `ltenas [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `framenum` `100`.
852. **`lterrc`** (UDP `4729`, 3GPP TS 36.331 — LTE RRC DL-CCCH (via GSMTAP)): `lterrc [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `framenum` `100`.
853. **`lterrcudp`** (UDP `44129`, 3GPP TS 36.331 (E-UTRA RRC Unaligned PER over UDP) — 3GPP LTE RRC over UDP): `lterrcudp [channel <u8>] [uperbytes "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `uperbytes` `00000000`.
854. **`mbmssync`** (UDP `45237`, 3GPP TS 25.446 (MBMS Synchronisation Protocol, SYNC) — 3GPP MBMS Synchronisation Protocol (SYNC)): `mbmssync [pdutype <u8>] [spare <u8>] [timestamp <u16>] [pktnr <u16>] [elapsedoct <u32>] [hdrcrc <u8>] [payloadcrc <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pdutype` `3`, `data` `00000000000000000000`.
855. **`nbrtpmux`** (UDP `44123`, 3GPP TS 29.414 (Nb Interface Data Transport / RTP Multiplexing) — 3GPP Nb Interface RTP Multiplex): `nbrtpmux [compressed] [muxdstport <u16>] [muxsrcport <u16>] [rbit] [rtpdata "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `muxsrcport` `1`.
856. **`osmux`** (UDP `1984`, Osmocom libosmo-netif Osmux Wire Format (UDP 1984) — Osmocom Osmux AMR Multiplexing): `osmux [rtpm] [ft <u8>] [ctr <u8>] [amrf] [amrq] [seqnum <u8>] [cid <u8>] [amrcmr <u8>] [amrft <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ft` `2`, `seqnum` `1`, `cid` `1`, `data` `000000000000000000000000`.
857. **`pcli`** (UDP `45210`, PacketCable 1.5/2.0 Electronic Surveillance (PKT-SP-ESP) — PacketCable Lawful Intercept (PCLI)): `pcli [cccid <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cccid` `1`, `data` `4500001c000100004011f9740a0000010a0000021000100100080000`.
858. **`pktccc`** (UDP `45233`, PacketCable 1.5 Electronic Surveillance CCC (PKT-SP-ESP) — PacketCable Call Content Connection (pkt_ccc)): `pktccc [cccid <u32>] [ts <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `cccid` `1`, `data` `80000001000000a012345678ffffffffffffffffffffffffffffffff`.
859. **`redbackli`** (UDP `45211`, Redback/Ericsson SmartEdge Lawful Intercept AVP header (Wireshark packet-redbackli.c) — Redback Lawful Intercept): `redbackli [avptype <u8>] [avplen <u8>] [seqno <u32>] [liid <u32>] [sessid <u32>] [dir <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `avptype` `1`, `data` `4500001c000100004011f9740a0000010a0000021000100100080000`.
860. **`rudp`** (UDP `45215`, draft-ietf-sigtran-reliable-udp-00 (Cisco/Bova RUDP) — Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp)): `rudp [flags <u8>] [hlen <u8>] [seqno <u8>] [ackno <u8>] [checksum <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `flags` `128`, `hlen` `6`, `seqno` `1`, `data` `000000000000`.
861. **`snpp`** (TCP `444`, RFC 1861 (https://datatracker.ietf.org/doc/html/rfc1861) — Simple Network Paging Protocol v3 (SNPP)): `snpp [command <str>] [pagerid <str>] [message <str>] [holduntil <str>] [covcode <u16>] [level <u8>] [alert] [status <u16>] [reply <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `command` `PAGE`, `pagerid` `5550100`, `message` `Alert`.
862. **`sprt`** (UDP `45219`, ITU-T Recommendation V.150.1 (SPRT) — ITU-T V.150.1 Simple Packet Relay Transport (SPRT)): `sprt [ssid <u8>] [pt <u8>] [tchan <u8>] [seqno <u16>] [noa <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ssid` `1`, `seqno` `1`, `data` `0000`.
863. **`sscop`** (UDP `45220`, ITU-T Recommendation Q.2110 (SSCOP) — ITU-T Q.2110 SSCOP over UDP): `sscop [pdutype <u8>] [padlen <u8>] [seqno <u32>] [mr <u32>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `pdutype` `8`, `data` `00000000`.
864. **`tali`** (TCP `45235`, RFC 3094 (Tekelec's Transport Adapter Layer Interface) — Transport Adapter Layer Interface (RFC 3094)): `tali [sync <str>] [opcode <str>] [msulen <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `sync` `TALI`, `opcode` `test`.
865. **`uaudp`** (UDP `32000`, Alcatel-Lucent UA/UDP (UDP 32000/32512, Wireshark packet-uaudp.c) — Alcatel-Lucent Universal Alcatel over UDP): `uaudp [opcode <u8>] [version <u8>] [winsize <u16>] [mtu <u16>] [qostos <u8>] [qosvlid <u16>] [qospri <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
866. **`umtsrrc`** (UDP `4729`, 3GPP TS 25.331 — UMTS RRC (via GSMTAP)): `umtsrrc [timeslot <u8>] [arfcn <u16>] [subtype <u8>] [framenum <u32>] [rawhex "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `arfcn` `1`, `subtype` `1`, `framenum` `100`.
867. **`unistim`** (UDP `5000`, Nortel UNISTIM Protocol (UDP 5000/5001, Wireshark packet-unistim.c) — Nortel/Avaya UNISTIM IP Phone Protocol): `unistim [seqnum <u32>] [pkttype <u8>] [add <u8>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `seqnum` `1`, `pkttype` `2`.
868. **`w1ap`** (SCTP `37472`, PPID `73`, 3GPP TS 37.473 (https://www.3gpp.org/ftp/Specs/archive/37_series/37.473/) — 3GPP W1AP (NG-RAN ng-eNB CU-DU)): `w1ap [pdukind <u8>] [proccode <u8>] [criticality <u8>] [ies "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `ies` `000000`.
869. **`wimaxmacphy`** (UDP `45226`, WiMAX Forum MAC-PHY Interface (Wireshark packet-wimaxmacphy.c) — WiMAX MAC-PHY over Ethernet (NWGI)): `wimaxmacphy [entityid <u8>] [msgtype <u8>] [length <u16>] [data "<hex>"] [transport sctp|dccp|udplite]`.
   - Defaults: `entityid` `1`, `msgtype` `2`, `length` `4`, `data` `00000000`.
870. **`sgp22`** (TCP `80`, GSMA SGP.22 v2.x Consumer eSIM RSP (HTTP JSON ES9+)): `sgp22 [endpoint <str>] [smdp <str>] [adminproto <str>] [challenge <str>] [euiccinfo1 <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `smdp` `smdp.example.com`; ES9+ JSON endpoint with `adminproto`, `challenge`, `euiccinfo1`.
871. **`sgp32`** (TCP `80`, GSMA SGP.32 v3.x IoT eSIM RSP (HTTP JSON ES9+/ESipa)): `sgp32 [endpoint <str>] [smdp <str>] [adminproto <str>] [challenge <str>] [euiccinfo1 <str>] [transport sctp|dccp|udplite]`.
   - Defaults: `smdp` `smdp.example.com`; ES9+/ESipa JSON endpoint with `adminproto`, `challenge`, `euiccinfo1`.
