//! Field accumulation and protocol-specific attribute dispatch for [`FrameBuilder`].
//!
//! This module implements [`FrameBuilder::apply_field`] and [`FrameBuilder::apply_l7_field`],
//! updating the statement accumulator's intermediate fields whenever a [`ParsedField`] modifier
//! is parsed from a frame statement. It handles universal timing and payload modifiers, Layer 2
//! through Layer 4 header overrides, SNMPv1/v2c/v3 USM and VarBind attributes, and all extended
//! Layer 2, Layer 3, and Layer 7 [`ProtocolSpec`] state updates, recording duplicate-modifier
//! spans, out-of-range bounds, and deferred protocol-scoped numeric checks while advancing the
//! statement end byte offset.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::*;

use super::fields::ParsedField;
use super::statement::FrameBuilder;

/// Decodes a packed `[family(1), ip(4|16), optional port_be(4)]` buffer produced by `TURN` and `H.323` address parsers.
fn decode_packed_addr_port(bytes: &[u8]) -> Option<(IpAddr, Option<u32>)> {
    match bytes.first().copied() {
        Some(4) if bytes.len() == 5 || bytes.len() == 9 => {
            let ip = IpAddr::V4(Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]));
            let port = if bytes.len() == 9 {
                Some(u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]))
            } else {
                None
            };
            Some((ip, port))
        }
        Some(6) if bytes.len() == 17 || bytes.len() == 21 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&bytes[1..17]);
            let ip = IpAddr::V6(Ipv6Addr::from(oct));
            let port = if bytes.len() == 21 {
                Some(u32::from_be_bytes([
                    bytes[17], bytes[18], bytes[19], bytes[20],
                ]))
            } else {
                None
            };
            Some((ip, port))
        }
        _ => None,
    }
}

/// Maps an internal IS-IS PDU discriminator string to [`IsisPduType`].
fn parse_isis_pdu_type(raw: &str) -> Option<IsisPduType> {
    match raw
        .trim()
        .to_ascii_uppercase()
        .replace(['_', '-'], "")
        .as_str()
    {
        "L1IIH" => Some(IsisPduType::L1Iih),
        "L2IIH" => Some(IsisPduType::L2Iih),
        "P2PIIH" => Some(IsisPduType::P2pIih),
        "L1LSP" => Some(IsisPduType::L1Lsp),
        "L2LSP" => Some(IsisPduType::L2Lsp),
        "L1CSNP" => Some(IsisPduType::L1Csnp),
        "L2CSNP" => Some(IsisPduType::L2Csnp),
        "L1PSNP" => Some(IsisPduType::L1Psnp),
        "L2PSNP" => Some(IsisPduType::L2Psnp),
        _ => None,
    }
}

/// Maps a PPPoE stage string to [`PppoeStage`].
fn parse_pppoe_stage(raw: &str) -> Option<PppoeStage> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "PADI" => Some(PppoeStage::Padi),
        "PADO" => Some(PppoeStage::Pado),
        "PADR" => Some(PppoeStage::Padr),
        "PADS" => Some(PppoeStage::Pads),
        "PADT" => Some(PppoeStage::Padt),
        "SESSION" => Some(PppoeStage::Session),
        _ => None,
    }
}

/// Maps an RSVP message discriminator string to [`RsvpType`].
fn parse_rsvp_type(raw: &str) -> Option<RsvpType> {
    match raw
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], "")
        .as_str()
    {
        "path" => Some(RsvpType::Path),
        "resv" => Some(RsvpType::Resv),
        "patherr" => Some(RsvpType::PathErr),
        "resverr" => Some(RsvpType::ResvErr),
        "pathtear" => Some(RsvpType::PathTear),
        "resvtear" => Some(RsvpType::ResvTear),
        "resvconf" => Some(RsvpType::ResvConf),
        "hello" => Some(RsvpType::Hello),
        _ => None,
    }
}

/// Maps an LDP message discriminator string to [`LdpType`].
fn parse_ldp_type(raw: &str) -> Option<LdpType> {
    match raw
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '-'], "")
        .as_str()
    {
        "hello" => Some(LdpType::Hello),
        "init" => Some(LdpType::Init),
        "keepalive" => Some(LdpType::Keepalive),
        "notification" => Some(LdpType::Notification),
        "labelmapping" => Some(LdpType::LabelMapping),
        "labelrequest" => Some(LdpType::LabelRequest),
        "labelwithdraw" => Some(LdpType::LabelWithdraw),
        "labelrelease" => Some(LdpType::LabelRelease),
        _ => None,
    }
}

/// Maps a BMP message type string to [`BmpType`].
fn parse_bmp_type(raw: &str) -> Option<BmpType> {
    match raw
        .trim()
        .to_ascii_uppercase()
        .replace(['_', '-'], "")
        .as_str()
    {
        "ROUTEMON" | "ROUTEMONITORING" => Some(BmpType::RouteMonitoring),
        "STATSREPORT" => Some(BmpType::StatsReport),
        "PEERDOWN" => Some(BmpType::PeerDown),
        "PEERUP" => Some(BmpType::PeerUp),
        "INITIATION" => Some(BmpType::Initiation),
        "TERMINATION" => Some(BmpType::Termination),
        _ => None,
    }
}

/// Maps an RPKI-RTR PDU type string to [`RpkirtrType`].
fn parse_rpkirtr_type(raw: &str) -> Option<RpkirtrType> {
    match raw
        .trim()
        .to_ascii_uppercase()
        .replace(['_', '-'], "")
        .as_str()
    {
        "SERIALNOTIFY" => Some(RpkirtrType::SerialNotify),
        "SERIALQUERY" => Some(RpkirtrType::SerialQuery),
        "RESETQUERY" => Some(RpkirtrType::ResetQuery),
        "CACHERESPONSE" => Some(RpkirtrType::CacheResponse),
        "IPV4PREFIX" => Some(RpkirtrType::Ipv4Prefix),
        "IPV6PREFIX" => Some(RpkirtrType::Ipv6Prefix),
        "ENDOFDATA" => Some(RpkirtrType::EndOfData),
        "CACHERESET" => Some(RpkirtrType::CacheReset),
        "ERRORREPORT" => Some(RpkirtrType::ErrorReport),
        _ => None,
    }
}

/// Maps a LISP packet type string to [`LispType`].
fn parse_lisp_type(raw: &str) -> Option<LispType> {
    match raw
        .trim()
        .to_ascii_uppercase()
        .replace(['_', '-'], "")
        .as_str()
    {
        "DATA" => Some(LispType::Data),
        "MAPREQUEST" => Some(LispType::MapRequest),
        "MAPREPLY" => Some(LispType::MapReply),
        "MAPREGISTER" => Some(LispType::MapRegister),
        "MAPNOTIFY" => Some(LispType::MapNotify),
        "ECM" => Some(LispType::Ecm),
        _ => None,
    }
}

/// Maps a GLBP packet type string to [`GlbpType`].
fn parse_glbp_type(raw: &str) -> Option<GlbpType> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "HELLO" => Some(GlbpType::Hello),
        "REQUEST" => Some(GlbpType::Request),
        "RESPONSE" => Some(GlbpType::Response),
        _ => None,
    }
}

/// Maps a GTP-U packet type string to [`GtpuType`].
fn parse_gtpu_type(raw: &str) -> Option<GtpuType> {
    match raw
        .trim()
        .to_ascii_uppercase()
        .replace(['_', '-'], "")
        .as_str()
    {
        "GPDU" => Some(GtpuType::Gpdu),
        "ECHOREQUEST" => Some(GtpuType::EchoRequest),
        "ECHOREPLY" => Some(GtpuType::EchoReply),
        "ERRORINDICATION" => Some(GtpuType::ErrorIndication),
        "ENDMARKER" => Some(GtpuType::EndMarker),
        _ => None,
    }
}

impl<'a> FrameBuilder<'a> {
    /// Applies a single [`ParsedField`] to the builder state.
    pub(crate) fn apply_field(&mut self, f: &ParsedField<'a>) {
        match f {
            ParsedField::SrcPort(v, span) => {
                if matches!(self.protocol, Some(Protocol::Netflow | Protocol::Ipfix)) {
                    let key = if self.seen_modifier_keys.contains("SRCPORT")
                        && self.netflow_spec.srcport.is_none()
                        && self.ipfix_spec.srcport.is_none()
                    {
                        "FLOW_SRCPORT"
                    } else {
                        "SRCPORT"
                    };
                    self.touch_mod(key, *span);
                    self.netflow_spec.srcport = Some(*v);
                    self.ipfix_spec.srcport = Some(*v);
                } else {
                    self.touch_mod("SRCPORT", *span);
                    self.src_port = Some(*v);
                }
            }
            ParsedField::DstPort(v, span) => {
                if matches!(self.protocol, Some(Protocol::Netflow | Protocol::Ipfix)) {
                    let key = if self.seen_modifier_keys.contains("DSTPORT")
                        && self.netflow_spec.dstport.is_none()
                        && self.ipfix_spec.dstport.is_none()
                    {
                        "FLOW_DSTPORT"
                    } else {
                        "DSTPORT"
                    };
                    self.touch_mod(key, *span);
                    self.netflow_spec.dstport = Some(*v);
                    self.ipfix_spec.dstport = Some(*v);
                } else {
                    self.touch_mod("DSTPORT", *span);
                    self.dst_port = Some(*v);
                }
            }
            ParsedField::Seq(v, span) => {
                self.touch_mod("SEQ", *span);
                self.seq = Some(*v);
                self.gre_seq = Some(*v);
                self.rtp_spec.seq = Some(*v as u16);
                self.sflow_spec.seq = Some(*v);
                self.deferred_u32_fields.push(("SEQ", *v, *span));
            }
            ParsedField::AckNum(v, span) => {
                self.touch_mod("ACKNUM", *span);
                self.ack_num = Some(*v);
            }
            ParsedField::Win(v, span) => {
                self.touch_mod("WIN", *span);
                self.win = Some(*v);
            }
            ParsedField::Payload(v_str, v_bytes, span) => {
                self.touch_mod("PAYLOAD", *span);
                self.payload = Some(v_str.clone());
                self.payload_bytes = Some(v_bytes.clone());
            }
            ParsedField::HexPayload(v, span) => {
                self.touch_mod("HEXPAYLOAD", *span);
                self.hex_payload = Some(v.clone());
            }
            ParsedField::Community(v, span) => {
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                self.community = Some(*v);
                self.bgp_communities.push((*v, *span));
            }
            ParsedField::User(v, span) => {
                self.touch_mod("USER", *span);
                self.user = Some(*v);
                self.radius_spec.user = Some(*v);
                self.tacacs_spec.user = Some(*v);
                self.mysql_spec.user = Some(*v);
                self.postgres_spec.user = Some(*v);
                self.diameter_spec.user = Some(*v);
                self.mssql_spec.user = Some(*v);
            }
            ParsedField::SysUpTime(v, span) => {
                self.touch_mod("SYSUPTIME", *span);
                self.sys_up_time = Some(*v);
            }
            ParsedField::PduType(v, span) => {
                self.touch_mod("PDUTYPE", *span);
                self.pdu_type = Some(v.clone());
            }
            ParsedField::Wait(v, span) => {
                self.touch_mod("WAIT", *span);
                self.wait = Some(*v);
            }
            ParsedField::Oid(v, span) => {
                self.touch_mod("OID", *span);
                self.oid = Some(*v);
            }
            ParsedField::Flag(flag, span) => {
                self.flags.push(flag.clone());
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
            }
            ParsedField::Enterprise(v, span) => {
                self.touch_mod("ENTERPRISE", *span);
                self.enterprise = Some(*v);
            }
            ParsedField::AgentIp(v, span) => {
                self.touch_mod("AGENTIP", *span);
                self.agent_ip = Some(*v);
                self.sflow_spec.agent_ip = Some(*v);
            }
            ParsedField::GenTrap(v, span) => {
                self.touch_mod("GENTRAP", *span);
                self.gen_trap = Some(*v);
                self.gentrap_span = Some(*span);
            }
            ParsedField::SpecTrap(v, span) => {
                self.touch_mod("SPECTRAP", *span);
                self.spec_trap = Some(*v);
            }
            ParsedField::EngineId(v, span) => {
                self.touch_mod("ENGINEID", *span);
                self.engine_id = Some(*v);
            }
            ParsedField::EngineBoots(v, span) => {
                self.touch_mod("ENGINEBOOTS", *span);
                self.engine_boots = Some(*v);
            }
            ParsedField::EngineTime(v, span) => {
                self.touch_mod("ENGINETIME", *span);
                self.engine_time = Some(*v);
            }
            ParsedField::ContextName(v, span) => {
                self.touch_mod("CONTEXTNAME", *span);
                self.context_name = Some(*v);
            }
            ParsedField::Auth(t, p, span) => {
                self.touch_mod("AUTH", *span);
                self.auth = Some((t.clone(), *p));
            }
            ParsedField::Priv(t, p, span) => {
                self.touch_mod("PRIV", *span);
                self.priv_param = Some((t.clone(), *p));
            }
            ParsedField::VarBind(v, span) => {
                self.varbinds.push(v.clone());
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
            }
            ParsedField::NonRepeaters(v, span) => {
                self.touch_mod("NONREPEATERS", *span);
                self.non_repeaters = Some(*v);
            }
            ParsedField::MaxRepetitions(v, span) => {
                self.touch_mod("MAXREPETITIONS", *span);
                self.max_repetitions = Some(*v);
            }
            ParsedField::ReqId(v, span) => {
                self.touch_mod("REQID", *span);
                self.req_id = Some(*v);
                self.opcua_spec.req_id = Some(*v);
            }
            ParsedField::Vlan(v, span) => {
                self.touch_mod("VLAN", *span);
                self.vlan_val = Some((*v, *span));
            }
            ParsedField::Dscp(v, span) => {
                self.touch_mod("DSCP", *span);
                self.dscp_val = Some((*v, *span));
            }
            ParsedField::Ecn(v, span) => {
                self.touch_mod("ECN", *span);
                self.ecn_val = Some((*v, *span));
            }
            ParsedField::Ttl(v, span) => {
                self.touch_mod("TTL", *span);
                self.ttl_val = Some((*v, *span));
            }
            ParsedField::FlowLabel(v, span) => {
                self.touch_mod("FLOWLABEL", *span);
                self.flowlabel_val = Some((*v, *span));
            }
            ParsedField::Protocol(p, span) => {
                self.touch_mod("PROTOCOL", *span);
                self.protocol = Some(*p);
            }
            ParsedField::Pcp(v, span) => {
                self.touch_mod("PCP", *span);
                self.check_bound("PCP", *v as u64, 0, 7, *span);
                self.pcp_val = Some((*v, *span));
                self.raw_pcp_span.get_or_insert(*span);
            }
            ParsedField::Dei(v, span) => {
                self.touch_mod("DEI", *span);
                self.check_bound("DEI", *v as u64, 0, 1, *span);
                self.dei_val = Some((*v, *span));
                self.raw_dei_span.get_or_insert(*span);
            }
            ParsedField::Qinq(v, span) => {
                self.touch_mod("QINQ", *span);
                self.check_bound("QinQ VLAN ID", *v as u64, 0, 4095, *span);
                self.qinq_val = Some((*v, *span));
                self.raw_qinq_span.get_or_insert(*span);
            }
            ParsedField::InnerVlan(v, span) => {
                self.touch_mod("INNER_VLAN", *span);
                self.check_bound("QinQ innervlan ID", *v as u64, 0, 4095, *span);
                self.inner_vlan_val = Some((*v, *span));
                self.raw_inner_vlan_span.get_or_insert(*span);
            }
            ParsedField::Mpls(v, span) => {
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                self.check_bound("MPLS label", *v as u64, 0, 0xF_FFFF, *span);
                self.mpls_entries.push((*v, None, None, None, *span));
            }
            ParsedField::Exp(v, span) => {
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                self.check_bound("MPLS exp", *v as u64, 0, 7, *span);
                if let Some(last) = self.mpls_entries.last_mut() {
                    if last.1.is_some() {
                        self.duplicate_modifiers
                            .push((alloc::string::String::from("exp"), *span));
                    } else {
                        last.1 = Some(*v);
                    }
                } else {
                    self.raw_mpls_sub_span.get_or_insert(*span);
                }
            }
            ParsedField::Bos(v, span) => {
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                self.check_bound("MPLS bos", *v as u64, 0, 1, *span);
                if let Some(last) = self.mpls_entries.last_mut() {
                    if last.2.is_some() {
                        self.duplicate_modifiers
                            .push((alloc::string::String::from("bos"), *span));
                    } else {
                        last.2 = Some(*v);
                    }
                } else {
                    self.raw_mpls_sub_span.get_or_insert(*span);
                }
            }
            ParsedField::MplsTtl(v, span) => {
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                if let Some(last) = self.mpls_entries.last_mut() {
                    if last.3.is_some() {
                        self.duplicate_modifiers
                            .push((alloc::string::String::from("mplsttl"), *span));
                    } else {
                        last.3 = Some(*v);
                    }
                } else {
                    self.raw_mpls_sub_span.get_or_insert(*span);
                }
            }
            ParsedField::Comment(v, span) => {
                self.touch_mod("COMMENT", *span);
                self.comment = Some(v.clone());
            }
            ParsedField::Fcs(span) => {
                self.touch_mod("FCS", *span);
                self.fcs = true;
            }
            ParsedField::BadFcs(span) => {
                self.touch_mod("BADFCS", *span);
                self.bad_fcs = true;
            }
            ParsedField::SrcMac(v, span) => {
                self.touch_mod("SRCMAC", *span);
                self.src_mac_val = Some((*v, *span));
            }
            ParsedField::DstMac(v, span) => {
                self.touch_mod("DSTMAC", *span);
                self.dst_mac_val = Some((*v, *span));
            }
            ParsedField::EtherType(v, span) => {
                self.touch_mod("ETHERTYPE", *span);
                self.ethertype_val = Some((*v, *span));
            }
            ParsedField::IpId(v, span) => {
                self.touch_mod("IPID", *span);
                self.ipid_val = Some((*v, *span));
            }
            ParsedField::Df(span) => {
                self.touch_mod("DF", *span);
                self.df_val = true;
                self.raw_df_span.get_or_insert(*span);
            }
            ParsedField::Mf(span) => {
                self.touch_mod("MF", *span);
                self.mf_val = true;
            }
            ParsedField::FragOffset(v, span) => {
                self.touch_mod("FRAGOFFSET", *span);
                self.check_bound("fragoffset", *v as u64, 0, 8191, *span);
                self.frag_offset_val = Some((*v, *span));
            }
            ParsedField::RouterAlert(span) => {
                self.touch_mod("ROUTERALERT", *span);
                self.router_alert = true;
            }
            ParsedField::BadIpChecksum(span) => {
                self.touch_mod("BADIPCHECKSUM", *span);
                self.bad_ip_checksum = true;
                self.raw_bad_ip_checksum_span.get_or_insert(*span);
            }
            ParsedField::Transport(v, span) => {
                self.touch_mod("TRANSPORT", *span);
                self.transport_val = Some(*v);
            }
            ParsedField::BadChecksum(span) => {
                self.touch_mod("BADCHECKSUM", *span);
                self.bad_checksum = true;
            }
            ParsedField::NoChecksum(span) => {
                self.touch_mod("NOCHECKSUM", *span);
                self.no_checksum = true;
                self.raw_no_checksum_span.get_or_insert(*span);
            }
            ParsedField::SrcIpOverride(ip, span) => {
                self.touch_mod("SRCIP_OVERRIDE", *span);
                self.src_ip_override = Some(*ip);
            }
            ParsedField::DstIpOverride(ip, span) => {
                self.touch_mod("DSTIP_OVERRIDE", *span);
                self.dst_ip_override = Some(*ip);
            }
            ParsedField::WaitRandom(span) => {
                self.touch_mod("WAIT", *span);
                self.wait_random = true;
            }
            ParsedField::PayloadRandom(span) => {
                self.touch_mod("PAYLOAD", *span);
                self.payload_random = true;
            }
            ParsedField::ProtocolParam(name, span) => {
                self.stmt_end_offset = self.stmt_end_offset.max(span.0.saturating_add(span.1));
                self.protocol_param = Some(name);
            }
            ParsedField::TransportParam(name, span) => {
                self.touch_mod("TRANSPORT", *span);
                self.transport_param = Some(name);
            }
            ParsedField::Binding(binding) => {
                self.stmt_end_offset = self
                    .stmt_end_offset
                    .max(binding.span.0.saturating_add(binding.span.1));
                self.bindings.push(binding.clone());
            }
            ParsedField::Urgent(v, span) => {
                self.touch_mod("URGENT", *span);
                self.urgent_val = Some((*v, *span));
            }
            ParsedField::Mss(v, span) => {
                self.touch_mod("MSS", *span);
                self.mss_val = Some((*v, *span));
            }
            ParsedField::Wscale(v, span) => {
                self.touch_mod("WSCALE", *span);
                self.wscale_val = Some((*v, *span));
            }
            ParsedField::SackPerm(span) => {
                self.touch_mod("SACK_PERM", *span);
                self.sack_perm_val = true;
            }
            ParsedField::SackBlock(left, right, span) => {
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                self.sack_blocks.push((*left, *right));
            }
            ParsedField::Tsval(v, span) => {
                self.touch_mod("TSVAL", *span);
                self.tsval_val = Some((*v, *span));
            }
            ParsedField::Tsecr(v, span) => {
                self.touch_mod("TSECR", *span);
                self.tsecr_val = Some((*v, *span));
            }
            ParsedField::TcpMd5(v, span) => {
                self.touch_mod("TCPMD5", *span);
                self.tcp_md5 = Some(v.clone());
            }
            ParsedField::Tfo(v, span) => {
                self.touch_mod("TFO", *span);
                self.tfo = Some(v.clone());
            }
            ParsedField::TcpAo(v, span) => {
                self.touch_mod("TCPAO", *span);
                self.tcp_ao = Some(v.clone());
            }
            ParsedField::Mptcp(v, span) => {
                self.touch_mod("MPTCP", *span);
                self.mptcp = Some(v.clone());
            }
            ParsedField::DccpType(v, span) => {
                self.touch_mod("DCCP_TYPE", *span);
                self.dccp_spec.pkt_type = Some(*v);
            }
            ParsedField::DccpServiceCode(v, span) => {
                self.touch_mod("DCCP_SERVICECODE", *span);
                self.dccp_spec.service_code = Some(*v);
            }
            ParsedField::DccpSeq(v, span) => {
                self.touch_mod("DCCP_SEQ", *span);
                self.dccp_spec.seq = Some(*v);
            }
            ParsedField::DccpAckNum(v, span) => {
                self.touch_mod("DCCP_ACKNUM", *span);
                self.dccp_spec.ack_num = Some(*v);
            }
            ParsedField::DccpCcVal(v, span) => {
                self.touch_mod("DCCP_CCVAL", *span);
                self.dccp_spec.ccval = Some(*v);
            }
            ParsedField::DccpCsCov(v, span) => {
                self.touch_mod("DCCP_CSCOV", *span);
                self.dccp_spec.cscov = Some(*v);
            }
            ParsedField::DccpResetCode(v, span) => {
                self.touch_mod("DCCP_RESETCODE", *span);
                self.dccp_spec.reset_code = Some(*v);
            }
            ParsedField::UdpliteCoverage(v, span) => {
                self.touch_mod("UDPLITE_COVERAGE", *span);
                self.udplite_spec.coverage = Some(*v);
            }
            ParsedField::Vtag(v, span) => {
                self.touch_mod("VTAG", *span);
                self.vtag_val = Some((*v, *span));
            }
            ParsedField::Stream(v, span) => {
                self.touch_mod("STREAM", *span);
                self.stream_val = Some((*v, *span));
            }
            ParsedField::Ssn(v, span) => {
                self.touch_mod("SSN", *span);
                self.ssn_val = Some((*v, *span));
            }
            ParsedField::Ppid(v, span) => {
                self.touch_mod("PPID", *span);
                self.ppid_val = Some((*v, *span));
            }
            ParsedField::Tsn(v, span) => {
                self.touch_mod("TSN", *span);
                self.seq = Some(*v);
                self.raw_tsn_span.get_or_insert(*span);
            }
            ParsedField::Chunk(v, span) => {
                self.touch_mod("CHUNK", *span);
                self.chunk_val = Some((v.clone(), *span));
            }
            ParsedField::ArpOpcode(v, span) => {
                self.touch_mod("OPCODE", *span);
                self.arp_opcode = Some(*v);
            }
            ParsedField::Gratuitous(span) => {
                self.touch_mod("GARP", *span);
                self.is_gratuitous = true;
            }
            ParsedField::Sha(v, span) => {
                self.touch_mod("SHA", *span);
                self.sha = Some(*v);
            }
            ParsedField::Spa(v, span) => {
                self.touch_mod("SPA", *span);
                self.spa = Some(*v);
            }
            ParsedField::Tha(v, span) => {
                self.touch_mod("THA", *span);
                self.tha = Some(*v);
            }
            ParsedField::Tpa(v, span) => {
                self.touch_mod("TPA", *span);
                self.tpa = Some(*v);
            }
            ParsedField::ChassisId(v, span) => {
                self.touch_mod("CHASSIS_ID", *span);
                self.chassis_id = Some(*v);
            }
            ParsedField::PortIdVal(ps, pu, span) => {
                self.touch_mod("PORT_ID", *span);
                if let Some(s) = ps {
                    self.port_id_str = Some(*s);
                    self.cdp_spec.port_id = Some(*s);
                }
                if let Some(u) = pu {
                    self.port_id_u16 = Some(*u);
                }
            }
            ParsedField::SysName(v, span) => {
                self.touch_mod("SYSNAME", *span);
                self.sysname = Some(*v);
                self.bmp_spec.sysname = Some(*v);
            }
            ParsedField::SysDesc(v, span) => {
                self.touch_mod("SYSDESC", *span);
                self.sysdesc = Some(*v);
                self.bmp_spec.sysdesc = Some(*v);
            }
            ParsedField::RootId(v, span) => {
                self.touch_mod("ROOT_ID", *span);
                self.root_id = Some(*v);
            }
            ParsedField::BridgeId(v, span) => {
                self.touch_mod("BRIDGE_ID", *span);
                self.bridge_id = Some(*v);
            }
            ParsedField::Cost(v, span) => {
                self.touch_mod("COST", *span);
                self.stp_cost = Some(*v);
            }
            ParsedField::MaxAge(v, span) => {
                self.touch_mod("MAX_AGE", *span);
                self.max_age = Some(*v);
            }
            ParsedField::HelloTime(v, span) => {
                self.touch_mod("HELLO_TIME", *span);
                self.hello_time = Some(*v);
                self.hsrp_hellotime = Some((*v).min(255) as u8);
                self.glbp_spec.hellotime = Some(u32::from(*v));
                self.raw_hellotime = Some((*v, *span));
            }
            ParsedField::ForwardDelay(v, span) => {
                self.touch_mod("FORWARD_DELAY", *span);
                self.forward_delay = Some(*v);
            }
            ParsedField::Rstp(span) => {
                self.touch_mod("RSTP", *span);
                self.is_rstp = true;
            }
            ParsedField::FlagsByte(v, span) => {
                self.touch_mod("FLAGS", *span);
                self.stp_flags = Some(*v);
                self.ike_flags = Some(*v);
                self.tacacs_spec.flags = Some(*v);
                self.memcached_spec.flags = Some(*v as u32);
                self.bmp_spec.peer_flags = Some(*v);
                self.rpkirtr_spec.flags = Some(*v);
                self.lisp_spec.flags = Some(*v);
                self.gtpu_spec.flags = Some(*v);
                self.diameter_spec.flags = Some(*v);
                self.s7commplus_spec.flags = Some(*v);
                self.iscsi_spec.flags = Some(*v);
                self.nvmetcp_spec.flags = Some(*v);
                self.rdp_spec.flags = Some(*v);
                self.dcerpc_spec.flags = Some(*v);
                self.vnc_spec.flags = Some(*v);
                self.srv6_spec.flags = Some(*v);
            }
            ParsedField::ActorSys(v, span) => {
                self.touch_mod("ACTOR_SYS", *span);
                self.actor_sys = Some(*v);
            }
            ParsedField::ActorKey(v, span) => {
                self.touch_mod("ACTOR_KEY", *span);
                self.actor_key = Some(*v);
            }
            ParsedField::ActorPort(v, span) => {
                self.touch_mod("ACTOR_PORT", *span);
                self.actor_port = Some(*v);
            }
            ParsedField::PartnerSys(v, span) => {
                self.touch_mod("PARTNER_SYS", *span);
                self.partner_sys = Some(*v);
            }
            ParsedField::PartnerKey(v, span) => {
                self.touch_mod("PARTNER_KEY", *span);
                self.partner_key = Some(*v);
            }
            ParsedField::PartnerPort(v, span) => {
                self.touch_mod("PARTNER_PORT", *span);
                self.partner_port = Some(*v);
            }
            ParsedField::ActorState(v, span) => {
                self.touch_mod("ACTOR_STATE", *span);
                self.actor_state = Some(*v);
            }
            ParsedField::PartnerState(v, span) => {
                self.touch_mod("PARTNER_STATE", *span);
                self.partner_state = Some(*v);
            }
            ParsedField::VersionByte(v, span) => {
                self.touch_mod("VERSION", *span);
                self.version_byte = Some(*v);
                self.quic_spec.version = Some(*v as u32);
                self.cdp_spec.version = Some(*v);
                self.bmp_spec.version = Some(*v);
                self.rpkirtr_spec.version = Some(*v);
                self.l2tp_spec.version = Some(*v);
                self.glbp_spec.version = Some(*v);
            }
            ParsedField::EapolType(v, span) => {
                self.touch_mod("EAPOL_TYPE", *span);
                self.eapol_type = Some(*v);
            }
            ParsedField::EapCode(v, span) => {
                self.touch_mod("EAP_CODE", *span);
                self.eap_code = Some(*v);
            }
            ParsedField::EapId(v, span) => {
                self.touch_mod("EAP_ID", *span);
                self.eap_id = Some(*v);
            }
            ParsedField::EapMethod(v, span) => {
                self.touch_mod("EAP_METHOD", *span);
                self.eap_method = Some(*v);
            }
            ParsedField::Identity(v, span) => {
                self.touch_mod("IDENTITY", *span);
                self.identity_str = Some(*v);
            }
            ParsedField::IcmpTypeChoice(v, span) => {
                self.touch_mod("ICMP_TYPE_CHOICE", *span);
                self.icmp_type_choice = Some(*v);
            }
            ParsedField::IcmpId(v, span) => {
                self.touch_mod("ICMP_ID", *span);
                self.icmp_id_val = Some(*v);
                self.radius_spec.id = Some(*v as u8);
                self.deferred_u32_fields.push(("ICMP_ID", *v as u32, *span));
            }
            ParsedField::Gateway(v, span) => {
                self.touch_mod("GATEWAY", *span);
                self.gateway_ip = Some(*v);
            }
            ParsedField::NdpType(v, span) => {
                self.touch_mod("NDP_TYPE", *span);
                self.ndp_type = Some(*v);
            }
            ParsedField::TargetVal(ip, mac, span) => {
                self.touch_mod("TARGET", *span);
                if let Some(i) = ip {
                    self.target_ip = Some(*i);
                }
                if let Some(m) = mac {
                    self.tlla_mac = Some(*m);
                }
            }
            ParsedField::Slla(v, span) => {
                self.touch_mod("SLLA", *span);
                self.slla_mac = Some(*v);
            }
            ParsedField::Tlla(v, span) => {
                self.touch_mod("TLLA", *span);
                self.tlla_mac = Some(*v);
            }
            ParsedField::RouterLifetime(v, span) => {
                self.touch_mod("ROUTER_LIFETIME", *span);
                self.router_lifetime = Some(*v);
            }
            ParsedField::IgmpType(v, span) => {
                self.touch_mod("IGMP_TYPE", *span);
                self.igmp_type = Some(*v);
            }
            ParsedField::GroupVal(ip, g, span) => {
                self.touch_mod("GROUP", *span);
                if let Some(i) = ip {
                    self.group_ip = Some(*i);
                }
                if let Some(u) = g {
                    self.hsrp_group = Some(*u);
                }
            }
            ParsedField::MaxResp(v, span) => {
                self.touch_mod("MAX_RESP", *span);
                self.max_resp = Some(*v);
            }
            ParsedField::MldType(v, span) => {
                self.touch_mod("MLD_TYPE", *span);
                self.mld_type = Some(*v);
            }
            ParsedField::MulticastAddr(v, span) => {
                self.touch_mod("MULTICAST_ADDR", *span);
                self.multicast_addr = Some(*v);
            }
            ParsedField::MaxRespDelay(v, span) => {
                self.touch_mod("MAX_RESP_DELAY", *span);
                self.max_resp_delay = Some(*v);
            }
            ParsedField::GreKey(v, span) => {
                self.touch_mod("GRE_KEY", *span);
                self.gre_key = Some(*v);
            }
            ParsedField::GreSeq(v, span) => {
                self.touch_mod("GRE_SEQ", *span);
                self.gre_seq = Some(*v);
                self.erspan_spec.gre_seq = Some(*v);
            }
            ParsedField::GreProto(v, span) => {
                self.touch_mod("GRE_PROTO", *span);
                self.gre_proto = Some(*v);
            }
            ParsedField::ChecksumFlag(span) => {
                self.touch_mod("CHECKSUM", *span);
                self.gre_checksum = true;
            }
            ParsedField::Vni(v, span) => {
                self.touch_mod("VNI", *span);
                self.check_bound("VNI", *v as u64, 0, 0xFF_FFFF, *span);
                self.vni_val = Some(*v);
            }
            ParsedField::OptClass(v, span) => {
                self.touch_mod("OPT_CLASS", *span);
                self.opt_class = Some(*v);
            }
            ParsedField::OptType(v, span) => {
                self.touch_mod("OPT_TYPE", *span);
                self.opt_type = Some(*v);
            }
            ParsedField::ProtocolType(v, span) => {
                self.touch_mod("PROTOCOL_TYPE", *span);
                self.protocol_type = Some(*v);
            }
            ParsedField::Spi(v, span) => {
                self.touch_mod("SPI", *span);
                self.spi_val = Some(*v);
            }
            ParsedField::Iv(v, span) => {
                self.touch_mod("IV", *span);
                self.iv_val = Some(v.clone());
            }
            ParsedField::Icv(v, span) => {
                self.touch_mod("ICV", *span);
                self.icv_val = Some(v.clone());
                self.macsec_spec.icv = Some(v.clone());
            }
            ParsedField::NextHeader(v, span) => {
                self.touch_mod("NEXT_HEADER", *span);
                self.next_header_val = Some(*v);
            }
            ParsedField::InitiatorSpi(v, span) => {
                self.touch_mod("INITIATOR_SPI", *span);
                self.initiator_spi = Some(*v);
            }
            ParsedField::ResponderSpi(v, span) => {
                self.touch_mod("RESPONDER_SPI", *span);
                self.responder_spi = Some(*v);
            }
            ParsedField::IkeExchange(v, span) => {
                self.touch_mod("IKE_EXCHANGE", *span);
                self.ike_exchange = Some(*v);
            }
            ParsedField::MsgId(v, span) => {
                self.touch_mod("MSG_ID", *span);
                self.ike_msgid = Some(*v);
                self.ldap_spec.msgid = Some(*v as i32);
                self.coap_spec.msgid = Some(*v as u16);
                self.smb_spec.msgid = Some(*v as u64);
                self.deferred_u32_fields.push(("MSGID", *v, *span));
            }
            ParsedField::NextPayload(v, span) => {
                self.touch_mod("NEXT_PAYLOAD", *span);
                self.next_payload = Some(*v);
            }
            ParsedField::WireguardType(v, span) => {
                self.touch_mod("WG_TYPE", *span);
                self.wireguard_type = Some(*v);
            }
            ParsedField::Sender(v, span) => {
                self.touch_mod("SENDER", *span);
                self.wg_sender = Some(*v);
            }
            ParsedField::Receiver(v, span) => {
                self.touch_mod("RECEIVER", *span);
                self.wg_receiver = Some(*v);
            }
            ParsedField::Counter(v, span) => {
                self.touch_mod("COUNTER", *span);
                self.wg_counter = Some(*v);
            }
            ParsedField::OspfType(v, span) => {
                self.touch_mod("OSPF_TYPE", *span);
                self.ospf_type = Some(*v);
            }
            ParsedField::HelloWord(span) => {
                self.pim_is_hello = true;
                if self.ospf_type.is_none() {
                    self.ospf_type = Some(OspfType::Hello);
                }
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
            }
            ParsedField::RouterId(v, span) => {
                self.touch_mod("ROUTER_ID", *span);
                self.router_id_ip = Some(*v);
            }
            ParsedField::AreaId(v, span) => {
                self.touch_mod("AREA_ID", *span);
                self.area_id_val = Some(*v);
            }
            ParsedField::HelloInterval(v, span) => {
                self.touch_mod("HELLO_INTERVAL", *span);
                self.hello_interval = Some(*v);
            }
            ParsedField::DeadInterval(v, span) => {
                self.touch_mod("DEAD_INTERVAL", *span);
                self.dead_interval = Some(*v);
            }
            ParsedField::PriorityVal(v, span) => {
                self.touch_mod("PRIORITY", *span);
                self.priority_val = Some((*v, *span));
                self.of_priority = Some(*v);
                self.lisp_spec.priority = Some(*v as u8);
                self.glbp_spec.priority = Some(*v as u8);
            }
            ParsedField::BgpType(v, span) => {
                self.touch_mod("BGP_TYPE", *span);
                self.bgp_type = Some(*v);
            }
            ParsedField::Asn(v, span) => {
                self.touch_mod("ASN", *span);
                self.asn_val = Some(*v);
                self.bmp_spec.peer_asn = Some(*v);
                self.rpkirtr_spec.asn = Some(*v);
            }
            ParsedField::HoldTime(v, span) => {
                self.touch_mod("HOLD_TIME", *span);
                self.holdtime_val = Some((*v, *span));
                self.isis_spec.hold_time = Some(*v);
                self.ldp_spec.holdtime = Some(*v);
                self.glbp_spec.holdtime = Some(u32::from(*v));
            }
            ParsedField::BgpId(v, span) => {
                self.touch_mod("BGP_ID", *span);
                self.bgpid_ip = Some(*v);
                self.bmp_spec.peer_bgpid = Some(*v);
            }
            ParsedField::PrefixVal(ip, st, span) => {
                self.touch_mod("PREFIX", *span);
                if let Some(i) = ip {
                    self.rip_prefix = Some(*i);
                }
                if let Some(s) = st {
                    self.prefix_str = Some(*s);
                    self.rpkirtr_spec.prefix = Some(*s);
                }
            }
            ParsedField::NextHop(v, span) => {
                self.touch_mod("NEXT_HOP", *span);
                self.nexthop_ip = Some(*v);
            }
            ParsedField::Metric(v, span) => {
                self.touch_mod("METRIC", *span);
                self.rip_metric = Some(*v);
            }
            ParsedField::TagVal(u, s, span) => {
                self.touch_mod("TAG", *span);
                if let Some(v) = u {
                    self.rip_tag = Some(*v);
                }
                if let Some(str_val) = s {
                    self.imap_spec.tag = Some(*str_val);
                    self.nfs_spec.tag = Some(*str_val);
                }
            }
            ParsedField::Vrid(v, span) => {
                self.touch_mod("VRID", *span);
                self.vrid_val = Some(*v);
                self.deferred_u32_fields.push(("VRID", *v as u32, *span));
            }
            ParsedField::AdvInt(v, span) => {
                self.touch_mod("ADV_INT", *span);
                self.adv_int_val = Some(*v);
            }
            ParsedField::Vip(v, span) => {
                self.touch_mod("VIP", *span);
                self.vip_ip = Some(*v);
                self.glbp_spec.vip = Some(*v);
            }
            ParsedField::HsrpState(v, span) => {
                self.touch_mod("STATE", *span);
                self.hsrp_state = Some(*v);
                self.bfd_state = Some(*v);
                self.deferred_u32_fields
                    .push(("BFD_STATE", u32::from(*v), *span));
            }
            ParsedField::PimJoinPrune(span) => {
                self.touch_mod("JOIN_PRUNE", *span);
                self.pim_is_join_prune = true;
            }
            ParsedField::PimRegister(span) => {
                self.touch_mod("REGISTER", *span);
                self.pim_is_register = true;
            }
            ParsedField::SourceIp(v, span) => {
                self.touch_mod("SOURCE", *span);
                self.pim_source = Some(*v);
            }
            ParsedField::Rp(v, span) => {
                self.touch_mod("RP", *span);
                self.pim_rp = Some(*v);
            }
            ParsedField::DrPriority(v, span) => {
                self.touch_mod("DR_PRIORITY", *span);
                self.pim_dr_priority = Some(*v);
            }
            ParsedField::Diag(v, span) => {
                self.touch_mod("DIAG", *span);
                self.check_bound("BFD diag", *v as u64, 0, 31, *span);
                self.bfd_diag = Some(*v);
            }
            ParsedField::MyDisc(v, span) => {
                self.touch_mod("MY_DISC", *span);
                self.bfd_my_disc = Some(*v);
            }
            ParsedField::YourDisc(v, span) => {
                self.touch_mod("YOUR_DISC", *span);
                self.bfd_your_disc = Some(*v);
            }
            ParsedField::MinTx(v, span) => {
                self.touch_mod("MIN_TX", *span);
                self.bfd_min_tx = Some(*v);
            }
            ParsedField::MinRx(v, span) => {
                self.touch_mod("MIN_RX", *span);
                self.bfd_min_rx = Some(*v);
            }
            ParsedField::Mult(v, span) => {
                self.touch_mod("MULT", *span);
                self.bfd_mult = Some(*v);
            }
            ParsedField::OpenflowType(v, span) => {
                self.touch_mod("OPENFLOW_TYPE", *span);
                self.openflow_type = Some(*v);
            }
            ParsedField::Xid(v, span) => {
                self.touch_mod("XID", *span);
                self.of_xid = Some(*v);
                self.dhcp_spec.xid = Some(*v);
                self.nfs_spec.xid = Some(*v);
                self.portmap_spec.xid = Some(*v);
            }
            ParsedField::Dpid(v, span) => {
                self.touch_mod("DPID", *span);
                self.of_dpid = Some(*v);
            }
            ParsedField::TableId(v, span) => {
                self.touch_mod("TABLE_ID", *span);
                self.of_table_id = Some(*v);
            }
            ParsedField::L7StringField(..)
            | ParsedField::L7U32Field(..)
            | ParsedField::L7I32Field(..)
            | ParsedField::L7U64Field(..)
            | ParsedField::L7BytesField(..)
            | ParsedField::StunXorMapped(..)
            | ParsedField::L7IpField(..)
            | ParsedField::L7MacField(..)
            | ParsedField::L7Flag(..)
            | ParsedField::L7Header(..)
            | ParsedField::Field(..) => self.apply_l7_field(f),
        }
    }

    /// Applies a parsed Layer 7, extended Layer 2/3, or scoped modifier field to the builder state.
    pub(crate) fn apply_l7_field(&mut self, f: &ParsedField<'a>) {
        match f {
            ParsedField::L7StringField(key, val, span) => {
                let mod_key = match *key {
                    "EIP_NOP" | "IRC_NICK_ARG" | "IRC_JOIN_ARG" | "IRC_PRIVMSG_ARG" | "cmd" => {
                        "CMD"
                    }
                    "pdu_type" => "MSG_TYPE",
                    "errcode" => "ERRCODE",
                    "value" => "VALUE",
                    "group" => "GROUP",
                    "key" => "KEY",
                    "ICAP_ISTAG" => "ISTAG",
                    "COLLECTD_HOSTNAME" => "HOSTNAME",
                    "PRP_TYPE" | "MRP_TYPE" | "EPL_TYPE" | "SERCOSIII_TYPE" | "GPTP_TYPE"
                    | "AVTP_TYPE" | "FIP_MSG_TYPE" | "LSPPING_MSG_TYPE" | "RTPS_MSG_TYPE"
                    | "DLMS_MSG_TYPE" | "LON_MSG_TYPE" | "NBSS_MSG_TYPE" | "NBDGM_MSG_TYPE"
                    | "KPASSWD_MSG_TYPE" => "MSG_TYPE",
                    "EFMOAM_CODE" | "VTP_CODE" => "CODE",
                    "UDLD_OPCODE" => "OPCODE",
                    "AMS_CMD" | "SMB1_CMD" => "CMD",
                    "BGP_WITHDRAW" => "WITHDRAW",
                    "RADIUS_CALLING_ID" => "CALLING_ID",
                    "RADIUS_CALLED_ID" => "CALLED_ID",
                    _ => *key,
                };
                if !matches!(*key, "RDATA" | "LLMNR_RDATA") {
                    self.record_mod(mod_key, *span);
                }
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "EIP_NOP" => {
                        self.ethernetip_spec.cmd = Some(*val);
                        self.raw_nop_span = Some(*span);
                    }
                    "QNAME" => {
                        self.dns_spec.qname = Some(*val);
                        self.doh_spec.qname = Some(*val);
                    }
                    "QTYPE" => {
                        self.dns_spec.qtype = Some(*val);
                        self.doh_spec.qtype = Some(*val);
                    }
                    "RDATA" => {
                        if self.dns_spec.rdata.is_none() {
                            self.dns_spec.rdata = Some(*val);
                        }
                        self.dns_spec.rdata_list.push(*val);
                        if self.doh_spec.rdata.is_none() {
                            self.doh_spec.rdata = Some(*val);
                        }
                        self.doh_spec.rdata_list.push(*val);
                    }
                    "HOSTNAME" => {
                        self.dhcp_spec.hostname = Some(*val);
                        self.syslog_spec.hostname = Some(*val);
                        self.zabbix_spec.hostname = Some(*val);
                        self.radius_spec.hostname = Some(*val);
                    }
                    "REFID" => self.ntp_spec.refid = Some(*val),
                    "MSG_TYPE" => {
                        self.ptp_spec.msg_type = Some(*val);
                        self.coap_spec.msg_type = Some(*val);
                        self.opcua_spec.msg_type = Some(*val);
                        self.vnc_spec.msg_type = Some(*val);
                        self.wsdiscovery_spec.msg_type = Some(*val);
                        self.iec104_spec.msg_type = Some(*val);
                        self.synchrophasor_spec.msg_type = Some(*val);
                        self.hartip_spec.msg_type = Some(*val);
                        self.someip_spec.msg_type = Some(*val);
                        self.doip_spec.msg_type = Some(*val);
                        self.ipmi_spec.msg_type = Some(*val);
                        self.twamp_spec.msg_type = Some(*val);
                        self.netconf_spec.msg_type = Some(*val);
                        self.gtpc_spec.msg_type = Some(*val);
                        self.pfcp_spec.msg_type = Some(*val);
                        self.tns_spec.msg_type = Some(*val);
                        self.nvmetcp_spec.pdu_type = Some(*val);
                        self.turn_spec.msg_type = Some(*val);
                        self.h323_spec.msg_type = Some(*val);
                        self.sccp_spec.msg_type = Some(*val);
                        self.zabbix_spec.msg_type = Some(*val);
                        self.dtls_spec.msg_type = Some(*val);
                        self.icap_spec.msg_type = Some(*val);
                    }
                    "CLOCK_ID" => self.ptp_spec.clock_id = Some(*val),
                    "DOMAIN" => {
                        self.whois_spec.domain = Some(*val);
                        self.mms_spec.domain = Some(*val);
                        if let Ok(d) = val.parse::<u8>() {
                            self.ptp_spec.domain = Some(d);
                        }
                    }
                    "CODE" => {
                        self.radius_spec.code = Some(*val);
                        self.coap_spec.code = Some(*val);
                    }
                    "TACACS_TYPE" => self.tacacs_spec.tacacs_type = Some(*val),
                    "USER" => {
                        self.user = Some(*val);
                        self.radius_spec.user = Some(*val);
                        self.tacacs_spec.user = Some(*val);
                        self.mysql_spec.user = Some(*val);
                        self.postgres_spec.user = Some(*val);
                        self.socks_spec.user = Some(*val);
                    }
                    "DATA" => {
                        self.tacacs_spec.data = Some(*val);
                        self.telnet_spec.data = Some(*val);
                    }
                    "APP" => self.syslog_spec.app = Some(*val),
                    "PROCID" => self.syslog_spec.procid = Some(*val),
                    "MSGID" => {
                        self.syslog_spec.msgid = Some(*val);
                        self.wsdiscovery_spec.msgid = Some(*val);
                        self.netconf_spec.msg_id = Some(*val);
                    }
                    "MSG" => {
                        self.syslog_spec.msg = Some(*val);
                        self.irc_spec.msg = Some(*val);
                    }
                    "FILENAME" => {
                        self.tftp_spec.filename = Some(*val);
                        self.smb_spec.filename = Some(*val);
                    }
                    "MODE" => {
                        self.tftp_spec.mode = Some(*val);
                        self.mgcp_spec.mode = Some(*val);
                    }
                    "ERRMSG" => {
                        self.tftp_spec.errmsg = Some(*val);
                        self.rpkirtr_spec.err_msg = Some(*val);
                        self.mongodb_spec.errmsg = Some(*val);
                    }
                    "CMD" => {
                        self.ftp_spec.cmd = Some(*val);
                        self.smtp_spec.cmd = Some(*val);
                        self.imap_spec.cmd = Some(*val);
                        self.pop3_spec.cmd = Some(*val);
                        self.redis_spec.cmd = Some(*val);
                        self.memcached_spec.cmd = Some(*val);
                        self.ethernetip_spec.cmd = Some(*val);
                        self.socks_spec.cmd = Some(*val);
                        self.irc_spec.cmd = Some(*val);
                        self.fins_spec.cmd = Some(*val);
                        self.melsec_spec.cmd = Some(*val);
                        self.mongodb_spec.cmd = Some(*val);
                        self.iscsi_spec.cmd = Some(*val);
                    }
                    "ARG" => {
                        self.ftp_spec.arg = Some(*val);
                        self.imap_spec.arg = Some(*val);
                        self.pop3_spec.arg = Some(*val);
                    }
                    "REPLY" => {
                        self.ftp_spec.reply = Some(*val);
                        self.smtp_spec.reply = Some(*val);
                    }
                    "EHLO_PARAM" => {
                        self.smtp_spec.cmd = Some("EHLO");
                        self.smtp_spec.param = Some(*val);
                    }
                    "HELO_PARAM" => {
                        self.smtp_spec.cmd = Some("HELO");
                        self.smtp_spec.param = Some(*val);
                    }
                    "MAIL_FROM_PARAM" => {
                        self.smtp_spec.cmd = Some("MAIL FROM");
                        self.smtp_spec.param = Some(*val);
                    }
                    "RCPT_TO_PARAM" => {
                        self.smtp_spec.cmd = Some("RCPT TO");
                        self.smtp_spec.param = Some(*val);
                    }
                    "BANNER" => self.ssh_spec.banner = Some(*val),
                    "COOKIE" => self.ssh_spec.cookie = Some(*val),
                    "METHOD" => {
                        self.http_spec.method = Some(*val);
                        self.grpc_spec.method = Some(*val);
                        self.sip_spec.method = Some(*val);
                        self.rtsp_spec.method = Some(*val);
                        self.socks_spec.method = Some(*val);
                        self.doh_spec.method = Some(*val);
                        self.mgcp_spec.method = Some(*val);
                    }
                    "URI" => {
                        self.http_spec.uri = Some(*val);
                        self.sip_spec.uri = Some(*val);
                        self.rtsp_spec.uri = Some(*val);
                        self.doh_spec.uri = Some(*val);
                        self.ocsp_spec.uri = Some(*val);
                        self.icap_spec.uri = Some(*val);
                    }
                    "VERSION" => {
                        self.http_spec.version = Some(*val);
                        self.vnc_spec.version = Some(*val);
                    }
                    "HOST_HDR" => {
                        self.http_spec.host_hdr = Some(*val);
                        self.ssdp_spec.host_hdr = Some(*val);
                        self.doh_spec.host_hdr = Some(*val);
                        self.ocsp_spec.host_hdr = Some(*val);
                    }
                    "USER_AGENT" => {
                        self.http_spec.user_agent = Some(*val);
                        self.doh_spec.user_agent = Some(*val);
                    }
                    "CONTENT_TYPE" => {
                        self.http_spec.content_type = Some(*val);
                        self.sip_spec.content_type = Some(*val);
                    }
                    "STATUS" => {
                        self.imap_spec.status = Some(*val);
                        if let Ok(st) = val.parse::<u16>() {
                            self.http_spec.status = Some(st);
                            self.sip_spec.status = Some(st);
                            self.rtsp_spec.status = Some(st);
                            self.icap_spec.status = Some(st);
                        }
                    }
                    "REASON" => {
                        self.http_spec.reason = Some(*val);
                        self.sip_spec.reason = Some(*val);
                        self.doh_spec.reason = Some(*val);
                        self.rtcp_spec.reason = Some(*val);
                        self.mgcp_spec.reason = Some(*val);
                    }
                    "BODY" => {
                        self.http_spec.body = Some(*val);
                        self.smtp_spec.body = Some(*val);
                        self.sip_spec.body = Some(*val);
                        self.netconf_spec.body = Some(*val);
                        self.mgcp_spec.body = Some(*val);
                    }
                    "SERVICE" => {
                        self.grpc_spec.service = Some(*val);
                        self.mms_spec.service = Some(*val);
                        self.tns_spec.service = Some(*val);
                        self.icap_spec.service = Some(*val);
                    }
                    "ICAP_ISTAG" => self.icap_spec.istag = Some(*val),
                    "OPCODE" => self.websocket_spec.opcode = Some(*val),
                    "SNI" => {
                        self.tls_spec.sni = Some(*val);
                        self.dtls_spec.sni = Some(*val);
                        self.quic_spec.sni = Some(*val);
                    }
                    "ALPN" => {
                        self.tls_spec.alpn = Some(*val);
                        self.dtls_spec.alpn = Some(*val);
                        self.quic_spec.alpn = Some(*val);
                    }
                    "KEYSHARE" => {
                        self.tls_spec.keyshare = Some(*val);
                    }
                    "DCID" => {
                        let digits = val
                            .strip_prefix("0x")
                            .or_else(|| val.strip_prefix("0X"))
                            .unwrap_or(*val);
                        if let Ok(parsed) =
                            u64::from_str_radix(digits, 16).or_else(|_| digits.parse::<u64>())
                        {
                            self.quic_spec.dcid = Some(parsed);
                        }
                    }
                    "SCID" => {
                        let digits = val
                            .strip_prefix("0x")
                            .or_else(|| val.strip_prefix("0X"))
                            .unwrap_or(*val);
                        if let Ok(parsed) =
                            u64::from_str_radix(digits, 16).or_else(|_| digits.parse::<u64>())
                        {
                            self.quic_spec.scid = Some(parsed);
                        }
                    }
                    "TOKEN" => {
                        self.quic_spec.token = Some(*val);
                        let digits = val
                            .strip_prefix("0x")
                            .or_else(|| val.strip_prefix("0X"))
                            .unwrap_or(*val);
                        if let Ok(token_val) =
                            u32::from_str_radix(digits, 16).or_else(|_| digits.parse::<u32>())
                        {
                            self.coap_spec.token = Some(token_val);
                        }
                    }
                    "SOFTWARE" => {
                        self.stun_spec.software = Some(*val);
                        self.turn_spec.software = Some(*val);
                    }
                    "FROM" => self.sip_spec.from = Some(*val),
                    "TO" => self.sip_spec.to = Some(*val),
                    "CALL_ID" => {
                        self.sip_spec.call_id = Some(*val);
                        self.mgcp_spec.call_id = Some(*val);
                    }
                    "VIA" => self.sip_spec.via = Some(*val),
                    "CONTACT" => self.sip_spec.contact = Some(*val),
                    "TRANSPORT_HDR" => self.rtsp_spec.transport_hdr = Some(*val),
                    "SESSION" => self.rtsp_spec.session = Some(*val),
                    "PARAM" => {
                        self.smtp_spec.param = Some(*val);
                        self.irc_spec.param = Some(*val);
                    }
                    "RESPONSE" => {
                        self.imap_spec.response = Some(*val);
                        self.pop3_spec.response = Some(*val);
                    }
                    "REALM" => self.kerberos_spec.realm = Some(*val),
                    "CNAME" => {
                        self.kerberos_spec.cname = Some(*val);
                        self.rtcp_spec.cname = Some(*val);
                    }
                    "SNAME" => self.kerberos_spec.sname = Some(*val),
                    "BASE_DN" => self.ldap_spec.base_dn = Some(*val),
                    "FILTER" => {
                        self.ldap_spec.filter = Some(*val);
                        self.mongodb_spec.filter = Some(*val);
                    }
                    "COMMAND" => self.smb_spec.command = Some(*val),
                    "SHARE" => self.smb_spec.share = Some(*val),
                    "PROC" => self.nfs_spec.proc_name = Some(*val),
                    "PATH" => self.nfs_spec.path = Some(*val),
                    "ARGS" => self.redis_spec.args.push(*val),
                    "REPLY_TYPE" => self.redis_spec.reply_type = Some(*val),
                    "VALUE" | "VALUE_STR" => {
                        self.redis_spec.value = Some(*val);
                        self.memcached_spec.value = Some(*val);
                        self.zabbix_spec.value = Some(*val);
                    }
                    "KEY" => {
                        self.memcached_spec.key = Some(*val);
                        self.redis_spec.args.push(*val);
                        self.zabbix_spec.key = Some(*val);
                    }
                    "SERVER_VERSION" => self.mysql_spec.server_version = Some(*val),
                    "SQL" => {
                        self.mysql_spec.sql = Some(*val);
                        self.postgres_spec.sql = Some(*val);
                        self.tns_spec.sql = Some(*val);
                    }
                    "DB" => {
                        self.mysql_spec.db = Some(*val);
                        self.postgres_spec.db = Some(*val);
                        self.mongodb_spec.db = Some(*val);
                    }
                    "PKT_TYPE" => self.mqtt_spec.pkt_type = Some(*val),
                    "CLIENT_ID" => self.mqtt_spec.client_id = Some(*val),
                    "TOPIC" => self.mqtt_spec.topic = Some(*val),
                    "URI_PATH" => self.coap_spec.uri_path = Some(*val),
                    "EXCHANGE" => self.amqp_spec.exchange = Some(*val),
                    "ROUTING_KEY" => self.amqp_spec.routing_key = Some(*val),
                    "MAN" => self.ssdp_spec.man = Some(*val),
                    "ST" => self.ssdp_spec.st = Some(*val),
                    "NT" => self.ssdp_spec.nt = Some(*val),
                    "NTS" => self.ssdp_spec.nts = Some(*val),
                    "USN" => self.ssdp_spec.usn = Some(*val),
                    "LOCATION" => self.ssdp_spec.location = Some(*val),
                    "REGISTRAR" => self.whois_spec.registrar = Some(*val),
                    "FUNC" => {
                        self.modbus_spec.func = Some(*val);
                        self.dnp3_spec.func = Some(*val);
                        self.s7comm_spec.func = Some(*val);
                        self.s7commplus_spec.func = Some(*val);
                        self.gesrtp_spec.func = Some(*val);
                        self.bsap_spec.func = Some(*val);
                    }
                    "ROSCTR" => self.s7comm_spec.rosctr = Some(*val),
                    "AREA" => {
                        let upper = val.to_ascii_uppercase();
                        let code = match upper.as_str() {
                            "PE" | "I" => 0x81,
                            "PA" | "Q" => 0x82,
                            "MK" | "M" => 0x83,
                            "DB" => 0x84,
                            "CT" | "C" => 0x1C,
                            "TM" | "T" => 0x1D,
                            _ => {
                                if let Some(hex) = upper.strip_prefix("0X") {
                                    u8::from_str_radix(hex, 16).unwrap_or(0x84)
                                } else {
                                    val.parse::<u8>().unwrap_or(0x84)
                                }
                            }
                        };
                        self.s7comm_spec.area = Some(code);
                    }
                    "ENDPOINT_URL" => self.opcua_spec.endpoint_url = Some(*val),
                    "NODE_ID" => {
                        self.opcua_spec.node_id = Some(*val);
                        self.pfcp_spec.node_id = Some(*val);
                    }
                    "CHUNK_TYPE" => {
                        self.opcua_spec.chunk_type =
                            val.chars().next().map(|c| c.to_ascii_uppercase());
                    }
                    "HSRP_AUTH" => self.hsrp_auth = Some(*val),
                    "CDP_DEVICE_ID" => self.cdp_spec.device_id = Some(*val),
                    "CDP_PLATFORM" => self.cdp_spec.platform = Some(*val),
                    "CDP_SW_VERSION" => self.cdp_spec.sw_version = Some(*val),
                    "ECAT_CMD" => self.ethercat_spec.cmd = Some(*val),
                    "GOCB_REF" => self.goose_spec.gocb_ref = Some(*val),
                    "GO_ID" => self.goose_spec.go_id = Some(*val),
                    "IEC_DAT_SET" => {
                        self.goose_spec.dat_set = Some(*val);
                        self.sv_spec.dat_set = Some(*val);
                    }
                    "SV_ID" => self.sv_spec.sv_id = Some(*val),
                    "ISIS_AREA" => self.isis_spec.area = Some(*val),
                    "ISIS_HOSTNAME" => self.isis_spec.hostname = Some(*val),
                    "ISIS_LAN_ID" => self.isis_spec.lan_id = Some(*val),
                    "ISIS_PDU_TYPE" => self.isis_spec.pdu_type = parse_isis_pdu_type(val),
                    "ISIS_SYS_ID" => self.isis_spec.sys_id = Some(*val),
                    "PPPOE_AC_NAME" => self.pppoe_spec.ac_name = Some(*val),
                    "PPPOE_SERVICE_NAME" => self.pppoe_spec.service_name = Some(*val),
                    "PPPOE_STAGE" => self.pppoe_spec.stage = parse_pppoe_stage(val),
                    "PN_SERVICE" => self.profinet_spec.service = Some(*val),
                    "BMP_TYPE" => self.bmp_spec.msg_type = parse_bmp_type(val),
                    "GLBP_AUTH" => self.glbp_spec.auth = Some(*val),
                    "GLBP_TYPE" => self.glbp_spec.msg_type = parse_glbp_type(val),
                    "GTPU_TYPE" => self.gtpu_spec.msg_type = parse_gtpu_type(val),
                    "L2TP_MSG_TYPE" => self.l2tp_spec.msg_type = Some(*val),
                    "LDP_MSG" => self.ldp_spec.msg_type = parse_ldp_type(val),
                    "LDP_PREFIX" => self.ldp_spec.prefix = Some(*val),
                    "LISP_EID" => self.lisp_spec.eid = Some(*val),
                    "LISP_TYPE" => self.lisp_spec.msg_type = parse_lisp_type(val),
                    "RPKIRTR_TYPE" => self.rpkirtr_spec.pdu_type = parse_rpkirtr_type(val),
                    "RSVP_MSG" => self.rsvp_spec.msg_type = parse_rsvp_type(val),
                    "C1222_CALLED_AP" => self.c1222_spec.called_ap = Some(*val),
                    "C1222_CALLING_AP" => self.c1222_spec.calling_ap = Some(*val),
                    "C1222_SERVICE" => self.c1222_spec.service = Some(*val),
                    "DCERPC_PDU" => self.dcerpc_spec.pdu_type = Some(*val),
                    "DCERPC_UUID" => self.dcerpc_spec.uuid = Some(*val),
                    "DCERPC_VERS" => self.dcerpc_spec.if_version = Some(*val),
                    "cmd" => self.diameter_spec.cmd = Some(*val),
                    "dst_host" => self.diameter_spec.dst_host = Some(*val),
                    "dst_realm" => self.diameter_spec.dst_realm = Some(*val),
                    "origin_host" => self.diameter_spec.origin_host = Some(*val),
                    "origin_realm" => self.diameter_spec.origin_realm = Some(*val),
                    "session_id" => self.diameter_spec.session_id = Some(*val),
                    "DOIP_VIN" => self.doip_spec.vin = Some(*val),
                    "GESRTP_PTYPE" => self.gesrtp_spec.ptype = Some(*val),
                    "APN" => self.gtpc_spec.apn = Some(*val),
                    "IMSI" => self.gtpc_spec.imsi = Some(*val),
                    "CALLED_PARTY" => self.h323_spec.called_party = Some(*val),
                    "CALLING_PARTY" => self.h323_spec.calling_party = Some(*val),
                    "IRC_JOIN_ARG" => {
                        self.irc_spec.cmd = Some("JOIN");
                        self.irc_spec.target = Some(*val);
                    }
                    "IRC_NICK_ARG" => {
                        self.irc_spec.cmd = Some("NICK");
                        self.irc_spec.target = Some(*val);
                    }
                    "IRC_PRIVMSG_ARG" => {
                        self.irc_spec.cmd = Some("PRIVMSG");
                        self.irc_spec.target = Some(*val);
                    }
                    "IRC_PREFIX" => self.irc_spec.prefix = Some(*val),
                    "IRC_TARGET" => self.irc_spec.target = Some(*val),
                    "INITIATOR" => self.iscsi_spec.initiator = Some(*val),
                    "ISCSI_TARGET" => self.iscsi_spec.target = Some(*val),
                    "api" => self.kafka_spec.api = Some(*val),
                    "client_id" => self.kafka_spec.client_id = Some(*val),
                    "group" => self.kafka_spec.group = Some(*val),
                    "key" => self.kafka_spec.key = Some(*val),
                    "topic" => self.kafka_spec.topic = Some(*val),
                    "value" => self.kafka_spec.value = Some(*val),
                    "KNX_SERVICE" => self.knxnetip_spec.service = Some(*val),
                    "LLMNR_QNAME" => self.llmnr_spec.qname = Some(*val),
                    "LLMNR_QTYPE" => self.llmnr_spec.qtype = Some(*val),
                    "LLMNR_RDATA" => {
                        if self.llmnr_spec.rdata.is_none() {
                            self.llmnr_spec.rdata = Some(*val);
                        }
                        self.llmnr_spec.rdata_list.push(*val);
                    }
                    "CONN_ID" => self.mgcp_spec.conn_id = Some(*val),
                    "ENDPOINT" => self.mgcp_spec.endpoint = Some(*val),
                    "LOCAL_OPTS" => self.mgcp_spec.local_opts = Some(*val),
                    "ITEM" => self.mms_spec.item = Some(*val),
                    "COLLECTION" => self.mongodb_spec.collection = Some(*val),
                    "pkt_type" => self.mssql_spec.pkt_type = Some(*val),
                    "db" => self.mssql_spec.db = Some(*val),
                    "sql" => self.mssql_spec.sql = Some(*val),
                    "NBNS_OPCODE" => self.nbns_spec.opcode = Some(*val),
                    "NBNS_QNAME" => self.nbns_spec.qname = Some(*val),
                    "NBNS_QTYPE" => self.nbns_spec.qtype = Some(*val),
                    "NBNS_RDATA" => self.nbns_spec.rdata = Some(*val),
                    "NBNS_SCOPE" => self.nbns_spec.scope = Some(*val),
                    "CAPABILITY" => self.netconf_spec.capability = Some(*val),
                    "OPERATION" => self.netconf_spec.operation = Some(*val),
                    "criticality" => {
                        self.ngap_spec.criticality = Some(*val);
                        self.s1ap_spec.criticality = Some(*val);
                    }
                    "pdu_type" => {
                        self.ngap_spec.pdu_type = Some(*val);
                        self.s1ap_spec.pdu_type = Some(*val);
                    }
                    "plmn" => {
                        self.ngap_spec.plmn = Some(*val);
                        self.s1ap_spec.plmn = Some(*val);
                    }
                    "ran_name" => self.ngap_spec.ran_name = Some(*val),
                    "enb_name" => self.s1ap_spec.enb_name = Some(*val),
                    "NTLM_DOMAIN" => self.ntlm_spec.domain = Some(*val),
                    "NTLM_HOST_HDR" => self.ntlm_spec.host_hdr = Some(*val),
                    "NTLM_METHOD" => self.ntlm_spec.method = Some(*val),
                    "NTLM_MSG_TYPE" => self.ntlm_spec.msg_type = Some(*val),
                    "NTLM_NONCE" => self.ntlm_spec.nonce = Some(*val),
                    "NTLM_URI" => self.ntlm_spec.uri = Some(*val),
                    "NTLM_USER" => self.ntlm_spec.user = Some(*val),
                    "NTLM_WORKSTATION" => self.ntlm_spec.workstation = Some(*val),
                    "RDP_COOKIE" => self.rdp_spec.cookie = Some(*val),
                    "RDP_MSG_TYPE" => self.rdp_spec.msg_type = Some(*val),
                    "ROCE_OPCODE" => self.rocev2_spec.opcode = Some(*val),
                    "ROC_OPCODE" => self.rocplus_spec.opcode = Some(*val),
                    "DEVICE_NAME" => self.sccp_spec.device_name = Some(*val),
                    "CFM_TYPE" => self.cfm_spec.msg_type = Some(*val),
                    "CFM_MAID" => self.cfm_spec.maid = Some(*val),
                    "EIGRP_TYPE" => self.eigrp_spec.msg_type = Some(*val),
                    "PCEP_TYPE" => self.pcep_spec.msg_type = Some(*val),
                    "NHRP_TYPE" => self.nhrp_spec.msg_type = Some(*val),
                    "BABEL_TYPE" => self.babel_spec.msg_type = Some(*val),
                    "CAPWAP_TYPE" => self.capwap_spec.msg_type = Some(*val),
                    "CAPWAP_WTPNAME" => self.capwap_spec.wtp_name = Some(*val),
                    "OPENVPN_TYPE" => self.openvpn_spec.msg_type = Some(*val),
                    "PASSWORD" => self.socks_spec.password = Some(*val),
                    "SOCKS_ADDR" => self.socks_spec.addr = Some(*val),
                    "SOMEIP_SD_TYPE" => self.someip_spec.sd_type = Some(*val),
                    "STATION" => self.synchrophasor_spec.station = Some(*val),
                    "SID" => self.tns_spec.sid = Some(*val),
                    "DESKTOP" => self.vnc_spec.desktop = Some(*val),
                    "SCOPES" => self.wsdiscovery_spec.scopes = Some(*val),
                    "TYPES" => self.wsdiscovery_spec.types = Some(*val),
                    "WSD_ADDR" => self.wsdiscovery_spec.addr = Some(*val),
                    "XADDRS" => self.wsdiscovery_spec.xaddrs = Some(*val),
                    "OCSP_KIND" => self.ocsp_spec.kind = Some(*val),
                    "OCSP_CERT_STATUS" => self.ocsp_spec.cert_status = Some(*val),
                    "OCSP_SERIAL" => self.ocsp_spec.serial = Some(*val),
                    "OCSP_ISSUER_KEY_HASH" => self.ocsp_spec.issuer_key_hash = Some(*val),
                    "PORTMAP_PROC" => self.portmap_spec.procedure = Some(*val),
                    "PORTMAP_MSG_TYPE" => self.portmap_spec.msg_type = Some(*val),
                    "BITTORRENT_MSG_TYPE" => self.bittorrent_spec.msg_type = Some(*val),
                    "BITTORRENT_INFO_HASH" => self.bittorrent_spec.info_hash = Some(*val),
                    "BITTORRENT_PEER_ID" => self.bittorrent_spec.peer_id = Some(*val),
                    "PRP_TYPE" => self.prp_spec.duplicate_accept = *val == "duplicateaccept",
                    "MRP_TYPE" => self.mrp_spec.msg_type = Some(*val),
                    "EPL_TYPE" => self.epl_spec.msg_type = Some(*val),
                    "SERCOSIII_TYPE" => self.sercosiii_spec.msg_type = Some(*val),
                    "GPTP_TYPE" => self.gptp_spec.msg_type = Some(*val),
                    "AVTP_TYPE" => self.avtp_spec.msg_type = Some(*val),
                    "EFMOAM_CODE" => self.efmoam_spec.code = Some(*val),
                    "FIP_MSG_TYPE" => self.fip_spec.msg_type = Some(*val),
                    "UDLD_OPCODE" => self.udld_spec.opcode = Some(*val),
                    "UDLD_DEVICEID" => self.udld_spec.device_id = Some(*val),
                    "UDLD_PORTID" => self.udld_spec.port_id = Some(*val),
                    "VTP_CODE" => self.vtp_spec.code = Some(*val),
                    "VTP_DOMAIN" => self.vtp_spec.domain = Some(*val),
                    "DTP_DOMAIN" => self.dtp_spec.domain = Some(*val),
                    "LSPPING_MSG_TYPE" => self.lspping_spec.msg_type = Some(*val),
                    "AMS_CMD" => self.ams_spec.cmd = Some(*val),
                    "AMS_TARGET_NET_ID" => self.ams_spec.target_net_id = Some(*val),
                    "AMS_SRC_NET_ID" => self.ams_spec.src_net_id = Some(*val),
                    "RTPS_MSG_TYPE" => self.rtps_spec.msg_type = Some(*val),
                    "DLMS_MSG_TYPE" => self.dlms_spec.msg_type = Some(*val),
                    "DLMS_OBIS" => self.dlms_spec.obis = Some(*val),
                    "RGOOSE_GOCB_REF" => self.rgoose_spec.gocb_ref = Some(*val),
                    "RGOOSE_DAT_SET" => self.rgoose_spec.dat_set = Some(*val),
                    "RGOOSE_GO_ID" => self.rgoose_spec.go_id = Some(*val),
                    "PCOM_MODE" => self.pcom_spec.mode = Some(*val),
                    "PCOM_COMMAND" => self.pcom_spec.command = Some(*val),
                    "LON_MSG_TYPE" => self.lon_spec.msg_type = Some(*val),
                    "NBSS_MSG_TYPE" => self.nbss_spec.msg_type = Some(*val),
                    "NBSS_CALLEDNAME" => self.nbss_spec.called_name = Some(*val),
                    "NBSS_CALLINGNAME" => self.nbss_spec.calling_name = Some(*val),
                    "NBDGM_MSG_TYPE" => self.nbdgm_spec.msg_type = Some(*val),
                    "NBDGM_SRCNAME" => self.nbdgm_spec.src_name = Some(*val),
                    "NBDGM_DSTNAME" => self.nbdgm_spec.dst_name = Some(*val),
                    "SMB1_CMD" => self.smb1_spec.cmd = Some(*val),
                    "SMB1_DIALECT" => self.smb1_spec.dialect = Some(*val),
                    "COLLECTD_HOSTNAME" => self.collectd_spec.hostname = Some(*val),
                    "COLLECTD_PLUGIN" => self.collectd_spec.plugin = Some(*val),
                    "COLLECTD_TYPE" => self.collectd_spec.data_type = Some(*val),
                    "COLLECTD_VALKIND" => self.collectd_spec.val_kind = Some(*val),
                    "COLLECTD_VALUE" => self.collectd_spec.value = Some(*val),
                    "AGENTX_PDUTYPE" => self.agentx_spec.pdu_type = Some(*val),
                    "AGENTX_OID" => self.agentx_spec.oid = Some(*val),
                    "KPASSWD_MSG_TYPE" => self.kpasswd_spec.msg_type = Some(*val),
                    "SMPP_SYSTEM_ID" => self.smpp_spec.system_id = Some(*val),
                    "SMPP_SRC_ADDR" => self.smpp_spec.src_addr = Some(*val),
                    "SMPP_DST_ADDR" => self.smpp_spec.dst_addr = Some(*val),
                    "SMPP_MESSAGE" => self.smpp_spec.message = Some(*val),
                    "XNAP_MCC" => self.xnap_spec.mcc = Some(*val),
                    "XNAP_MNC" => self.xnap_spec.mnc = Some(*val),
                    "F1AP_GNB_DU_NAME" => self.f1ap_spec.gnb_du_name = Some(*val),
                    "E1AP_GNB_CU_UP_NAME" => self.e1ap_spec.gnb_cu_up_name = Some(*val),
                    "X2AP_MCC" => self.x2ap_spec.mcc = Some(*val),
                    "X2AP_MNC" => self.x2ap_spec.mnc = Some(*val),
                    "CQL_QUERY" => self.cql_spec.query = Some(*val),
                    "DRDA_SRVNAM" => self.drda_spec.srvnam = Some(*val),
                    "DRDA_RDBNAM" => self.drda_spec.rdbnam = Some(*val),
                    "P9_VERSION" => self.p9_spec.version = Some(*val),
                    "P9_UNAME" => self.p9_spec.uname = Some(*val),
                    "ISNS_ISCSI_NAME" => self.isns_spec.iscsi_name = Some(*val),
                    "SRT_STREAM_ID" => self.srt_spec.stream_id = Some(*val),
                    "SLP_SRV_TYPE" => self.slp_spec.srv_type = Some(*val),
                    "SLP_URL" => self.slp_spec.url = Some(*val),
                    "SLP_SCOPE_LIST" => self.slp_spec.scope_list = Some(*val),
                    "BGP_WITHDRAW" => self.bgp_withdraw = Some(*val),
                    "RADIUS_CALLING_ID" => {
                        self.radius_spec.calling_id = Some(*val);
                        if let Ok(n) = val.parse::<u32>() {
                            self.c1222_spec.calling_id = Some(n);
                        }
                    }
                    "RADIUS_CALLED_ID" => {
                        self.radius_spec.called_id = Some(*val);
                        if let Ok(n) = val.parse::<u32>() {
                            self.c1222_spec.called_id = Some(n);
                        }
                    }
                    _ => {}
                }
            }
            ParsedField::L7U32Field(key, val, span) => {
                let mod_key = match *key {
                    "MODBUS_EXC" | "errcode" => "ERRCODE",
                    "REAL_VALUE" => "REAL",
                    "ECAT_ADDR" => "ECAT_ADP",
                    "ISCSI_TARGET" => "TARGET",
                    "NVME_COUNT" | "TWAMP_COUNT" => "COUNT",
                    "MMS_INVOKE_ID" => "INVOKE_ID",
                    "TWAMP_MODE" => "MODE",
                    "S7PLUS_VERSION" | "SYN_VERSION" | "HART_VERSION" => "VERSION",
                    "S7PLUS_SEQ_NUM" => "SEQ_NUM",
                    "OBJECT_ID" | "SYN_ID" => "ID",
                    "SYN_CMD" | "HART_CMD" => "CMD",
                    "SYN_STATUS" | "HART_STATUS" => "STATUS",
                    "HART_MSG_ID" => "MSGID",
                    "HART_ADDR" | "MELSEC_ADDR" => "ADDR",
                    "FINS_AREA" => "AREA",
                    "MELSEC_ENDCODE" => "ENDCODE",
                    "SOMEIP_SD_FLAGS" => "FLAGS",
                    "DTLS_EPOCH" => "EPOCH",
                    "TWAMP_SSID" => "SSID",
                    "TWAMP_TLV_TYPE" => "TLV_TYPE",
                    "TWAMP_TLV_FLAGS" => "TLV_FLAGS",
                    "AMQP_VERSION" => "VERSION",
                    _ => *key,
                };
                self.record_mod(mod_key, *span);
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "TACACS_SEQ" => self.check_bound("tacacs seq", *val as u64, 0, 255, *span),
                    "FACILITY" => self.check_bound("Syslog facility", *val as u64, 0, 23, *span),
                    "SEVERITY" => self.check_bound("Syslog severity", *val as u64, 0, 7, *span),
                    "MODBUS_EXC" => self.check_bound("Modbus errcode", *val as u64, 0, 255, *span),
                    "ERSPAN_DIRECTION" | "MARKER" => {
                        self.check_bound(key, *val as u64, 0, 1, *span)
                    }
                    "MACSEC_AN" | "NSH_VERSION" => self.check_bound(key, *val as u64, 0, 3, *span),
                    "ERSPAN_COS" => self.check_bound(key, *val as u64, 0, 7, *span),
                    "LLMNR_RCODE" | "NBNS_RCODE" | "NSH_MD_TYPE" => {
                        self.check_bound(key, *val as u64, 0, 15, *span)
                    }
                    "SYN_VERSION" => self.check_bound(key, *val as u64, 1, 15, *span),
                    "ISIS_CIRCUIT_TYPE" | "S7PLUS_VERSION" => {
                        self.check_bound(key, *val as u64, 1, 3, *span)
                    }
                    "ERSPAN_VERSION" => self.check_bound(key, *val as u64, 2, 3, *span),
                    "IPIP_VERSION" => self.check_bound(key, *val as u64, 4, 6, *span),
                    "TYPE_ID" => self.check_bound(key, *val as u64, 1, 255, *span),
                    "HART_ADDR" | "GTPU_QFI" | "INNER_DSCP" | "MACSEC_SL" => {
                        self.check_bound(key, *val as u64, 0, 63, *span)
                    }
                    "ISIS_PRIORITY" => self.check_bound(key, *val as u64, 0, 127, *span),
                    "RPKIRTR_MAX_LEN" => self.check_bound(key, *val as u64, 0, 128, *span),
                    "ICMP_TYPE" | "DOMAIN" | "RCODE" | "LI" | "VN" | "MODE" | "STRATUM"
                    | "POLL" | "PRI" | "PROTO" | "MSG_CODE" | "WILL" | "WONT" | "DO" | "DONT"
                    | "OPTION" | "FIN_BIT" | "OPCODE" | "QOS" | "RETURN_CODE" | "MX" | "UNITID"
                    | "INVOKE_ID" | "GROUP" | "VARIATION" | "AREA" | "CIP_SERVICE"
                    | "BMP_PEER_TYPE" | "CAUSE" | "COT" | "C1222_EPSEM_CTRL" | "C1222_ERRCODE"
                    | "DCERPC_FLAGS" | "DOIP_CODE" | "DOIP_INV_VERSION" | "DOIP_VERSION"
                    | "FINS_AREA" | "FINS_DA1" | "FINS_DA2" | "FINS_DNA" | "FINS_ICF"
                    | "FINS_SA1" | "FINS_SA2" | "FINS_SID" | "FINS_SNA" | "FRACTION"
                    | "GLBP_FORWARDER" | "GLBP_STATE" | "GLBP_WEIGHT" | "GTPU_NPDU"
                    | "HART_CMD" | "HART_MSG_ID" | "HART_STATUS" | "HART_VERSION" | "INNER_TTL"
                    | "KNX_CHANNEL" | "KNX_SEQ" | "KNX_STATUS" | "LISP_WEIGHT"
                    | "MELSEC_DEVICE" | "MELSEC_NETWORK" | "MELSEC_PC" | "MELSEC_STATION"
                    | "NETFN" | "NSH_NEXT_PROTO" | "NSH_SI" | "PN_DATA_STATUS"
                    | "PN_TRANSFER_STATUS" | "RAT" | "RDP_FLAGS" | "ROCE_SYNDROME" | "ROC_ADDR"
                    | "ROC_DST" | "ROC_PARAM" | "ROC_SRC" | "ROC_TYPE" | "RQSEQ"
                    | "RSVP_ERRCODE" | "SECURITY_TYPE" | "SENDER_TTL" | "SMP_SYNCH"
                    | "SOCKS_STATUS" | "SOCKS_VERSION" | "SOMEIP_IFACE_VER"
                    | "SOMEIP_MAJOR_VER" | "SOMEIP_PROTO_VER" | "SOMEIP_RETURN_CODE"
                    | "SOMEIP_SD_FLAGS" | "SRV6_FLAGS" | "SRV6_SEG_LEFT" | "VNC_FLAGS"
                    | "BSAP_COUNT" | "BSAP_SEQ" | "ECAT_IDX" | "IPMI_CMD" | "pkt_id"
                    | "proc_code" | "TWAMP_TLV_TYPE" | "TWAMP_TLV_FLAGS" | "EIGRP_K1"
                    | "PCEP_SID" | "PCEP_KEEPALIVE" | "PCEP_DEADTIMER" | "CAPWAP_SEQNUM"
                    | "BFD_FLAGS" | "EPL_DSTNODE" | "EPL_SRCNODE" | "GPTP_DOMAIN"
                    | "AVTP_SEQNUM" | "MKA_PRIO" | "FCOE_SOF" | "FCOE_EOF" | "DTP_TRUNKSTATUS"
                    | "DTP_TRUNKTYPE" | "LSPPING_REPLYMODE" | "LSPPING_RETURNCODE"
                    | "DLMS_INVOKE_ID" | "PCOM_UNIT_ID" | "LON_SUBNET" | "LON_NODE"
                    | "ASTERIX_CAT" | "ASTERIX_SAC" | "ASTERIX_SIC" | "F1AP_TRANS_ID"
                    | "E1AP_TRANS_ID" | "ZEP_CHANNEL" | "ZEP_LQI" | "AMQP_VERSION" => {
                        self.check_bound(key, *val as u64, 0, 255, *span)
                    }
                    "HSR_NETID" => self.check_bound(key, *val as u64, 0, 7, *span),
                    "HSR_PATHID" => self.check_bound(key, *val as u64, 0, 15, *span),
                    "SERCOSIII_PHASE" => self.check_bound(key, *val as u64, 0, 4, *span),
                    "FCOE_DID" | "FCOE_SID" => {
                        self.check_bound(key, *val as u64, 0, 0xFF_FFFF, *span)
                    }
                    "FIP_VLANID" => self.check_bound(key, *val as u64, 0, 4095, *span),
                    "ERSPAN_SESSION_ID" | "GLBP_GROUP" => {
                        self.check_bound(key, *val as u64, 0, 1023, *span)
                    }
                    "CDP_NATIVE_VLAN" | "ERSPAN_VID" => {
                        self.check_bound(key, *val as u64, 0, 4095, *span)
                    }
                    "TX_SEQ" | "RX_SEQ" => self.check_bound(key, *val as u64, 0, 32767, *span),
                    "SEQ_ID"
                    | "BLOCK"
                    | "ERRCODE"
                    | "RECORD_VERSION"
                    | "HANDSHAKE_VERSION"
                    | "CIPHERSUITE"
                    | "PKT_ID"
                    | "KEEPALIVE"
                    | "CONTENT_FORMAT"
                    | "CHANNEL"
                    | "PROTO_ID"
                    | "ADDR"
                    | "COUNT"
                    | "OBJECT_TYPE"
                    | "SRC"
                    | "DST"
                    | "CRC"
                    | "PDU_REF"
                    | "DB_NUM"
                    | "CIP_CLASS"
                    | "CIP_INSTANCE"
                    | "CIP_ATTR"
                    | "UDP_SIZE"
                    | "BMP_REASON"
                    | "C1222_TABLE_ID"
                    | "CA"
                    | "CALL_REF"
                    | "DCERPC_CTX_ID"
                    | "DCERPC_OPNUM"
                    | "DOIP_DST"
                    | "DOIP_SRC"
                    | "ECAT_ADDR"
                    | "ECAT_ADO"
                    | "ECAT_ADP"
                    | "ECAT_IRQ"
                    | "ECAT_WKC"
                    | "ERROR_ESTIMATE"
                    | "GLBP_REDIRECT"
                    | "GLBP_TIMEOUT"
                    | "GTPU_SEQNUM"
                    | "HEIGHT"
                    | "IEC_APPID"
                    | "ISIS_HOLDTIME"
                    | "ISIS_LIFETIME"
                    | "L2TP_FLAGS"
                    | "L2TP_NR"
                    | "L2TP_NS"
                    | "LDP_HOLDTIME"
                    | "LDP_LABEL_SPACE"
                    | "LLMNR_FLAGS"
                    | "LLMNR_TXID"
                    | "MEDIA_PORT"
                    | "MELSEC_ENDCODE"
                    | "MELSEC_IO"
                    | "MELSEC_SUBCMD"
                    | "MELSEC_TIMER"
                    | "NBNS_FLAGS"
                    | "NBNS_TXID"
                    | "NTLM_STATUS"
                    | "PADDING"
                    | "PFC_ENABLE"
                    | "PFC_Q0"
                    | "PFC_Q1"
                    | "PFC_Q2"
                    | "PFC_Q3"
                    | "PFC_Q4"
                    | "PFC_Q5"
                    | "PFC_Q6"
                    | "PFC_Q7"
                    | "PFC_QUANTA"
                    | "PKEY"
                    | "PN_CYCLE"
                    | "PN_FRAME_ID"
                    | "PORT"
                    | "PPPOE_PPP_PROTO"
                    | "PPPOE_SESSION_ID"
                    | "QID"
                    | "RDP_HEIGHT"
                    | "RDP_SESSION_ID"
                    | "RDP_WIDTH"
                    | "RPKIRTR_SESSION_ID"
                    | "RSVP_LSP_ID"
                    | "RSVP_TUNNEL_ID"
                    | "S7PLUS_SEQ_NUM"
                    | "SMP_CNT"
                    | "SMP_RATE"
                    | "SOMEIP_CLIENT_ID"
                    | "SOMEIP_ENDPOINT_PORT"
                    | "SOMEIP_INSTANCE_ID"
                    | "SOMEIP_METHOD_ID"
                    | "SOMEIP_SD_SERVICE"
                    | "SOMEIP_SERVICE_ID"
                    | "SOMEIP_SESSION_ID"
                    | "SRV6_TAG"
                    | "SYN_CMD"
                    | "SYN_ID"
                    | "SYN_STATUS"
                    | "TARGET_PORT"
                    | "WIDTH"
                    | "XPOS"
                    | "YPOS"
                    | "api_version"
                    | "spid"
                    | "DTLS_EPOCH"
                    | "TWAMP_SSID"
                    | "CFM_MEPID"
                    | "EIGRP_HOLDTIME"
                    | "BABEL_SEQNO"
                    | "BABEL_INTERVAL"
                    | "BABEL_METRIC"
                    | "HSR_SEQNUM"
                    | "HSR_INNERETHERTYPE"
                    | "PRP_SEQNUM"
                    | "MRP_PRIO"
                    | "MRP_PORTROLE"
                    | "MRP_RINGSTATE"
                    | "MRP_SEQID"
                    | "SERCOSIII_CYCLECNT"
                    | "GPTP_SEQID"
                    | "RTAG_SEQNUM"
                    | "RTAG_INNERETHERTYPE"
                    | "EFMOAM_FLAGS"
                    | "EFMOAM_REVISION"
                    | "FCOE_OXID"
                    | "TEREDO_CLIENTPORT"
                    | "AMS_DST_PORT"
                    | "AMS_SRC_PORT"
                    | "DLMS_CLIENT_WPORT"
                    | "DLMS_SERVER_WPORT"
                    | "PCOM_TRANS_ID"
                    | "NBDGM_DGMID"
                    | "SMB1_TID"
                    | "SMB1_UID"
                    | "SMB1_MID"
                    | "KPASSWD_VERSION"
                    | "KPASSWD_RESULTCODE"
                    | "CQL_STREAM_ID"
                    | "DRDA_CORREL_ID"
                    | "P9_TAG"
                    | "ISNS_TXID"
                    | "PROXYPROTO_CLIENT_PORT"
                    | "PROXYPROTO_SERVER_PORT"
                    | "SLP_XID"
                    | "ZEP_DEVICE_ID"
                    | "ZEP_PAN_ID"
                    | "MATTER_EXCHANGE_ID" => {
                        self.check_bound(key, *val as u64, 0, 65535, *span);
                    }
                    "ERSPAN_INDEX" | "RSVP_LABEL" | "LDP_LABEL" => {
                        self.check_bound(key, *val as u64, 0, 0xF_FFFF, *span);
                    }
                    "NSH_SPI" | "LISP_IID" | "MELSEC_ADDR" | "IOA" | "DEST_QP" | "ROCE_PSN"
                    | "ROCE_MSN" | "LOST" | "OPENVPN_PEERID" => {
                        self.check_bound(key, *val as u64, 0, 0xFF_FFFF, *span);
                    }
                    "CFM_MDLEVEL" | "OPENVPN_KEYID" => {
                        self.check_bound(key, *val as u64, 0, 7, *span);
                    }
                    "BABEL_PLEN" => self.check_bound(key, *val as u64, 0, 128, *span),
                    "TXID" | "CODE" | "MSGID" | "STATUS" | "FLAGS" | "VALUE" | "VERSION"
                    | "SEQ_NUM" | "REQ_ID" | "RECOVERY" | "LUN" | "tac" | "PT" => {
                        self.deferred_u32_fields.push((*key, *val, *span));
                    }
                    _ => {}
                }
                match *key {
                    "TACACS_SEQ" => self.tacacs_spec.seq = Some(*val as u8),
                    "TXID" => {
                        self.dns_spec.txid = Some(*val as u16);
                        self.modbus_spec.txid = Some(*val as u16);
                        self.stun_spec.txid = Some(*val);
                        self.doh_spec.txid = Some(*val as u16);
                        self.hartip_spec.txid = Some(*val as u16);
                        self.turn_spec.txid = Some(*val);
                        self.mgcp_spec.txid = Some(*val);
                    }
                    "ICMP_TYPE" => self.icmp_type_val = Some(*val as u8),
                    "CODE" => {
                        self.icmp_code_val = Some(*val as u8);
                        self.ftp_spec.code = Some(*val as u16);
                        self.smtp_spec.code = Some(*val as u16);
                    }
                    "DOMAIN" => self.ptp_spec.domain = Some(*val as u8),
                    "RCODE" => {
                        self.dns_spec.rcode = Some(*val as u8);
                        self.doh_spec.rcode = Some(*val as u8);
                    }
                    "ANS_TTL" => {
                        self.dns_spec.ans_ttl = Some(*val);
                        self.doh_spec.ans_ttl = Some(*val);
                    }
                    "UDP_SIZE" => {
                        self.dns_spec.udp_size = Some(*val as u16);
                        self.doh_spec.udp_size = Some(*val as u16);
                    }
                    "MODBUS_EXC" => self.modbus_spec.exception_code = Some(*val as u8),
                    "REAL_VALUE" => {
                        self.bacnet_spec.real_value = Some(*val);
                        self.iec104_spec.real_value = Some(*val);
                    }
                    "LEASE_TIME" => self.dhcp_spec.lease_time = Some(*val),
                    "LI" => self.ntp_spec.li = Some(*val as u8),
                    "VN" => self.ntp_spec.vn = Some(*val as u8),
                    "MODE" => {
                        self.ntp_spec.mode = Some(*val as u8);
                        self.hartip_spec.master_type = Some(*val as u8);
                    }
                    "STRATUM" => self.ntp_spec.stratum = Some(*val as u8),
                    "POLL" => self.ntp_spec.poll = Some(*val as u8),
                    "PRECISION" => self.ntp_spec.precision = Some(*val as i8),
                    "SEQ_ID" => self.ptp_spec.seq_id = Some(*val as u16),
                    "SERVICE_TYPE" => self.radius_spec.service_type = Some(*val),
                    "FACILITY" => self.syslog_spec.facility = Some(*val as u8),
                    "SEVERITY" => self.syslog_spec.severity = Some(*val as u8),
                    "PRI" => self.syslog_spec.pri = Some(*val as u8),
                    "MSGID" => {
                        self.ldap_spec.msgid = Some(*val as i32);
                        self.coap_spec.msgid = Some(*val as u16);
                        self.smb_spec.msgid = Some(*val as u64);
                    }
                    "PROTO" => {
                        self.netflow_spec.proto = Some(*val as u8);
                        self.ipfix_spec.proto = Some(*val as u8);
                        self.ipip_spec.proto = Some(*val as u8);
                    }
                    "PACKETS" => {
                        self.netflow_spec.packets = Some(*val);
                        self.ipfix_spec.packets = Some(*val);
                        self.rtcp_spec.packets = Some(*val);
                    }
                    "OCTETS" => {
                        self.netflow_spec.octets = Some(*val);
                        self.ipfix_spec.octets = Some(*val);
                        self.rtcp_spec.octets = Some(*val);
                    }
                    "DOMAIN_ID" => self.ipfix_spec.domain_id = Some(*val),
                    "SUB_AGENT_ID" => self.sflow_spec.sub_agent_id = Some(*val),
                    "UPTIME" => self.sflow_spec.uptime = Some(*val),
                    "SAMPLES" => self.sflow_spec.samples = Some(*val),
                    "BLOCK" => self.tftp_spec.block = Some(*val as u16),
                    "ERRCODE" => {
                        self.tftp_spec.errcode = Some(*val as u16);
                        self.mysql_spec.errcode = Some(*val as u16);
                        self.rpkirtr_spec.err_code = Some(*val as u16);
                        self.fins_spec.errcode = Some(*val as u16);
                        self.mongodb_spec.errcode = Some(*val as u16);
                        self.tns_spec.errcode = Some(*val as u16);
                        self.turn_spec.errcode = Some(*val as u16);
                    }
                    "MSG_CODE" => self.ssh_spec.msg_code = Some(*val as u8),
                    "WILL" => self.telnet_spec.will = Some(*val as u8),
                    "WONT" => self.telnet_spec.wont = Some(*val as u8),
                    "DO" => self.telnet_spec.do_opt = Some(*val as u8),
                    "DONT" => self.telnet_spec.dont = Some(*val as u8),
                    "OPTION" => self.telnet_spec.option = Some(*val as u8),
                    "STATUS" => {
                        self.http_spec.status = Some(*val as u16);
                        self.sip_spec.status = Some(*val as u16);
                        self.rtsp_spec.status = Some(*val as u16);
                        self.smb_spec.status = Some(*val);
                        self.ethernetip_spec.status = Some(*val);
                        self.doh_spec.status = Some(*val as u16);
                        self.gesrtp_spec.status = Some(*val as u16);
                        self.nvmetcp_spec.status = Some(*val as u16);
                        self.mgcp_spec.status = Some(*val as u16);
                        self.icap_spec.status = Some(*val as u16);
                        self.iscsi_spec.status = Some(*val as u8);
                        self.ipmi_spec.status = Some(*val as u8);
                        self.twamp_spec.status = Some(*val as u8);
                    }
                    "STREAM_ID" => self.http2_spec.stream_id = Some(*val),
                    "GRPC_STATUS" => self.grpc_spec.grpc_status = Some(*val),
                    "FIN_BIT" => self.websocket_spec.fin_bit = Some(*val as u8),
                    "MASK_KEY" => self.websocket_spec.mask_key = Some(*val),
                    "RECORD_VERSION" => self.tls_spec.record_version = Some(*val as u16),
                    "HANDSHAKE_VERSION" => self.tls_spec.handshake_version = Some(*val as u16),
                    "CIPHERSUITE" => {
                        self.tls_spec.ciphersuite = Some(*val as u16);
                        self.dtls_spec.ciphersuite = Some(*val as u16);
                    }
                    "VERSION" => {
                        self.quic_spec.version = Some(*val);
                        self.ipmi_spec.version = Some(*val as u8);
                        self.tns_spec.version = Some(*val as u16);
                        self.sccp_spec.header_version = Some(*val);
                    }
                    "PKT_NUM" => self.quic_spec.pkt_num = Some(*val),
                    "CSEQ" => {
                        self.sip_spec.cseq = Some(*val);
                        self.rtsp_spec.cseq = Some(*val);
                    }
                    "PT" => {
                        self.rtp_spec.pt = Some(*val as u8);
                        self.rtcp_spec.pt = Some(*val as u8);
                    }
                    "TIMESTAMP" => {
                        self.rtp_spec.timestamp = Some(*val);
                        self.rtcp_spec.timestamp = Some(*val);
                        self.synchrophasor_spec.soc = Some(*val);
                    }
                    "SSRC" => {
                        self.rtp_spec.ssrc = Some(*val);
                        self.rtcp_spec.ssrc = Some(*val);
                    }
                    "MARKER" => self.rtp_spec.marker = Some(*val as u8),
                    "ETYPE" => self.kerberos_spec.etype = Some(*val as i32),
                    "RESULT_CODE" => self.ldap_spec.result_code = Some(*val),
                    "TREE_ID" => self.smb_spec.tree_id = Some(*val),
                    "VERS" => {
                        self.nfs_spec.vers = Some(*val);
                        self.portmap_spec.vers = Some(*val);
                    }
                    "FLAGS" => {
                        self.stp_flags = Some(*val as u8);
                        self.ike_flags = Some(*val as u8);
                        self.tacacs_spec.flags = Some(*val as u8);
                        self.memcached_spec.flags = Some(*val);
                        self.s7commplus_spec.flags = Some(*val as u8);
                        self.iscsi_spec.flags = Some(*val as u8);
                        self.nvmetcp_spec.flags = Some(*val as u8);
                        self.tns_spec.flags = Some(*val as u16);
                        self.dns_spec.flags = Some(*val as u16);
                        self.doh_spec.flags = Some(*val as u16);
                        self.mongodb_spec.flags = Some(*val);
                    }
                    "EXPTIME" => self.memcached_spec.exptime = Some(*val),
                    "OPCODE" => {
                        self.memcached_spec.opcode = Some(*val as u8);
                        self.s7commplus_spec.opcode = Some(*val as u8);
                        self.iscsi_spec.opcode = Some(*val as u8);
                        self.nvmetcp_spec.opcode = Some(*val as u8);
                    }
                    "OPAQUE" => self.memcached_spec.opaque = Some(*val),
                    "QOS" => self.mqtt_spec.qos = Some(*val as u8),
                    "PKT_ID" => self.mqtt_spec.pkt_id = Some(*val as u16),
                    "KEEPALIVE" => self.mqtt_spec.keepalive = Some(*val as u16),
                    "RETURN_CODE" => self.mqtt_spec.return_code = Some(*val as u8),
                    "TOKEN" => self.coap_spec.token = Some(*val),
                    "CONTENT_FORMAT" => self.coap_spec.content_format = Some(*val as u16),
                    "CHANNEL" => {
                        self.amqp_spec.channel = Some(*val as u16);
                        self.turn_spec.channel = Some(*val as u16);
                    }
                    "MX" => self.ssdp_spec.mx = Some(*val as u8),
                    "PROTO_ID" => self.modbus_spec.proto_id = Some(*val as u16),
                    "UNITID" => self.modbus_spec.unitid = Some(*val as u8),
                    "ADDR" => {
                        self.modbus_spec.addr = Some(*val as u16);
                        self.fins_spec.addr = Some(*val as u16);
                        self.gesrtp_spec.addr = Some(*val as u16);
                        self.bsap_spec.addr = Some(*val as u16);
                    }
                    "COUNT" => {
                        self.modbus_spec.count = Some(*val as u16);
                        self.s7comm_spec.count = Some(*val as u16);
                        self.fins_spec.count = Some(*val as u16);
                        self.melsec_spec.count = Some(*val as u16);
                        self.gesrtp_spec.count = Some(*val as u16);
                    }
                    "VALUE" => {
                        self.modbus_spec.value = Some(*val as u16);
                        self.bacnet_spec.value = Some(*val);
                        self.iec104_spec.value = Some(*val);
                        self.mms_spec.value = Some(*val);
                        self.fins_spec.value = Some(*val as u16);
                        self.melsec_spec.value = Some(*val as u16);
                        self.c1222_spec.value = Some(*val as u16);
                        self.gesrtp_spec.value = Some(*val);
                        self.rocplus_spec.value = Some(*val);
                        self.bsap_spec.value = Some(*val);
                        self.knxnetip_spec.value = Some(*val);
                    }
                    "INVOKE_ID" => self.bacnet_spec.invoke_id = Some(*val as u8),
                    "OBJECT_TYPE" => self.bacnet_spec.object_type = Some(*val as u16),
                    "OBJECT_INSTANCE" => self.bacnet_spec.object_instance = Some(*val),
                    "PROPERTY_ID" => self.bacnet_spec.property_id = Some(*val),
                    "SRC" => {
                        self.dnp3_spec.src = Some(*val as u16);
                        self.bsap_spec.src = Some(*val as u16);
                        self.knxnetip_spec.src = Some(*val as u16);
                    }
                    "DST" => {
                        self.dnp3_spec.dst = Some(*val as u16);
                        self.bsap_spec.dst = Some(*val as u16);
                        self.knxnetip_spec.dst = Some(*val as u16);
                    }
                    "GROUP" => {
                        self.dnp3_spec.group = Some(*val as u8);
                        self.rocplus_spec.group = Some(*val as u8);
                    }
                    "VARIATION" => self.dnp3_spec.variation = Some(*val as u8),
                    "CRC" => {
                        self.dnp3_spec.crc = Some(*val as u16);
                        self.synchrophasor_spec.crc = Some(*val as u16);
                        self.rocplus_spec.crc = Some(*val as u16);
                    }
                    "PDU_REF" => self.s7comm_spec.pdu_ref = Some(*val as u16),
                    "AREA" => {
                        self.s7comm_spec.area = Some(*val as u8);
                        self.gesrtp_spec.area = Some(*val as u8);
                    }
                    "DB_NUM" => self.s7comm_spec.db_num = Some(*val as u16),
                    "OFFSET" => {
                        self.s7comm_spec.offset = Some(*val);
                        self.iscsi_spec.offset = Some(*val);
                        self.nvmetcp_spec.offset = Some(*val);
                    }
                    "SESSION_HANDLE" => self.ethernetip_spec.session_handle = Some(*val),
                    "CIP_SERVICE" => self.ethernetip_spec.cip_service = Some(*val as u8),
                    "CIP_CLASS" => self.ethernetip_spec.cip_class = Some(*val as u16),
                    "CIP_INSTANCE" => self.ethernetip_spec.cip_instance = Some(*val as u16),
                    "CIP_ATTR" => self.ethernetip_spec.cip_attr = Some(*val as u16),
                    "SECURE_CHANNEL_ID" => self.opcua_spec.secure_channel_id = Some(*val),
                    "TOKEN_ID" => self.opcua_spec.token_id = Some(*val),
                    "SEQ_NUM" => {
                        self.opcua_spec.seq_num = Some(*val);
                        self.gesrtp_spec.seq_num = Some(*val as u16);
                        self.h323_spec.seq_num = Some(*val as u16);
                        self.ipmi_spec.seq_num = Some(*val);
                        self.twamp_spec.seq_num = Some(*val);
                        self.gtpc_spec.seq_num = Some(*val);
                        self.pfcp_spec.seq_num = Some(*val);
                        self.rtcp_spec.seq_num = Some(*val);
                    }
                    "REQ_ID" => {
                        self.opcua_spec.req_id = Some(*val);
                        self.nvmetcp_spec.req_id = Some(*val as u16);
                        self.mongodb_spec.req_id = Some(*val);
                    }
                    "CDP_CAPABILITIES" => self.cdp_spec.capabilities = Some(*val),
                    "CDP_NATIVE_VLAN" => self.cdp_spec.native_vlan = Some(*val as u16),
                    "ECAT_ADDR" | "ECAT_ADP" => self.ethercat_spec.adp = Some(*val as u16),
                    "ECAT_ADO" => self.ethercat_spec.ado = Some(*val as u16),
                    "ECAT_IDX" => self.ethercat_spec.idx = Some(*val as u8),
                    "ECAT_IRQ" => self.ethercat_spec.irq = Some(*val as u16),
                    "ECAT_WKC" => self.ethercat_spec.wkc = Some(*val as u16),
                    "IEC_APPID" => {
                        self.goose_spec.appid = Some(*val as u16);
                        self.sv_spec.appid = Some(*val as u16);
                    }
                    "IEC_CONF_REV" => {
                        self.goose_spec.conf_rev = Some(*val);
                        self.sv_spec.conf_rev = Some(*val);
                    }
                    "NUM_DAT_SET_ENTRIES" => self.goose_spec.num_entries = Some(*val),
                    "SQ_NUM" => self.goose_spec.sq_num = Some(*val),
                    "ST_NUM" => self.goose_spec.st_num = Some(*val),
                    "TIME_TO_LIVE" => self.goose_spec.time_to_live = Some(*val),
                    "SMP_CNT" => self.sv_spec.smp_cnt = Some(*val as u16),
                    "SMP_RATE" => self.sv_spec.smp_rate = Some(*val as u16),
                    "SMP_SYNCH" => self.sv_spec.smp_synch = Some(*val as u8),
                    "ISIS_CIRCUIT_TYPE" => self.isis_spec.circuit_type = Some(*val as u8),
                    "ISIS_HOLDTIME" => self.isis_spec.hold_time = Some(*val as u16),
                    "ISIS_LIFETIME" => self.isis_spec.lifetime = Some(*val as u16),
                    "ISIS_PRIORITY" => self.isis_spec.priority = Some(*val as u8),
                    "ISIS_SEQ_NUM" => self.isis_spec.seq_num = Some(*val),
                    "MACSEC_AN" => self.macsec_spec.an = Some(*val as u8),
                    "MACSEC_PN" => self.macsec_spec.pn = Some(*val),
                    "MACSEC_SL" => self.macsec_spec.sl = Some(*val as u8),
                    "MACSEC_TCI" => self.macsec_spec.tci = Some(*val as u8),
                    "NSH_MD_TYPE" => self.nsh_spec.md_type = Some(*val as u8),
                    "NSH_NEXT_PROTO" => self.nsh_spec.next_proto = Some(*val as u8),
                    "NSH_SI" => self.nsh_spec.si = Some(*val as u8),
                    "NSH_SPI" => self.nsh_spec.spi = Some(*val),
                    "NSH_VERSION" => self.nsh_spec.version = Some(*val as u8),
                    "PFC_ENABLE" => self.pfc_spec.enable = Some(*val as u16),
                    "PFC_QUANTA" => self.pfc_spec.quanta = Some(*val as u16),
                    "PFC_Q0" => self.pfc_spec.class_quanta[0] = Some(*val as u16),
                    "PFC_Q1" => self.pfc_spec.class_quanta[1] = Some(*val as u16),
                    "PFC_Q2" => self.pfc_spec.class_quanta[2] = Some(*val as u16),
                    "PFC_Q3" => self.pfc_spec.class_quanta[3] = Some(*val as u16),
                    "PFC_Q4" => self.pfc_spec.class_quanta[4] = Some(*val as u16),
                    "PFC_Q5" => self.pfc_spec.class_quanta[5] = Some(*val as u16),
                    "PFC_Q6" => self.pfc_spec.class_quanta[6] = Some(*val as u16),
                    "PFC_Q7" => self.pfc_spec.class_quanta[7] = Some(*val as u16),
                    "PPPOE_PPP_PROTO" => self.pppoe_spec.ppp_proto = Some(*val as u16),
                    "PPPOE_SESSION_ID" => self.pppoe_spec.session_id = Some(*val as u16),
                    "PN_CYCLE" => self.profinet_spec.cycle = Some(*val as u16),
                    "PN_DATA_STATUS" => self.profinet_spec.data_status = Some(*val as u8),
                    "PN_FRAME_ID" => self.profinet_spec.frame_id = Some(*val as u16),
                    "PN_TRANSFER_STATUS" => self.profinet_spec.transfer_status = Some(*val as u8),
                    "PN_XID" => self.profinet_spec.xid = Some(*val),
                    "IPIP_VERSION" => {
                        self.ipip_spec.version = Some(if *val == 6 {
                            IpipVersion::V6
                        } else {
                            IpipVersion::V4
                        });
                    }
                    "INNER_TTL" => self.ipip_spec.ttl = Some(*val as u8),
                    "INNER_DSCP" => self.ipip_spec.dscp = Some(*val as u8),
                    "SRV6_SEG_LEFT" => self.srv6_spec.seg_left = Some(*val as u8),
                    "SRV6_FLAGS" => self.srv6_spec.flags = Some(*val as u8),
                    "SRV6_TAG" => self.srv6_spec.tag = Some(*val as u16),
                    "ERSPAN_VERSION" => self.erspan_spec.version = Some(*val as u8),
                    "ERSPAN_SESSION_ID" => self.erspan_spec.session_id = Some(*val as u16),
                    "ERSPAN_VID" => self.erspan_spec.vid = Some(*val as u16),
                    "ERSPAN_COS" => self.erspan_spec.cos = Some(*val as u8),
                    "ERSPAN_INDEX" => self.erspan_spec.index = Some(*val),
                    "ERSPAN_TIMESTAMP" => self.erspan_spec.timestamp = Some(*val),
                    "ERSPAN_DIRECTION" => self.erspan_spec.direction = Some(*val as u8),
                    "RSVP_TUNNEL_ID" => self.rsvp_spec.tunnel_id = Some(*val as u16),
                    "RSVP_LSP_ID" => self.rsvp_spec.lsp_id = Some(*val as u16),
                    "RSVP_LABEL" => self.rsvp_spec.label = Some(*val),
                    "RSVP_REFRESH" => self.rsvp_spec.refresh = Some(*val),
                    "RSVP_ERRCODE" => self.rsvp_spec.err_code = Some(*val as u8),
                    "LDP_LABEL_SPACE" => self.ldp_spec.label_space = Some(*val as u16),
                    "LDP_MSGID" => self.ldp_spec.msg_id = Some(*val),
                    "LDP_HOLDTIME" => self.ldp_spec.holdtime = Some(*val as u16),
                    "LDP_LABEL" => self.ldp_spec.label = Some(*val),
                    "LDP_STATUS" => self.ldp_spec.status = Some(*val),
                    "BMP_PEER_TYPE" => self.bmp_spec.peer_type = Some(*val as u8),
                    "BMP_REASON" => self.bmp_spec.reason = Some(*val as u16),
                    "RPKIRTR_SESSION_ID" => self.rpkirtr_spec.session_id = Some(*val as u16),
                    "RPKIRTR_SERIAL" => self.rpkirtr_spec.serial = Some(*val),
                    "RPKIRTR_MAX_LEN" => self.rpkirtr_spec.max_len = Some(*val as u8),
                    "RPKIRTR_REFRESH" => self.rpkirtr_spec.refresh = Some(*val),
                    "RPKIRTR_RETRY" => self.rpkirtr_spec.retry = Some(*val),
                    "RPKIRTR_EXPIRE" => self.rpkirtr_spec.expire = Some(*val),
                    "L2TP_TUNNEL_ID" => self.l2tp_spec.tunnel_id = Some(*val),
                    "L2TP_SESSION_ID" => self.l2tp_spec.session_id = Some(*val),
                    "L2TP_NS" => self.l2tp_spec.ns = Some(*val as u16),
                    "L2TP_NR" => self.l2tp_spec.nr = Some(*val as u16),
                    "L2TP_FLAGS" => self.l2tp_spec.flags = Some(*val as u16),
                    "LISP_IID" => self.lisp_spec.iid = Some(*val),
                    "LISP_WEIGHT" => self.lisp_spec.weight = Some(*val as u8),
                    "GLBP_GROUP" => self.glbp_spec.group = Some(*val as u16),
                    "GLBP_STATE" => self.glbp_spec.state = Some(*val as u8),
                    "GLBP_WEIGHT" => self.glbp_spec.weight = Some(*val as u8),
                    "GLBP_FORWARDER" => self.glbp_spec.forwarder = Some(*val as u8),
                    "GLBP_HELLO_TIME" => self.glbp_spec.hellotime = Some(*val),
                    "GLBP_HOLD_TIME" => self.glbp_spec.holdtime = Some(*val),
                    "GLBP_REDIRECT" => self.glbp_spec.redirect = Some(*val as u16),
                    "GLBP_TIMEOUT" => self.glbp_spec.timeout = Some(*val as u16),
                    "GTPU_TEID" => self.gtpu_spec.teid = Some(*val),
                    "GTPU_SEQNUM" => self.gtpu_spec.seqnum = Some(*val as u16),
                    "GTPU_NPDU" => self.gtpu_spec.npdu = Some(*val as u8),
                    "GTPU_QFI" => self.gtpu_spec.qfi = Some(*val as u8),
                    "DCERPC_OPNUM" => self.dcerpc_spec.opnum = Some(*val as u16),
                    "DCERPC_CALL_ID" => self.dcerpc_spec.call_id = Some(*val),
                    "DCERPC_CTX_ID" => self.dcerpc_spec.ctx_id = Some(*val as u16),
                    "DCERPC_FLAGS" => self.dcerpc_spec.flags = Some(*val as u8),
                    "DCERPC_STATUS" => self.dcerpc_spec.status = Some(*val),
                    "NTLM_FLAGS" => self.ntlm_spec.flags = Some(*val),
                    "NTLM_STATUS" => self.ntlm_spec.status = Some(*val as u16),
                    "RDP_PROTO" => self.rdp_spec.proto = Some(*val),
                    "RDP_FLAGS" => self.rdp_spec.flags = Some(*val as u8),
                    "RDP_SESSION_ID" => self.rdp_spec.session_id = Some(*val as u16),
                    "RDP_WIDTH" => self.rdp_spec.width = Some(*val as u16),
                    "RDP_HEIGHT" => self.rdp_spec.height = Some(*val as u16),
                    "LLMNR_TXID" => self.llmnr_spec.txid = Some(*val as u16),
                    "LLMNR_RCODE" => self.llmnr_spec.rcode = Some(*val as u8),
                    "LLMNR_ANS_TTL" => self.llmnr_spec.ans_ttl = Some(*val),
                    "LLMNR_FLAGS" => self.llmnr_spec.flags = Some(*val as u16),
                    "NBNS_TXID" => self.nbns_spec.txid = Some(*val as u16),
                    "NBNS_NB_TYPE" => self.nbns_spec.nb_type = Some(*val as u8),
                    "NBNS_RCODE" => self.nbns_spec.rcode = Some(*val as u8),
                    "NBNS_ANS_TTL" => self.nbns_spec.ans_ttl = Some(*val),
                    "NBNS_FLAGS" => self.nbns_spec.flags = Some(*val as u16),
                    "SOCKS_VERSION" => self.socks_spec.version = Some(*val as u8),
                    "SOCKS_STATUS" => self.socks_spec.status = Some(*val as u8),
                    "TARGET_PORT" => self.socks_spec.target_port = Some(*val as u16),
                    "SECURITY_TYPE" => self.vnc_spec.security_type = Some(*val as u8),
                    "WIDTH" => self.vnc_spec.width = Some(*val as u16),
                    "HEIGHT" => self.vnc_spec.height = Some(*val as u16),
                    "VNC_KEY" => self.vnc_spec.key = Some(*val),
                    "VNC_FLAGS" => self.vnc_spec.flags = Some(*val as u8),
                    "XPOS" => self.vnc_spec.xpos = Some(*val as u16),
                    "YPOS" => self.vnc_spec.ypos = Some(*val as u16),
                    "TX_SEQ" => self.iec104_spec.tx_seq = Some(*val as u16),
                    "RX_SEQ" => self.iec104_spec.rx_seq = Some(*val as u16),
                    "TYPE_ID" => self.iec104_spec.type_id = Some(*val as u8),
                    "COT" => self.iec104_spec.cot = Some(*val as u8),
                    "CA" => self.iec104_spec.ca = Some(*val as u16),
                    "IOA" => self.iec104_spec.ioa = Some(*val),
                    "MMS_INVOKE_ID" => self.mms_spec.invoke_id = Some(*val),
                    "S7PLUS_VERSION" => self.s7commplus_spec.version = Some(*val as u8),
                    "S7PLUS_SEQ_NUM" => self.s7commplus_spec.seq_num = Some(*val as u16),
                    "OBJECT_ID" => self.s7commplus_spec.object_id = Some(*val),
                    "SYN_VERSION" => self.synchrophasor_spec.version = Some(*val as u8),
                    "SYN_ID" => self.synchrophasor_spec.id_code = Some(*val as u16),
                    "FRAC_SEC" => self.synchrophasor_spec.frac_sec = Some(*val),
                    "SYN_CMD" => self.synchrophasor_spec.cmd = Some(*val as u16),
                    "SYN_STATUS" => self.synchrophasor_spec.status = Some(*val as u16),
                    "HART_VERSION" => self.hartip_spec.version = Some(*val as u8),
                    "HART_MSG_ID" => self.hartip_spec.msg_id = Some(*val as u8),
                    "HART_STATUS" => self.hartip_spec.status = Some(*val as u8),
                    "HOLD_TIME" => self.hartip_spec.inactivity_timer = Some(*val),
                    "HART_ADDR" => self.hartip_spec.poll_addr = Some(*val as u8),
                    "HART_CMD" => self.hartip_spec.hart_cmd = Some(*val as u8),
                    "FINS_ICF" => self.fins_spec.icf = Some(*val as u8),
                    "FINS_DNA" => self.fins_spec.dna = Some(*val as u8),
                    "FINS_DA1" => self.fins_spec.da1 = Some(*val as u8),
                    "FINS_DA2" => self.fins_spec.da2 = Some(*val as u8),
                    "FINS_SNA" => self.fins_spec.sna = Some(*val as u8),
                    "FINS_SA1" => self.fins_spec.sa1 = Some(*val as u8),
                    "FINS_SA2" => self.fins_spec.sa2 = Some(*val as u8),
                    "FINS_SID" => self.fins_spec.sid = Some(*val as u8),
                    "FINS_AREA" => self.fins_spec.area = Some(*val as u8),
                    "MELSEC_SUBCMD" => self.melsec_spec.subcmd = Some(*val as u16),
                    "MELSEC_NETWORK" => self.melsec_spec.network = Some(*val as u8),
                    "MELSEC_PC" => self.melsec_spec.pc = Some(*val as u8),
                    "MELSEC_IO" => self.melsec_spec.io = Some(*val as u16),
                    "MELSEC_STATION" => self.melsec_spec.station = Some(*val as u8),
                    "MELSEC_TIMER" => self.melsec_spec.timer = Some(*val as u16),
                    "MELSEC_DEVICE" => self.melsec_spec.device = Some(*val as u8),
                    "MELSEC_ADDR" => self.melsec_spec.addr = Some(*val),
                    "MELSEC_ENDCODE" => self.melsec_spec.endcode = Some(*val as u16),
                    "SOMEIP_SERVICE_ID" => self.someip_spec.service_id = Some(*val as u16),
                    "SOMEIP_METHOD_ID" => self.someip_spec.method_id = Some(*val as u16),
                    "SOMEIP_CLIENT_ID" => self.someip_spec.client_id = Some(*val as u16),
                    "SOMEIP_SESSION_ID" => self.someip_spec.session_id = Some(*val as u16),
                    "SOMEIP_PROTO_VER" => self.someip_spec.proto_ver = Some(*val as u8),
                    "SOMEIP_IFACE_VER" => self.someip_spec.iface_ver = Some(*val as u8),
                    "SOMEIP_RETURN_CODE" => self.someip_spec.return_code = Some(*val as u8),
                    "SOMEIP_SD_FLAGS" => self.someip_spec.sd_flags = Some(*val as u8),
                    "SOMEIP_SD_SERVICE" => self.someip_spec.sd_service = Some(*val as u16),
                    "SOMEIP_INSTANCE_ID" => self.someip_spec.instance_id = Some(*val as u16),
                    "SOMEIP_MAJOR_VER" => self.someip_spec.major_ver = Some(*val as u8),
                    "SOMEIP_SD_TTL" => self.someip_spec.sd_ttl = Some(*val),
                    "SOMEIP_MINOR_VER" => self.someip_spec.minor_ver = Some(*val),
                    "SOMEIP_ENDPOINT_PORT" => self.someip_spec.endpoint_port = Some(*val as u16),
                    "DOIP_VERSION" => self.doip_spec.version = Some(*val as u8),
                    "DOIP_INV_VERSION" => self.doip_spec.inv_version = Some(*val as u8),
                    "DOIP_SRC" => self.doip_spec.src = Some(*val as u16),
                    "DOIP_DST" => self.doip_spec.dst = Some(*val as u16),
                    "DOIP_CODE" => self.doip_spec.code = Some(*val as u8),
                    "C1222_CALLING_ID" => self.c1222_spec.calling_id = Some(*val),
                    "C1222_CALLED_ID" => self.c1222_spec.called_id = Some(*val),
                    "C1222_EPSEM_CTRL" => self.c1222_spec.epsem_ctrl = Some(*val as u8),
                    "C1222_ED_CLASS" => self.c1222_spec.ed_class = Some(*val),
                    "C1222_TABLE_ID" => self.c1222_spec.table_id = Some(*val as u16),
                    "C1222_ERRCODE" => self.c1222_spec.errcode = Some(*val as u8),
                    "ROC_DST" => self.rocplus_spec.dst = Some(*val as u8),
                    "ROC_SRC" => self.rocplus_spec.src = Some(*val as u8),
                    "ROC_TYPE" => self.rocplus_spec.point_type = Some(*val as u8),
                    "ROC_ADDR" => self.rocplus_spec.addr = Some(*val as u8),
                    "ROC_PARAM" => self.rocplus_spec.param = Some(*val as u8),
                    "BSAP_SEQ" => self.bsap_spec.seq_num = Some(*val as u8),
                    "BSAP_COUNT" => self.bsap_spec.count = Some(*val as u8),
                    "KNX_CHANNEL" => self.knxnetip_spec.channel = Some(*val as u8),
                    "KNX_SEQ" => self.knxnetip_spec.seq_num = Some(*val as u8),
                    "KNX_STATUS" => self.knxnetip_spec.status = Some(*val as u8),
                    "PKEY" => self.rocev2_spec.pkey = Some(*val as u16),
                    "DEST_QP" => self.rocev2_spec.dest_qp = Some(*val),
                    "ROCE_PSN" => self.rocev2_spec.psn = Some(*val),
                    "RKEY" => self.rocev2_spec.rkey = Some(*val),
                    "DMA_LEN" => self.rocev2_spec.dma_len = Some(*val),
                    "ROCE_SYNDROME" => self.rocev2_spec.syndrome = Some(*val as u8),
                    "ROCE_MSN" => self.rocev2_spec.msn = Some(*val),
                    "ICRC" => self.rocev2_spec.icrc = Some(*val),
                    "NETFN" => self.ipmi_spec.netfn = Some(*val as u8),
                    "IPMI_CMD" => self.ipmi_spec.cmd = Some(*val as u8),
                    "LUN" => {
                        self.ipmi_spec.lun = Some(*val as u8);
                        self.iscsi_spec.lun = Some(*val as u16);
                    }
                    "RQSEQ" => self.ipmi_spec.rqseq = Some(*val as u8),
                    "ERROR_ESTIMATE" => self.twamp_spec.error_estimate = Some(*val as u16),
                    "SENDER_TTL" => self.twamp_spec.sender_ttl = Some(*val as u8),
                    "TWAMP_MODE" => self.twamp_spec.mode = Some(*val),
                    "TWAMP_COUNT" => self.twamp_spec.count = Some(*val),
                    "PORT" => self.twamp_spec.port = Some(*val as u16),
                    "PADDING" => self.twamp_spec.padding = Some(*val as u16),
                    "TWAMP_SSID" => self.twamp_spec.ssid = Some(*val as u16),
                    "TWAMP_TLV_TYPE" => self.twamp_spec.tlv_type = Some(*val as u8),
                    "TWAMP_TLV_FLAGS" => self.twamp_spec.tlv_flags = Some(*val as u8),
                    "DTLS_EPOCH" => self.dtls_spec.epoch = Some(*val as u16),
                    "TEID" => self.gtpc_spec.teid = Some(*val),
                    "CAUSE" => {
                        self.gtpc_spec.cause = Some(*val as u8);
                        self.pfcp_spec.cause = Some(*val as u8);
                        self.h323_spec.cause = Some(*val as u8);
                    }
                    "RAT" => self.gtpc_spec.rat = Some(*val as u8),
                    "RECOVERY" => {
                        self.gtpc_spec.recovery = Some(*val as u8);
                        self.pfcp_spec.recovery = Some(*val);
                    }
                    "app_id" => self.diameter_spec.app_id = Some(*val),
                    "hop_id" => self.diameter_spec.hop_id = Some(*val),
                    "end_id" => self.diameter_spec.end_id = Some(*val),
                    "result_code" => self.diameter_spec.result_code = Some(*val),
                    "proc_code" => {
                        self.ngap_spec.proc_code = Some(*val as u8);
                        self.s1ap_spec.proc_code = Some(*val as u8);
                    }
                    "ran_ue_id" => self.ngap_spec.ran_ue_id = Some(*val),
                    "gnb_id" => self.ngap_spec.gnb_id = Some(*val),
                    "tac" => {
                        self.ngap_spec.tac = Some(*val);
                        self.s1ap_spec.tac = Some(*val as u16);
                    }
                    "mme_ue_id" => self.s1ap_spec.mme_ue_id = Some(*val),
                    "enb_ue_id" => self.s1ap_spec.enb_ue_id = Some(*val),
                    "enb_id" => self.s1ap_spec.enb_id = Some(*val),
                    "errcode" => self.mssql_spec.errcode = Some(*val),
                    "spid" => self.mssql_spec.spid = Some(*val as u16),
                    "pkt_id" => self.mssql_spec.pkt_id = Some(*val as u8),
                    "api_version" => self.kafka_spec.api_version = Some(*val as u16),
                    "ITT" => self.iscsi_spec.itt = Some(*val),
                    "CMDSN" => self.iscsi_spec.cmdsn = Some(*val),
                    "STATSN" => self.iscsi_spec.statsn = Some(*val),
                    "NSID" => self.nvmetcp_spec.nsid = Some(*val),
                    "QID" => self.nvmetcp_spec.qid = Some(*val as u16),
                    "NVME_COUNT" => self.nvmetcp_spec.count = Some(*val),
                    "FRACTION" => self.rtcp_spec.fraction = Some(*val as u8),
                    "LOST" => self.rtcp_spec.lost = Some(*val),
                    "JITTER" => self.rtcp_spec.jitter = Some(*val),
                    "LIFETIME" => self.turn_spec.lifetime = Some(*val),
                    "REQUESTED_TRANSPORT" => self.turn_spec.requested_transport = Some(*val as u8),
                    "CALL_REF" => self.h323_spec.call_ref = Some(*val as u16),
                    "LINE" => self.sccp_spec.line = Some(*val),
                    "CALL_ID" => self.sccp_spec.call_id = Some(*val),
                    "STATE" => self.sccp_spec.call_state = Some(*val),
                    "BUTTON" => self.sccp_spec.button = Some(*val),
                    "TONE" => self.sccp_spec.tone = Some(*val),
                    "MEDIA_PORT" => self.sccp_spec.media_port = Some(*val as u16),
                    "RESPONSE_TO" => self.mongodb_spec.response_to = Some(*val),
                    "PORTMAP_PROG" => self.portmap_spec.prog = Some(*val),
                    "PORTMAP_PROT" => self.portmap_spec.prot = Some(*val),
                    "PORTMAP_PORT" => self.portmap_spec.port = Some(*val),
                    "BITTORRENT_PIECE_INDEX" => self.bittorrent_spec.piece_index = Some(*val),
                    "CFM_MDLEVEL" => self.cfm_spec.md_level = Some(*val as u8),
                    "CFM_MEPID" => self.cfm_spec.mep_id = Some(*val as u16),
                    "CFM_SEQNUM" => self.cfm_spec.seq_num = Some(*val),
                    "EIGRP_ASNUM" => self.eigrp_spec.as_num = Some(*val),
                    "EIGRP_SEQ" => self.eigrp_spec.seq = Some(*val),
                    "EIGRP_ACKNUM" => self.eigrp_spec.ack_num = Some(*val),
                    "EIGRP_K1" => self.eigrp_spec.k1 = Some(*val as u8),
                    "EIGRP_HOLDTIME" => self.eigrp_spec.hold_time = Some(*val as u16),
                    "PCEP_SID" => self.pcep_spec.sid = Some(*val as u8),
                    "PCEP_KEEPALIVE" => self.pcep_spec.keepalive = Some(*val as u8),
                    "PCEP_DEADTIMER" => self.pcep_spec.deadtimer = Some(*val as u8),
                    "NHRP_REQID" => self.nhrp_spec.req_id = Some(*val),
                    "BABEL_SEQNO" => self.babel_spec.seq_no = Some(*val as u16),
                    "BABEL_INTERVAL" => self.babel_spec.interval = Some(*val as u16),
                    "BABEL_METRIC" => self.babel_spec.metric = Some(*val as u16),
                    "BABEL_PLEN" => self.babel_spec.plen = Some(*val as u8),
                    "CAPWAP_MSGTYPE" => self.capwap_spec.msg_type_num = Some(*val),
                    "CAPWAP_SEQNUM" => self.capwap_spec.seq_num = Some(*val as u8),
                    "OPENVPN_KEYID" => self.openvpn_spec.key_id = Some(*val as u8),
                    "OPENVPN_PKTID" => self.openvpn_spec.pkt_id = Some(*val),
                    "OPENVPN_PEERID" => self.openvpn_spec.peer_id = Some(*val),
                    "BFD_FLAGS" => self.bfd_flags = Some(*val as u8),
                    "HSR_PATHID" => self.hsr_spec.path_id = Some(*val as u8),
                    "HSR_SEQNUM" => self.hsr_spec.seq_num = Some(*val as u16),
                    "HSR_NETID" => self.hsr_spec.net_id = Some(*val as u8),
                    "HSR_INNERETHERTYPE" => self.hsr_spec.inner_ethertype = Some(*val as u16),
                    "PRP_SEQNUM" => self.prp_spec.seq_num = Some(*val as u16),
                    "MRP_PRIO" => self.mrp_spec.prio = Some(*val as u16),
                    "MRP_PORTROLE" => self.mrp_spec.port_role = Some(*val as u16),
                    "MRP_RINGSTATE" => self.mrp_spec.ring_state = Some(*val as u16),
                    "MRP_SEQID" => self.mrp_spec.seq_id = Some(*val as u16),
                    "EPL_DSTNODE" => self.epl_spec.dst_node = Some(*val as u8),
                    "EPL_SRCNODE" => self.epl_spec.src_node = Some(*val as u8),
                    "SERCOSIII_PHASE" => self.sercosiii_spec.phase = Some(*val as u8),
                    "SERCOSIII_CYCLECNT" => self.sercosiii_spec.cycle_cnt = Some(*val as u16),
                    "GPTP_DOMAIN" => self.gptp_spec.domain = Some(*val as u8),
                    "GPTP_SEQID" => self.gptp_spec.seq_id = Some(*val as u16),
                    "RTAG_SEQNUM" => self.rtag_spec.seq_num = Some(*val as u16),
                    "RTAG_INNERETHERTYPE" => self.rtag_spec.inner_ethertype = Some(*val as u16),
                    "AVTP_SEQNUM" => self.avtp_spec.seq_num = Some(*val as u8),
                    "AVTP_AVTPTIME" => self.avtp_spec.avtp_time = Some(*val),
                    "MKA_PRIO" => self.mka_spec.prio = Some(*val as u8),
                    "MKA_MN" => self.mka_spec.mn = Some(*val),
                    "EFMOAM_FLAGS" => self.efmoam_spec.flags = Some(*val as u16),
                    "EFMOAM_REVISION" => self.efmoam_spec.revision = Some(*val as u16),
                    "FCOE_SOF" => self.fcoe_spec.sof = Some(*val as u8),
                    "FCOE_EOF" => self.fcoe_spec.eof = Some(*val as u8),
                    "FCOE_DID" => self.fcoe_spec.d_id = Some(*val),
                    "FCOE_SID" => self.fcoe_spec.s_id = Some(*val),
                    "FCOE_OXID" => self.fcoe_spec.ox_id = Some(*val as u16),
                    "FIP_VLANID" => self.fip_spec.vlan_id = Some(*val as u16),
                    "VTP_REVISION" => self.vtp_spec.revision = Some(*val),
                    "DTP_TRUNKSTATUS" => self.dtp_spec.trunk_status = Some(*val as u8),
                    "DTP_TRUNKTYPE" => self.dtp_spec.trunk_type = Some(*val as u8),
                    "LSPPING_REPLYMODE" => self.lspping_spec.reply_mode = Some(*val as u8),
                    "LSPPING_RETURNCODE" => self.lspping_spec.return_code = Some(*val as u8),
                    "LSPPING_SEQNUM" => self.lspping_spec.seq_num = Some(*val),
                    "TEREDO_CLIENTPORT" => self.teredo_spec.client_port = Some(*val as u16),
                    "AMS_DST_PORT" => self.ams_spec.dst_ams_port = Some(*val as u16),
                    "AMS_SRC_PORT" => self.ams_spec.src_ams_port = Some(*val as u16),
                    "AMS_INDEX_GROUP" => self.ams_spec.index_group = Some(*val),
                    "AMS_INDEX_OFFSET" => self.ams_spec.index_offset = Some(*val),
                    "AMS_INVOKE_ID" => self.ams_spec.invoke_id = Some(*val),
                    "RTPS_READER_ID" => self.rtps_spec.reader_id = Some(*val),
                    "RTPS_WRITER_ID" => self.rtps_spec.writer_id = Some(*val),
                    "DLMS_CLIENT_WPORT" => self.dlms_spec.client_wport = Some(*val as u16),
                    "DLMS_SERVER_WPORT" => self.dlms_spec.server_wport = Some(*val as u16),
                    "DLMS_INVOKE_ID" => self.dlms_spec.invoke_id = Some(*val as u8),
                    "RGOOSE_SPDU_ID" => self.rgoose_spec.spdu_id = Some(*val),
                    "RGOOSE_ST_NUM" => self.rgoose_spec.st_num = Some(*val),
                    "RGOOSE_SQ_NUM" => self.rgoose_spec.sq_num = Some(*val),
                    "PCOM_TRANS_ID" => self.pcom_spec.trans_id = Some(*val as u16),
                    "PCOM_UNIT_ID" => self.pcom_spec.unit_id = Some(*val as u8),
                    "LON_SESSION_ID" => self.lon_spec.session_id = Some(*val),
                    "LON_SUBNET" => self.lon_spec.subnet = Some(*val as u8),
                    "LON_NODE" => self.lon_spec.node = Some(*val as u8),
                    "ASTERIX_CAT" => self.asterix_spec.cat = Some(*val as u8),
                    "ASTERIX_SAC" => self.asterix_spec.sac = Some(*val as u8),
                    "ASTERIX_SIC" => self.asterix_spec.sic = Some(*val as u8),
                    "NBDGM_DGMID" => self.nbdgm_spec.dgm_id = Some(*val as u16),
                    "SMB1_NTSTATUS" => self.smb1_spec.nt_status = Some(*val),
                    "SMB1_TID" => self.smb1_spec.tid = Some(*val as u16),
                    "SMB1_UID" => self.smb1_spec.uid = Some(*val as u16),
                    "SMB1_MID" => self.smb1_spec.mid = Some(*val as u16),
                    "AGENTX_SESSIONID" => self.agentx_spec.session_id = Some(*val),
                    "AGENTX_TRANSID" => self.agentx_spec.trans_id = Some(*val),
                    "AGENTX_PKTID" => self.agentx_spec.pkt_id = Some(*val),
                    "KPASSWD_VERSION" => self.kpasswd_spec.version = Some(*val as u16),
                    "KPASSWD_RESULTCODE" => self.kpasswd_spec.result_code = Some(*val as u16),
                    "M3UA_ROUTING_CTX" => self.m3ua_spec.routing_ctx = Some(*val),
                    "M3UA_OPC" => self.m3ua_spec.opc = Some(*val),
                    "M3UA_DPC" => self.m3ua_spec.dpc = Some(*val),
                    "SMPP_STATUS" => self.smpp_spec.status = Some(*val),
                    "SMPP_SEQ_NUM" => self.smpp_spec.seq_num = Some(*val),
                    "XNAP_GNB_ID" => self.xnap_spec.gnb_id = Some(*val),
                    "F1AP_TRANS_ID" => self.f1ap_spec.trans_id = Some(*val as u8),
                    "E1AP_TRANS_ID" => self.e1ap_spec.trans_id = Some(*val as u8),
                    "X2AP_ENB_ID" => self.x2ap_spec.enb_id = Some(*val),
                    "CQL_STREAM_ID" => self.cql_spec.stream_id = Some(*val as u16),
                    "DRDA_CORREL_ID" => self.drda_spec.correl_id = Some(*val as u16),
                    "P9_TAG" => self.p9_spec.tag = Some(*val as u16),
                    "P9_FID" => self.p9_spec.fid = Some(*val),
                    "P9_MSIZE" => self.p9_spec.msize = Some(*val),
                    "ISNS_TXID" => self.isns_spec.txid = Some(*val as u16),
                    "SRT_SOCK_ID" => self.srt_spec.sock_id = Some(*val),
                    "SRT_SEQ_NUM" => self.srt_spec.seq_num = Some(*val),
                    "SRT_TS" => self.srt_spec.ts = Some(*val),
                    "PROXYPROTO_CLIENT_PORT" => {
                        self.proxyproto_spec.client_port = Some(*val as u16)
                    }
                    "PROXYPROTO_SERVER_PORT" => {
                        self.proxyproto_spec.server_port = Some(*val as u16)
                    }
                    "SLP_XID" => self.slp_spec.xid = Some(*val as u16),
                    "ZEP_CHANNEL" => self.zep_spec.channel = Some(*val as u8),
                    "ZEP_DEVICE_ID" => self.zep_spec.device_id = Some(*val as u16),
                    "ZEP_LQI" => self.zep_spec.lqi = Some(*val as u8),
                    "ZEP_SEQ_NUM" => self.zep_spec.seq_num = Some(*val),
                    "ZEP_PAN_ID" => self.zep_spec.pan_id = Some(*val as u16),
                    "MATTER_EXCHANGE_ID" => self.matter_spec.exchange_id = Some(*val as u16),
                    "MATTER_MSG_COUNTER" => self.matter_spec.msg_counter = Some(*val),
                    "AMQP_VERSION" => self.amqp_spec.version = Some(*val as u8),
                    _ => {}
                }
            }
            ParsedField::L7I32Field(key, val, span) => {
                let mod_key = if *key == "errcode" { "ERRCODE" } else { *key };
                self.record_mod(mod_key, *span);
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "ETYPE" => self.kerberos_spec.etype = Some(*val),
                    "MSGID" => self.ldap_spec.msgid = Some(*val),
                    "PRECISION" => self.ntp_spec.precision = Some(*val as i8),
                    "correlation_id" => self.kafka_spec.correlation_id = Some(*val),
                    "partition" => self.kafka_spec.partition = Some(*val),
                    "acks" => {
                        if *val > i32::from(i16::MAX) {
                            self.check_bound(key, *val as u64, 0, i16::MAX as u64, *span);
                        } else if *val < i32::from(i16::MIN) {
                            self.check_bound(key, (*val).unsigned_abs() as u64, 0, 32768, *span);
                        } else {
                            self.kafka_spec.acks = Some(*val as i16);
                        }
                    }
                    "errcode" => {
                        if *val > i32::from(i16::MAX) {
                            self.check_bound(key, *val as u64, 0, i16::MAX as u64, *span);
                        } else if *val < i32::from(i16::MIN) {
                            self.check_bound(key, (*val).unsigned_abs() as u64, 0, 32768, *span);
                        } else {
                            self.kafka_spec.errcode = Some(*val as i16);
                        }
                    }
                    _ => {}
                }
            }
            ParsedField::L7BytesField(key, bytes, span) => {
                let mod_key = match *key {
                    "COAP_TOKEN" => "TOKEN",
                    "QUIC_DCID" => "DCID",
                    "QUIC_SCID" => "SCID",
                    "TURN_XOR_RELAYED" => "XOR_RELAYED_ADDR",
                    "TURN_XOR_PEER" => "XOR_PEER_ADDR",
                    "H323_RAS_ADDR" => "RAS_ADDR",
                    "nas_pdu" => "NAS_PDU",
                    "DTLS_COOKIE" => "COOKIE",
                    "TWAMP_TLV_VALUE" => "TLV_VALUE",
                    _ => *key,
                };
                self.record_mod(mod_key, *span);
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "COAP_TOKEN" => {
                        self.coap_spec.token_bytes = Some(bytes.clone());
                        if !bytes.is_empty() && bytes.len() <= 4 {
                            let mut token_buf = [0u8; 4];
                            token_buf[4 - bytes.len()..].copy_from_slice(bytes);
                            self.coap_spec.token = Some(u32::from_be_bytes(token_buf));
                        }
                    }
                    "QUIC_DCID" => {
                        self.quic_spec.dcid_bytes = Some(bytes.clone());
                        if !bytes.is_empty() && bytes.len() <= 8 {
                            let mut dcid_buf = [0u8; 8];
                            dcid_buf[8 - bytes.len()..].copy_from_slice(bytes);
                            self.quic_spec.dcid = Some(u64::from_be_bytes(dcid_buf));
                        }
                    }
                    "QUIC_SCID" => {
                        self.quic_spec.scid_bytes = Some(bytes.clone());
                        if !bytes.is_empty() && bytes.len() <= 8 {
                            let mut scid_buf = [0u8; 8];
                            scid_buf[8 - bytes.len()..].copy_from_slice(bytes);
                            self.quic_spec.scid = Some(u64::from_be_bytes(scid_buf));
                        }
                    }
                    "PPPOE_HOST_UNIQ" => self.pppoe_spec.host_uniq = Some(bytes.clone()),
                    "PPPOE_AC_COOKIE" => self.pppoe_spec.ac_cookie = Some(bytes.clone()),
                    "NSH_CONTEXT" => self.nsh_spec.context = Some(bytes.clone()),
                    "nas_pdu" => {
                        self.ngap_spec.nas_pdu = Some(bytes.clone());
                        self.s1ap_spec.nas_pdu = Some(bytes.clone());
                    }
                    "TURN_XOR_RELAYED" => {
                        if let Some((ip, port)) = decode_packed_addr_port(bytes) {
                            self.turn_spec.xor_relayed_addr = Some(ip);
                            if let Some(p) = port {
                                self.check_bound("XOR_RELAYED_ADDR", p as u64, 0, 65535, *span);
                                self.turn_spec.xor_relayed_port = Some(p as u16);
                            }
                        }
                    }
                    "TURN_XOR_PEER" => {
                        if let Some((ip, port)) = decode_packed_addr_port(bytes) {
                            self.turn_spec.xor_peer_addr = Some(ip);
                            if let Some(p) = port {
                                self.check_bound("XOR_PEER_ADDR", p as u64, 0, 65535, *span);
                                self.turn_spec.xor_peer_port = Some(p as u16);
                            }
                        }
                    }
                    "H323_RAS_ADDR" => {
                        if let Some((ip, port)) = decode_packed_addr_port(bytes) {
                            self.h323_spec.ras_addr = Some(ip);
                            if let Some(p) = port {
                                self.check_bound("RAS_ADDR", p as u64, 0, 65535, *span);
                                self.h323_spec.ras_port = Some(p as u16);
                            }
                        }
                    }
                    "DTLS_COOKIE" => self.dtls_spec.cookie = Some(bytes.clone()),
                    "TWAMP_TLV_VALUE" => self.twamp_spec.tlv_value = Some(bytes.clone()),
                    "MKA_CKN" => self.mka_spec.ckn = Some(bytes.clone()),
                    "MKA_MI" => self.mka_spec.mi = Some(bytes.clone()),
                    "RTPS_GUID_PREFIX" => self.rtps_spec.guid_prefix = Some(bytes.clone()),
                    _ => {}
                }
            }
            ParsedField::StunXorMapped(ip, port, span) => {
                self.record_mod("XOR_MAPPED_ADDR", *span);
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                self.stun_spec.xor_mapped_addr = Some(*ip);
                self.turn_spec.xor_mapped_addr = Some(*ip);
                if let Some(p) = port {
                    self.check_bound("STUN xor-mapped port", *p as u64, 0, 65535, *span);
                    self.stun_spec.xor_mapped_port = Some(*p as u16);
                    self.turn_spec.xor_mapped_port = Some(*p as u16);
                }
            }
            ParsedField::L7U64Field(key, val, span) => {
                let mod_key = match *key {
                    "TWAMP_TIMESTAMP" => "TIMESTAMP",
                    "DTLS_SEQ_NUM" => "SEQ_NUM",
                    "amf_ue_id" => "AMF_UE_ID",
                    "offset" => "OFFSET",
                    _ => *key,
                };
                self.record_mod(mod_key, *span);
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "TX_TIMESTAMP" => self.ntp_spec.tx_timestamp = Some(*val),
                    "SESSION_ID" => {
                        self.tacacs_spec.session_id = Some(*val as u32);
                        self.smb_spec.session_id = Some(*val);
                        self.ipmi_spec.session_id = Some(*val as u32);
                        self.netconf_spec.session_id = Some(*val as u32);
                        self.s7commplus_spec.session_id = Some(*val as u32);
                        self.deferred_u64_fields.push(("SESSION_ID", *val, *span));
                    }
                    "DCID" => self.quic_spec.dcid = Some(*val),
                    "SCID" => self.quic_spec.scid = Some(*val),
                    "MSGID" => self.smb_spec.msgid = Some(*val),
                    "CAS" => self.memcached_spec.cas = Some(*val),
                    "CONTEXT" => self.ethernetip_spec.context = Some(*val),
                    "MACSEC_SCI" => self.macsec_spec.sci = Some(*val),
                    "LISP_NONCE" => self.lisp_spec.nonce = Some(*val),
                    "ROCE_VA" => self.rocev2_spec.va = Some(*val),
                    "TWAMP_TIMESTAMP" => self.twamp_spec.timestamp = Some(*val),
                    "DTLS_SEQ_NUM" => {
                        self.dtls_spec.seq_num = Some(*val);
                        self.deferred_u64_fields.push(("DTLS_SEQ_NUM", *val, *span));
                    }
                    "SEID" => self.pfcp_spec.seid = Some(*val),
                    "amf_ue_id" => self.ngap_spec.amf_ue_id = Some(*val),
                    "offset" => self.kafka_spec.offset = Some(*val),
                    "OPENVPN_SESSIONID" => self.openvpn_spec.session_id = Some(*val),
                    "GPTP_CLOCKID" => self.gptp_spec.clock_id = Some(*val),
                    "AVTP_STREAMID" => self.avtp_spec.stream_id = Some(*val),
                    "LSPPING_HANDLE" => self.lspping_spec.handle = Some(*val),
                    "RTPS_SEQ_NUM" => self.rtps_spec.seq_num = Some(*val),
                    "COLLECTD_INTERVAL" => self.collectd_spec.interval = Some(*val),
                    "F1AP_GNB_DU_ID" => self.f1ap_spec.gnb_du_id = Some(*val),
                    "MATTER_SRC_NODE_ID" => self.matter_spec.src_node_id = Some(*val),
                    _ => {}
                }
            }
            ParsedField::L7IpField(key, val, span) => {
                if *key != "SRV6_SID" {
                    self.record_mod(key, *span);
                }
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "CIADDR" => self.dhcp_spec.ciaddr = Some(*val),
                    "YIADDR" => self.dhcp_spec.yiaddr = Some(*val),
                    "SIADDR" => self.dhcp_spec.siaddr = Some(*val),
                    "DNS_SERVER" => self.dhcp_spec.dns_server = Some(*val),
                    "ROUTER" => self.dhcp_spec.router = Some(*val),
                    "SUBNET_MASK" => self.dhcp_spec.subnet_mask = Some(*val),
                    "NAS_IP" => self.radius_spec.nas_ip = Some(*val),
                    "FRAMED_IP" => self.radius_spec.framed_ip = Some(*val),
                    "SRCIP" => {
                        self.netflow_spec.srcip = Some(*val);
                        self.ipfix_spec.srcip = Some(*val);
                        self.ipip_spec.src_ip = Some(*val);
                        self.rsvp_spec.src_ip = Some(*val);
                    }
                    "DSTIP" => {
                        self.netflow_spec.dstip = Some(*val);
                        self.ipfix_spec.dstip = Some(*val);
                        self.ipip_spec.dst_ip = Some(*val);
                        self.rsvp_spec.dst_ip = Some(*val);
                    }
                    "AGENT_IP" => self.sflow_spec.agent_ip = Some(*val),
                    "XOR_MAPPED_ADDR" => self.stun_spec.xor_mapped_addr = Some(*val),
                    "CDP_ADDR" => self.cdp_spec.addr = Some(*val),
                    "LLDP_ADDR" => self.lldp_addr = Some(*val),
                    "SRV6_SID" => self.srv6_spec.sids.push(*val),
                    "LDP_LSR_ID" => self.ldp_spec.lsr_id = Some(*val),
                    "BMP_PEER_IP" => self.bmp_spec.peer_ip = Some(*val),
                    "LISP_RLOC" => self.lisp_spec.rloc = Some(*val),
                    "SOMEIP_ENDPOINT_IP" => self.someip_spec.endpoint_ip = Some(*val),
                    "ADDR" => {
                        self.gtpc_spec.addr = Some(*val);
                        self.sccp_spec.addr = Some(*val);
                    }
                    "NHRP_NBMA" => self.nhrp_spec.nbma = Some(*val),
                    "NHRP_PROTOADDR" => self.nhrp_spec.proto_addr = Some(*val),
                    "BABEL_PREFIX" => self.babel_spec.prefix = Some(*val),
                    "LSPPING_FEC" => self.lspping_spec.fec = Some(*val),
                    "TEREDO_CLIENTIP" => self.teredo_spec.client_ip = Some(*val),
                    "TEREDO_INNERIPV6" => self.teredo_spec.inner_ipv6 = Some(*val),
                    "PROXYPROTO_CLIENT_IP" => self.proxyproto_spec.client_ip = Some(*val),
                    "PROXYPROTO_SERVER_IP" => self.proxyproto_spec.server_ip = Some(*val),
                    _ => {}
                }
            }
            ParsedField::L7MacField(key, val, span) => {
                self.record_mod(key, *span);
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "CHADDR" => self.dhcp_spec.chaddr = Some(*val),
                    "GLBP_OWNER_ID" => self.glbp_spec.owner_id = Some(*val),
                    "GLBP_VMAC" => self.glbp_spec.vmac = Some(*val),
                    "DOIP_EID" => self.doip_spec.eid = Some(*val),
                    "DOIP_GID" => self.doip_spec.gid = Some(*val),
                    "PRP_MACADDRESS" => self.prp_spec.mac_address = Some(*val),
                    "MRP_SA" => self.mrp_spec.sa = Some(*val),
                    "FIP_FCFMAC" => self.fip_spec.fcf_mac = Some(*val),
                    "DTP_NEIGHBOR" => self.dtp_spec.neighbor = Some(*val),
                    _ => {}
                }
            }
            ParsedField::L7Flag(key, span) => {
                let mod_key = match *key {
                    "PN_REQUEST" | "PN_RESPONSE" => "PN_DIR",
                    "IPMI_REQUEST" => "RESPONSE",
                    "TWAMP_STAMP" => "STAMP",
                    "CAPWAP_DATA" => "CAPWAP_TYPE",
                    _ => *key,
                };
                self.record_mod(mod_key, *span);
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
                match *key {
                    "QUERY" => {
                        self.dns_spec.is_query = true;
                        self.whois_spec.is_query = true;
                        self.mysql_spec.is_query = true;
                        self.postgres_spec.is_query = true;
                        self.doh_spec.is_query = true;
                    }
                    "RESPONSE" => {
                        self.dns_spec.is_response = true;
                        self.whois_spec.is_response = true;
                        self.doh_spec.is_response = true;
                        self.ipmi_spec.is_response = true;
                        self.mongodb_spec.is_response = true;
                    }
                    "DISCOVER" => self.dhcp_spec.is_discover = true,
                    "SOLICIT" => self.dhcp_spec.is_solicit = true,
                    "OFFER" => self.dhcp_spec.is_offer = true,
                    "ADVERTISE" => self.dhcp_spec.is_advertise = true,
                    "REQUEST" => {
                        self.dhcp_spec.is_request = true;
                        self.turn_spec.is_request = true;
                    }
                    "ACK" => {
                        self.dhcp_spec.is_ack = true;
                        self.tftp_spec.is_ack = true;
                        self.coap_spec.msg_type = Some("ACK");
                    }
                    "REPLY" => self.dhcp_spec.is_reply = true,
                    "RELEASE" => self.dhcp_spec.is_release = true,
                    "SYNC" => self.ptp_spec.msg_type = Some("SYNC"),
                    "DELAY_REQ" => self.ptp_spec.msg_type = Some("DELAY_REQ"),
                    "FOLLOW_UP" => self.ptp_spec.msg_type = Some("FOLLOW_UP"),
                    "DELAY_RESP" => self.ptp_spec.msg_type = Some("DELAY_RESP"),
                    "ANNOUNCE" => self.ptp_spec.msg_type = Some("ANNOUNCE"),
                    "RRQ" => self.tftp_spec.is_rrq = true,
                    "WRQ" => self.tftp_spec.is_wrq = true,
                    "DATA" => {
                        self.tftp_spec.is_data = true;
                        self.http2_spec.is_data = true;
                    }
                    "ERROR" => {
                        self.tftp_spec.is_error = true;
                        self.turn_spec.is_error = true;
                    }
                    "KEXINIT" => self.ssh_spec.is_kexinit = true,
                    "NEWKEYS" => self.ssh_spec.is_newkeys = true,
                    "PREFACE" => self.http2_spec.is_preface = true,
                    "SETTINGS" => self.http2_spec.is_settings = true,
                    "HEADERS" => self.http2_spec.is_headers = true,
                    "WINDOW_UPDATE" => self.http2_spec.is_window_update = true,
                    "PING" => self.http2_spec.is_ping = true,
                    "GOAWAY" => self.http2_spec.is_goaway = true,
                    "CLIENT_HELLO" => self.tls_spec.is_client_hello = true,
                    "SERVER_HELLO" => self.tls_spec.is_server_hello = true,
                    "CERTIFICATE" => self.tls_spec.is_certificate = true,
                    "FINISHED" => self.tls_spec.is_finished = true,
                    "APP_DATA" => self.tls_spec.is_app_data = true,
                    "ALERT" => self.tls_spec.is_alert = true,
                    "INITIAL" => self.quic_spec.is_initial = true,
                    "ZERO_RTT" => self.quic_spec.is_zero_rtt = true,
                    "HANDSHAKE" => self.quic_spec.is_handshake = true,
                    "RETRY" => self.quic_spec.is_retry = true,
                    "SHORT" => self.quic_spec.is_short = true,
                    "BINDING_REQUEST" => self.stun_spec.is_binding_request = true,
                    "BINDING_RESPONSE" => self.stun_spec.is_binding_response = true,
                    "BINDING_ERROR" => self.stun_spec.is_binding_error = true,
                    "OK" => {
                        self.pop3_spec.is_ok = true;
                        self.mysql_spec.is_ok = true;
                        self.mongodb_spec.is_response = true;
                    }
                    "ERR" => {
                        self.pop3_spec.is_err = true;
                        self.mysql_spec.is_err = true;
                        self.tftp_spec.is_error = true;
                        self.mongodb_spec.is_err = true;
                    }
                    "AS_REQ" => self.kerberos_spec.is_as_req = true,
                    "AS_REP" => self.kerberos_spec.is_as_rep = true,
                    "TGS_REQ" => self.kerberos_spec.is_tgs_req = true,
                    "TGS_REP" => self.kerberos_spec.is_tgs_rep = true,
                    "KRB_ERROR" => self.kerberos_spec.is_krb_error = true,
                    "BIND_REQ" => self.ldap_spec.is_bind_req = true,
                    "BIND_RES" => self.ldap_spec.is_bind_res = true,
                    "SEARCH_REQ" => self.ldap_spec.is_search_req = true,
                    "SEARCH_ENTRY" => self.ldap_spec.is_search_entry = true,
                    "SEARCH_DONE" => self.ldap_spec.is_search_done = true,
                    "UNBIND_REQ" => self.ldap_spec.is_unbind_req = true,
                    "GREETING" => {
                        self.mysql_spec.is_greeting = true;
                        self.socks_spec.is_greeting = true;
                    }
                    "LOGIN" => self.mysql_spec.is_login = true,
                    "EOF" => self.mysql_spec.is_eof = true,
                    "STARTUP" => self.postgres_spec.is_startup = true,
                    "READY_FOR_QUERY" => self.postgres_spec.is_ready_for_query = true,
                    "COMMAND_COMPLETE" => self.postgres_spec.is_command_complete = true,
                    "ERROR_RESPONSE" => self.postgres_spec.is_error_response = true,
                    "AUTH_OK" => self.postgres_spec.is_auth_ok = true,
                    "RETAIN" => self.mqtt_spec.retain = Some(true),
                    "NO_RETAIN" => self.mqtt_spec.retain = Some(false),
                    "PROTOCOL_HEADER" => self.amqp_spec.is_protocol_header = true,
                    "CONNECTION_START" => self.amqp_spec.is_connection_start = true,
                    "CHANNEL_OPEN" => self.amqp_spec.is_channel_open = true,
                    "BASIC_PUBLISH" => self.amqp_spec.is_basic_publish = true,
                    "BASIC_DELIVER" => self.amqp_spec.is_basic_deliver = true,
                    "HEARTBEAT" => self.amqp_spec.is_heartbeat = true,
                    "MSEARCH" => self.ssdp_spec.is_msearch = true,
                    "NOTIFY" => self.ssdp_spec.is_notify = true,
                    "IS_RESPONSE" => {
                        self.modbus_spec.is_response = true;
                        self.mms_spec.is_response = true;
                        self.s7commplus_spec.is_response = true;
                        self.hartip_spec.is_response = true;
                        self.fins_spec.is_response = true;
                        self.melsec_spec.is_response = true;
                        self.rocplus_spec.is_response = true;
                        self.bsap_spec.is_response = true;
                    }
                    "WHO_IS" => self.bacnet_spec.is_who_is = true,
                    "I_AM" => self.bacnet_spec.is_i_am = true,
                    "READ_PROPERTY" => self.bacnet_spec.is_read_property = true,
                    "WRITE_PROPERTY" => self.bacnet_spec.is_write_property = true,
                    "COMPLEX_ACK" => self.bacnet_spec.is_complex_ack = true,
                    "EDNS0" => {
                        self.dns_spec.edns0 = true;
                        self.doh_spec.edns0 = true;
                    }
                    "DO_BIT" => {
                        self.dns_spec.do_bit = true;
                        self.doh_spec.do_bit = true;
                    }
                    "NSH_OAM" => self.nsh_spec.oam = true,
                    "PN_REQUEST" => self.profinet_spec.is_response = false,
                    "PN_RESPONSE" => self.profinet_spec.is_response = true,
                    "IEC_SIMULATION" => {
                        self.goose_spec.simulation = true;
                        self.sv_spec.simulation = true;
                    }
                    "NDS_COM" => self.goose_spec.nds_com = true,
                    "L2TP_DATA" => self.l2tp_spec.is_data = true,
                    "LLMNR_QUERY" => self.llmnr_spec.is_query = true,
                    "LLMNR_RESPONSE" => self.llmnr_spec.is_response = true,
                    "NBNS_RESPONSE" => self.nbns_spec.is_response = true,
                    "NBNS_GROUP" => self.nbns_spec.is_group = true,
                    "SOCKS_REPLY" => self.socks_spec.is_reply = true,
                    "CONFIRM" => self.iec104_spec.confirm = true,
                    "KNX_READ" => self.knxnetip_spec.is_read = true,
                    "KNX_WRITE" => self.knxnetip_spec.is_read = false,
                    "ACK_REQ" => self.rocev2_spec.ack_req = true,
                    "IPMI_REQUEST" => self.ipmi_spec.is_response = false,
                    "TWAMP_STAMP" => self.twamp_spec.stamp = true,
                    "CHUNKED" => self.netconf_spec.chunked = true,
                    "cer" => self.diameter_spec.cmd = Some("cer"),
                    "cea" => {
                        self.diameter_spec.cmd = Some("cea");
                        self.diameter_spec.is_response = true;
                    }
                    "dwr" => self.diameter_spec.cmd = Some("dwr"),
                    "dwa" => {
                        self.diameter_spec.cmd = Some("dwa");
                        self.diameter_spec.is_response = true;
                    }
                    "ccr" => self.diameter_spec.cmd = Some("ccr"),
                    "cca" => {
                        self.diameter_spec.cmd = Some("cca");
                        self.diameter_spec.is_response = true;
                    }
                    "request" => self.diameter_spec.is_response = false,
                    "response" => {
                        self.diameter_spec.is_response = true;
                        self.kafka_spec.is_response = true;
                    }
                    "ngsetuprequest" | "ngsetupresponse" | "ngsetupfailure" => {
                        self.ngap_spec.pdu_type = Some(*key);
                    }
                    "s1setuprequest" | "s1setupresponse" | "s1setupfailure" => {
                        self.s1ap_spec.pdu_type = Some(*key);
                    }
                    "initialuemessage"
                    | "downlinknastransport"
                    | "uplinknastransport"
                    | "uecontextreleasecommand"
                    | "uecontextreleasecomplete"
                    | "errorindication" => {
                        self.ngap_spec.pdu_type = Some(*key);
                        self.s1ap_spec.pdu_type = Some(*key);
                    }
                    "prelogin" => self.mssql_spec.is_prelogin = true,
                    "login" => self.mssql_spec.is_login = true,
                    "query" => self.mssql_spec.is_query = true,
                    "ok" => self.mssql_spec.is_ok = true,
                    "err" => self.mssql_spec.is_err = true,
                    "attention" => self.mssql_spec.pkt_type = Some("attention"),
                    "apiversions" | "metadata" | "produce" | "fetch" | "heartbeat" => {
                        self.kafka_spec.api = Some(*key);
                    }
                    "NHRP_DIRECTIP" => self.nhrp_spec.direct_ip = true,
                    "CAPWAP_DATA" => {
                        self.capwap_spec.is_data = true;
                        self.capwap_spec.msg_type = Some("data");
                    }
                    "BFD_SBFD" => self.bfd_sbfd = true,
                    "TEREDO_AUTH" => self.teredo_spec.has_auth = true,
                    "TEREDO_ORIGIN" => self.teredo_spec.has_origin = true,
                    "AMS_RESPONSE" => self.ams_spec.is_response = true,
                    "RGOOSE_SV" => self.rgoose_spec.sv = true,
                    "SMB1_RESPONSE" => self.smb1_spec.is_response = true,
                    "M3UA_ASP_UP" => self.m3ua_spec.is_asp_up = true,
                    "M3UA_ASP_UP_ACK" => self.m3ua_spec.is_asp_up_ack = true,
                    "M3UA_ASP_ACTIVE" => self.m3ua_spec.is_asp_active = true,
                    "M3UA_ASP_ACTIVE_ACK" => self.m3ua_spec.is_asp_active_ack = true,
                    "M3UA_BEAT" => self.m3ua_spec.is_beat = true,
                    "M3UA_BEAT_ACK" => self.m3ua_spec.is_beat_ack = true,
                    "M3UA_DATA" => self.m3ua_spec.is_data = true,
                    "SMPP_BIND_TRANSCEIVER" => self.smpp_spec.is_bind_transceiver = true,
                    "SMPP_SUBMIT_SM" => self.smpp_spec.is_submit_sm = true,
                    "SMPP_DELIVER_SM" => self.smpp_spec.is_deliver_sm = true,
                    "SMPP_ENQUIRE_LINK" => self.smpp_spec.is_enquire_link = true,
                    "SMPP_UNBIND" => self.smpp_spec.is_unbind = true,
                    "SMPP_RESPONSE" => self.smpp_spec.is_response = true,
                    "XNAP_XN_SETUP_REQ" => self.xnap_spec.is_xn_setup_req = true,
                    "XNAP_XN_SETUP_RESP" => self.xnap_spec.is_xn_setup_resp = true,
                    "XNAP_HANDOVER_REQ" => self.xnap_spec.is_handover_req = true,
                    "XNAP_NG_RESET" => self.xnap_spec.is_ng_reset = true,
                    "F1AP_F1_SETUP_REQ" => self.f1ap_spec.is_f1_setup_req = true,
                    "F1AP_F1_SETUP_RESP" => self.f1ap_spec.is_f1_setup_resp = true,
                    "F1AP_RESET" => self.f1ap_spec.is_reset = true,
                    "F1AP_GNB_DU_CONFIG_UPD" => self.f1ap_spec.is_gnb_du_config_upd = true,
                    "E1AP_E1_SETUP_REQ" => self.e1ap_spec.is_e1_setup_req = true,
                    "E1AP_E1_SETUP_RESP" => self.e1ap_spec.is_e1_setup_resp = true,
                    "E1AP_RESET" => self.e1ap_spec.is_reset = true,
                    "E1AP_BEARER_CTX_SETUP_REQ" => self.e1ap_spec.is_bearer_ctx_setup_req = true,
                    "X2AP_X2_SETUP_REQ" => self.x2ap_spec.is_x2_setup_req = true,
                    "X2AP_X2_SETUP_RESP" => self.x2ap_spec.is_x2_setup_resp = true,
                    "X2AP_HANDOVER_REQ" => self.x2ap_spec.is_handover_req = true,
                    "X2AP_RESET" => self.x2ap_spec.is_reset = true,
                    "CQL_OPTIONS" => self.cql_spec.is_options = true,
                    "CQL_SUPPORTED" => self.cql_spec.is_supported = true,
                    "CQL_STARTUP" => self.cql_spec.is_startup = true,
                    "CQL_READY" => self.cql_spec.is_ready = true,
                    "CQL_QUERY_FLAG" => self.cql_spec.is_query = true,
                    "CQL_RESULT" => self.cql_spec.is_result = true,
                    "CQL_AUTH_RESPONSE" => self.cql_spec.is_auth_response = true,
                    "DRDA_EXCSAT" => self.drda_spec.is_excsat = true,
                    "DRDA_EXCSATRD" => self.drda_spec.is_excsatrd = true,
                    "DRDA_ACCSEC" => self.drda_spec.is_accsec = true,
                    "DRDA_SECCHK" => self.drda_spec.is_secchk = true,
                    "DRDA_ACCRDB" => self.drda_spec.is_accrdb = true,
                    "P9_TVERSION" => self.p9_spec.is_tversion = true,
                    "P9_RVERSION" => self.p9_spec.is_rversion = true,
                    "P9_TATTACH" => self.p9_spec.is_tattach = true,
                    "P9_RATTACH" => self.p9_spec.is_rattach = true,
                    "P9_TWALK" => self.p9_spec.is_twalk = true,
                    "P9_RWALK" => self.p9_spec.is_rwalk = true,
                    "P9_TREADDIR" => self.p9_spec.is_treaddir = true,
                    "ISNS_DEV_ATTR_REG" => self.isns_spec.is_dev_attr_reg = true,
                    "ISNS_DEV_ATTR_QRY" => self.isns_spec.is_dev_attr_qry = true,
                    "ISNS_DEV_GET_NEXT" => self.isns_spec.is_dev_get_next = true,
                    "ISNS_SCN" => self.isns_spec.is_scn = true,
                    "ISNS_RESPONSE" => self.isns_spec.is_response = true,
                    "SRT_HANDSHAKE" => self.srt_spec.is_handshake = true,
                    "SRT_DATA" => self.srt_spec.is_data = true,
                    "SRT_ACK" => self.srt_spec.is_ack = true,
                    "SRT_NAK" => self.srt_spec.is_nak = true,
                    "SRT_KEEPALIVE" => self.srt_spec.is_keepalive = true,
                    "SRT_SHUTDOWN" => self.srt_spec.is_shutdown = true,
                    "PROXYPROTO_V1" => self.proxyproto_spec.is_v1 = true,
                    "PROXYPROTO_V2" => self.proxyproto_spec.is_v2 = true,
                    "PROXYPROTO_LOCAL" => self.proxyproto_spec.is_local = true,
                    "SLP_SRV_RQST" => self.slp_spec.is_srv_rqst = true,
                    "SLP_SRV_RPLY" => self.slp_spec.is_srv_rply = true,
                    "SLP_SRV_REG" => self.slp_spec.is_srv_reg = true,
                    "SLP_ATTR_RQST" => self.slp_spec.is_attr_rqst = true,
                    "SLP_SRV_TYPE_RQST" => self.slp_spec.is_srv_type_rqst = true,
                    "ZEP_ACK" => self.zep_spec.is_ack = true,
                    "MATTER_PBKDF_PARAM_REQ" => self.matter_spec.is_pbkdf_param_req = true,
                    "MATTER_PBKDF_PARAM_RESP" => self.matter_spec.is_pbkdf_param_resp = true,
                    "MATTER_PASE_PAKE1" => self.matter_spec.is_pase_pake1 = true,
                    "MATTER_MRP_ACK" => self.matter_spec.is_mrp_ack = true,
                    _ => {}
                }
            }
            ParsedField::Field(proto, mod_name, val, span) => {
                self.touch_mod(mod_name, *span);
                if self.ext_spec.is_none()
                    && let Some(default_spec) = crate::ast::field_bag::default_spec(*proto)
                {
                    self.ext_spec = Some(alloc::boxed::Box::new(default_spec));
                }
                if let Some(boxed) = self.ext_spec.as_mut() {
                    let _ = crate::ast::field_bag::apply_field_mod(boxed, mod_name, val);
                }
            }
            ParsedField::L7Header(k, v, span) => {
                self.http_spec.headers.push((*k, *v));
                self.sip_spec.headers.push((*k, *v));
                self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
            }
            _ => {}
        }
    }
}
