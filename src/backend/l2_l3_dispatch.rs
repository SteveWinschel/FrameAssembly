//! Layer 2, Layer 3, and raw SCTP wire packet dispatch for the FrameAssembly compiler backend.
//!
//! This submodule bridges the backend statement executor in [`super::compile_program`] with the
//! canonical Layer 2 ([`crate::builders::l2`], 18 protocols), Layer 3 ([`crate::builders::l3`],
//! 31 protocols covering both direct IP/UDP-tunneled protocols and TCP/UDP/SCTP-carried routing
//! payloads via [`build_l3_stream_payload`]), and Layer 4 SCTP ([`crate::builders::l4`]) wire
//! builders alongside [`crate::packet`] L2/L3/L4 encapsulation helpers.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;
use std::collections::{HashMap, VecDeque};

use crate::ast::*;
use crate::builders::WireContext;
use crate::packet::{
    build_ethernet_and_l2, build_ip_packet, build_udp_datagram_with_opts, build_wire_packet,
};

use super::state::{
    Canonical4Tuple, EndpointPairPorts, PortPairKey, SctpAssocState, apply_builder_port_overrides,
    canonical_4tuple, evict_sctp_associations, modular_seq_max, writeback_port_slot,
};
use super::{BoundArg, derive_mac, err_msg, statement_uses_tcp};

/// Extracts a string override matching `slot`, formatting IPs, CIDRs, OIDs, or integers.
fn override_str(overrides: &[(&'static str, BoundArg<'_>)], slot: &str) -> Option<String> {
    overrides.iter().find_map(|(k, v)| {
        if *k != slot {
            return None;
        }
        match v {
            BoundArg::Text(s) => Some(s.clone()),
            BoundArg::Ip(ip) => Some(ip.to_string()),
            BoundArg::Cidr(c) => Some(alloc::format!("{}/{}", c.addr, c.prefix_len)),
            BoundArg::Oid(o) => Some((*o).to_string()),
            BoundArg::Int(n) => Some(n.to_string()),
            BoundArg::DurationNs(ns) => Some(ns.to_string()),
            _ => None,
        }
    })
}

/// Extracts an unsigned integer override matching `slot`.
fn override_u64(overrides: &[(&'static str, BoundArg<'_>)], slot: &str) -> Option<u64> {
    overrides.iter().find_map(|(k, v)| {
        if *k != slot {
            return None;
        }
        match v {
            BoundArg::Int(n) => u64::try_from(*n).ok(),
            BoundArg::DurationNs(ns) => Some(*ns),
            _ => None,
        }
    })
}

/// Extracts an IP address override matching `slot`.
fn override_ip(overrides: &[(&'static str, BoundArg<'_>)], slot: &str) -> Option<IpAddr> {
    overrides.iter().find_map(|(k, v)| {
        if *k != slot {
            return None;
        }
        match v {
            BoundArg::Ip(ip) => Some(*ip),
            BoundArg::Text(s) => s.parse::<IpAddr>().ok(),
            _ => None,
        }
    })
}

/// Immutable per-frame addressing and modifier context passed into [`try_build_l2_l3_or_sctp_packet`].
pub(crate) struct L2L3DispatchContext<'a, 'ast> {
    /// Resolved source host declaration (checked for L2-over-UDP IP address requirements).
    pub src_host: &'a HostDef<'ast>,
    /// Resolved destination host declaration (checked for L2-over-UDP IP address requirements).
    pub dst_host: &'a HostDef<'ast>,
    /// Effective source IPv4 or IPv6 address.
    pub src_ip: IpAddr,
    /// Effective destination IPv4 or IPv6 address.
    pub dst_ip: IpAddr,
    /// Effective source IEEE 802.3 MAC address.
    pub src_mac: [u8; 6],
    /// Effective destination IEEE 802.3 MAC address.
    pub dst_mac: [u8; 6],
    /// Effective Layer 3 modifiers with RFC protocol TTL defaults applied.
    pub effective_l3: &'a L3Modifiers,
    /// Borrowed wire synthesis context for protocol builders.
    pub wire_ctx: &'a WireContext<'a>,
    /// Effective statement payload bytes (`payload` or `hexpayload`).
    pub payload_bytes: &'a [u8],
    /// Resolved sequence number passed through UDP framing helpers.
    pub final_seq: Option<u32>,
    /// Resolved acknowledgment number passed through UDP framing helpers.
    pub final_ack_num: Option<u32>,
    /// Whether the statement source host acts as the active server endpoint.
    pub src_is_server: bool,
}

/// Synthesizes payload bytes for Layer 3 routing/control protocols carried over TCP/UDP/SCTP
/// (`bgp`, `openflow`, `ldp`, `bmp`, `rpkirtr`).
pub(crate) fn build_l3_stream_payload(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
    overrides: &[(&'static str, BoundArg<'_>)],
) -> Option<(Vec<u8>, bool)> {
    let is_tcp = statement_uses_tcp(stmt);
    let body = match stmt.protocol {
        Protocol::Bgp => {
            let base = match &stmt.protocol_spec {
                Some(ProtocolSpec::Bgp(spec)) => spec.clone(),
                _ => BgpSpec::default(),
            };
            let prefix_buf =
                override_str(overrides, "prefix").or_else(|| override_str(overrides, "nlri"));
            let withdraw_buf = override_str(overrides, "withdraw");
            let spec = BgpSpec {
                asn: override_u64(overrides, "asn")
                    .map(|v| v as u32)
                    .or(base.asn),
                holdtime: override_u64(overrides, "holdtime")
                    .map(|v| v as u16)
                    .or(base.holdtime),
                bgpid: override_ip(overrides, "bgpid").or(base.bgpid),
                prefix: prefix_buf.as_deref().or(base.prefix),
                nexthop: override_ip(overrides, "nexthop").or(base.nexthop),
                withdraw: withdraw_buf.as_deref().or(base.withdraw),
                bgp_type: base.bgp_type,
                communities: base.communities,
            };
            crate::builders::l3::build_bgp_payload(ctx, &spec, payload_bytes).0
        }
        Protocol::Openflow => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Openflow(spec)) => spec.clone(),
                _ => OpenflowSpec::default(),
            };
            crate::builders::l3::build_openflow_payload(&spec, payload_bytes).0
        }
        Protocol::Ldp => {
            let base = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ldp(spec)) => spec.clone(),
                _ => LdpSpec::default(),
            };
            let prefix_buf = override_str(overrides, "prefix");
            let spec = LdpSpec {
                lsr_id: override_ip(overrides, "lsrid").or(base.lsr_id),
                label_space: override_u64(overrides, "labelspace")
                    .map(|v| v as u16)
                    .or(base.label_space),
                msg_id: override_u64(overrides, "msgid")
                    .map(|v| v as u32)
                    .or(base.msg_id),
                holdtime: override_u64(overrides, "holdtime")
                    .map(|v| v as u16)
                    .or(base.holdtime),
                label: override_u64(overrides, "label")
                    .map(|v| v as u32)
                    .or(base.label),
                prefix: prefix_buf.as_deref().or(base.prefix),
                status: override_u64(overrides, "status")
                    .map(|v| v as u32)
                    .or(base.status),
                msg_type: base.msg_type,
            };
            crate::builders::l3::build_ldp_payload(ctx, &spec, payload_bytes).0
        }
        Protocol::Bmp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Bmp(spec)) => spec.clone(),
                _ => BmpSpec::default(),
            };
            crate::builders::l3::build_bmp_payload(ctx, &spec, payload_bytes).0
        }
        Protocol::Rpkirtr => {
            let base = match &stmt.protocol_spec {
                Some(ProtocolSpec::Rpkirtr(spec)) => spec.clone(),
                _ => RpkirtrSpec::default(),
            };
            let prefix_buf = override_str(overrides, "prefix");
            let err_msg_buf = override_str(overrides, "errmsg");
            let spec = RpkirtrSpec {
                version: override_u64(overrides, "version")
                    .map(|v| v as u8)
                    .or(base.version),
                session_id: override_u64(overrides, "sessionid")
                    .map(|v| v as u16)
                    .or(base.session_id),
                serial: override_u64(overrides, "serial")
                    .map(|v| v as u32)
                    .or(base.serial),
                flags: override_u64(overrides, "flags")
                    .map(|v| v as u8)
                    .or(base.flags),
                prefix: prefix_buf.as_deref().or(base.prefix),
                max_len: override_u64(overrides, "maxlen")
                    .map(|v| v as u8)
                    .or(base.max_len),
                asn: override_u64(overrides, "asn")
                    .map(|v| v as u32)
                    .or(base.asn),
                refresh: override_u64(overrides, "refresh")
                    .map(|v| v as u32)
                    .or(base.refresh),
                retry: override_u64(overrides, "retry")
                    .map(|v| v as u32)
                    .or(base.retry),
                expire: override_u64(overrides, "expire")
                    .map(|v| v as u32)
                    .or(base.expire),
                err_code: override_u64(overrides, "errcode")
                    .map(|v| v as u16)
                    .or(base.err_code),
                err_msg: err_msg_buf.as_deref().or(base.err_msg),
                pdu_type: base.pdu_type,
            };
            crate::builders::l3::build_rpkirtr_payload(ctx, &spec, payload_bytes).0
        }
        Protocol::Pcep => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Pcep(spec)) => spec.clone(),
                _ => PcepSpec::default(),
            };
            crate::builders::l3::build_pcep_payload(ctx, &spec, payload_bytes).0
        }
        Protocol::Openvpn => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Openvpn(spec)) => spec.clone(),
                _ => OpenvpnSpec::default(),
            };
            crate::builders::l3::build_openvpn_payload(ctx, &spec, payload_bytes).0
        }
        _ => crate::builders::l3::build_ext_l3_stream(stmt, ctx, payload_bytes)?,
    };
    Some((body, is_tcp))
}

/// Attempts to build a complete Ethernet frame for any Layer 2 (`18` protocols), non-stream
/// Layer 3 (`26` protocols covering `ipsec`/`esp` + `25` others), or raw `sctp` statement.
///
/// Returns `None` when `stmt.protocol` is handled by the TCP/UDP/SCTP L7/stream-L3 path.
#[allow(
    clippy::too_many_arguments,
    reason = "threads shared bounded SCTP eviction queue and dynamic binding overrides"
)]
pub(crate) fn try_build_l2_l3_or_sctp_packet(
    stmt: &FrameStatement<'_>,
    dispatch_ctx: &L2L3DispatchContext<'_, '_>,
    src_port: &mut u16,
    dst_port: &mut u16,
    port_slot: Option<&(PortPairKey, bool, bool)>,
    endpoint_ports: &mut HashMap<PortPairKey, EndpointPairPorts>,
    sctp_associations: &mut HashMap<Canonical4Tuple, SctpAssocState>,
    sctp_order: &mut VecDeque<Canonical4Tuple>,
    overrides: &[(&'static str, BoundArg<'_>)],
) -> Option<Result<Vec<u8>, String>> {
    build_l2_l3_or_sctp_inner(
        stmt,
        dispatch_ctx,
        src_port,
        dst_port,
        port_slot,
        endpoint_ports,
        sctp_associations,
        sctp_order,
        overrides,
    )
    .transpose()
}

/// Inner dispatch helper returning `Ok(None)` for protocols routed through the L4/L7 path.
#[allow(
    clippy::too_many_arguments,
    reason = "threads shared bounded SCTP eviction queue and dynamic binding overrides"
)]
fn build_l2_l3_or_sctp_inner(
    stmt: &FrameStatement<'_>,
    dispatch_ctx: &L2L3DispatchContext<'_, '_>,
    src_port: &mut u16,
    dst_port: &mut u16,
    port_slot: Option<&(PortPairKey, bool, bool)>,
    endpoint_ports: &mut HashMap<PortPairKey, EndpointPairPorts>,
    sctp_associations: &mut HashMap<Canonical4Tuple, SctpAssocState>,
    sctp_order: &mut VecDeque<Canonical4Tuple>,
    overrides: &[(&'static str, BoundArg<'_>)],
) -> Result<Option<Vec<u8>>, String> {
    let ctx = dispatch_ctx.wire_ctx;
    let payload_bytes = dispatch_ctx.payload_bytes;
    let src_ip = dispatch_ctx.src_ip;
    let dst_ip = dispatch_ctx.dst_ip;
    let src_mac = dispatch_ctx.src_mac;
    let dst_mac = dispatch_ctx.dst_mac;
    let effective_l3 = dispatch_ctx.effective_l3;

    macro_rules! build_l2_spec {
        ($variant:ident, $builder:path) => {{
            match &stmt.protocol_spec {
                Some(ProtocolSpec::$variant(spec)) => {
                    $builder(ctx, spec, payload_bytes).map_err(err_msg)?
                }
                _ => $builder(ctx, &Default::default(), payload_bytes).map_err(err_msg)?,
            }
        }};
    }

    let emit_raw_ip = |body: &[u8], proto: u8| -> Result<Vec<u8>, String> {
        let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
            payload_bytes
        } else {
            body
        };
        let ip_pkt =
            build_ip_packet(src_ip, dst_ip, proto, effective_l3, eff_body).map_err(err_msg)?;
        Ok(build_ethernet_and_l2(
            src_mac,
            dst_mac,
            &stmt.l2,
            if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
            &ip_pkt,
        ))
    };

    let emit_udp = |target_ip: IpAddr,
                    target_mac: [u8; 6],
                    udp_src_port: u16,
                    udp_dst_port: u16,
                    body: &[u8]|
     -> Result<Vec<u8>, String> {
        build_wire_packet(
            src_ip,
            target_ip,
            src_mac,
            target_mac,
            &stmt.l2,
            effective_l3,
            &stmt.l4,
            false,
            udp_src_port,
            udp_dst_port,
            &stmt.flags,
            dispatch_ctx.final_seq,
            dispatch_ctx.final_ack_num,
            stmt.win,
            stmt.urgent,
            Some(body),
        )
        .map_err(err_msg)
    };

    let emit_frag_udp = |udp_src_port: u16,
                         udp_dst_port: u16,
                         build_inner: &dyn Fn() -> Vec<u8>|
     -> Result<Vec<u8>, String> {
        if effective_l3.frag_offset.unwrap_or(0) > 0 {
            emit_raw_ip(payload_bytes, 17)
        } else {
            let inner = build_inner();
            emit_udp(dst_ip, dst_mac, udp_src_port, udp_dst_port, &inner)
        }
    };

    let packet = match stmt.protocol {
        // Layer 2 protocols (18)
        Protocol::Arp => build_l2_spec!(Arp, crate::builders::l2::build_arp_frame),
        Protocol::Vlan => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Vlan(spec)) => spec.clone(),
                _ => stmt.l2.vlan.clone().unwrap_or_default(),
            };
            crate::builders::l2::build_vlan_frame(ctx, &spec, payload_bytes).map_err(err_msg)?
        }
        Protocol::Qinq => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Qinq(spec)) => spec.clone(),
                _ => stmt.l2.qinq.clone().unwrap_or_default(),
            };
            crate::builders::l2::build_qinq_frame(ctx, &spec, payload_bytes).map_err(err_msg)?
        }
        Protocol::Lldp => build_l2_spec!(Lldp, crate::builders::l2::build_lldp_frame),
        Protocol::Stp => build_l2_spec!(Stp, crate::builders::l2::build_stp_frame),
        Protocol::Lacp => build_l2_spec!(Lacp, crate::builders::l2::build_lacp_frame),
        Protocol::Eapol => build_l2_spec!(Eapol, crate::builders::l2::build_eapol_frame),
        Protocol::Mpls => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mpls(spec)) => spec.clone(),
                _ => stmt.l2.mpls.clone().unwrap_or_default(),
            };
            crate::builders::l2::build_mpls_frame(ctx, &spec, payload_bytes).map_err(err_msg)?
        }
        Protocol::Cdp => build_l2_spec!(Cdp, crate::builders::l2::build_cdp_frame),
        Protocol::Isis => build_l2_spec!(Isis, crate::builders::l2::build_isis_frame),
        Protocol::Macsec => build_l2_spec!(Macsec, crate::builders::l2::build_macsec_frame),
        Protocol::Pfc => build_l2_spec!(Pfc, crate::builders::l2::build_pfc_frame),
        Protocol::Pppoe => build_l2_spec!(Pppoe, crate::builders::l2::build_pppoe_frame),
        Protocol::Nsh => build_l2_spec!(Nsh, crate::builders::l2::build_nsh_frame),
        Protocol::Goose => build_l2_spec!(Goose, crate::builders::l2::build_goose_frame),
        Protocol::Sv => build_l2_spec!(Sv, crate::builders::l2::build_sv_frame),
        Protocol::Profinet => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Profinet(spec)) => spec.clone(),
                _ => ProfinetSpec::default(),
            };
            if stmt.l4.transport == Some(TransportProto::Udp) {
                if dispatch_ctx.src_host.ip.is_none() || dispatch_ctx.dst_host.ip.is_none() {
                    return Err(String::from(
                        "PROFINET over UDP requires hosts with IP addresses",
                    ));
                }
                let pn_payload =
                    crate::builders::l2::build_profinet_payload(ctx, &spec, payload_bytes);
                emit_udp(dst_ip, dst_mac, *src_port, *dst_port, &pn_payload)?
            } else {
                crate::builders::l2::build_profinet_frame(ctx, &spec, payload_bytes)
                    .map_err(err_msg)?
            }
        }
        Protocol::Ethercat => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ethercat(spec)) => spec.clone(),
                _ => EthercatSpec::default(),
            };
            if stmt.l4.transport == Some(TransportProto::Udp) {
                if dispatch_ctx.src_host.ip.is_none() || dispatch_ctx.dst_host.ip.is_none() {
                    return Err(String::from(
                        "EtherCAT over UDP requires hosts with IP addresses",
                    ));
                }
                let ec_payload = crate::builders::l2::build_ethercat_payload(&spec, payload_bytes)
                    .map_err(err_msg)?;
                emit_udp(dst_ip, dst_mac, *src_port, *dst_port, &ec_payload)?
            } else {
                crate::builders::l2::build_ethercat_frame(ctx, &spec, payload_bytes)
                    .map_err(err_msg)?
            }
        }
        Protocol::Cfm => build_l2_spec!(Cfm, crate::builders::l2::build_cfm_frame),
        Protocol::Hsr => build_l2_spec!(Hsr, crate::builders::l2::build_hsr_frame),
        Protocol::Prp => build_l2_spec!(Prp, crate::builders::l2::build_prp_frame),
        Protocol::Mrp => build_l2_spec!(Mrp, crate::builders::l2::build_mrp_frame),
        Protocol::Epl => build_l2_spec!(Epl, crate::builders::l2::build_epl_frame),
        Protocol::Sercosiii => {
            build_l2_spec!(Sercosiii, crate::builders::l2::build_sercosiii_frame)
        }
        Protocol::Gptp => build_l2_spec!(Gptp, crate::builders::l2::build_gptp_frame),
        Protocol::Rtag => build_l2_spec!(Rtag, crate::builders::l2::build_rtag_frame),
        Protocol::Avtp => build_l2_spec!(Avtp, crate::builders::l2::build_avtp_frame),
        Protocol::Mka => build_l2_spec!(Mka, crate::builders::l2::build_mka_frame),
        Protocol::Efmoam => build_l2_spec!(Efmoam, crate::builders::l2::build_efmoam_frame),
        Protocol::Fcoe => build_l2_spec!(Fcoe, crate::builders::l2::build_fcoe_frame),
        Protocol::Fip => build_l2_spec!(Fip, crate::builders::l2::build_fip_frame),
        Protocol::Udld => build_l2_spec!(Udld, crate::builders::l2::build_udld_frame),
        Protocol::Vtp => build_l2_spec!(Vtp, crate::builders::l2::build_vtp_frame),
        Protocol::Dtp => build_l2_spec!(Dtp, crate::builders::l2::build_dtp_frame),
        // Layer 3 / Tunnel / Routing / Security
        Protocol::Icmp => {
            let mut spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Icmp(spec)) => spec.clone(),
                _ => IcmpSpec::default(),
            };
            if let Some(v) = override_u64(overrides, "type") {
                spec.icmp_type = Some(v as u8);
            }
            if let Some(v) = override_u64(overrides, "code") {
                spec.icmp_code = Some(v as u8);
            }
            if let Some(v) = override_u64(overrides, "id") {
                spec.id = Some(v as u16);
            }
            if let Some(v) =
                override_u64(overrides, "icmpseq").or_else(|| override_u64(overrides, "seq"))
            {
                spec.seq = Some(v as u16);
            }
            if let Some(ip) = override_ip(overrides, "gateway") {
                spec.gateway = Some(ip);
            }
            let (mut icmp_body, proto) =
                crate::builders::l3::build_icmp_payload(ctx, &spec, payload_bytes)
                    .map_err(err_msg)?;
            if stmt.l4.bad_checksum && icmp_body.len() >= 4 {
                icmp_body[3] ^= 0x01;
            }
            emit_raw_ip(&icmp_body, proto)?
        }
        Protocol::Ndp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ndp(spec)) => spec.clone(),
                _ => NdpSpec::default(),
            };
            let (ndp_body, target_ip, proto) =
                crate::builders::l3::build_ndp_payload(ctx, &spec, payload_bytes)
                    .map_err(err_msg)?;
            let effective_dst_mac = derive_mac(None, stmt.l2.dst_mac, Some(target_ip), false);
            let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes
            } else {
                &ndp_body
            };
            let ip_pkt = build_ip_packet(src_ip, target_ip, proto, effective_l3, eff_body)
                .map_err(err_msg)?;
            build_ethernet_and_l2(src_mac, effective_dst_mac, &stmt.l2, 0x86DD, &ip_pkt)
        }
        Protocol::Igmp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Igmp(spec)) => spec.clone(),
                _ => IgmpSpec::default(),
            };
            let (igmp_body, target_ip, proto) =
                crate::builders::l3::build_igmp_payload(ctx, &spec, payload_bytes)
                    .map_err(err_msg)?;
            let effective_dst_mac = derive_mac(None, stmt.l2.dst_mac, Some(target_ip), false);
            let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes
            } else {
                &igmp_body
            };
            let ip_pkt = build_ip_packet(src_ip, target_ip, proto, effective_l3, eff_body)
                .map_err(err_msg)?;
            build_ethernet_and_l2(src_mac, effective_dst_mac, &stmt.l2, 0x0800, &ip_pkt)
        }
        Protocol::Mld => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mld(spec)) => spec.clone(),
                _ => MldSpec::default(),
            };
            let (mld_body, target_ip, proto) =
                crate::builders::l3::build_mld_payload(ctx, &spec, payload_bytes)
                    .map_err(err_msg)?;
            let effective_dst_mac = derive_mac(None, stmt.l2.dst_mac, Some(target_ip), false);
            let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes
            } else {
                &mld_body
            };
            let ip_pkt = build_ip_packet(src_ip, target_ip, proto, effective_l3, eff_body)
                .map_err(err_msg)?;
            build_ethernet_and_l2(src_mac, effective_dst_mac, &stmt.l2, 0x86DD, &ip_pkt)
        }
        Protocol::Gre => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Gre(spec)) => spec.clone(),
                _ => GreSpec::default(),
            };
            let (gre_body, proto) =
                crate::builders::l3::build_gre_payload(ctx, &spec, payload_bytes);
            emit_raw_ip(&gre_body, proto)?
        }
        Protocol::Vxlan => emit_frag_udp(*src_port, *dst_port, &|| {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Vxlan(spec)) => spec.clone(),
                _ => VxlanSpec::default(),
            };
            crate::builders::l3::build_vxlan_payload(&spec, payload_bytes).0
        })?,
        Protocol::Geneve => emit_frag_udp(*src_port, *dst_port, &|| {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Geneve(spec)) => spec.clone(),
                _ => GeneveSpec::default(),
            };
            crate::builders::l3::build_geneve_payload(&spec, payload_bytes).0
        })?,
        Protocol::Ipsec | Protocol::Esp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ipsec(spec)) | Some(ProtocolSpec::Esp(spec)) => spec.clone(),
                _ => IpsecSpec::default(),
            };
            let (esp_body, proto) =
                crate::builders::l3::build_ipsec_esp_payload(&spec, payload_bytes);
            emit_raw_ip(&esp_body, proto)?
        }
        Protocol::Ah => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ah(spec)) => spec.clone(),
                _ => AhSpec::default(),
            };
            let (ah_body, proto) =
                crate::builders::l3::build_ipsec_ah_payload(&spec, payload_bytes);
            emit_raw_ip(&ah_body, proto)?
        }
        Protocol::Ikev2 => emit_frag_udp(*src_port, *dst_port, &|| {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ikev2(spec)) => spec.clone(),
                _ => Ikev2Spec::default(),
            };
            crate::builders::l3::build_ikev2_payload(&spec, payload_bytes).0
        })?,
        Protocol::Wireguard => emit_frag_udp(*src_port, *dst_port, &|| {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Wireguard(spec)) => spec.clone(),
                _ => WireguardSpec::default(),
            };
            crate::builders::l3::build_wireguard_payload(&spec, payload_bytes).0
        })?,
        Protocol::Ospf => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ospf(spec)) => spec.clone(),
                _ => OspfSpec::default(),
            };
            let (ospf_body, target_ip, proto) =
                crate::builders::l3::build_ospf_payload(ctx, &spec, payload_bytes);
            let effective_dst_ip = if dst_ip.is_unspecified() || dst_ip.is_multicast() {
                target_ip
            } else {
                dst_ip
            };
            let effective_dst_mac = if effective_dst_ip == dst_ip {
                dst_mac
            } else {
                derive_mac(None, stmt.l2.dst_mac, Some(effective_dst_ip), false)
            };
            let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes
            } else {
                &ospf_body
            };
            let ip_pkt = build_ip_packet(src_ip, effective_dst_ip, proto, effective_l3, eff_body)
                .map_err(err_msg)?;
            build_ethernet_and_l2(
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        }
        Protocol::Rip => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Rip(spec)) => spec.clone(),
                _ => RipSpec::default(),
            };
            let (rip_payload, target_ip, default_port) =
                crate::builders::l3::build_rip_payload(ctx, &spec, payload_bytes);
            let effective_dst_ip = if dst_ip.is_unspecified() || dst_ip.is_multicast() {
                target_ip
            } else {
                dst_ip
            };
            let effective_dst_mac = if effective_dst_ip == dst_ip {
                dst_mac
            } else {
                derive_mac(None, stmt.l2.dst_mac, Some(effective_dst_ip), false)
            };
            let final_src_port = stmt.src_port.unwrap_or(default_port);
            let final_dst_port = stmt.dst_port.unwrap_or(default_port);
            let l4_payload = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                build_udp_datagram_with_opts(
                    src_ip,
                    effective_dst_ip,
                    final_src_port,
                    final_dst_port,
                    &rip_payload,
                    &stmt.l4,
                )
                .map_err(err_msg)?
            };
            let ip_pkt = build_ip_packet(src_ip, effective_dst_ip, 17, effective_l3, &l4_payload)
                .map_err(err_msg)?;
            build_ethernet_and_l2(
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        }
        Protocol::Vrrp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Vrrp(spec)) => spec.clone(),
                _ => VrrpSpec::default(),
            };
            let (vrrp_body, target_ip, proto) =
                crate::builders::l3::build_vrrp_payload(ctx, &spec, payload_bytes);
            let effective_dst_mac = derive_mac(None, stmt.l2.dst_mac, Some(target_ip), false);
            let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes
            } else {
                &vrrp_body
            };
            let ip_pkt = build_ip_packet(src_ip, target_ip, proto, effective_l3, eff_body)
                .map_err(err_msg)?;
            build_ethernet_and_l2(
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        }
        Protocol::Hsrp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Hsrp(spec)) => spec.clone(),
                _ => HsrpSpec::default(),
            };
            let (hsrp_payload, target_ip, default_port) =
                crate::builders::l3::build_hsrp_payload(ctx, &spec, payload_bytes);
            let effective_dst_ip = if dst_ip.is_unspecified() || dst_ip.is_multicast() {
                target_ip
            } else {
                dst_ip
            };
            let effective_dst_mac = if effective_dst_ip == dst_ip {
                dst_mac
            } else {
                derive_mac(None, stmt.l2.dst_mac, Some(effective_dst_ip), false)
            };
            let final_src_port = stmt.src_port.unwrap_or(default_port);
            let final_dst_port = stmt.dst_port.unwrap_or(default_port);
            let l4_payload = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                build_udp_datagram_with_opts(
                    src_ip,
                    effective_dst_ip,
                    final_src_port,
                    final_dst_port,
                    &hsrp_payload,
                    &stmt.l4,
                )
                .map_err(err_msg)?
            };
            let ip_pkt = build_ip_packet(src_ip, effective_dst_ip, 17, effective_l3, &l4_payload)
                .map_err(err_msg)?;
            build_ethernet_and_l2(
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        }
        Protocol::Pim => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Pim(spec)) => spec.clone(),
                _ => PimSpec::default(),
            };
            let (pim_body, target_ip, proto) =
                crate::builders::l3::build_pim_payload(ctx, &spec, payload_bytes);
            let is_mcast = match target_ip {
                IpAddr::V4(v4) => v4.is_multicast(),
                IpAddr::V6(v6) => v6.is_multicast(),
            };
            let effective_dst_mac = if is_mcast {
                derive_mac(None, stmt.l2.dst_mac, Some(target_ip), false)
            } else {
                dst_mac
            };
            let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes
            } else {
                &pim_body
            };
            let ip_pkt = build_ip_packet(src_ip, target_ip, proto, effective_l3, eff_body)
                .map_err(err_msg)?;
            build_ethernet_and_l2(
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        }
        Protocol::Bfd => {
            let (body, dport) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Bfd(spec)) => {
                    crate::builders::l3::build_bfd_payload(spec, payload_bytes)
                }
                _ => crate::builders::l3::build_bfd_payload(&BfdSpec::default(), payload_bytes),
            };
            apply_builder_port_overrides(
                &stmt.protocol,
                dispatch_ctx.src_is_server,
                (stmt.src_port.is_some(), stmt.dst_port.is_some()),
                (None, Some(dport)),
                src_port,
                dst_port,
            );
            writeback_port_slot(endpoint_ports, port_slot, *src_port, *dst_port);
            emit_frag_udp(*src_port, *dst_port, &|| body.clone())?
        }
        Protocol::Ipip => {
            let (body, proto) = {
                let mut spec = match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ipip(spec)) => spec.clone(),
                    _ => IpipSpec::default(),
                };
                if let Some(ip) = override_ip(overrides, "srcip") {
                    spec.src_ip = Some(ip);
                }
                if let Some(ip) = override_ip(overrides, "dstip") {
                    spec.dst_ip = Some(ip);
                }
                crate::builders::l3::build_ipip_payload(ctx, &spec, payload_bytes)
            };
            emit_raw_ip(&body, proto)?
        }
        Protocol::Srv6 => {
            let (body, proto) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Srv6(spec)) => {
                    crate::builders::l3::build_srv6_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    crate::builders::l3::build_srv6_payload(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg)?;
            emit_raw_ip(&body, proto)?
        }
        Protocol::Erspan => {
            let (body, proto) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Erspan(spec)) => {
                    crate::builders::l3::build_erspan_payload(ctx, spec, payload_bytes)
                }
                _ => crate::builders::l3::build_erspan_payload(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            };
            emit_raw_ip(&body, proto)?
        }
        Protocol::Rsvp => {
            let (body, proto) = {
                let mut spec = match &stmt.protocol_spec {
                    Some(ProtocolSpec::Rsvp(spec)) => spec.clone(),
                    _ => RsvpSpec::default(),
                };
                if let Some(ip) = override_ip(overrides, "srcip") {
                    spec.src_ip = Some(ip);
                }
                if let Some(ip) = override_ip(overrides, "dstip") {
                    spec.dst_ip = Some(ip);
                }
                crate::builders::l3::build_rsvp_payload(ctx, &spec, payload_bytes)
            };
            emit_raw_ip(&body, proto)?
        }
        Protocol::L2tp => {
            let (body, use_ip_115, _dport) = match &stmt.protocol_spec {
                Some(ProtocolSpec::L2tp(spec)) => {
                    crate::builders::l3::build_l2tp_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    crate::builders::l3::build_l2tp_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            if use_ip_115 {
                emit_raw_ip(&body, 115)?
            } else {
                emit_udp(dst_ip, dst_mac, *src_port, *dst_port, &body)?
            }
        }
        Protocol::Lisp => {
            let (body, dport) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Lisp(spec)) => {
                    crate::builders::l3::build_lisp_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    crate::builders::l3::build_lisp_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            apply_builder_port_overrides(
                &stmt.protocol,
                dispatch_ctx.src_is_server,
                (stmt.src_port.is_some(), stmt.dst_port.is_some()),
                (None, Some(dport)),
                src_port,
                dst_port,
            );
            writeback_port_slot(endpoint_ports, port_slot, *src_port, *dst_port);
            emit_udp(dst_ip, dst_mac, *src_port, *dst_port, &body)?
        }
        Protocol::Glbp => {
            let (body, target_ip, default_port) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Glbp(spec)) => {
                    crate::builders::l3::build_glbp_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    crate::builders::l3::build_glbp_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            let effective_dst_ip = if dst_ip.is_unspecified() || dst_ip.is_multicast() {
                target_ip
            } else {
                dst_ip
            };
            let effective_dst_mac = if effective_dst_ip == dst_ip {
                dst_mac
            } else {
                derive_mac(None, stmt.l2.dst_mac, Some(effective_dst_ip), false)
            };
            let final_src_port = stmt.src_port.unwrap_or(default_port);
            let final_dst_port = stmt.dst_port.unwrap_or(default_port);
            emit_udp(
                effective_dst_ip,
                effective_dst_mac,
                final_src_port,
                final_dst_port,
                &body,
            )?
        }
        Protocol::Gtpu => {
            let (body, _dport) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Gtpu(spec)) => {
                    crate::builders::l3::build_gtpu_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    crate::builders::l3::build_gtpu_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            emit_udp(dst_ip, dst_mac, *src_port, *dst_port, &body)?
        }
        Protocol::Eigrp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Eigrp(spec)) => spec.clone(),
                _ => EigrpSpec::default(),
            };
            let (eigrp_body, target_ip, proto) =
                crate::builders::l3::build_eigrp_payload(ctx, &spec, payload_bytes);
            let effective_dst_ip = if dst_ip.is_unspecified() || dst_ip.is_multicast() {
                target_ip
            } else {
                dst_ip
            };
            let effective_dst_mac = if effective_dst_ip == dst_ip {
                dst_mac
            } else {
                derive_mac(None, stmt.l2.dst_mac, Some(effective_dst_ip), false)
            };
            let eff_body = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes
            } else {
                &eigrp_body
            };
            let ip_pkt = build_ip_packet(src_ip, effective_dst_ip, proto, effective_l3, eff_body)
                .map_err(err_msg)?;
            build_ethernet_and_l2(
                src_mac,
                effective_dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        }
        Protocol::Nhrp => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Nhrp(spec)) => spec.clone(),
                _ => NhrpSpec::default(),
            };
            let (body, proto) = crate::builders::l3::build_nhrp_payload(ctx, &spec, payload_bytes);
            emit_raw_ip(&body, proto)?
        }
        Protocol::Babel => {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Babel(spec)) => spec.clone(),
                _ => BabelSpec::default(),
            };
            let (body, target_ip, _dport) =
                crate::builders::l3::build_babel_payload(ctx, &spec, payload_bytes);
            let effective_dst_ip = if dst_ip.is_unspecified() || dst_ip.is_multicast() {
                target_ip
            } else {
                dst_ip
            };
            let effective_dst_mac = if effective_dst_ip == dst_ip {
                dst_mac
            } else {
                derive_mac(None, stmt.l2.dst_mac, Some(effective_dst_ip), false)
            };
            emit_udp(
                effective_dst_ip,
                effective_dst_mac,
                *src_port,
                *dst_port,
                &body,
            )?
        }
        Protocol::Capwap => {
            let (body, dport) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Capwap(spec)) => {
                    crate::builders::l3::build_capwap_payload(spec, payload_bytes)
                }
                _ => {
                    crate::builders::l3::build_capwap_payload(&CapwapSpec::default(), payload_bytes)
                }
            };
            apply_builder_port_overrides(
                &stmt.protocol,
                dispatch_ctx.src_is_server,
                (stmt.src_port.is_some(), stmt.dst_port.is_some()),
                (None, Some(dport)),
                src_port,
                dst_port,
            );
            writeback_port_slot(endpoint_ports, port_slot, *src_port, *dst_port);
            emit_frag_udp(*src_port, *dst_port, &|| body.clone())?
        }
        Protocol::Openvpn
            if !matches!(
                stmt.l4.transport,
                Some(TransportProto::Tcp | TransportProto::Sctp)
            ) =>
        {
            emit_frag_udp(*src_port, *dst_port, &|| {
                let spec = match &stmt.protocol_spec {
                    Some(ProtocolSpec::Openvpn(spec)) => spec.clone(),
                    _ => OpenvpnSpec::default(),
                };
                crate::builders::l3::build_openvpn_payload(ctx, &spec, payload_bytes).0
            })?
        }
        Protocol::Lspping => emit_frag_udp(*src_port, *dst_port, &|| {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Lspping(spec)) => spec.clone(),
                _ => LsppingSpec::default(),
            };
            crate::builders::l3::build_lspping_payload(ctx, &spec, payload_bytes).0
        })?,
        Protocol::Teredo => emit_frag_udp(*src_port, *dst_port, &|| {
            let spec = match &stmt.protocol_spec {
                Some(ProtocolSpec::Teredo(spec)) => spec.clone(),
                _ => TeredoSpec::default(),
            };
            crate::builders::l3::build_teredo_payload(ctx, &spec, payload_bytes).0
        })?,
        // Layer 4 raw SCTP transport
        Protocol::Sctp => {
            let l4_payload = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                let mut ctx_ports = ctx.clone();
                ctx_ports.src_port = *src_port;
                ctx_ports.dst_port = *dst_port;
                let mut spec = match &stmt.protocol_spec {
                    Some(ProtocolSpec::Sctp(spec)) => spec.clone(),
                    _ => stmt.l4.sctp_params.clone().unwrap_or_default(),
                };
                if let Some(v) = override_u64(overrides, "vtag") {
                    spec.vtag = Some(v as u32);
                }
                if let Some(v) = override_u64(overrides, "stream") {
                    spec.stream = Some(v as u16);
                }
                if let Some(v) = override_u64(overrides, "ssn") {
                    spec.ssn = Some(v as u16);
                }
                if let Some(v) = override_u64(overrides, "ppid") {
                    spec.ppid = Some(v as u32);
                }
                let chunk_norm = spec
                    .chunk
                    .as_deref()
                    .unwrap_or("init")
                    .to_ascii_lowercase()
                    .replace(['_', '-'], "");
                let (assoc_key, is_assoc_forward) =
                    canonical_4tuple((src_ip, *src_port), (dst_ip, *dst_port));
                match chunk_norm.as_str() {
                    "initack" | "cookieack" => {
                        let seeded_vtag = spec.vtag.filter(|&v| v != 0).unwrap_or(0x1234_5678);
                        if !sctp_associations.contains_key(&assoc_key) {
                            evict_sctp_associations(sctp_associations, sctp_order);
                            sctp_order.push_back(assoc_key);
                        }
                        let assoc = sctp_associations
                            .entry(assoc_key)
                            .or_insert(SctpAssocState {
                                vtag: seeded_vtag,
                                tsn1: 1000,
                                tsn2: 1000,
                                sent1: false,
                                sent2: false,
                            });
                        assoc.vtag = seeded_vtag;
                        if chunk_norm == "cookieack" && spec.vtag.is_none() {
                            spec.vtag = Some(assoc.vtag);
                        }
                    }
                    "data" => {
                        if !sctp_associations.contains_key(&assoc_key) {
                            evict_sctp_associations(sctp_associations, sctp_order);
                            sctp_order.push_back(assoc_key);
                        }
                        let assoc = sctp_associations
                            .entry(assoc_key)
                            .or_insert(SctpAssocState {
                                vtag: 0x1234_5678,
                                tsn1: 1000,
                                tsn2: 1000,
                                sent1: false,
                                sent2: false,
                            });
                        if let Some(vtag_override) = spec.vtag {
                            assoc.vtag = vtag_override;
                        } else if assoc.vtag != 0 {
                            spec.vtag = Some(assoc.vtag);
                        }
                        let (sender_tsn, sender_sent) = if is_assoc_forward {
                            (&mut assoc.tsn1, &mut assoc.sent1)
                        } else {
                            (&mut assoc.tsn2, &mut assoc.sent2)
                        };
                        let resolved_tsn = if let Some(explicit_tsn) = stmt.seq {
                            let next_tsn = explicit_tsn.wrapping_add(1);
                            if !*sender_sent {
                                *sender_tsn = next_tsn;
                                *sender_sent = true;
                            } else {
                                *sender_tsn = modular_seq_max(*sender_tsn, next_tsn);
                            }
                            explicit_tsn
                        } else {
                            let current_tsn = *sender_tsn;
                            *sender_tsn = current_tsn.wrapping_add(1);
                            *sender_sent = true;
                            current_tsn
                        };
                        ctx_ports.seq = Some(resolved_tsn);
                    }
                    "init" => {}
                    _ => {
                        if spec.vtag.is_none()
                            && let Some(assoc) = sctp_associations.get(&assoc_key)
                            && assoc.vtag != 0
                        {
                            spec.vtag = Some(assoc.vtag);
                        }
                    }
                }
                let (sctp_pkt, _proto) =
                    crate::builders::l4::build_sctp_payload(&ctx_ports, &spec, payload_bytes)
                        .map_err(err_msg)?;
                sctp_pkt
            };
            emit_raw_ip(&l4_payload, 132)?
        }
        // Layer 4 raw DCCP transport
        Protocol::Dccp => {
            let mut merged = match &stmt.protocol_spec {
                Some(ProtocolSpec::Dccp(dccp_spec)) => dccp_spec.clone(),
                _ => DccpSpec::default(),
            };
            if merged.seq.is_none() {
                merged.seq = stmt.l4.dccp_seq48.or_else(|| stmt.seq.map(u64::from));
            }
            if merged.ack_num.is_none() {
                merged.ack_num = stmt.l4.dccp_ack48.or_else(|| stmt.ack_num.map(u64::from));
            }
            if merged.ccval.is_none() {
                merged.ccval = stmt.l4.ccval;
            }
            if merged.cscov.is_none() {
                merged.cscov = stmt.l4.cscov;
            }
            let has_any_field = merged.pkt_type.is_some()
                || merged.service_code.is_some()
                || merged.seq.is_some()
                || merged.ack_num.is_some()
                || merged.ccval.is_some()
                || merged.cscov.is_some()
                || merged.reset_code.is_some();
            let l4_payload = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                crate::builders::l4::build_dccp_payload(
                    src_ip,
                    dst_ip,
                    *src_port,
                    *dst_port,
                    stmt.l4.bad_checksum,
                    has_any_field.then_some(&merged),
                    payload_bytes,
                )
                .map_err(err_msg)?
            };
            emit_raw_ip(&l4_payload, crate::builders::l4::DCCP_IP_PROTO)?
        }
        // Layer 4 raw UDP-Lite transport
        Protocol::Udplite => {
            let coverage = match &stmt.protocol_spec {
                Some(ProtocolSpec::Udplite(udplite_spec)) => {
                    udplite_spec.coverage.or(stmt.l4.coverage).unwrap_or(0)
                }
                _ => stmt.l4.coverage.unwrap_or(0),
            };
            let l4_payload = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                crate::builders::l4::build_udplite_payload(
                    src_ip,
                    dst_ip,
                    *src_port,
                    *dst_port,
                    coverage,
                    stmt.l4.bad_checksum,
                    payload_bytes,
                )
                .map_err(err_msg)?
            };
            emit_raw_ip(&l4_payload, crate::builders::l4::UDPLITE_IP_PROTO)?
        }
        _ => {
            if let Some(res) = crate::builders::l2::try_build_ext_l2(
                stmt,
                ctx,
                payload_bytes,
                *src_port,
                *dst_port,
                dispatch_ctx.final_seq,
                dispatch_ctx.final_ack_num,
            ) {
                res?
            } else if let Some(res) = crate::builders::l3::try_build_ext_l3_packet(
                stmt,
                ctx,
                payload_bytes,
                *src_port,
                *dst_port,
                dispatch_ctx.final_seq,
                dispatch_ctx.final_ack_num,
            ) {
                res?
            } else {
                return Ok(None);
            }
        }
    };

    Ok(Some(packet))
}
