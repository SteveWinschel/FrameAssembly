//! Alphabetical dispatch shard (`a`–`m`) for raw-IP and UDP Layer 3 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::backend::err_msg;
use crate::builders::WireContext;
use crate::packet::{build_ethernet_and_l2, build_ip_packet, build_wire_packet};
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to build a complete Ethernet frame for a raw-IP or UDP Layer 3 protocol in this shard.
#[inline(never)]
pub(super) fn try_build_l3_ip_a_m(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
    src_port: u16,
    dst_port: u16,
    seq: Option<u32>,
    ack_num: Option<u32>,
) -> Option<Result<Vec<u8>, String>> {
    match stmt.protocol {
        Protocol::Aggfrag => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Aggfrag(spec)) => {
                        super::aggfrag::build_aggfrag_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::aggfrag::build_aggfrag_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 144, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Amt => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Amt(spec)) => {
                    super::amt::build_amt_payload(ctx, spec, payload_bytes)
                }
                _ => super::amt::build_amt_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 2268 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Aodv => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Aodv(spec)) => {
                    super::aodv::build_aodv_payload(ctx, spec, payload_bytes)
                }
                _ => super::aodv::build_aodv_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 654 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Arubaadp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Arubaadp(spec)) => {
                    super::arubaadp::build_arubaadp_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    super::arubaadp::build_arubaadp_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            let target_port = if dst_port == 0 { 8200 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Asap => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Asap(spec)) => {
                    super::asap::build_asap_payload(ctx, spec, payload_bytes)
                }
                _ => super::asap::build_asap_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 3863 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Autorp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Autorp(spec)) => {
                    super::autorp::build_autorp_payload(ctx, spec, payload_bytes)
                }
                _ => super::autorp::build_autorp_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 496 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Ax25 => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ax25(spec)) => {
                    super::ax25::build_ax25_payload(ctx, spec, payload_bytes)
                }
                _ => super::ax25::build_ax25_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 93, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Ax4000ip => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ax4000ip(spec)) => {
                        super::ax4000ip::build_ax4000ip_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ax4000ip::build_ax4000ip_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 173, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ayiya => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ayiya(spec)) => {
                    super::ayiya::build_ayiya_payload(ctx, spec, payload_bytes)
                }
                _ => super::ayiya::build_ayiya_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 5072 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Batgw => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Batgw(spec)) => {
                    super::batgw::build_batgw_payload(ctx, spec, payload_bytes)
                }
                _ => super::batgw::build_batgw_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 4306 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Batman => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Batman(spec)) => {
                    super::batman::build_batman_payload(ctx, spec, payload_bytes)
                }
                _ => super::batman::build_batman_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 4305 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Batvis => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Batvis(spec)) => {
                    super::batvis::build_batvis_payload(ctx, spec, payload_bytes)
                }
                _ => super::batvis::build_batvis_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 4307 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Cbt => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Cbt(spec)) => {
                        super::cbt::build_cbt_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::cbt::build_cbt_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 7, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Chaos => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Chaos(spec)) => {
                        super::chaos::build_chaos_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::chaos::build_chaos_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 16, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Cltp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Cltp(spec)) => {
                        super::cltp::build_cltp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::cltp::build_cltp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 29, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Cpha => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Cpha(spec)) => {
                    super::cpha::build_cpha_payload(ctx, spec, payload_bytes)
                }
                _ => super::cpha::build_cpha_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 8116 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Dsr => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Dsr(spec)) => {
                    super::dsr::build_dsr_payload(ctx, spec, payload_bytes)
                }
                _ => super::dsr::build_dsr_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 48, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Dvmrp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Dvmrp(spec)) => {
                    super::dvmrp::build_dvmrp_payload(ctx, spec, payload_bytes)
                }
                _ => super::dvmrp::build_dvmrp_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 2, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Egp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Egp(spec)) => {
                        super::egp::build_egp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::egp::build_egp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 8, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Etherip => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Etherip(spec)) => {
                    super::etherip::build_etherip_payload(ctx, spec, payload_bytes)
                }
                _ => super::etherip::build_etherip_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 97, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Ethoverip => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ethoverip(spec)) => {
                    super::ethoverip::build_ethoverip_payload(ctx, spec, payload_bytes)
                }
                _ => super::ethoverip::build_ethoverip_payload(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 143, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Fcipproto => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Fcipproto(spec)) => {
                        super::fcipproto::build_fcipproto_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::fcipproto::build_fcipproto_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 133, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ggp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ggp(spec)) => {
                        super::ggp::build_ggp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ggp::build_ggp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 3, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Gue => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Gue(spec)) => {
                    super::gue::build_gue_payload(ctx, spec, payload_bytes)
                }
                _ => super::gue::build_gue_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 6080 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Hip => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Hip(spec)) => {
                    super::hip::build_hip_payload(ctx, spec, payload_bytes)
                }
                _ => super::hip::build_hip_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 139, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Hmp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Hmp(spec)) => {
                        super::hmp::build_hmp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::hmp::build_hmp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 20, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Homa => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Homa(spec)) => {
                        super::homa::build_homa_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::homa::build_homa_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 146, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Hopopt => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Hopopt(spec)) => {
                        super::hopopt::build_hopopt_payload(ctx, spec, payload_bytes)
                    }
                    _ => {
                        super::hopopt::build_hopopt_payload(ctx, &Default::default(), payload_bytes)
                    }
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 0, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Idpr => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Idpr(spec)) => {
                        super::idpr::build_idpr_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::idpr::build_idpr_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 35, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Idprcmtp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Idprcmtp(spec)) => {
                        super::idprcmtp::build_idprcmtp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::idprcmtp::build_idprcmtp_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 38, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Idrp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Idrp(spec)) => {
                        super::idrp::build_idrp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::idrp::build_idrp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 45, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ifmp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ifmp(spec)) => {
                        super::ifmp::build_ifmp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ifmp::build_ifmp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 101, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Igap => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Igap(spec)) => {
                        super::igap::build_igap_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::igap::build_igap_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 2, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Igrp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Igrp(spec)) => {
                    super::igrp::build_igrp_payload(ctx, spec, payload_bytes)
                }
                _ => super::igrp::build_igrp_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 9, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Il => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Il(spec)) => {
                        super::il::build_il_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::il::build_il_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 40, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ilnp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ilnp(spec)) => {
                        super::ilnp::build_ilnp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ilnp::build_ilnp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 60, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ipcomp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ipcomp(spec)) => {
                    super::ipcomp::build_ipcomp_payload(ctx, spec, payload_bytes)
                }
                _ => super::ipcomp::build_ipcomp_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 108, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Ipv6frag => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ipv6frag(spec)) => {
                        super::ipv6frag::build_ipv6frag_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ipv6frag::build_ipv6frag_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 44, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ipv6nonxt => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ipv6nonxt(spec)) => {
                        super::ipv6nonxt::build_ipv6nonxt_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ipv6nonxt::build_ipv6nonxt_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 59, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ipv6opts => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ipv6opts(spec)) => {
                        super::ipv6opts::build_ipv6opts_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ipv6opts::build_ipv6opts_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 60, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ipv6route => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ipv6route(spec)) => {
                        super::ipv6route::build_ipv6route_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ipv6route::build_ipv6route_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 43, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Ipxinip => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ipxinip(spec)) => {
                        super::ipxinip::build_ipxinip_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ipxinip::build_ipxinip_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 111, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Irtp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Irtp(spec)) => {
                        super::irtp::build_irtp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::irtp::build_irtp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 28, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Isakmp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Isakmp(spec)) => {
                    super::isakmp::build_isakmp_payload(ctx, spec, payload_bytes)
                }
                _ => super::isakmp::build_isakmp_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 500 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Isisipv4 => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Isisipv4(spec)) => {
                        super::isisipv4::build_isisipv4_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::isisipv4::build_isisipv4_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 124, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Isotp4 => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Isotp4(spec)) => {
                        super::isotp4::build_isotp4_payload(ctx, spec, payload_bytes)
                    }
                    _ => {
                        super::isotp4::build_isotp4_payload(ctx, &Default::default(), payload_bytes)
                    }
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 29, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Jmirror => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Jmirror(spec)) => {
                    super::jmirror::build_jmirror_payload(ctx, spec, payload_bytes)
                }
                _ => super::jmirror::build_jmirror_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 30030 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Mactelnet => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mactelnet(spec)) => {
                    super::mactelnet::build_mactelnet_payload(ctx, spec, payload_bytes)
                }
                _ => super::mactelnet::build_mactelnet_payload(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            };
            let target_port = if dst_port == 0 { 20561 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Manet => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Manet(spec)) => {
                        super::manet::build_manet_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::manet::build_manet_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 138, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Mip => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mip(spec)) => {
                    super::mip::build_mip_payload(ctx, spec, payload_bytes)
                }
                _ => super::mip::build_mip_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 434 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Mipv6 => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mipv6(spec)) => {
                    super::mipv6::build_mipv6_payload(ctx, spec, payload_bytes)
                }
                _ => super::mipv6::build_mipv6_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 135, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Mndp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mndp(spec)) => {
                    super::mndp::build_mndp_payload(ctx, spec, payload_bytes)
                }
                _ => super::mndp::build_mndp_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 5678 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Mobile => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Mobile(spec)) => {
                        super::mobile::build_mobile_payload(ctx, spec, payload_bytes)
                    }
                    _ => {
                        super::mobile::build_mobile_payload(ctx, &Default::default(), payload_bytes)
                    }
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 55, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Mplsinip => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplsinip(spec)) => {
                    super::mplsinip::build_mplsinip_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    super::mplsinip::build_mplsinip_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 137, ctx.l3, &body) {
                Ok(p) => p,
                Err(e) => return Some(Err(err_msg(e))),
            };
            let et = if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD };
            Some(Ok(build_ethernet_and_l2(
                ctx.src_mac,
                dst_mac,
                &stmt.l2,
                et,
                &ip_pkt,
            )))
        }
        Protocol::Mplsinudp => {
            let (body, eff_src_port) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplsinudp(spec)) => (
                    super::mplsinudp::build_mplsinudp_payload(ctx, spec, payload_bytes),
                    if stmt.src_port.is_none() {
                        spec.entropyport.unwrap_or(src_port)
                    } else {
                        src_port
                    },
                ),
                _ => (
                    super::mplsinudp::build_mplsinudp_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                    src_port,
                ),
            };
            let target_port = if dst_port == 0 { 6635 } else { dst_port };
            Some(
                build_wire_packet(
                    ctx.src_ip,
                    ctx.dst_ip,
                    ctx.src_mac,
                    ctx.dst_mac,
                    &stmt.l2,
                    ctx.l3,
                    &stmt.l4,
                    false,
                    eff_src_port,
                    target_port,
                    &stmt.flags,
                    seq,
                    ack_num,
                    stmt.win,
                    stmt.urgent,
                    Some(&body),
                )
                .map_err(err_msg),
            )
        }
        Protocol::Msnip => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Msnip(spec)) => {
                        super::msnip::build_msnip_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::msnip::build_msnip_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 2, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Mtp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Mtp(spec)) => {
                        super::mtp::build_mtp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::mtp::build_mtp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 92, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        Protocol::Mux => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Mux(spec)) => {
                        super::mux::build_mux_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::mux::build_mux_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 18, ctx.l3, &body)
                    .map(|ip_pkt| {
                        build_ethernet_and_l2(
                            ctx.src_mac,
                            ctx.dst_mac,
                            &stmt.l2,
                            if ctx.src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                            &ip_pkt,
                        )
                    })
                    .map_err(err_msg),
            )
        }
        _ => None,
    }
}
