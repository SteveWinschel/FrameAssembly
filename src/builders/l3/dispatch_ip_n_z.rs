//! Alphabetical dispatch shard (`n`–`z`) for raw-IP and UDP Layer 3 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::backend::err_msg;
use crate::builders::WireContext;
use crate::packet::{build_ethernet_and_l2, build_ip_packet, build_wire_packet};
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// Attempts to build a complete Ethernet frame for a raw-IP or UDP Layer 3 protocol in this shard.
#[inline(never)]
pub(super) fn try_build_l3_ip_n_z(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
    src_port: u16,
    dst_port: u16,
    seq: Option<u32>,
    ack_num: Option<u32>,
) -> Option<Result<Vec<u8>, String>> {
    match stmt.protocol {
        Protocol::Ncs => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ncs(spec)) => {
                        super::ncs::build_ncs_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ncs::build_ncs_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 224, ctx.l3, &body)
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
        Protocol::Netblt => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Netblt(spec)) => {
                        super::netblt::build_netblt_payload(ctx, spec, payload_bytes)
                    }
                    _ => {
                        super::netblt::build_netblt_payload(ctx, &Default::default(), payload_bytes)
                    }
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 30, ctx.l3, &body)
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
        Protocol::Norm => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Norm(spec)) => {
                    super::norm::build_norm_payload(ctx, spec, payload_bytes)
                }
                _ => super::norm::build_norm_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 44119 } else { dst_port };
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
        Protocol::Nvgre => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Nvgre(spec)) => {
                        super::nvgre::build_nvgre_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::nvgre::build_nvgre_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 47, ctx.l3, &body)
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
        Protocol::Nvp2 => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Nvp2(spec)) => {
                        super::nvp2::build_nvp2_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::nvp2::build_nvp2_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 11, ctx.l3, &body)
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
        Protocol::Olsr => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Olsr(spec)) => {
                    super::olsr::build_olsr_payload(ctx, spec, payload_bytes)
                }
                _ => super::olsr::build_olsr_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 698 } else { dst_port };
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
        Protocol::Papi => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Papi(spec)) => {
                    super::papi::build_papi_payload(ctx, spec, payload_bytes)
                }
                _ => super::papi::build_papi_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 8211 } else { dst_port };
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
        Protocol::Pgm => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Pgm(spec)) => {
                    super::pgm::build_pgm_payload(ctx, spec, payload_bytes)
                }
                _ => super::pgm::build_pgm_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 113, ctx.l3, &body) {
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
        Protocol::Ple => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Ple(spec)) => {
                        super::ple::build_ple_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::ple::build_ple_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 147, ctx.l3, &body)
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
        Protocol::Portcontrol => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Portcontrol(spec)) => {
                    super::portcontrol::build_portcontrol_payload(ctx, spec, payload_bytes)
                }
                _ => super::portcontrol::build_portcontrol_payload(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            };
            let target_port = if dst_port == 0 { 5351 } else { dst_port };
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
        Protocol::Pup => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Pup(spec)) => {
                        super::pup::build_pup_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::pup::build_pup_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 12, ctx.l3, &body)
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
        Protocol::Rawip => {
            let (proto, body) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Rawip(spec)) => (
                    spec.proto.unwrap_or(253),
                    super::rawip::build_rawip_payload(ctx, spec, payload_bytes),
                ),
                _ => (
                    253,
                    super::rawip::build_rawip_payload(ctx, &Default::default(), payload_bytes),
                ),
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, proto, ctx.l3, &body)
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
        Protocol::Rfc1241encap => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Rfc1241encap(spec)) => {
                        super::rfc1241encap::build_rfc1241encap_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::rfc1241encap::build_rfc1241encap_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 98, ctx.l3, &body)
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
        Protocol::Rfc908rdp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Rfc908rdp(spec)) => {
                        super::rfc908rdp::build_rfc908rdp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::rfc908rdp::build_rfc908rdp_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 27, ctx.l3, &body)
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
        Protocol::Rgmp => {
            let (body, use_mcast, force_ttl1) = match &stmt.protocol_spec {
                Some(ProtocolSpec::Rgmp(spec)) => (
                    super::rgmp::build_rgmp_payload(ctx, spec, payload_bytes),
                    spec.mcastdst != Some(false),
                    spec.ttlone == Some(true),
                ),
                _ => (
                    super::rgmp::build_rgmp_payload(ctx, &Default::default(), payload_bytes),
                    true,
                    false,
                ),
            };
            let dst_ip = if use_mcast
                && ctx.dst_ip.is_ipv4()
                && !matches!(ctx.dst_ip, IpAddr::V4(v4) if v4.is_multicast())
            {
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 25))
            } else {
                ctx.dst_ip
            };
            let dst_mac =
                if ctx.l2.dst_mac.is_none() && dst_ip == IpAddr::V4(Ipv4Addr::new(224, 0, 0, 25)) {
                    [0x01, 0x00, 0x5E, 0x00, 0x00, 0x19]
                } else {
                    ctx.dst_mac
                };
            let mut l3_eff = ctx.l3.clone();
            if force_ttl1 && l3_eff.ttl.is_none() {
                l3_eff.ttl = Some(1);
            }
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 2, &l3_eff, &body) {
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
        Protocol::Rohcinip => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Rohcinip(spec)) => {
                        super::rohcinip::build_rohcinip_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::rohcinip::build_rohcinip_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 142, ctx.l3, &body)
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
        Protocol::Rsvpe2ei => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Rsvpe2ei(spec)) => {
                        super::rsvpe2ei::build_rsvpe2ei_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::rsvpe2ei::build_rsvpe2ei_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 134, ctx.l3, &body)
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
        Protocol::Scps => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Scps(spec)) => {
                        super::scps::build_scps_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::scps::build_scps_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 105, ctx.l3, &body)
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
        Protocol::Sdrp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Sdrp(spec)) => {
                        super::sdrp::build_sdrp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::sdrp::build_sdrp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 42, ctx.l3, &body)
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
        Protocol::Shim6 => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Shim6(spec)) => {
                    super::shim6::build_shim6_payload(ctx, spec, payload_bytes)
                }
                _ => super::shim6::build_shim6_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 140, ctx.l3, &body) {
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
        Protocol::Sixlowpaneth => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Sixlowpaneth(spec)) => {
                    super::sixlowpaneth::build_sixlowpaneth_frame(ctx, spec, payload_bytes)
                }
                _ => super::sixlowpaneth::build_sixlowpaneth_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Skipproto => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Skipproto(spec)) => {
                        super::skipproto::build_skipproto_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::skipproto::build_skipproto_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 57, ctx.l3, &body)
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
        Protocol::Sscopmce => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Sscopmce(spec)) => {
                        super::sscopmce::build_sscopmce_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::sscopmce::build_sscopmce_payload(
                        ctx,
                        &Default::default(),
                        payload_bytes,
                    ),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 128, ctx.l3, &body)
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
        Protocol::St2 => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::St2(spec)) => {
                        super::st2::build_st2_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::st2::build_st2_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 5, ctx.l3, &body)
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
        Protocol::Swipe => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Swipe(spec)) => {
                        super::swipe::build_swipe_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::swipe::build_swipe_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 53, ctx.l3, &body)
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
        Protocol::Udpencap => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Udpencap(spec)) => {
                    super::udpencap::build_udpencap_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    super::udpencap::build_udpencap_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            let target_port = if dst_port == 0 { 4500 } else { dst_port };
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
        Protocol::Vinesfrp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Vinesfrp(spec)) => {
                    super::vinesfrp::build_vinesfrp_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    super::vinesfrp::build_vinesfrp_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 83, ctx.l3, &body) {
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
        Protocol::Vmtp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Vmtp(spec)) => {
                        super::vmtp::build_vmtp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::vmtp::build_vmtp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 81, ctx.l3, &body)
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
        Protocol::Vxlangpe => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Vxlangpe(spec)) => {
                    super::vxlangpe::build_vxlangpe_payload(ctx, spec, payload_bytes)
                }
                _ => {
                    super::vxlangpe::build_vxlangpe_payload(ctx, &Default::default(), payload_bytes)
                }
            };
            let target_port = if dst_port == 0 { 4790 } else { dst_port };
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
        Protocol::Wccp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Wccp(spec)) => {
                    super::wccp::build_wccp_payload(ctx, spec, payload_bytes)
                }
                _ => super::wccp::build_wccp_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 2048 } else { dst_port };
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
        Protocol::Wesp => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Wesp(spec)) => {
                        super::wesp::build_wesp_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::wesp::build_wesp_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 141, ctx.l3, &body)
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
        Protocol::Wlccp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Wlccp(spec)) => {
                    super::wlccp::build_wlccp_payload(ctx, spec, payload_bytes)
                }
                _ => super::wlccp::build_wlccp_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 2887 } else { dst_port };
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
        Protocol::Xip => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Xip(spec)) => {
                    super::xip::build_xip_frame(ctx, spec, payload_bytes)
                }
                _ => super::xip::build_xip_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Xnet => {
            let body = if ctx.l3.frag_offset.unwrap_or(0) > 0 {
                payload_bytes.to_vec()
            } else {
                match &stmt.protocol_spec {
                    Some(ProtocolSpec::Xnet(spec)) => {
                        super::xnet::build_xnet_payload(ctx, spec, payload_bytes)
                    }
                    _ => super::xnet::build_xnet_payload(ctx, &Default::default(), payload_bytes),
                }
            };
            Some(
                build_ip_packet(ctx.src_ip, ctx.dst_ip, 15, ctx.l3, &body)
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
        Protocol::Xtp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Xtp(spec)) => {
                    super::xtp::build_xtp_payload(ctx, spec, payload_bytes)
                }
                _ => super::xtp::build_xtp_payload(ctx, &Default::default(), payload_bytes),
            };
            let dst_ip = ctx.dst_ip;
            let dst_mac = ctx.dst_mac;
            let ip_pkt = match build_ip_packet(ctx.src_ip, dst_ip, 36, ctx.l3, &body) {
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
        _ => None,
    }
}
