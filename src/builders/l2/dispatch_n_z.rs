//! Alphabetical dispatch shard (`n`–`z`) for extended Layer 2 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::backend::err_msg;
use crate::builders::WireContext;
use crate::packet::build_wire_packet;
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to build a complete Ethernet frame for this Layer 2 protocol shard.
#[inline(never)]
pub(super) fn try_build_l2_n_z(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
    src_port: u16,
    dst_port: u16,
    seq: Option<u32>,
    ack_num: Option<u32>,
) -> Option<Result<Vec<u8>, String>> {
    match stmt.protocol {
        Protocol::Nbfcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Nbfcp(spec)) => {
                    super::nbfcp::build_nbfcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::nbfcp::build_nbfcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ncsi => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ncsi(spec)) => {
                    super::ncsi::build_ncsi_frame(ctx, spec, payload_bytes)
                }
                _ => super::ncsi::build_ncsi_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Netbiosllc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Netbiosllc(spec)) => {
                    super::netbiosllc::build_netbiosllc_frame(ctx, spec, payload_bytes)
                }
                _ => super::netbiosllc::build_netbiosllc_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Nsrp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Nsrp(spec)) => {
                    super::nsrp::build_nsrp_frame(ctx, spec, payload_bytes)
                }
                _ => super::nsrp::build_nsrp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ntscf => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ntscf(spec)) => {
                    super::ntscf::build_ntscf_frame(ctx, spec, payload_bytes)
                }
                _ => super::ntscf::build_ntscf_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Nwp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Nwp(spec)) => {
                    super::nwp::build_nwp_frame(ctx, spec, payload_bytes)
                }
                _ => super::nwp::build_nwp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Oampdu => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Oampdu(spec)) => {
                    super::oampdu::build_oampdu_frame(ctx, spec, payload_bytes)
                }
                _ => super::oampdu::build_oampdu_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Oranfhcus => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Oranfhcus(spec)) => {
                    super::oranfhcus::build_oranfhcus_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::oranfhcus::build_oranfhcus_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Osinlcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Osinlcp(spec)) => {
                    super::osinlcp::build_osinlcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::osinlcp::build_osinlcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ossp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ossp(spec)) => {
                    super::ossp::build_ossp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ossp::build_ossp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pagp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pagp(spec)) => {
                    super::pagp::build_pagp_frame(ctx, spec, payload_bytes)
                }
                _ => super::pagp::build_pagp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pap => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pap(spec)) => {
                    super::pap::build_pap_frame(ctx, spec, payload_bytes)
                }
                _ => super::pap::build_pap_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pbb => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pbb(spec)) => {
                    super::pbb::build_pbb_frame(ctx, spec, payload_bytes)
                }
                _ => super::pbb::build_pbb_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pnmrrt => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pnmrrt(spec)) => {
                    super::pnmrrt::build_pnmrrt_frame(ctx, spec, payload_bytes)
                }
                _ => super::pnmrrt::build_pnmrrt_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pnptcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pnptcp(spec)) => {
                    super::pnptcp::build_pnptcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::pnptcp::build_pnptcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pppcomp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pppcomp(spec)) => {
                    super::pppcomp::build_pppcomp_frame(ctx, spec, payload_bytes)
                }
                _ => super::pppcomp::build_pppcomp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pppeap => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pppeap(spec)) => {
                    super::pppeap::build_pppeap_frame(ctx, spec, payload_bytes)
                }
                _ => super::pppeap::build_pppeap_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pppeth => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pppeth(spec)) => {
                    super::pppeth::build_pppeth_frame(ctx, spec, payload_bytes)
                }
                _ => super::pppeth::build_pppeth_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pppipcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pppipcp(spec)) => {
                    super::pppipcp::build_pppipcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::pppipcp::build_pppipcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pppmp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pppmp(spec)) => {
                    super::pppmp::build_pppmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::pppmp::build_pppmp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pppmux => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pppmux(spec)) => {
                    super::pppmux::build_pppmux_frame(ctx, spec, payload_bytes)
                }
                _ => super::pppmux::build_pppmux_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pppmuxcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pppmuxcp(spec)) => {
                    super::pppmuxcp::build_pppmuxcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::pppmuxcp::build_pppmuxcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pwcesopsn => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Pwcesopsn(spec)) => {
                    super::pwcesopsn::build_pwcesopsn_payload(ctx, spec, payload_bytes)
                }
                _ => super::pwcesopsn::build_pwcesopsn_payload(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            };
            let target_port = if dst_port == 0 { 45212 } else { dst_port };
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
        Protocol::Pwethcw => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pwethcw(spec)) => {
                    super::pwethcw::build_pwethcw_frame(ctx, spec, payload_bytes)
                }
                _ => super::pwethcw::build_pwethcw_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pwethnocw => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pwethnocw(spec)) => {
                    super::pwethnocw::build_pwethnocw_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::pwethnocw::build_pwethnocw_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Pwoam => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pwoam(spec)) => {
                    super::pwoam::build_pwoam_frame(ctx, spec, payload_bytes)
                }
                _ => super::pwoam::build_pwoam_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pwsatopcw => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Pwsatopcw(spec)) => {
                    super::pwsatopcw::build_pwsatopcw_payload(ctx, spec, payload_bytes)
                }
                _ => super::pwsatopcw::build_pwsatopcw_payload(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            };
            let target_port = if dst_port == 0 { 45213 } else { dst_port };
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
        Protocol::Qnet => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Qnet(spec)) => {
                    super::qnet::build_qnet_frame(ctx, spec, payload_bytes)
                }
                _ => super::qnet::build_qnet_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Rarp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rarp(spec)) => {
                    super::rarp::build_rarp_frame(ctx, spec, payload_bytes)
                }
                _ => super::rarp::build_rarp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Rawfr => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rawfr(spec)) => {
                    super::rawfr::build_rawfr_frame(ctx, spec, payload_bytes)
                }
                _ => super::rawfr::build_rawfr_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Realtek => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Realtek(spec)) => {
                    super::realtek::build_realtek_frame(ctx, spec, payload_bytes)
                }
                _ => super::realtek::build_realtek_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Realtekrep => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Realtekrep(spec)) => {
                    super::realtekrep::build_realtekrep_frame(ctx, spec, payload_bytes)
                }
                _ => super::realtekrep::build_realtekrep_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Rldp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rldp(spec)) => {
                    super::rldp::build_rldp_frame(ctx, spec, payload_bytes)
                }
                _ => super::rldp::build_rldp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Roce => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Roce(spec)) => {
                    super::roce::build_roce_frame(ctx, spec, payload_bytes)
                }
                _ => super::roce::build_roce_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Rohc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rohc(spec)) => {
                    super::rohc::build_rohc_frame(ctx, spec, payload_bytes)
                }
                _ => super::rohc::build_rohc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Roofnet => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Roofnet(spec)) => {
                    super::roofnet::build_roofnet_frame(ctx, spec, payload_bytes)
                }
                _ => super::roofnet::build_roofnet_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Rplllc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rplllc(spec)) => {
                    super::rplllc::build_rplllc_frame(ctx, spec, payload_bytes)
                }
                _ => super::rplllc::build_rplllc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Rrcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rrcp(spec)) => {
                    super::rrcp::build_rrcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::rrcp::build_rrcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Rtcfg => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rtcfg(spec)) => {
                    super::rtcfg::build_rtcfg_frame(ctx, spec, payload_bytes)
                }
                _ => super::rtcfg::build_rtcfg_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Rtmac => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Rtmac(spec)) => {
                    super::rtmac::build_rtmac_frame(ctx, spec, payload_bytes)
                }
                _ => super::rtmac::build_rtmac_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Siii => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Siii(spec)) => {
                    super::siii::build_siii_frame(ctx, spec, payload_bytes)
                }
                _ => super::siii::build_siii_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Slccp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Slccp(spec)) => {
                    super::slccp::build_slccp_frame(ctx, spec, payload_bytes)
                }
                _ => super::slccp::build_slccp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Slmp => {
            let frame_res = match &stmt.protocol_spec {
                Some(ProtocolSpec::Slmp(spec)) => {
                    super::slmp::build_slmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::slmp::build_slmp_frame(ctx, &Default::default(), payload_bytes),
            };
            if stmt.l4.transport == Some(crate::ast::TransportProto::Udp) {
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(e) => return Some(Err(err_msg(e))),
                };
                let body = frame.get(14..).unwrap_or(&frame);
                let target_port = if dst_port == 0 { 5007 } else { dst_port };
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
                        Some(body),
                    )
                    .map_err(err_msg),
                )
            } else {
                Some(frame_res.map_err(err_msg))
            }
        }
        Protocol::Snaeth => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Snaeth(spec)) => {
                    super::snaeth::build_snaeth_frame(ctx, spec, payload_bytes)
                }
                _ => super::snaeth::build_snaeth_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Snallc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Snallc(spec)) => {
                    super::snallc::build_snallc_frame(ctx, spec, payload_bytes)
                }
                _ => super::snallc::build_snallc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Snap => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Snap(spec)) => {
                    super::snap::build_snap_frame(ctx, spec, payload_bytes)
                }
                _ => super::snap::build_snap_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Sonmp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Sonmp(spec)) => {
                    super::sonmp::build_sonmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::sonmp::build_sonmp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Spap => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Spap(spec)) => {
                    super::spap::build_spap_frame(ctx, spec, payload_bytes)
                }
                _ => super::spap::build_spap_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Tdmoe => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Tdmoe(spec)) => {
                    super::tdmoe::build_tdmoe_frame(ctx, spec, payload_bytes)
                }
                _ => super::tdmoe::build_tdmoe_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Teb => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Teb(spec)) => {
                    super::teb::build_teb_frame(ctx, spec, payload_bytes)
                }
                _ => super::teb::build_teb_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Tecmp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Tecmp(spec)) => {
                    super::tecmp::build_tecmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::tecmp::build_tecmp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Telkonet => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Telkonet(spec)) => {
                    super::telkonet::build_telkonet_frame(ctx, spec, payload_bytes)
                }
                _ => super::telkonet::build_telkonet_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Trill => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Trill(spec)) => {
                    super::trill::build_trill_frame(ctx, spec, payload_bytes)
                }
                _ => super::trill::build_trill_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Tte => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Tte(spec)) => {
                    super::tte::build_tte_frame(ctx, spec, payload_bytes)
                }
                _ => super::tte::build_tte_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vinesecho => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vinesecho(spec)) => {
                    super::vinesecho::build_vinesecho_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::vinesecho::build_vinesecho_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Vinesip => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vinesip(spec)) => {
                    super::vinesip::build_vinesip_frame(ctx, spec, payload_bytes)
                }
                _ => super::vinesip::build_vinesip_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vinesllc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vinesllc(spec)) => {
                    super::vinesllc::build_vinesllc_frame(ctx, spec, payload_bytes)
                }
                _ => super::vinesllc::build_vinesllc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vjc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vjc(spec)) => {
                    super::vjc::build_vjc_frame(ctx, spec, payload_bytes)
                }
                _ => super::vjc::build_vjc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vjuc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vjuc(spec)) => {
                    super::vjuc::build_vjuc_frame(ctx, spec, payload_bytes)
                }
                _ => super::vjuc::build_vjuc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vlacp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vlacp(spec)) => {
                    super::vlacp::build_vlacp_frame(ctx, spec, payload_bytes)
                }
                _ => super::vlacp::build_vlacp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vntag => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vntag(spec)) => {
                    super::vntag::build_vntag_frame(ctx, spec, payload_bytes)
                }
                _ => super::vntag::build_vntag_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vsncp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vsncp(spec)) => {
                    super::vsncp::build_vsncp_frame(ctx, spec, payload_bytes)
                }
                _ => super::vsncp::build_vsncp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Vsnp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Vsnp(spec)) => {
                    super::vsnp::build_vsnp_frame(ctx, spec, payload_bytes)
                }
                _ => super::vsnp::build_vsnp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Wimaxm2m => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Wimaxm2m(spec)) => {
                    super::wimaxm2m::build_wimaxm2m_frame(ctx, spec, payload_bytes)
                }
                _ => super::wimaxm2m::build_wimaxm2m_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Wol => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Wol(spec)) => {
                    super::wol::build_wol_frame(ctx, spec, payload_bytes)
                }
                _ => super::wol::build_wol_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Wpaneth => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Wpaneth(spec)) => {
                    super::wpaneth::build_wpaneth_frame(ctx, spec, payload_bytes)
                }
                _ => super::wpaneth::build_wpaneth_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Wsmp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Wsmp(spec)) => {
                    super::wsmp::build_wsmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::wsmp::build_wsmp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::X25llc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::X25llc(spec)) => {
                    super::x25llc::build_x25llc_frame(ctx, spec, payload_bytes)
                }
                _ => super::x25llc::build_x25llc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Xnsidp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Xnsidp(spec)) => {
                    super::xnsidp::build_xnsidp_frame(ctx, spec, payload_bytes)
                }
                _ => super::xnsidp::build_xnsidp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Xnsspp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Xnsspp(spec)) => {
                    super::xnsspp::build_xnsspp_frame(ctx, spec, payload_bytes)
                }
                _ => super::xnsspp::build_xnsspp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Pldm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Pldm(spec)) => {
                    super::pldm::build_pldm_frame(ctx, spec, payload_bytes)
                }
                _ => super::pldm::build_pldm_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Spdm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Spdm(spec)) => {
                    super::spdm::build_spdm_frame(ctx, spec, payload_bytes)
                }
                _ => super::spdm::build_spdm_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Nvmemi => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Nvmemi(spec)) => {
                    super::nvmemi::build_nvmemi_frame(ctx, spec, payload_bytes)
                }
                _ => super::nvmemi::build_nvmemi_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        _ => None,
    }
}
