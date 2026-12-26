//! Alphabetical dispatch shard (`a`–`m`) for extended Layer 2 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::backend::err_msg;
use crate::builders::WireContext;
use crate::packet::build_wire_packet;
use alloc::string::String;
use alloc::vec::Vec;

/// Attempts to build a complete Ethernet frame for this Layer 2 protocol shard.
#[inline(never)]
pub(super) fn try_build_l2_a_m(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
    src_port: u16,
    dst_port: u16,
    seq: Option<u32>,
    ack_num: Option<u32>,
) -> Option<Result<Vec<u8>, String>> {
    match stmt.protocol {
        Protocol::Aarp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Aarp(spec)) => {
                    super::aarp::build_aarp_frame(ctx, spec, payload_bytes)
                }
                _ => super::aarp::build_aarp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Acfcan => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfcan(spec)) => {
                    super::acfcan::build_acfcan_frame(ctx, spec, payload_bytes)
                }
                _ => super::acfcan::build_acfcan_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Acfcanbrief => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfcanbrief(spec)) => {
                    super::acfcanbrief::build_acfcanbrief_frame(ctx, spec, payload_bytes)
                }
                _ => super::acfcanbrief::build_acfcanbrief_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Acfflexray => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfflexray(spec)) => {
                    super::acfflexray::build_acfflexray_frame(ctx, spec, payload_bytes)
                }
                _ => super::acfflexray::build_acfflexray_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Acflin => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acflin(spec)) => {
                    super::acflin::build_acflin_frame(ctx, spec, payload_bytes)
                }
                _ => super::acflin::build_acflin_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Acfmost => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfmost(spec)) => {
                    super::acfmost::build_acfmost_frame(ctx, spec, payload_bytes)
                }
                _ => super::acfmost::build_acfmost_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Acfparallel => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfparallel(spec)) => {
                    super::acfparallel::build_acfparallel_frame(ctx, spec, payload_bytes)
                }
                _ => super::acfparallel::build_acfparallel_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Acfsensor => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfsensor(spec)) => {
                    super::acfsensor::build_acfsensor_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::acfsensor::build_acfsensor_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Acfsensorbrief => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfsensorbrief(spec)) => {
                    super::acfsensorbrief::build_acfsensorbrief_frame(ctx, spec, payload_bytes)
                }
                _ => super::acfsensorbrief::build_acfsensorbrief_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Acfserial => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Acfserial(spec)) => {
                    super::acfserial::build_acfserial_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::acfserial::build_acfserial_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Aoe => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Aoe(spec)) => {
                    super::aoe::build_aoe_frame(ctx, spec, payload_bytes)
                }
                _ => super::aoe::build_aoe_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Asamcmp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Asamcmp(spec)) => {
                    super::asamcmp::build_asamcmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::asamcmp::build_asamcmp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Atcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Atcp(spec)) => {
                    super::atcp::build_atcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::atcp::build_atcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Avdeccacmp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Avdeccacmp(spec)) => {
                    super::avdeccacmp::build_avdeccacmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::avdeccacmp::build_avdeccacmp_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Avdeccadp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Avdeccadp(spec)) => {
                    super::avdeccadp::build_avdeccadp_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::avdeccadp::build_avdeccadp_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Avdeccaecp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Avdeccaecp(spec)) => {
                    super::avdeccaecp::build_avdeccaecp_frame(ctx, spec, payload_bytes)
                }
                _ => super::avdeccaecp::build_avdeccaecp_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Avsp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Avsp(spec)) => {
                    super::avsp::build_avsp_frame(ctx, spec, payload_bytes)
                }
                _ => super::avsp::build_avsp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bacp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bacp(spec)) => {
                    super::bacp::build_bacp_frame(ctx, spec, payload_bytes)
                }
                _ => super::bacp::build_bacp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bap => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bap(spec)) => {
                    super::bap::build_bap_frame(ctx, spec, payload_bytes)
                }
                _ => super::bap::build_bap_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Batadv => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Batadv(spec)) => {
                    super::batadv::build_batadv_frame(ctx, spec, payload_bytes)
                }
                _ => super::batadv::build_batadv_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bcpbpdu => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bcpbpdu(spec)) => {
                    super::bcpbpdu::build_bcpbpdu_frame(ctx, spec, payload_bytes)
                }
                _ => super::bcpbpdu::build_bcpbpdu_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bcpncp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bcpncp(spec)) => {
                    super::bcpncp::build_bcpncp_frame(ctx, spec, payload_bytes)
                }
                _ => super::bcpncp::build_bcpncp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bier => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bier(spec)) => {
                    super::bier::build_bier_frame(ctx, spec, payload_bytes)
                }
                _ => super::bier::build_bier_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bluecom => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bluecom(spec)) => {
                    super::bluecom::build_bluecom_frame(ctx, spec, payload_bytes)
                }
                _ => super::bluecom::build_bluecom_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bncp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bncp(spec)) => {
                    super::bncp::build_bncp_frame(ctx, spec, payload_bytes)
                }
                _ => super::bncp::build_bncp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bofl => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bofl(spec)) => {
                    super::bofl::build_bofl_frame(ctx, spec, payload_bytes)
                }
                _ => super::bofl::build_bofl_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Bpq => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Bpq(spec)) => {
                    super::bpq::build_bpq_frame(ctx, spec, payload_bytes)
                }
                _ => super::bpq::build_bpq_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Brcmtag => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Brcmtag(spec)) => {
                    super::brcmtag::build_brcmtag_frame(ctx, spec, payload_bytes)
                }
                _ => super::brcmtag::build_brcmtag_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Brdwlk => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Brdwlk(spec)) => {
                    super::brdwlk::build_brdwlk_frame(ctx, spec, payload_bytes)
                }
                _ => super::brdwlk::build_brdwlk_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Cbcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Cbcp(spec)) => {
                    super::cbcp::build_cbcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::cbcp::build_cbcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ccp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ccp(spec)) => {
                    super::ccp::build_ccp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ccp::build_ccp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Cdpcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Cdpcp(spec)) => {
                    super::cdpcp::build_cdpcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::cdpcp::build_cdpcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Cesoeth => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Cesoeth(spec)) => {
                    super::cesoeth::build_cesoeth_frame(ctx, spec, payload_bytes)
                }
                _ => super::cesoeth::build_cesoeth_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Cfp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Cfp(spec)) => {
                    super::cfp::build_cfp_frame(ctx, spec, payload_bytes)
                }
                _ => super::cfp::build_cfp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Cgmp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Cgmp(spec)) => {
                    super::cgmp::build_cgmp_frame(ctx, spec, payload_bytes)
                }
                _ => super::cgmp::build_cgmp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Chap => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Chap(spec)) => {
                    super::chap::build_chap_frame(ctx, spec, payload_bytes)
                }
                _ => super::chap::build_chap_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ciscometadata => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ciscometadata(spec)) => {
                    super::ciscometadata::build_ciscometadata_frame(ctx, spec, payload_bytes)
                }
                _ => super::ciscometadata::build_ciscometadata_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Cl3 => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Cl3(spec)) => {
                    super::cl3::build_cl3_frame(ctx, spec, payload_bytes)
                }
                _ => super::cl3::build_cl3_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Clnp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Clnp(spec)) => {
                    super::clnp::build_clnp_frame(ctx, spec, payload_bytes)
                }
                _ => super::clnp::build_clnp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Crf => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Crf(spec)) => {
                    super::crf::build_crf_frame(ctx, spec, payload_bytes)
                }
                _ => super::crf::build_crf_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Csmencaps => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Csmencaps(spec)) => {
                    super::csmencaps::build_csmencaps_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::csmencaps::build_csmencaps_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Ddp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ddp(spec)) => {
                    super::ddp::build_ddp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ddp::build_ddp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Decdna => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Decdna(spec)) => {
                    super::decdna::build_decdna_frame(ctx, spec, payload_bytes)
                }
                _ => super::decdna::build_decdna_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Declat => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Declat(spec)) => {
                    super::declat::build_declat_frame(ctx, spec, payload_bytes)
                }
                _ => super::declat::build_declat_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Decstp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Decstp(spec)) => {
                    super::decstp::build_decstp_frame(ctx, spec, payload_bytes)
                }
                _ => super::decstp::build_decstp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Dectmitel => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Dectmitel(spec)) => {
                    super::dectmitel::build_dectmitel_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::dectmitel::build_dectmitel_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Dlr => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Dlr(spec)) => {
                    super::dlr::build_dlr_frame(ctx, spec, payload_bytes)
                }
                _ => super::dlr::build_dlr_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Dncp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Dncp(spec)) => {
                    super::dncp::build_dncp_frame(ctx, spec, payload_bytes)
                }
                _ => super::dncp::build_dncp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ecp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ecp(spec)) => {
                    super::ecp::build_ecp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ecp::build_ecp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ecpppp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ecpppp(spec)) => {
                    super::ecpppp::build_ecpppp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ecpppp::build_ecpppp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ecpri => {
            let frame_res = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ecpri(spec)) => {
                    super::ecpri::build_ecpri_frame(ctx, spec, payload_bytes)
                }
                _ => super::ecpri::build_ecpri_frame(ctx, &Default::default(), payload_bytes),
            };
            if stmt.l4.transport == Some(crate::ast::TransportProto::Udp) {
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(e) => return Some(Err(err_msg(e))),
                };
                let body = frame.get(14..).unwrap_or(&frame);
                let target_port = if dst_port == 0 { 44798 } else { dst_port };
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
        Protocol::Ectp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ectp(spec)) => {
                    super::ectp::build_ectp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ectp::build_ectp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Edp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Edp(spec)) => {
                    super::edp::build_edp_frame(ctx, spec, payload_bytes)
                }
                _ => super::edp::build_edp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Eero => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Eero(spec)) => {
                    super::eero::build_eero_frame(ctx, spec, payload_bytes)
                }
                _ => super::eero::build_eero_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Elmi => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Elmi(spec)) => {
                    super::elmi::build_elmi_frame(ctx, spec, payload_bytes)
                }
                _ => super::elmi::build_elmi_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Eoe => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Eoe(spec)) => {
                    super::eoe::build_eoe_frame(ctx, spec, payload_bytes)
                }
                _ => super::eoe::build_eoe_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Esis => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Esis(spec)) => {
                    super::esis::build_esis_frame(ctx, spec, payload_bytes)
                }
                _ => super::esis::build_esis_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Etag => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Etag(spec)) => {
                    super::etag::build_etag_frame(ctx, spec, payload_bytes)
                }
                _ => super::etag::build_etag_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Eth => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Eth(spec)) => {
                    super::eth::build_eth_frame(ctx, spec, payload_bytes)
                }
                _ => super::eth::build_eth_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Fdp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Fdp(spec)) => {
                    super::fdp::build_fdp_frame(ctx, spec, payload_bytes)
                }
                _ => super::fdp::build_fdp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Fgcphb => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Fgcphb(spec)) => {
                    super::fgcphb::build_fgcphb_frame(ctx, spec, payload_bytes)
                }
                _ => super::fgcphb::build_fgcphb_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Fgcpsess => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Fgcpsess(spec)) => {
                    super::fgcpsess::build_fgcpsess_frame(ctx, spec, payload_bytes)
                }
                _ => super::fgcpsess::build_fgcpsess_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Foe => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Foe(spec)) => {
                    super::foe::build_foe_frame(ctx, spec, payload_bytes)
                }
                _ => super::foe::build_foe_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Gmrp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Gmrp(spec)) => {
                    super::gmrp::build_gmrp_frame(ctx, spec, payload_bytes)
                }
                _ => super::gmrp::build_gmrp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Gnw => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Gnw(spec)) => {
                    super::gnw::build_gnw_frame(ctx, spec, payload_bytes)
                }
                _ => super::gnw::build_gnw_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Gvrp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Gvrp(spec)) => {
                    super::gvrp::build_gvrp_frame(ctx, spec, payload_bytes)
                }
                _ => super::gvrp::build_gvrp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Homeplug => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Homeplug(spec)) => {
                    super::homeplug::build_homeplug_frame(ctx, spec, payload_bytes)
                }
                _ => super::homeplug::build_homeplug_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Homeplugav => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Homeplugav(spec)) => {
                    super::homeplugav::build_homeplugav_frame(ctx, spec, payload_bytes)
                }
                _ => super::homeplugav::build_homeplugav_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Hperm => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Hperm(spec)) => {
                    super::hperm::build_hperm_payload(ctx, spec, payload_bytes)
                }
                _ => super::hperm::build_hperm_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 7932 } else { dst_port };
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
        Protocol::Hpextllc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Hpextllc(spec)) => {
                    super::hpextllc::build_hpextllc_frame(ctx, spec, payload_bytes)
                }
                _ => super::hpextllc::build_hpextllc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Hyperscsi => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Hyperscsi(spec)) => {
                    super::hyperscsi::build_hyperscsi_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::hyperscsi::build_hyperscsi_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Ibmrpl => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ibmrpl(spec)) => {
                    super::ibmrpl::build_ibmrpl_frame(ctx, spec, payload_bytes)
                }
                _ => super::ibmrpl::build_ibmrpl_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ieee1905 => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ieee1905(spec)) => {
                    super::ieee1905::build_ieee1905_frame(ctx, spec, payload_bytes)
                }
                _ => super::ieee1905::build_ieee1905_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ieee802a => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ieee802a(spec)) => {
                    super::ieee802a::build_ieee802a_frame(ctx, spec, payload_bytes)
                }
                _ => super::ieee802a::build_ieee802a_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Intelans => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Intelans(spec)) => {
                    super::intelans::build_intelans_frame(ctx, spec, payload_bytes)
                }
                _ => super::intelans::build_intelans_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ipv6cp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ipv6cp(spec)) => {
                    super::ipv6cp::build_ipv6cp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ipv6cp::build_ipv6cp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ipx => {
            let frame_res = match &stmt.protocol_spec {
                Some(ProtocolSpec::Ipx(spec)) => {
                    super::ipx::build_ipx_frame(ctx, spec, payload_bytes)
                }
                _ => super::ipx::build_ipx_frame(ctx, &Default::default(), payload_bytes),
            };
            if stmt.l4.transport == Some(crate::ast::TransportProto::Udp) {
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(e) => return Some(Err(err_msg(e))),
                };
                let body = frame.get(14..).unwrap_or(&frame);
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
                        if dst_port == 0 { 213 } else { dst_port },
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
        Protocol::Ipxcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ipxcp(spec)) => {
                    super::ipxcp::build_ipxcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ipxcp::build_ipxcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ipxllc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ipxllc(spec)) => {
                    super::ipxllc::build_ipxllc_frame(ctx, spec, payload_bytes)
                }
                _ => super::ipxllc::build_ipxllc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ipxspx => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ipxspx(spec)) => {
                    super::ipxspx::build_ipxspx_frame(ctx, spec, payload_bytes)
                }
                _ => super::ipxspx::build_ipxspx_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Ismp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Ismp(spec)) => {
                    super::ismp::build_ismp_frame(ctx, spec, payload_bytes)
                }
                _ => super::ismp::build_ismp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::L2isis => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::L2isis(spec)) => {
                    super::l2isis::build_l2isis_frame(ctx, spec, payload_bytes)
                }
                _ => super::l2isis::build_l2isis_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Lacpmarker => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Lacpmarker(spec)) => {
                    super::lacpmarker::build_lacpmarker_frame(ctx, spec, payload_bytes)
                }
                _ => super::lacpmarker::build_lacpmarker_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Lapbether => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Lapbether(spec)) => {
                    super::lapbether::build_lapbether_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::lapbether::build_lapbether_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Lcp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Lcp(spec)) => {
                    super::lcp::build_lcp_frame(ctx, spec, payload_bytes)
                }
                _ => super::lcp::build_lcp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Linx => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Linx(spec)) => {
                    super::linx::build_linx_frame(ctx, spec, payload_bytes)
                }
                _ => super::linx::build_linx_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Llap => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Llap(spec)) => {
                    super::llap::build_llap_frame(ctx, spec, payload_bytes)
                }
                _ => super::llap::build_llap_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Llc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Llc(spec)) => {
                    super::llc::build_llc_frame(ctx, spec, payload_bytes)
                }
                _ => super::llc::build_llc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Llcudp => {
            let body = match &stmt.protocol_spec {
                Some(ProtocolSpec::Llcudp(spec)) => {
                    super::llcudp::build_llcudp_payload(ctx, spec, payload_bytes)
                }
                _ => super::llcudp::build_llcudp_payload(ctx, &Default::default(), payload_bytes),
            };
            let target_port = if dst_port == 0 { 12000 } else { dst_port };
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
        Protocol::Llt => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Llt(spec)) => {
                    super::llt::build_llt_frame(ctx, spec, payload_bytes)
                }
                _ => super::llt::build_llt_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Lltd => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Lltd(spec)) => {
                    super::lltd::build_lltd_frame(ctx, spec, payload_bytes)
                }
                _ => super::lltd::build_lltd_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Lqr => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Lqr(spec)) => {
                    super::lqr::build_lqr_frame(ctx, spec, payload_bytes)
                }
                _ => super::lqr::build_lqr_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Macc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Macc(spec)) => {
                    super::macc::build_macc_frame(ctx, spec, payload_bytes)
                }
                _ => super::macc::build_macc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mdshdr => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mdshdr(spec)) => {
                    super::mdshdr::build_mdshdr_frame(ctx, spec, payload_bytes)
                }
                _ => super::mdshdr::build_mdshdr_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mih => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mih(spec)) => {
                    super::mih::build_mih_frame(ctx, spec, payload_bytes)
                }
                _ => super::mih::build_mih_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mmrp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mmrp(spec)) => {
                    super::mmrp::build_mmrp_frame(ctx, spec, payload_bytes)
                }
                _ => super::mmrp::build_mmrp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mopdl => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mopdl(spec)) => {
                    super::mopdl::build_mopdl_frame(ctx, spec, payload_bytes)
                }
                _ => super::mopdl::build_mopdl_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Moprc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Moprc(spec)) => {
                    super::moprc::build_moprc_frame(ctx, spec, payload_bytes)
                }
                _ => super::moprc::build_moprc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplscp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplscp(spec)) => {
                    super::mplscp::build_mplscp_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplscp::build_mplscp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplsmac => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplsmac(spec)) => {
                    super::mplsmac::build_mplsmac_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplsmac::build_mplsmac_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplsmcc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplsmcc(spec)) => {
                    super::mplsmcc::build_mplsmcc_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplsmcc::build_mplsmcc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplspmdlm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplspmdlm(spec)) => {
                    super::mplspmdlm::build_mplspmdlm_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::mplspmdlm::build_mplspmdlm_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Mplspmdlmdm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplspmdlmdm(spec)) => {
                    super::mplspmdlmdm::build_mplspmdlmdm_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplspmdlmdm::build_mplspmdlmdm_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplspmdm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplspmdm(spec)) => {
                    super::mplspmdm::build_mplspmdm_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplspmdm::build_mplspmdm_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplspmilm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplspmilm(spec)) => {
                    super::mplspmilm::build_mplspmilm_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::mplspmilm::build_mplspmilm_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Mplspmilmdm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplspmilmdm(spec)) => {
                    super::mplspmilmdm::build_mplspmilmdm_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplspmilmdm::build_mplspmilmdm_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplspsc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplspsc(spec)) => {
                    super::mplspsc::build_mplspsc_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplspsc::build_mplspsc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplstpfm => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplstpfm(spec)) => {
                    super::mplstpfm::build_mplstpfm_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplstpfm::build_mplstpfm_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplstplock => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplstplock(spec)) => {
                    super::mplstplock::build_mplstplock_frame(ctx, spec, payload_bytes)
                }
                _ => super::mplstplock::build_mplstplock_frame(
                    ctx,
                    &Default::default(),
                    payload_bytes,
                ),
            }
            .map_err(err_msg),
        ),
        Protocol::Mplsy1711 => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mplsy1711(spec)) => {
                    super::mplsy1711::build_mplsy1711_frame(ctx, spec, payload_bytes)
                }
                _ => {
                    super::mplsy1711::build_mplsy1711_frame(ctx, &Default::default(), payload_bytes)
                }
            }
            .map_err(err_msg),
        ),
        Protocol::Mpoa => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mpoa(spec)) => {
                    super::mpoa::build_mpoa_frame(ctx, spec, payload_bytes)
                }
                _ => super::mpoa::build_mpoa_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mrpmsrp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mrpmsrp(spec)) => {
                    super::mrpmsrp::build_mrpmsrp_frame(ctx, spec, payload_bytes)
                }
                _ => super::mrpmsrp::build_mrpmsrp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Msnlb => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Msnlb(spec)) => {
                    super::msnlb::build_msnlb_frame(ctx, spec, payload_bytes)
                }
                _ => super::msnlb::build_msnlb_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mvrp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mvrp(spec)) => {
                    super::mvrp::build_mvrp_frame(ctx, spec, payload_bytes)
                }
                _ => super::mvrp::build_mvrp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mctp => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mctp(spec)) => {
                    super::mctp::build_mctp_frame(ctx, spec, payload_bytes)
                }
                _ => super::mctp::build_mctp_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        Protocol::Mctpc => Some(
            match &stmt.protocol_spec {
                Some(ProtocolSpec::Mctpc(spec)) => {
                    super::mctpc::build_mctpc_frame(ctx, spec, payload_bytes)
                }
                _ => super::mctpc::build_mctpc_frame(ctx, &Default::default(), payload_bytes),
            }
            .map_err(err_msg),
        ),
        _ => None,
    }
}
