//! EtherType, LLC/SNAP, and Cisco discovery dispatch for Layer 2 reverse dissectors.

use crate::reverse::ProtocolDissection;

/// Dissects Layer 2 protocols matched by EtherType, LLC/SNAP headers, destination MAC, or Cisco PID.
pub(crate) fn dissect_ethertype_protocols(
    ethertype: u16,
    dst_mac: [u8; 6],
    cisco_pid: Option<u16>,
    l2_payload: &[u8],
    is_isis_llc: bool,
) -> Option<ProtocolDissection> {
    if ethertype <= 1500 && l2_payload.len() >= 3 && l2_payload[0..3] == [0x42, 0x42, 0x03] {
        if dst_mac == [0x01, 0x80, 0xC2, 0x00, 0x00, 0x21]
            && let Some(d) = super::gvrp::dissect_gvrp(l2_payload)
        {
            return Some(d);
        }
        if dst_mac == [0x01, 0x80, 0xC2, 0x00, 0x00, 0x20]
            && let Some(d) = super::gmrp::dissect_gmrp(l2_payload)
        {
            return Some(d);
        }
    }
    if is_isis_llc {
        if let Some(d) = super::clnp::dissect_clnp(l2_payload) {
            return Some(d);
        }
        if let Some(d) = super::esis::dissect_esis(l2_payload) {
            return Some(d);
        }
    }
    if ethertype == 0x0600
        && let Some(d) = super::xnsidp::dissect_xnsidp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x0842
        && let Some(d) = super::wol::dissect_wol(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x0BAD
        && let Some(d) = super::vinesip::dissect_vinesip(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x2001
        && let Some(d) = super::cgmp::dissect_cgmp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22EA
        && let Some(d) = super::mrpmsrp::dissect_mrpmsrp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F1
        && let Some(d) = super::rohc::dissect_rohc(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F3
        && let Some(d) = super::trill::dissect_trill(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x4305
        && let Some(d) = super::batadv::dissect_batadv(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x6003
        && let Some(d) = super::decdna::dissect_decdna(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x6004
        && let Some(d) = super::declat::dissect_declat(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8038
        && let Some(d) = super::decstp::dissect_decstp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x80E1
        && let Some(d) = super::dlr::dissect_dlr(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x80F3
        && let Some(d) = super::aarp::dissect_aarp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8137
        && let Some(d) = super::ipx::dissect_ipx(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x81FD
        && let Some(d) = super::ismp::dissect_ismp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8808
        && let Some(d) = super::macc::dissect_macc(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8809 {
        if let Some(d) = super::lacpmarker::dissect_lacpmarker(l2_payload) {
            return Some(d);
        }
        if let Some(d) = super::ossp::dissect_ossp(l2_payload) {
            return Some(d);
        }
    }
    if ethertype == 0x886F
        && let Some(d) = super::msnlb::dissect_msnlb(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8874
        && let Some(d) = super::brcmtag::dissect_brcmtag(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x887B
        && let Some(d) = super::homeplug::dissect_homeplug(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8899 {
        if let Some(d) = super::rrcp::dissect_rrcp(l2_payload) {
            return Some(d);
        }
        if let Some(d) = super::rldp::dissect_rldp(l2_payload) {
            return Some(d);
        }
    }
    if ethertype == 0x889A
        && let Some(d) = super::hyperscsi::dissect_hyperscsi(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88A2
        && let Some(d) = super::aoe::dissect_aoe(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88AE
        && let Some(d) = super::brdwlk::dissect_brdwlk(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88B7
        && let Some(d) = super::ieee802a::dissect_ieee802a(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88D8
        && let Some(d) = super::cesoeth::dissect_cesoeth(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88D9
        && let Some(d) = super::lltd::dissect_lltd(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88DC
        && let Some(d) = super::wsmp::dissect_wsmp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88E1
        && let Some(d) = super::homeplugav::dissect_homeplugav(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88E7
        && let Some(d) = super::pbb::dissect_pbb(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88EE
        && let Some(d) = super::elmi::dissect_elmi(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88F5
        && let Some(d) = super::mvrp::dissect_mvrp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88F6
        && let Some(d) = super::mmrp::dissect_mmrp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88F8
        && let Some(d) = super::ncsi::dissect_ncsi(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8903
        && let Some(d) = super::cfp::dissect_cfp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8909
        && let Some(d) = super::ciscometadata::dissect_ciscometadata(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8917
        && let Some(d) = super::mih::dissect_mih(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x891D
        && let Some(d) = super::tte::dissect_tte(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8926
        && let Some(d) = super::vntag::dissect_vntag(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x893A
        && let Some(d) = super::ieee1905::dissect_ieee1905(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x893F
        && let Some(d) = super::etag::dissect_etag(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8940
        && let Some(d) = super::ecp::dissect_ecp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8947
        && let Some(d) = super::gnw::dissect_gnw(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x9000
        && let Some(d) = super::ectp::dissect_ectp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x9021
        && let Some(d) = super::rtmac::dissect_rtmac(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x99FE {
        if let Some(d) = super::asamcmp::dissect_asamcmp(l2_payload) {
            return Some(d);
        }
        if let Some(d) = super::tecmp::dissect_tecmp(l2_payload) {
            return Some(d);
        }
    }
    if ethertype == 0xAEFE
        && let Some(d) = super::ecpri::dissect_ecpri(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xCAFE
        && let Some(d) = super::llt::dissect_llt(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xFCFC
        && let Some(d) = super::mdshdr::dissect_mdshdr(l2_payload)
    {
        return Some(d);
    }
    if let Some(d) = super::ddp::dissect_ddp(l2_payload) {
        return Some(d);
    }
    if cisco_pid == Some(0x0104)
        && let Some(d) = super::pagp::dissect_pagp(l2_payload)
    {
        return Some(d);
    }
    if let Some(d) = super::edp::dissect_edp(l2_payload) {
        return Some(d);
    }
    if let Some(d) = super::fdp::dissect_fdp(l2_payload) {
        return Some(d);
    }
    if let Some(d) = super::sonmp::dissect_sonmp(l2_payload) {
        return Some(d);
    }
    if let Some(d) = super::ibmrpl::dissect_ibmrpl(l2_payload) {
        return Some(d);
    }
    None
}
