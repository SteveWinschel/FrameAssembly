//! PPP/PPPoE control, AVTP/ACF, EtherCAT mailbox, and secondary EtherType Layer 2 dispatch.

use crate::reverse::ProtocolDissection;

/// Dissects PPPoE/PPP control, IEEE 1722 AVTP/ACF, EtherCAT EoE/FoE, and secondary EtherType protocols.
pub(crate) fn dissect_ppp_avtp_and_ext(
    ethertype: u16,
    l2_payload: &[u8],
) -> Option<ProtocolDissection> {
    if ethertype == 0x8890
        && let Some(d) = super::fgcphb::dissect_fgcphb(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8103
        && let Some(d) = super::vlacp::dissect_vlacp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::bcpbpdu::dissect_bcpbpdu(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::avdeccadp::dissect_avdeccadp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x6558
        && let Some(d) = super::teb::dissect_teb(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::avdeccacmp::dissect_avdeccacmp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::lqr::dissect_lqr(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8915
        && let Some(d) = super::roce::dissect_roce(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8137
        && let Some(d) = super::ipxspx::dissect_ipxspx(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x0600
        && let Some(d) = super::xnsspp::dissect_xnsspp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8893
        && let Some(d) = super::fgcpsess::dissect_fgcpsess(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xAB37
        && let Some(d) = super::bier::dissect_bier(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x809B
        && let Some(d) = super::llap::dissect_llap(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x0641
        && let Some(d) = super::roofnet::dissect_roofnet(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::vjuc::dissect_vjuc(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfcan::dissect_acfcan(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfcanbrief::dissect_acfcanbrief(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfflexray::dissect_acfflexray(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acflin::dissect_acflin(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfmost::dissect_acfmost(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfparallel::dissect_acfparallel(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfsensor::dissect_acfsensor(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfsensorbrief::dissect_acfsensorbrief(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::acfserial::dissect_acfserial(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::atcp::dissect_atcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::avdeccaecp::dissect_avdeccaecp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xD28B
        && let Some(d) = super::avsp::dissect_avsp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::bacp::dissect_bacp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::bap::dissect_bap(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::bcpncp::dissect_bcpncp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x892D
        && let Some(d) = super::bluecom::dissect_bluecom(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::bncp::dissect_bncp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8102
        && let Some(d) = super::bofl::dissect_bofl(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x08FF
        && let Some(d) = super::bpq::dissect_bpq(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::cbcp::dissect_cbcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::ccp::dissect_ccp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::cdpcp::dissect_cdpcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::chap::dissect_chap(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xB4E3
        && let Some(d) = super::cl3::dissect_cl3(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::crf::dissect_crf(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x889B
        && let Some(d) = super::csmencaps::dissect_csmencaps(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xA000
        && let Some(d) = super::dectmitel::dissect_dectmitel(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::dncp::dissect_dncp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::ecpppp::dissect_ecpppp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x9104
        && let Some(d) = super::eero::dissect_eero(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88A4
        && let Some(d) = super::eoe::dissect_eoe(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88A4
        && let Some(d) = super::foe::dissect_foe(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x886D
        && let Some(d) = super::intelans::dissect_intelans(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::ipv6cp::dissect_ipv6cp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::ipxcp::dissect_ipxcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F4
        && let Some(d) = super::l2isis::dissect_l2isis(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x6000
        && let Some(d) = super::lapbether::dissect_lapbether(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::lcp::dissect_lcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8911
        && let Some(d) = super::linx::dissect_linx(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x6001
        && let Some(d) = super::mopdl::dissect_mopdl(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x6002
        && let Some(d) = super::moprc::dissect_moprc(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::mplscp::dissect_mplscp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x884C
        && let Some(d) = super::mpoa::dissect_mpoa(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::nbfcp::dissect_nbfcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8133
        && let Some(d) = super::nsrp::dissect_nsrp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x22F0
        && let Some(d) = super::ntscf::dissect_ntscf(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xC0DF
        && let Some(d) = super::nwp::dissect_nwp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8809
        && let Some(d) = super::oampdu::dissect_oampdu(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xAEFE
        && let Some(d) = super::oranfhcus::dissect_oranfhcus(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::osinlcp::dissect_osinlcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::pap::dissect_pap(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8892
        && let Some(d) = super::pnmrrt::dissect_pnmrrt(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8892
        && let Some(d) = super::pnptcp::dissect_pnptcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::pppcomp::dissect_pppcomp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::pppeap::dissect_pppeap(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x880B
        && let Some(d) = super::pppeth::dissect_pppeth(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::pppipcp::dissect_pppipcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::pppmp::dissect_pppmp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::pppmux::dissect_pppmux(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::pppmuxcp::dissect_pppmuxcp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8204
        && let Some(d) = super::qnet::dissect_qnet(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8035
        && let Some(d) = super::rarp::dissect_rarp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x6559
        && let Some(d) = super::rawfr::dissect_rawfr(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8899
        && let Some(d) = super::realtek::dissect_realtek(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8899
        && let Some(d) = super::realtekrep::dissect_realtekrep(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x9022
        && let Some(d) = super::rtcfg::dissect_rtcfg(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88CD
        && let Some(d) = super::siii::dissect_siii(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xA0ED
        && let Some(d) = crate::reverse::l3::sixlowpaneth::dissect_sixlowpaneth(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::slccp::dissect_slccp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88D1
        && let Some(d) = super::slmp::dissect_slmp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x80D5
        && let Some(d) = super::snaeth::dissect_snaeth(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::spap::dissect_spap(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xD00D
        && let Some(d) = super::tdmoe::dissect_tdmoe(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x88A1
        && let Some(d) = super::telkonet::dissect_telkonet(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x0BAF
        && let Some(d) = super::vinesecho::dissect_vinesecho(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::vjc::dissect_vjc(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::vsncp::dissect_vsncp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x8864
        && let Some(d) = super::vsnp::dissect_vsnp(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x08F0
        && let Some(d) = super::wimaxm2m::dissect_wimaxm2m(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0x809A
        && let Some(d) = super::wpaneth::dissect_wpaneth(l2_payload)
    {
        return Some(d);
    }
    if ethertype == 0xC0DE
        && let Some(d) = crate::reverse::l3::xip::dissect_xip(l2_payload)
    {
        return Some(d);
    }
    None
}
