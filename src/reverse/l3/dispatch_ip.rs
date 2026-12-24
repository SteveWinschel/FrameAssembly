//! Direct IP-protocol-number Layer 3 reverse dispatch.

use crate::reverse::ProtocolDissection;

/// Dissects direct IP-encapsulated Layer 3 protocols (preserving secondary-before-primary precedence).
pub(crate) fn dissect_ext_ip_protocols(ip_proto: u8, ip_body: &[u8]) -> Option<ProtocolDissection> {
    if let Some(d) = dissect_overlay_and_legacy_ip(ip_proto, ip_body) {
        return Some(d);
    }
    match ip_proto {
        2 => super::dvmrp::dissect_dvmrp(ip_body).or_else(|| super::rgmp::dissect_rgmp(ip_body)),
        9 => super::igrp::dissect_igrp(ip_body),
        36 => super::xtp::dissect_xtp(ip_body),
        48 => super::dsr::dissect_dsr(ip_body),
        83 => super::vinesfrp::dissect_vinesfrp(ip_body),
        93 => super::ax25::dissect_ax25(ip_body),
        97 => super::etherip::dissect_etherip(ip_body),
        108 => super::ipcomp::dissect_ipcomp(ip_body),
        113 => super::pgm::dissect_pgm(ip_body),
        135 => super::mipv6::dissect_mipv6(ip_body),
        137 => super::mplsinip::dissect_mplsinip(ip_body),
        139 => super::hip::dissect_hip(ip_body),
        140 => super::shim6::dissect_shim6(ip_body),
        143 => super::ethoverip::dissect_ethoverip(ip_body),
        _ => None,
    }
}

/// Dissects overlay, routing, and IPv6 extension-header protocols checked prior to primary IP dispatch.
fn dissect_overlay_and_legacy_ip(ip_proto: u8, ip_body: &[u8]) -> Option<ProtocolDissection> {
    if ip_proto == 47
        && let Some(d) = super::nvgre::dissect_nvgre(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 2
        && let Some(d) = super::igap::dissect_igap(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 53
        && let Some(d) = super::swipe::dissect_swipe(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 147
        && let Some(d) = super::ple::dissect_ple(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 111
        && let Some(d) = super::ipxinip::dissect_ipxinip(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 45
        && let Some(d) = super::idrp::dissect_idrp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 146
        && let Some(d) = super::homa::dissect_homa(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 92
        && let Some(d) = super::mtp::dissect_mtp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 98
        && let Some(d) = super::rfc1241encap::dissect_rfc1241encap(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 81
        && let Some(d) = super::vmtp::dissect_vmtp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 133
        && let Some(d) = super::fcipproto::dissect_fcipproto(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 43
        && let Some(d) = super::ipv6route::dissect_ipv6route(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 12
        && let Some(d) = super::pup::dissect_pup(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 144
        && let Some(d) = super::aggfrag::dissect_aggfrag(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 173
        && let Some(d) = super::ax4000ip::dissect_ax4000ip(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 124
        && let Some(d) = super::isisipv4::dissect_isisipv4(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 224
        && let Some(d) = super::ncs::dissect_ncs(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 16
        && let Some(d) = super::chaos::dissect_chaos(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 30
        && let Some(d) = super::netblt::dissect_netblt(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 27
        && let Some(d) = super::rfc908rdp::dissect_rfc908rdp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 28
        && let Some(d) = super::irtp::dissect_irtp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 38
        && let Some(d) = super::idprcmtp::dissect_idprcmtp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 40
        && let Some(d) = super::il::dissect_il(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 5
        && let Some(d) = super::st2::dissect_st2(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 141
        && let Some(d) = super::wesp::dissect_wesp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 8
        && let Some(d) = super::egp::dissect_egp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 29
        && let Some(d) = super::isotp4::dissect_isotp4(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 7
        && let Some(d) = super::cbt::dissect_cbt(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 0
        && let Some(d) = super::hopopt::dissect_hopopt(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 35
        && let Some(d) = super::idpr::dissect_idpr(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 101
        && let Some(d) = super::ifmp::dissect_ifmp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 60
        && let Some(d) = super::ilnp::dissect_ilnp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 44
        && let Some(d) = super::ipv6frag::dissect_ipv6frag(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 60
        && let Some(d) = super::ipv6opts::dissect_ipv6opts(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 55
        && let Some(d) = super::mobile::dissect_mobile(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 2
        && let Some(d) = super::msnip::dissect_msnip(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 134
        && let Some(d) = super::rsvpe2ei::dissect_rsvpe2ei(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 42
        && let Some(d) = super::sdrp::dissect_sdrp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 57
        && let Some(d) = super::skipproto::dissect_skipproto(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 128
        && let Some(d) = super::sscopmce::dissect_sscopmce(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 15
        && let Some(d) = super::xnet::dissect_xnet(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 105
        && let Some(d) = super::scps::dissect_scps(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 29
        && let Some(d) = super::cltp::dissect_cltp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 3
        && let Some(d) = super::ggp::dissect_ggp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 20
        && let Some(d) = super::hmp::dissect_hmp(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 18
        && let Some(d) = super::mux::dissect_mux(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 11
        && let Some(d) = super::nvp2::dissect_nvp2(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 142
        && let Some(d) = super::rohcinip::dissect_rohcinip(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 138
        && let Some(d) = super::manet::dissect_manet(ip_body)
    {
        return Some(d);
    }
    if ip_proto == 59
        && let Some(d) = super::ipv6nonxt::dissect_ipv6nonxt(ip_body)
    {
        return Some(d);
    }
    None
}
