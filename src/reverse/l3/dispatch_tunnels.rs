//! Transport-encapsulated Layer 3 routing, overlay tunnel, and L2-over-UDP reverse dispatch.

use crate::ast::TransportProto;
use crate::reverse::ProtocolDissection;

/// Dissects TCP/UDP-encapsulated Layer 3 routing, VPN, and overlay tunnel protocols (plus L2-over-UDP).
pub(crate) fn dissect_ext_l4_tunnels(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if payload.is_empty() {
        return None;
    }
    if let Some(d) = dissect_overlay_tunnels(transport, src_port, dst_port, payload) {
        return Some(d);
    }
    match transport {
        TransportProto::Tcp => {
            if (src_port == 639 || dst_port == 639)
                && let Some(d) = super::msdp::dissect_msdp(payload)
            {
                return Some(d);
            }
            if (src_port == 854 || dst_port == 854)
                && let Some(mut d) = super::dlep::dissect_dlep(payload)
            {
                d.explicit_transport = Some(TransportProto::Tcp);
                return Some(d);
            }
            if (src_port == 6068 || dst_port == 6068)
                && let Some(d) = super::ancp::dissect_ancp(payload)
            {
                return Some(d);
            }
            if (src_port == 647 || dst_port == 647)
                && let Some(d) = super::dhcpfo::dissect_dhcpfo(payload)
            {
                return Some(d);
            }
            None
        }
        TransportProto::Udp => {
            if (src_port == 213 || dst_port == 213)
                && let Some(mut d) = crate::reverse::l2::ipx::dissect_ipx(payload)
            {
                d.explicit_transport = Some(TransportProto::Udp);
                return Some(d);
            }
            if (src_port == 6635 || dst_port == 6635)
                && let Some(d) = super::mplsinudp::dissect_mplsinudp(payload)
            {
                return Some(d);
            }
            if (src_port == 2268 || dst_port == 2268)
                && let Some(d) = super::amt::dissect_amt(payload)
            {
                return Some(d);
            }
            if (src_port == 434 || dst_port == 434)
                && let Some(d) = super::mip::dissect_mip(payload)
            {
                return Some(d);
            }
            if (src_port == 496 || dst_port == 496)
                && let Some(d) = super::autorp::dissect_autorp(payload)
            {
                return Some(d);
            }
            if (src_port == 654 || dst_port == 654)
                && let Some(d) = super::aodv::dissect_aodv(payload)
            {
                return Some(d);
            }
            if (src_port == 698 || dst_port == 698)
                && let Some(d) = super::olsr::dissect_olsr(payload)
            {
                return Some(d);
            }
            if (src_port == 854 || dst_port == 854)
                && let Some(d) = super::dlep::dissect_dlep(payload)
            {
                return Some(d);
            }
            if (src_port == 5072 || dst_port == 5072)
                && let Some(d) = super::ayiya::dissect_ayiya(payload)
            {
                return Some(d);
            }
            if (src_port == 4305 || dst_port == 4305)
                && let Some(d) = super::batman::dissect_batman(payload)
            {
                return Some(d);
            }
            if (src_port == 8116 || dst_port == 8116)
                && let Some(d) = super::cpha::dissect_cpha(payload)
            {
                return Some(d);
            }
            if (src_port == 3863 || dst_port == 3863)
                && let Some(d) = super::asap::dissect_asap(payload)
            {
                return Some(d);
            }
            if (src_port == 2048 || dst_port == 2048)
                && let Some(d) = super::wccp::dissect_wccp(payload)
            {
                return Some(d);
            }
            if (src_port == 2887 || dst_port == 2887)
                && let Some(d) = super::wlccp::dissect_wlccp(payload)
            {
                return Some(d);
            }
            if (src_port == 30030 || dst_port == 30030)
                && let Some(d) = super::jmirror::dissect_jmirror(payload)
            {
                return Some(d);
            }
            if (src_port == 20561 || dst_port == 20561)
                && let Some(d) = super::mactelnet::dissect_mactelnet(payload)
            {
                return Some(d);
            }
            if (src_port == 5678 || dst_port == 5678)
                && let Some(d) = super::mndp::dissect_mndp(payload)
            {
                return Some(d);
            }
            if (src_port == 8200 || dst_port == 8200)
                && let Some(d) = super::arubaadp::dissect_arubaadp(payload)
            {
                return Some(d);
            }
            if (src_port == 8211 || dst_port == 8211)
                && let Some(d) = super::papi::dissect_papi(payload)
            {
                return Some(d);
            }
            if (src_port == 5351 || dst_port == 5351)
                && let Some(d) = super::portcontrol::dissect_portcontrol(payload)
            {
                return Some(d);
            }
            None
        }
        _ => None,
    }
}

/// Dissects secondary overlay tunnels (STT, VXLAN-GPE, GUE, ISAKMP, UDP-encap, NORM, L2-over-UDP).
fn dissect_overlay_tunnels(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if payload.is_empty() {
        return None;
    }
    match transport {
        TransportProto::Tcp => {
            if (src_port == 7471 || dst_port == 7471)
                && let Some(d) = super::stt::dissect_stt(payload)
            {
                return Some(d);
            }
            if (src_port == 4500 || dst_port == 4500)
                && let Some(d) = super::tcpencap::dissect_tcpencap(payload)
            {
                return Some(d);
            }
            if (src_port == 4342 || dst_port == 4342)
                && let Some(d) = super::lisptcp::dissect_lisptcp(payload)
            {
                return Some(d);
            }
            None
        }
        TransportProto::Udp => {
            if (src_port == 5007 || dst_port == 5007)
                && let Some(mut d) = crate::reverse::l2::slmp::dissect_slmp(payload)
            {
                d.explicit_transport = Some(TransportProto::Udp);
                return Some(d);
            }
            if (src_port == 44798 || dst_port == 44798)
                && let Some(mut d) = crate::reverse::l2::ecpri::dissect_ecpri(payload)
            {
                d.explicit_transport = Some(TransportProto::Udp);
                return Some(d);
            }
            if (src_port == 7932 || dst_port == 7932)
                && let Some(d) = crate::reverse::l2::hperm::dissect_hperm(payload)
            {
                return Some(d);
            }
            if (src_port == 45212 || dst_port == 45212)
                && let Some(d) = crate::reverse::l2::pwcesopsn::dissect_pwcesopsn(payload)
            {
                return Some(d);
            }
            if (src_port == 45213 || dst_port == 45213)
                && let Some(d) = crate::reverse::l2::pwsatopcw::dissect_pwsatopcw(payload)
            {
                return Some(d);
            }
            if (src_port == 4790 || dst_port == 4790)
                && let Some(d) = super::vxlangpe::dissect_vxlangpe(payload)
            {
                return Some(d);
            }
            if (src_port == 6080 || dst_port == 6080)
                && let Some(d) = super::gue::dissect_gue(payload)
            {
                return Some(d);
            }
            if (src_port == 4306 || dst_port == 4306)
                && let Some(d) = super::batgw::dissect_batgw(payload)
            {
                return Some(d);
            }
            if (src_port == 500 || dst_port == 500)
                && let Some(d) = super::isakmp::dissect_isakmp(payload)
            {
                return Some(d);
            }
            if (src_port == 4500 || dst_port == 4500)
                && let Some(d) = super::udpencap::dissect_udpencap(payload)
            {
                return Some(d);
            }
            if (src_port == 12000 || dst_port == 12000)
                && let Some(d) = crate::reverse::l2::llcudp::dissect_llcudp(payload)
            {
                return Some(d);
            }
            if (src_port == 44119 || dst_port == 44119)
                && let Some(d) = super::norm::dissect_norm(payload)
            {
                return Some(d);
            }
            if (src_port == 4307 || dst_port == 4307)
                && let Some(d) = super::batvis::dissect_batvis(payload)
            {
                return Some(d);
            }
            None
        }
        _ => None,
    }
}
