//! SCTP Layer 7 reverse protocol dispatch (SIGTRAN, 3GPP RAN/core, and carrier PPIDs).

use crate::reverse::ProtocolDissection;

/// Dissects extended SCTP Layer 7 protocols matched by RFC 9260 PPID or default port.
pub(crate) fn dissect_sctp_protocols(
    src_port: u16,
    dst_port: u16,
    sctp_ppid: Option<u32>,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    dissect_sctp_extended(src_port, dst_port, sctp_ppid, payload)
        .or_else(|| dissect_sctp_primary(src_port, dst_port, sctp_ppid, payload))
}

/// Dissects secondary SCTP protocols (`w1ap`).
#[inline(never)]
fn dissect_sctp_extended(
    src_port: u16,
    dst_port: u16,
    sctp_ppid: Option<u32>,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if (sctp_ppid == Some(73) || ((src_port == 37472 || dst_port == 37472) && sctp_ppid.is_none()))
        && let Some(d) = super::w1ap::dissect_w1ap(payload)
    {
        return Some(d);
    }
    None
}

/// Dissects primary SIGTRAN and 3GPP SCTP signaling protocols.
#[inline(never)]
fn dissect_sctp_primary(
    src_port: u16,
    dst_port: u16,
    sctp_ppid: Option<u32>,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if (sctp_ppid == Some(5) || ((src_port == 3565 || dst_port == 3565) && sctp_ppid.is_none()))
        && let Some(d) = super::m2pa::dissect_m2pa(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(2) || ((src_port == 2904 || dst_port == 2904) && sctp_ppid.is_none()))
        && let Some(d) = super::m2ua::dissect_m2ua(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(4) || ((src_port == 14001 || dst_port == 14001) && sctp_ppid.is_none()))
        && let Some(d) = super::sua::dissect_sua(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(1) || ((src_port == 9900 || dst_port == 9900) && sctp_ppid.is_none()))
        && let Some(d) = super::iua::dissect_iua(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(6) || ((src_port == 5675 || dst_port == 5675) && sctp_ppid.is_none()))
        && let Some(d) = super::v5ua::dissect_v5ua(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(20) || ((src_port == 29169 || dst_port == 29169) && sctp_ppid.is_none()))
        && let Some(d) = super::hnbap::dissect_hnbap(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(19) || ((src_port == 29169 || dst_port == 29169) && sctp_ppid.is_none()))
        && let Some(d) = super::rua::dissect_rua(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(24) || ((src_port == 29168 || dst_port == 29168) && sctp_ppid.is_none()))
        && let Some(d) = super::sbcap::dissect_sbcap(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(43) || ((src_port == 36443 || dst_port == 36443) && sctp_ppid.is_none()))
        && let Some(d) = super::m2ap::dissect_m2ap(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(44) || ((src_port == 36444 || dst_port == 36444) && sctp_ppid.is_none()))
        && let Some(d) = super::m3ap::dissect_m3ap(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(29) || ((src_port == 9082 || dst_port == 9082) && sctp_ppid.is_none()))
        && let Some(d) = super::lcsap::dissect_lcsap(payload)
    {
        return Some(d);
    }
    if (sctp_ppid == Some(70) || ((src_port == 37464 || dst_port == 37464) && sctp_ppid.is_none()))
        && let Some(d) = super::e2ap::dissect_e2ap(payload)
    {
        return Some(d);
    }
    if (src_port == 29118 || dst_port == 29118)
        && let Some(d) = super::sgsap::dissect_sgsap(payload)
    {
        return Some(d);
    }
    if sctp_ppid == Some(10)
        && let Some(d) = super::dua::dissect_dua(payload)
    {
        return Some(d);
    }
    if sctp_ppid == Some(8)
        && let Some(d) = super::bicc::dissect_bicc(payload)
    {
        return Some(d);
    }
    if sctp_ppid == Some(25)
        && let Some(d) = super::nbap::dissect_nbap(payload)
    {
        return Some(d);
    }
    if sctp_ppid == Some(13)
        && let Some(d) = super::q931::dissect_q931(payload)
    {
        return Some(d);
    }
    if sctp_ppid == Some(50)
        && let Some(d) = super::rtcdc::dissect_rtcdc(payload)
    {
        return Some(d);
    }
    None
}
