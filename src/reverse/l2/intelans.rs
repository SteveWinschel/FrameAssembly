//! Intel ANS NIC Teaming Probe (`intelans`) reverse decompiler.
//!
//! Standard: Intel Advanced Networking Services Probe (EtherType 0x886D).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect an `intelans` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_intelans(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    if body.get(16..)?.iter().any(|&b| b != 0) {
        return None;
    }
    let appid = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let revid = u16::from_be_bytes(body.get(2..4)?.try_into().ok()?);
    let seqnum = u32::from_be_bytes(body.get(4..8)?.try_into().ok()?);
    let senderid = u32::from_be_bytes(body.get(8..12)?.try_into().ok()?);
    let teamid = u32::from_be_bytes(body.get(12..16)?.try_into().ok()?);

    let mut tokens = String::from("intelans");
    if appid != 0 {
        let _ = write!(tokens, " appid {appid}");
    }
    if revid != 0 {
        let _ = write!(tokens, " revid {revid}");
    }
    if seqnum != 0 {
        let _ = write!(tokens, " seqnum {seqnum}");
    }
    if senderid != 0 {
        let _ = write!(tokens, " senderid {senderid}");
    }
    if teamid != 0 {
        let _ = write!(tokens, " teamid {teamid}");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Intelans,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
