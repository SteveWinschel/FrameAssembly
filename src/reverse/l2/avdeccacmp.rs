//! IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`) reverse decompiler.
//!
//! Standard: IEEE Std 1722.1-2021 (AVDECC over AVTP EtherType 0x22F0).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect an `avdeccacmp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_avdeccacmp(payload: &[u8]) -> Option<ProtocolDissection> {
    let hdr = payload.get(..56)?;
    let subtype = hdr[0];
    if !matches!(subtype, 0xFA..=0xFC) {
        return None;
    }
    let msgtype = hdr[1] & 0x0F;
    let validtime = (hdr[2] >> 3) & 0x1F;
    let entityid = u64::from_be_bytes(hdr.get(4..12)?.try_into().ok()?);
    let modelid = u64::from_be_bytes(hdr.get(12..20)?.try_into().ok()?);
    let entitycaps = u32::from_be_bytes(hdr.get(20..24)?.try_into().ok()?);
    let talkersources = u16::from_be_bytes(hdr.get(24..26)?.try_into().ok()?);
    let talkercaps = u16::from_be_bytes(hdr.get(26..28)?.try_into().ok()?);
    let listenersinks = u16::from_be_bytes(hdr.get(28..30)?.try_into().ok()?);
    let listenercaps = u16::from_be_bytes(hdr.get(30..32)?.try_into().ok()?);
    let controllercaps = u32::from_be_bytes(hdr.get(32..36)?.try_into().ok()?);
    let availableidx = u32::from_be_bytes(hdr.get(36..40)?.try_into().ok()?);

    if hdr[1] & 0xF0 != 0
        || (hdr[2] & 0x07) != 0
        || hdr[3] != 0x2C
        || hdr[40..].iter().any(|&b| b != 0)
    {
        return None;
    }

    let mut tokens = String::from("avdeccacmp");
    if subtype != 0xFC {
        let _ = write!(tokens, " subtype {subtype}");
    }
    if msgtype != 0 {
        let _ = write!(tokens, " msgtype {msgtype}");
    }
    if validtime != 0 {
        let _ = write!(tokens, " validtime {validtime}");
    }
    if entityid != 0 {
        let _ = write!(tokens, " entityid {entityid}");
    }
    if modelid != 0 {
        let _ = write!(tokens, " modelid {modelid}");
    }
    if entitycaps != 0 {
        let _ = write!(tokens, " entitycaps {entitycaps}");
    }
    if talkersources != 0 {
        let _ = write!(tokens, " talkersources {talkersources}");
    }
    if talkercaps != 0 {
        let _ = write!(tokens, " talkercaps {talkercaps}");
    }
    if listenersinks != 0 {
        let _ = write!(tokens, " listenersinks {listenersinks}");
    }
    if listenercaps != 0 {
        let _ = write!(tokens, " listenercaps {listenercaps}");
    }
    if controllercaps != 0 {
        let _ = write!(tokens, " controllercaps {controllercaps}");
    }
    if availableidx != 0 {
        let _ = write!(tokens, " availableidx {availableidx}");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Avdeccacmp,
        tokens,
        residual_payload: payload.get(56..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
