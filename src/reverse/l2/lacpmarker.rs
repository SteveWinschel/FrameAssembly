//! IEEE 802.3ad Link Aggregation Marker Protocol (`lacpmarker`) reverse decompiler.
//!
//! Standard: IEEE 802.1AX / 802.3ad (`EtherType = 0x8809`, subtype `0x02`).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, format_mac_lower, push_if, push_str_if, sd};
use alloc::string::{String, ToString};

/// Formats a Marker TLV type byte to its canonical keyword or decimal fallback.
fn tlvtype_name(val: u8) -> String {
    match val {
        1 => String::from("info"),
        2 => String::from("response"),
        other => other.to_string(),
    }
}

/// Attempts to dissect a `lacpmarker` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lacpmarker(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 24 || payload.first() != Some(&0x02) {
        return None;
    }

    let subtype = *payload.first()?;
    let version = *payload.get(1)?;
    let tlvtype = *payload.get(2)?;
    let reqport = c_be_u16(payload, 4)?;
    let reqsys: [u8; 6] = payload.get(6..12)?.try_into().ok()?;
    let reqtxid = c_be_u32(payload, 12)?;
    let pad = c_be_u16(payload, 16)?;
    let termtype = *payload.get(18)?;
    let termlen = *payload.get(19)?;

    let zero_tail = payload
        .get(20..payload.len().min(110))?
        .iter()
        .take_while(|&&b| b == 0)
        .count();
    let reservedlen = zero_tail.min(90) as u8;

    let mut t = String::from("lacpmarker");
    push_if(&mut t, "version", version, 1);
    let tt = tlvtype_name(tlvtype);
    push_str_if(&mut t, "tlvtype", &tt, "info");
    push_if(&mut t, "reqport", reqport, 1);
    let mac_str = format_mac_lower(reqsys);
    push_str_if(&mut t, "reqsys", &mac_str, "02:00:00:00:00:01");
    push_if(&mut t, "reqtxid", reqtxid, 1);
    push_if(&mut t, "pad", pad, 0);
    push_if(&mut t, "termtype", termtype, 0);
    push_if(&mut t, "termlen", termlen, 0);
    push_if(&mut t, "reservedlen", reservedlen, 90);
    push_if(&mut t, "subtype", subtype, 2);

    let end = 20usize
        .saturating_add(usize::from(reservedlen))
        .min(payload.len());
    Some(sd(
        Protocol::Lacpmarker,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
