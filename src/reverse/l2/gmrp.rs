//! IEEE 802.1D GARP Multicast Registration Protocol (`gmrp`) reverse decompiler.
//!
//! Standard: IEEE 802.1D-2004.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `gmrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gmrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 11 || payload.get(..3) != Some(&[0x42, 0x42, 0x03]) {
        return None;
    }
    let protoid = c_be_u16(payload, 3)?;
    let attrtype = *payload.get(5)?;
    let attrlen = *payload.get(6)?;
    let event = *payload.get(7)?;
    let mut tokens = String::from("gmrp");
    push_if(&mut tokens, "protoid", protoid, 1);
    push_if(&mut tokens, "attrtype", attrtype, 2);
    push_if(
        &mut tokens,
        "attrlen",
        attrlen,
        if attrtype == 1 { 8 } else { 3 },
    );
    push_if(&mut tokens, "event", event, 1);
    let consumed = if attrtype == 1 {
        let m = payload.get(8..14)?;
        let mac = [m[0], m[1], m[2], m[3], m[4], m[5]];
        push_mac_if(
            &mut tokens,
            "groupmac",
            mac,
            [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01],
        );
        16usize.min(payload.len())
    } else {
        let service = *payload.get(8)?;
        push_if(&mut tokens, "service", service, 1);
        11usize
    };
    Some(ProtocolDissection {
        protocol: Protocol::Gmrp,
        tokens,
        residual_payload: payload.get(consumed..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
