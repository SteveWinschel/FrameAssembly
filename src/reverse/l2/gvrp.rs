//! IEEE 802.1D/802.1Q GARP VLAN Registration Protocol (`gvrp`) reverse decompiler.
//!
//! Standard: IEEE 802.1D-2004 / IEEE 802.1Q.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::push_if;
use alloc::string::String;

/// Attempts to dissect a `gvrp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gvrp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 || payload.get(..3) != Some(&[0x42, 0x42, 0x03]) {
        return None;
    }
    let protoid = c_be_u16(payload, 3)?;
    let attrtype = *payload.get(5)?;
    let attrlen = *payload.get(6)?;
    let event = *payload.get(7)?;
    let vid = c_be_u16(payload, 8)?;
    let endmark = *payload.get(10)?;
    let mut tokens = String::from("gvrp");
    push_if(&mut tokens, "protoid", protoid, 1);
    push_if(&mut tokens, "attrtype", attrtype, 1);
    push_if(&mut tokens, "attrlen", attrlen, 4);
    push_if(&mut tokens, "event", event, 1);
    push_if(&mut tokens, "vid", vid, 100);
    push_if(&mut tokens, "endmark", endmark, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Gvrp,
        tokens,
        residual_payload: payload.get(12..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
