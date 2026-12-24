//! VXLAN Generic Protocol Extension (VXLAN-GPE) (`vxlangpe`) reverse decompiler.
//!
//! Standard: draft-ietf-nvo3-vxlan-gpe-13 (IANA UDP 4790).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `vxlangpe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vxlangpe(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::vxlangpe::DEFAULT_BODY;
    if payload.len() < 8 {
        return None;
    }
    let flags = *payload.first()?;
    let ver = (flags >> 6) & 0x03;
    let ibit = (flags & 0x08) != 0;
    let pbit = (flags & 0x04) != 0;
    let bbit = (flags & 0x02) != 0;
    let obit = (flags & 0x01) != 0;
    let nxtproto = *payload.get(3)?;
    let vni = (u32::from(*payload.get(4)?) << 16)
        | (u32::from(*payload.get(5)?) << 8)
        | u32::from(*payload.get(6)?);
    let mut tokens = String::from("vxlangpe");
    push_if(&mut tokens, "ver", ver, 0);
    push_bool_if(&mut tokens, "ibit", ibit, true);
    push_bool_if(&mut tokens, "pbit", pbit, true);
    push_bool_if(&mut tokens, "bbit", bbit, false);
    push_bool_if(&mut tokens, "obit", obit, false);
    push_if(&mut tokens, "nxtproto", nxtproto, 1);
    push_if(&mut tokens, "vni", vni, 1);
    let resid_start =
        if payload.len() >= def.len() && payload.get(8..def.len()) == def.get(8..def.len()) {
            def.len()
        } else {
            8usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Vxlangpe,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
