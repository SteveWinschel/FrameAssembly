//! O-RAN Fronthaul CUS-Plane (eCPRI) (`oranfhcus`) reverse decompiler.
//!
//! Standard: O-RAN.WG4.CUS.0 (over eCPRI EtherType 0xAEFE).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect an `oranfhcus` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_oranfhcus(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::oranfhcus::DEFAULT_BODY;
    if payload.len() < 16 {
        return None;
    }
    let b0 = *payload.first()?;
    let msgtype = *payload.get(1)?;
    if (b0 >> 4) != 1 || (msgtype != 0x00 && msgtype != 0x02) || c_be_u16(payload, 2)? != 0x0014 {
        return None;
    }
    let eaxc = c_be_u16(payload, 4)?;
    let frameid = *payload.get(9)?;
    let mut tokens = String::from("oranfhcus");
    push_if(&mut tokens, "msgtype", msgtype, 2);
    push_if(&mut tokens, "eaxc", eaxc, 0);
    push_if(&mut tokens, "frameid", frameid, 0);
    let resid_start = if payload.len() >= def.len()
        && payload.get(10..def.len()) == def.get(10..def.len())
        && payload.get(2..4) == def.get(2..4)
        && payload.get(6..9) == def.get(6..9)
    {
        def.len()
    } else if payload.len() >= 16 {
        16usize
    } else {
        payload.len()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Oranfhcus,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
