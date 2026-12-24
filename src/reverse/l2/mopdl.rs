//! DEC MOP Dump/Load Service (0x6001) (`mopdl`) reverse decompiler.
//!
//! Standard: DEC Maintenance Operations Protocol v4 (EtherType 0x6001).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_le_u16;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `mopdl` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mopdl(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::mopdl::DEFAULT_BODY;
    if payload.len() < 5 {
        return None;
    }
    let moplen = c_le_u16(payload, 0)?;
    let mopfunc = *payload.get(2)?;
    let mopdev = *payload.get(3)?;
    let mopver = *payload.get(4)?;
    let mut tokens = String::from("mopdl");
    push_if(&mut tokens, "moplen", moplen, 6);
    push_if(&mut tokens, "mopfunc", mopfunc, 8);
    push_if(&mut tokens, "mopdev", mopdev, 0);
    push_if(&mut tokens, "mopver", mopver, 0);
    let resid_start =
        if payload.len() >= def.len() && payload.get(5..def.len()) == def.get(5..def.len()) {
            def.len()
        } else {
            5usize
        };
    Some(ProtocolDissection {
        protocol: Protocol::Mopdl,
        tokens,
        residual_payload: payload.get(resid_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
