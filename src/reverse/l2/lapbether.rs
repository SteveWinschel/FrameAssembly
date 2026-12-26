//! LAPB over Ethernet (0x6000) (`lapbether`) reverse decompiler.
//!
//! Standard: Linux LAPBETHER / X.25 LAPB (EtherType 0x6000).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `lapbether` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_lapbether(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::lapbether::DEFAULT_BODY;
    if payload.len() < 4 {
        return None;
    }
    let lapblen = c_le_u16(payload, 0)?;
    let addr = *payload.get(2)?;
    let ctrl = *payload.get(3)?;
    let data_end = usize::from(lapblen).saturating_add(2).min(payload.len());
    let resid_start = data_end.max(4);
    let data = if data_end > 4 {
        payload.get(4..data_end).unwrap_or(&[])
    } else {
        &[]
    };
    let mut tokens = String::from("lapbether");
    push_if(&mut tokens, "lapblen", lapblen, 4);
    push_if(&mut tokens, "addr", addr, 1);
    push_if(&mut tokens, "ctrl", ctrl, 1);
    push_bytes_if(&mut tokens, "lapbdata", data, &[0u8; 2]);
    let resid = if payload.len() >= def.len()
        && payload.get(resid_start..def.len()) == def.get(resid_start..def.len())
    {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        Vec::new()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Lapbether,
        tokens,
        residual_payload: resid,
        explicit_transport: None,
    })
}
