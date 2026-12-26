//! Twisted Banana Binary Serialization (`banana`) reverse decompiler.
//!
//! Standard: Twisted Spread / Banana Binary Wire Protocol.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_hex, sd};

/// Attempts to dissect a `banana` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_banana(payload: &[u8]) -> Option<ProtocolDissection> {
    let pos = payload.iter().position(|&b| b >= 0x80)?;
    let btype = *payload.get(pos)?;
    if !(0x80..=0x87).contains(&btype) {
        return None;
    }
    let bval = payload.get(..pos)?;

    let mut t = String::from("banana");
    push_hex(&mut t, "btype", u64::from(btype), 0x81, 2);
    push_bytes_if(
        &mut t,
        "bval",
        bval,
        crate::builders::l7::banana::DEFAULT_BVAL,
    );
    Some(sd(
        Protocol::Banana,
        t,
        payload.get(pos.checked_add(1)?..).unwrap_or(&[]).to_vec(),
    ))
}
