//! Cap'n Proto Stream Framing (`capnp`) reverse decompiler.
//!
//! Standard: Cap'n Proto Serialization Encoding (<https://capnproto.org/encoding.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `capnp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_capnp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || c_le_u32(payload, 0)? != 0 {
        return None;
    }
    let words = usize::try_from(c_le_u32(payload, 4)?).ok()?;
    let body_len = words.checked_mul(8)?;
    let end = 8usize.checked_add(body_len)?;
    let body = payload.get(8..end)?;
    let mut t = String::from("capnp");
    if body != crate::builders::l7::capnp::DEFAULT_SEG_BODY {
        push_if(&mut t, "seg0words", words as u32, 1);
        push_bytes_if(
            &mut t,
            "body",
            body,
            crate::builders::l7::capnp::DEFAULT_SEG_BODY,
        );
    }
    Some(sd(
        Protocol::Capnp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
