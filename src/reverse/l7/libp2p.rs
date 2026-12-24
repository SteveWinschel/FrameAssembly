//! libp2p multistream-select 1.0 (`libp2p`) reverse decompiler.
//!
//! Standard: libp2p multistream-select Spec (<https://github.com/multiformats/multistream-select>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Attempts to dissect a `libp2p` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_libp2p(payload: &[u8]) -> Option<ProtocolDissection> {
    let mut len = 0usize;
    let mut shift = 0u32;
    let mut pos = 0usize;
    for _ in 0..4 {
        let b = *payload.get(pos)?;
        pos += 1;
        len |= usize::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    if len == 0 {
        return None;
    }
    let end = pos.checked_add(len)?;
    let raw = payload.get(pos..end)?;
    let text = core::str::from_utf8(raw.strip_suffix(b"\n")?).ok()?;

    let mut t = String::from("libp2p");
    match text {
        "ls" => push_bool_if(&mut t, "ls", true, false),
        "na" => push_bool_if(&mut t, "na", true, false),
        other => push_str_if(&mut t, "protoid", other, "/multistream/1.0.0"),
    }
    Some(sd(
        Protocol::Libp2p,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
