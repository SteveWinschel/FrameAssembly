//! ROS 1 TCPROS Transport Protocol (`tcpros`) reverse decompiler.
//!
//! Standard: ROS 1 TCPROS Specification (wiki.ros.org/ROS/TCPROS).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `tcpros` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tcpros(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let headerlen = c_le_u32(payload, 0)?;
    let fieldlen = c_le_u32(payload, 4)?;
    let tail = payload.get(8..)?;
    let default_hlen = u32::try_from(payload.len().checked_sub(4)?).unwrap_or(u32::MAX);
    let flen_usize = usize::try_from(fieldlen).ok()?;
    let (field_bytes, data) = if flen_usize <= tail.len()
        && let Ok(fs) = core::str::from_utf8(tail.get(..flen_usize)?)
        && fs.contains('=')
        && fs.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        (tail.get(..flen_usize)?, tail.get(flen_usize..)?)
    } else if tail.contains(&b'=') {
        let end = tail.len();
        (tail.get(..end)?, &[][..])
    } else {
        return None;
    };
    let field = core::str::from_utf8(field_bytes).ok()?;
    let default_flen = u32::try_from(field_bytes.len()).unwrap_or(u32::MAX);

    let mut tokens = String::from("tcpros");
    push_if(&mut tokens, "headerlen", headerlen, default_hlen);
    push_if(&mut tokens, "fieldlen", fieldlen, default_flen);
    push_str_if(&mut tokens, "field", field, "topic=/a");
    push_bytes_if(&mut tokens, "data", data, &[]);

    Some(ProtocolDissection {
        protocol: Protocol::Tcpros,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
