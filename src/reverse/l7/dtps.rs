//! DOF Tunnel Protocol Stack (`dtps`) reverse decompiler.
//!
//! Standard: OpenDOF Tunnel Protocol v0 (TCP 8567).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dtps` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dtps(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let version = *payload.first()?;
    let length = usize::from(c_be_u16(payload, 1)?);
    let end = 3usize.checked_add(length)?;
    let data = payload.get(3..end)?;

    let mut t = String::from("dtps");
    push_if(&mut t, "version", version, 0);
    push_bytes_if(
        &mut t,
        "data",
        data,
        crate::builders::l7::dtps::DEFAULT_DATA,
    );
    Some(sd(
        Protocol::Dtps,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
