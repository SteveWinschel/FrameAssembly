//! CP2179 SCADA Protocol (`cp2179`) reverse decompiler.
//!
//! Standard: CP2179 SCADA RTU-Master Protocol.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `cp2179` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cp2179(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let rtuaddr = *payload.first()?;
    let func = *payload.get(1)?;
    let masteraddr = *payload.get(2)?;
    let req_byte = *payload.get(3)?;
    if req_byte > 1 {
        return None;
    }
    let data = payload.get(4..).unwrap_or(&[]);

    let mut t = String::from("cp2179");
    push_if(&mut t, "rtuaddr", rtuaddr, 1);
    push_if(&mut t, "func", func, 2);
    push_if(&mut t, "masteraddr", masteraddr, 0);
    push_bool_if(&mut t, "reqframe", req_byte != 0, false);
    push_bytes_if(
        &mut t,
        "data",
        data,
        crate::builders::l7::cp2179::DEFAULT_DATA,
    );
    Some(sd(Protocol::Cp2179, t, Vec::new()))
}
