//! EPICS Channel Access (CA) (`epicsca`) reverse decompiler.
//!
//! Standard: EPICS CA Protocol Specification v4.13 (<https://epics.anl.gov/base/R3-16/0-docs/CAproto/index.html>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect an `epicsca` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_epicsca(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let paylen = usize::from(c_be_u16(payload, 2)?);
    let end = 16usize.checked_add(paylen)?;
    let body = payload.get(16..end)?;
    let mut t = String::from("epicsca");
    push_if(&mut t, "cmd", c_be_u16(payload, 0)?, 0);
    push_if(&mut t, "datatype", c_be_u16(payload, 4)?, 1);
    push_if(&mut t, "datacount", c_be_u16(payload, 6)?, 13);
    push_if(&mut t, "param1", c_be_u32(payload, 8)?, 0);
    push_if(&mut t, "param2", c_be_u32(payload, 12)?, 0);
    push_bytes_if(&mut t, "body", body, &[]);
    Some(sd(
        Protocol::Epicsca,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
