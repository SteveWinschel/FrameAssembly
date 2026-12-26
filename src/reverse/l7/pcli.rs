//! PacketCable Lawful Intercept (PCLI) (`pcli`) reverse decompiler.
//!
//! Standard: PacketCable 1.5/2.0 Electronic Surveillance (PKT-SP-ESP).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::pcli::DEFAULT_DATA;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `pcli` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pcli(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let cccid = c_be_u32(payload, 0)?;
    let data = payload.get(4..)?;
    let mut t = String::from("pcli");
    push_if(&mut t, "cccid", cccid, 1);
    push_bytes_if(&mut t, "data", data, DEFAULT_DATA);
    Some(sd(Protocol::Pcli, t, Vec::new()))
}
