//! Oracle / BEA Tuxedo ATMI (`tuxedo`) reverse decompiler.
//!
//! Standard: Oracle Tuxedo ATMI wire framing (Wireshark packet-tuxedo.c).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default Tuxedo magic number (`0x91039875`).
const DEFAULT_MAGIC: u32 = 0x9103_9875;
/// Default Tuxedo payload bytes (8 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 8];

/// Attempts to dissect a `tuxedo` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_tuxedo(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 || c_be_u32(payload, 0)? != DEFAULT_MAGIC {
        return None;
    }
    let opcode = c_be_u32(payload, 4)?;
    let data = payload.get(8..)?;

    let mut tokens = String::from("tuxedo");
    push_if(&mut tokens, "opcode", opcode, 16);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Tuxedo,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
