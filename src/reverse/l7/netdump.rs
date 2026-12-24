//! Linux Netdump Protocol (`netdump`) reverse decompiler.
//!
//! Standard: Red Hat Linux Netdump Crash Dump Protocol (UDP 6666).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, c_be_u64};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 64-bit Netdump magic number.
const DEFAULT_MAGIC: u64 = 0x1122_3344_5566_7788;

/// Attempts to dissect a `netdump` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_netdump(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 32 {
        return None;
    }
    let magic = c_be_u64(payload, 0)?;
    let seqnr = c_be_u32(payload, 8)?;
    let command = c_be_u32(payload, 12)?;
    let fromval = c_be_u32(payload, 16)?;
    let toval = c_be_u32(payload, 20)?;
    let code = c_be_u32(payload, 24)?;
    let info = c_be_u32(payload, 28)?;

    let mut tokens = String::from("netdump");
    push_if(&mut tokens, "magic", magic, DEFAULT_MAGIC);
    push_if(&mut tokens, "seqnr", seqnr, 1);
    push_if(&mut tokens, "command", command, 0);
    push_if(&mut tokens, "fromval", fromval, 0);
    push_if(&mut tokens, "toval", toval, 0);
    push_if(&mut tokens, "code", code, 0);
    push_if(&mut tokens, "info", info, 0);

    Some(ProtocolDissection {
        protocol: Protocol::Netdump,
        tokens,
        residual_payload: payload.get(32..)?.to_vec(),
        explicit_transport: None,
    })
}
