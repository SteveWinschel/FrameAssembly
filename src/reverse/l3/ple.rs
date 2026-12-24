//! Private Line Emulation / BIT-EMU (`ple`) reverse decompiler.
//!
//! Standard: RFC 9801 (IANA 147 BIT-EMU).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `ple` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ple(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::ple::DEFAULT_BODY;
    if payload.len() < 16 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let pfn = (b0 >> 4) & 0x0F;
    let lbit = (b0 & 0x08) != 0;
    let rbit = (b0 & 0x04) != 0;
    let rsv = b0 & 0x03;
    let frg = (b1 >> 6) & 0x03;
    let cwlen = b1 & 0x3F;
    let cwseq = c_be_u16(payload, 2)?;
    let bitstream = payload.get(16..).unwrap_or(&[]);
    let mut tokens = String::from("ple");
    push_if(&mut tokens, "pfn", pfn, 0);
    push_bool_if(&mut tokens, "lbit", lbit, false);
    push_bool_if(&mut tokens, "rbit", rbit, false);
    push_if(&mut tokens, "rsv", rsv, 0);
    push_if(&mut tokens, "frg", frg, 0);
    push_if(&mut tokens, "cwlen", cwlen, 0);
    push_if(&mut tokens, "cwseq", cwseq, 1);
    push_bytes_if(&mut tokens, "bitstream", bitstream, &def[16..]);
    Some(ProtocolDissection {
        protocol: Protocol::Ple,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
