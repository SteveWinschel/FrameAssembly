//! WAP Wireless Transport Layer Security (WTLS) (`wtls`) reverse decompiler.
//!
//! Standard: OMA/WAP WTLS Specification (WAP-261-WTLS, UDP 2949/9202-9203).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Default 4-byte zero WTLS payload preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 4];

/// Attempts to dissect a `wtls` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wtls(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let b0 = *payload.first()?;
    let rectype = b0 & 0x0F;
    if !(1..=4).contains(&rectype) {
        return None;
    }
    let flags_hi = b0 & 0xF0;
    let mut pos = 1usize;
    let recseq = if (flags_hi & 0x40) != 0 {
        let v = c_be_u16(payload, pos)?;
        pos = pos.checked_add(2)?;
        Some(v)
    } else {
        None
    };
    let reccipher = if (flags_hi & 0x20) != 0 {
        let v = *payload.get(pos)?;
        pos = pos.checked_add(1)?;
        Some(v)
    } else {
        None
    };
    let reclen = c_be_u16(payload, pos)?;
    pos = pos.checked_add(2)?;
    let data = payload.get(pos..)?;
    let default_len = u16::try_from(data.len()).unwrap_or(u16::MAX);

    let mut tokens = String::from("wtls");
    push_if(&mut tokens, "rectype", rectype, 1);
    push_hex(&mut tokens, "flags", u64::from(flags_hi), 0, 2);
    push_if(&mut tokens, "reclength", reclen, default_len);
    if let Some(seq) = recseq {
        let _ = write!(tokens, " recseq {seq}");
    }
    if let Some(cs) = reccipher {
        let _ = write!(tokens, " reccipher {cs}");
    }
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Wtls,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
