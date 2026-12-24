//! ISO 8073 / X.224 COTP (`cotp`) reverse decompiler.
//!
//! Standard: ISO/IEC 8073 / ITU-T X.224.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l7::cotp::{DEF_DSTTSAP, DEF_SRCTSAP};
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `cotp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cotp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 11 || payload.get(..2) != Some(&[0x03, 0x00]) {
        return None;
    }
    let total = usize::from(c_be_u16(payload, 2)?);
    let li = usize::from(*payload.get(4)?);
    let hdr_end = 5usize.checked_add(li)?;
    if total < 11 || total > payload.len() || hdr_end > total || *payload.get(5)? != 0xE0 || li < 6
    {
        return None;
    }
    let dstref = c_be_u16(payload, 6)?;
    let srcref = c_be_u16(payload, 8)?;
    let mut tpdusize = 10u8;
    let mut srctsap: &[u8] = DEF_SRCTSAP;
    let mut dsttsap: &[u8] = DEF_DSTTSAP;
    let mut pos = 11usize;
    for _ in 0..32 {
        if pos >= hdr_end {
            break;
        }
        let code = *payload.get(pos)?;
        let plen = usize::from(*payload.get(pos.checked_add(1)?)?);
        let vstart = pos.checked_add(2)?;
        let vend = vstart.checked_add(plen)?;
        if vend > hdr_end {
            return None;
        }
        let val = payload.get(vstart..vend)?;
        match code {
            0xC0 if val.len() == 1 => tpdusize = val[0],
            0xC1 => srctsap = val,
            0xC2 => dsttsap = val,
            _ => {}
        }
        pos = vend;
    }
    let apdu = payload.get(hdr_end..total)?;
    let mut tokens = String::from("cotp");
    push_if(&mut tokens, "srcref", srcref, 1);
    push_if(&mut tokens, "dstref", dstref, 0);
    push_if(&mut tokens, "tpdusize", tpdusize, 10);
    push_bytes_if(&mut tokens, "srctsap", srctsap, DEF_SRCTSAP);
    push_bytes_if(&mut tokens, "dsttsap", dsttsap, DEF_DSTTSAP);
    push_bytes_if(&mut tokens, "apduhex", apdu, &[]);
    Some(ProtocolDissection {
        protocol: Protocol::Cotp,
        tokens,
        residual_payload: payload.get(total..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
