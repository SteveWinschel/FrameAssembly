//! File Access over EtherCAT (FoE) (`foe`) reverse decompiler.
//!
//! Standard: ETG.1000.6 FoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x04).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, c_le_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `foe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_foe(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::foe::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Foe,
            String::from("foe"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 26 {
        return None;
    }
    let frame_hdr = c_le_u16(payload, 0)?;
    let frame_len = usize::from(frame_hdr & 0x07FF);
    let dgram_len = usize::from(c_le_u16(payload, 8)?);
    let mbx_len = usize::from(c_le_u16(payload, 12)?);
    if (frame_hdr >> 12) != 1
        || *payload.get(2)? != 0x05
        || mbx_len < 6
        || dgram_len != 6usize.checked_add(mbx_len)?
        || frame_len != 12usize.checked_add(dgram_len)?
        || (*payload.get(16)? & 0x3F) != 0x04
        || (*payload.get(17)? & 0x0F) != 0x00
    {
        return None;
    }
    let data_len = mbx_len.checked_sub(6)?;
    let data_end = 24usize.checked_add(data_len)?;
    let wkc_end = data_end.checked_add(2)?;
    if payload.len() < wkc_end {
        return None;
    }
    let raw_trailing = payload.get(wkc_end..).unwrap_or(&[]);
    let residual = if raw_trailing.iter().all(|&b| b == 0) {
        Vec::new()
    } else {
        raw_trailing.to_vec()
    };
    let mut tokens = String::from("foe");
    push_if(&mut tokens, "adp", c_le_u16(payload, 4)?, 4097);
    push_if(&mut tokens, "ado", c_le_u16(payload, 6)?, 4096);
    push_if(&mut tokens, "mbprio", *payload.get(16)? >> 6, 0);
    push_if(&mut tokens, "mbcnt", (*payload.get(17)? >> 4) & 0x07, 1);
    push_if(&mut tokens, "opcode", *payload.get(18)?, 1);
    push_if(&mut tokens, "password", c_le_u32(payload, 20)?, 0);
    push_if(&mut tokens, "wkc", c_le_u16(payload, data_end)?, 1);
    push_bytes_if(&mut tokens, "foedata", payload.get(24..data_end)?, &[]);
    Some(sd(Protocol::Foe, tokens, residual))
}
