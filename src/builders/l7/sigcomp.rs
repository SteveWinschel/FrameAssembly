//! Signaling Compression (`sigcomp`) wire payload builder.
//!
//! Standard: RFC 3320.

use crate::ast::SigcompSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `sigcomp` wire payload from `spec` and `payload_bytes`.
pub fn build_sigcomp_payload(
    _ctx: &WireContext<'_>,
    spec: &SigcompSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let statelen = if spec.msgtype2 && spec.statelen.is_none() {
        0u8
    } else {
        spec.statelen.unwrap_or(0) & 0x03
    };
    let tbit = spec.tbit || spec.feedback.is_some();
    let b0 = 0xF8 | (u8::from(tbit) << 2) | statelen;
    let mut body = Vec::with_capacity(8 + payload_bytes.len());
    body.push(b0);
    if tbit {
        if let Some(ref fb) = spec.feedback {
            if fb.len() == 1 && (fb[0] & 0x80) == 0 {
                body.push(fb[0]);
            } else if fb.len() >= 2
                && (fb[0] & 0x80) != 0
                && usize::from(fb[0] & 0x7F) + 1 == fb.len()
            {
                body.extend_from_slice(fb);
            } else {
                let take = fb.len().min(127);
                body.push(0x80 | (take as u8));
                body.extend_from_slice(&fb[..take]);
            }
        } else {
            body.push(0x00);
        }
    }
    if statelen == 0 {
        let code = spec.bytecode.as_deref().unwrap_or(&[]);
        let codelen = spec.codelen.unwrap_or(code.len() as u16) & 0x0FFF;
        let dest = spec.dest.unwrap_or(0) & 0x0F;
        body.push((codelen >> 4) as u8);
        body.push((((codelen & 0x0F) as u8) << 4) | dest);
        let code_start = body.len();
        let copy_len = code.len().min(usize::from(codelen));
        body.extend_from_slice(&code[..copy_len]);
        if usize::from(codelen) > copy_len {
            body.resize(code_start + usize::from(codelen), 0);
        }
        if let Some(ref cm) = spec.compmsg {
            body.extend_from_slice(cm);
        } else if codelen == 0 && !tbit && payload_bytes.is_empty() {
            body.push(0x00);
        }
    } else {
        let slen = match statelen {
            1 => 6usize,
            2 => 9,
            _ => 12,
        };
        let start = body.len();
        if let Some(ref sid) = spec.stateid {
            let take = sid.len().min(slen);
            body.extend_from_slice(&sid[..take]);
        }
        body.resize(start + slen, 0);
        if let Some(ref cm) = spec.compmsg {
            body.extend_from_slice(cm);
        }
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    if spec.tcpdelim {
        body.extend_from_slice(&[0xFF, 0xFF]);
    }
    body
}
