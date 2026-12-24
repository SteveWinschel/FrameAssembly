//! RFC 5040 / RFC 5041 / RFC 5044 iWARP MPA/DDP/RDMAP (`rdmap`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::carriers::crc32c;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, c_le_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Dissects iWARP MPA/DDP/RDMAP FPDUs on TCP port `4210`.
pub(crate) fn dissect_rdmap(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 {
        return None;
    }
    let ulp_len = usize::from(c_be_u16(payload, 0)?);
    if ulp_len < 14 {
        return None;
    }
    let unpadded = 2usize.checked_add(ulp_len)?;
    let pad = (4 - (unpadded % 4)) % 4;
    let fpdu_len = unpadded.checked_add(pad)?;
    let has_crc = payload.len() == fpdu_len.checked_add(4)?;
    if has_crc {
        let expected = crc32c(payload.get(..fpdu_len)?);
        if c_le_u32(payload, fpdu_len)? != expected {
            return None;
        }
    } else if payload.len() != fpdu_len {
        return None;
    }
    let ctrl = payload[2];
    let rdma_hdr = payload[3];
    if (ctrl & 0x03) != 1 || (rdma_hdr >> 6) != 1 {
        return None;
    }
    let tagged = (ctrl & 0x80) != 0;
    let last = (ctrl & 0x40) != 0;
    let opcode = rdma_hdr & 0x0F;

    let mut t = String::from("rdmap");
    if tagged {
        t.push_str(" tagged");
    }
    if !last {
        t.push_str(" last 0");
    }
    push_if(&mut t, "opcode", opcode, 3);
    let body_start = if tagged {
        let stag = c_be_u32(payload, 4)?;
        let offset = c_be_u64(payload, 8)?;
        push_if(&mut t, "stag", stag, 0);
        push_if(&mut t, "offset", offset, 0);
        16usize
    } else {
        if ulp_len < 16 {
            return None;
        }
        let qn = c_be_u32(payload, 6)?;
        let msn = c_be_u32(payload, 10)?;
        let mo = c_be_u32(payload, 14)?;
        push_if(&mut t, "qn", qn, 0);
        push_if(&mut t, "msn", msn, 1);
        push_if(&mut t, "mo", mo, 0);
        18usize
    };
    if !has_crc {
        t.push_str(" crc 0");
    }
    let body = payload.get(body_start..unpadded)?;
    let residual = if body == b"abcd" {
        alloc::vec::Vec::new()
    } else {
        body.to_vec()
    };
    Some(sd(Protocol::Rdmap, t, residual))
}
