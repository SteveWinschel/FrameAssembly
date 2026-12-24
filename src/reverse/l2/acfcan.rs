//! IEEE 1722 ACF CAN (`acfcan`) reverse decompiler.
//!
//! Standard: IEEE 1722-2016 §9.4.2.

use alloc::string::String;

use crate::ast::Protocol;
use crate::builders::l2::acfcan::DEF_BUSDATA;
use crate::reverse::carriers::{c_be_u16, c_be_u32, c_be_u64, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Expected `acf_msg_type` for `acfcan` per IEEE 1722-2016.
const ACF_MSG_TYPE: u8 = 0x01;

/// Attempts to dissect a `acfcan` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_acfcan(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 16 || *payload.first()? != 0x82 {
        return None;
    }
    let b1 = *payload.get(1)?;
    if (b1 & 0x80) == 0 {
        return None;
    }
    let ntscf_len = usize::from((u16::from(b1 & 0x07) << 8) | u16::from(*payload.get(2)?));
    let msg_end = 12usize.checked_add(ntscf_len)?;
    if ntscf_len < 16 || msg_end > payload.len() {
        return None;
    }
    let seqnum = *payload.get(3)?;
    let streamid = c_be_u64(payload, 4)?;
    let acf_hdr = c_be_u16(payload, 12)?;
    let msg_type = u8::try_from((acf_hdr >> 9) & 0x7F).ok()?;
    let acf_bytes = usize::from(acf_hdr & 0x01FF).checked_mul(4)?;
    if msg_type != ACF_MSG_TYPE || acf_bytes != ntscf_len {
        return None;
    }
    let pad = usize::from((*payload.get(14)? >> 6) & 0x03);
    let acf_end = msg_end.checked_sub(pad)?;
    if acf_end < 28 {
        return None;
    }
    let flags = *payload.get(14)?;
    let busid = *payload.get(15)? & 0x1F;
    let eff = (flags & 0x08) != 0;
    let fdf = (flags & 0x02) != 0;
    let msgts = c_be_u64(payload, 16)?;
    let canid = c_be_u32(payload, 24)? & 0x1FFF_FFFF;
    let busdata = payload.get(28..acf_end)?;
    let mut tokens = String::from("acfcan");
    push_if(&mut tokens, "streamid", streamid, 1);
    push_if(&mut tokens, "seqnum", seqnum, 1);
    push_if(&mut tokens, "busid", busid, 1);
    push_if(&mut tokens, "msgts", msgts, 0);
    push_bytes_if(&mut tokens, "busdata", busdata, DEF_BUSDATA);
    push_if(&mut tokens, "canid", canid, 0x0123);
    push_bool_if(&mut tokens, "fdf", fdf, false);
    push_bool_if(&mut tokens, "eff", eff, false);
    let residual_start = if msg_end < 46
        && payload
            .get(msg_end..46)
            .is_some_and(|p| p.iter().all(|&b| b == 0))
    {
        46
    } else {
        msg_end
    };
    Some(ProtocolDissection {
        protocol: Protocol::Acfcan,
        tokens,
        residual_payload: payload.get(residual_start..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
