//! MPLS CESoPSN Pseudowire over UDP (RFC 5086) (`pwcesopsn`) reverse decompiler.
//!
//! Standard: RFC 5086 (CESoPSN, Structure-Aware TDM Circuit Emulation).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `pwcesopsn` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pwcesopsn(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::pwcesopsn::DEFAULT_BODY;
    if payload.len() < 4 || (*payload.first()? >> 4) != 0 {
        return None;
    }
    let b0 = *payload.first()?;
    let b1 = *payload.get(1)?;
    let bits03 = (b0 >> 4) & 0x0F;
    let lm = ((b0 >> 2) & 0x02) | (b0 & 0x01);
    let rbit = (b0 & 0x04) != 0;
    let frag = (b1 >> 6) & 0x03;
    let length = b1 & 0x3F;
    let seqno = c_be_u16(payload, 2)?;
    let data = payload.get(4..).unwrap_or(&[]);
    let mut tokens = String::from("pwcesopsn");
    push_if(&mut tokens, "bits03", bits03, 0);
    push_if(&mut tokens, "lm", lm, 0);
    push_bool_if(&mut tokens, "rbit", rbit, false);
    push_if(&mut tokens, "frag", frag, 0);
    push_if(&mut tokens, "length", length, 0);
    push_if(&mut tokens, "seqno", seqno, 1);
    push_bytes_if(&mut tokens, "data", data, &def[4..]);
    Some(ProtocolDissection {
        protocol: Protocol::Pwcesopsn,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
