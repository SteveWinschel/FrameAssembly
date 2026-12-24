//! Ethernet over EtherCAT (EoE) (`eoe`) reverse decompiler.
//!
//! Standard: ETG.1000.6 EoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x02).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, push_bool_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `eoe` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_eoe(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::eoe::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(sd(
            Protocol::Eoe,
            String::from("eoe"),
            payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        ));
    }
    if payload.len() < 24
        || c_le_u16(payload, 0)? != 0x1016
        || *payload.get(2)? != 0x05
        || c_le_u16(payload, 8)? != 10
        || c_le_u16(payload, 12)? != 4
        || (*payload.get(16)? & 0x3F) != 0x02
        || (*payload.get(17)? & 0x0F) != 0x00
    {
        return None;
    }
    let residual = if payload.len() > def.len() {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let tail = payload.get(24..).unwrap_or(&[]);
        if tail.iter().all(|&b| b == 0) {
            Vec::new()
        } else {
            tail.to_vec()
        }
    };
    let b18 = *payload.get(18)?;
    let mut tokens = String::from("eoe");
    push_if(&mut tokens, "adp", c_le_u16(payload, 4)?, 4097);
    push_if(&mut tokens, "ado", c_le_u16(payload, 6)?, 4096);
    push_if(&mut tokens, "mbprio", *payload.get(16)? >> 6, 0);
    push_if(&mut tokens, "mbcnt", (*payload.get(17)? >> 4) & 0x07, 1);
    push_if(&mut tokens, "eoetype", b18 & 0x0F, 0);
    push_if(&mut tokens, "eoeport", b18 >> 4, 0);
    push_bool_if(
        &mut tokens,
        "lastfrag",
        (*payload.get(19)? & 0x01) != 0,
        false,
    );
    push_if(&mut tokens, "fragno", *payload.get(20)? & 0x3F, 0);
    push_if(&mut tokens, "frameno", *payload.get(21)? & 0x0F, 0);
    push_if(&mut tokens, "wkc", c_le_u16(payload, 22)?, 1);
    Some(sd(Protocol::Eoe, tokens, residual))
}
