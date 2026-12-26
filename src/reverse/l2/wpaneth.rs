//! IEEE 802.15.4 over Ethernet (0x809A) (`wpaneth`) reverse decompiler.
//!
//! Standard: IEEE 802.15.4-2020 (Wireshark EtherType 0x809A).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `wpaneth` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_wpaneth(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::wpaneth::DEFAULT_BODY;
    if payload.len() < 11 {
        return None;
    }
    let fcf = c_le_u16(payload, 0)?;
    let macseq = *payload.get(2)?;
    let panid = c_le_u16(payload, 3)?;
    let dstshort = c_le_u16(payload, 5)?;
    let srcshort = c_le_u16(payload, 7)?;
    let (frame_slice, residual_payload) =
        if payload.len() >= def.len() && payload.get(13..def.len()) == Some(&[0u8; 33]) {
            (
                payload.get(..13)?,
                payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            )
        } else {
            (payload, Vec::new())
        };
    let (body_no_fcs, has_fcs) = if frame_slice.len() >= 11 {
        let cand_end = frame_slice.len() - 2;
        let expected = crate::builders::carriers::crc16_ieee802154(frame_slice.get(..cand_end)?);
        let actual = c_le_u16(frame_slice, cand_end)?;
        if expected == actual {
            (frame_slice.get(..cand_end)?, true)
        } else {
            (frame_slice, false)
        }
    } else {
        (frame_slice, false)
    };
    if !has_fcs && !payload.starts_with(def) {
        return None;
    }
    let macdata = body_no_fcs.get(9..).unwrap_or(&[]);
    let mut tokens = String::from("wpaneth");
    push_if(&mut tokens, "fcf", fcf, 0x8841);
    push_if(&mut tokens, "macseq", macseq, 1);
    push_if(&mut tokens, "panid", panid, 0x1234);
    push_if(&mut tokens, "dstshort", dstshort, 0xFFFF);
    push_if(&mut tokens, "srcshort", srcshort, 1);
    push_bytes_if(&mut tokens, "macdata", macdata, &[0xAA, 0xBB]);
    Some(ProtocolDissection {
        protocol: Protocol::Wpaneth,
        tokens,
        residual_payload,
        explicit_transport: None,
    })
}
