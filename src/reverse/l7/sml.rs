//! Smart Message Language (SML) (`sml`) reverse decompiler.
//!
//! Standard: BSI TR-03109 / DIN EN 62056 Smart Message Language (SML v1.04).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_str_if};

/// Default SML message body bytes preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[
    0x76, 0x05, 0x01, 0x02, 0x03, 0x04, 0x62, 0x00, 0x62, 0x00, 0x72, 0x63, 0x02, 0x01, 0x71, 0x01,
    0x63, 0x00, 0x00, 0x00,
];

/// Default trailing SML OpenResponse tail after `groupno`.
const DEFAULT_TAIL: &[u8] = &[
    0x62, 0x00, 0x72, 0x63, 0x02, 0x01, 0x71, 0x01, 0x63, 0x00, 0x00, 0x00,
];

/// Attempts to dissect a `sml` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sml(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload == crate::builders::l7::sml::DEFAULT_BODY {
        return Some(ProtocolDissection {
            protocol: Protocol::Sml,
            tokens: String::from("sml"),
            residual_payload: Vec::new(),
            explicit_transport: None,
        });
    }
    if payload.len() < 16 {
        return None;
    }
    let crc_off = payload.len().checked_sub(2)?;
    let end_off = crc_off.checked_sub(6)?;
    if end_off < 8 || payload.get(end_off..crc_off)? != [0x1B, 0x1B, 0x1B, 0x1B, 0x1A, 0x00] {
        return None;
    }
    let esc = c_be_u32(payload, 0)?;
    let version = c_be_u32(payload, 4)?;
    let data = payload.get(8..end_off)?;
    let crc = c_be_u16(payload, crc_off)?;
    let expected_crc = crate::builders::carriers::crc16_x25(payload.get(..crc_off)?);

    let mut tokens = String::from("sml");
    push_hex(&mut tokens, "esc", u64::from(esc), 0x1B1B_1B1B, 8);
    push_hex(&mut tokens, "version", u64::from(version), 0x0101_0101, 8);

    let mut parsed_fields = false;
    if data != DEFAULT_DATA
        && data.first() == Some(&0x76)
        && data.len() >= 15
        && data.ends_with(DEFAULT_TAIL)
    {
        let mid_end = data.len().checked_sub(DEFAULT_TAIL.len())?;
        let (tx_start, tx_len) = match data.get(1) {
            Some(&tl) if (0x01..=0x0F).contains(&tl) => (2usize, usize::from(tl - 1)),
            Some(&tl1) if (0x80..=0x8F).contains(&tl1) => {
                let tl2 = *data.get(2)?;
                let total = (usize::from(tl1 & 0x0F) << 4) | usize::from(tl2 & 0x0F);
                (3usize, total.checked_sub(2)?)
            }
            _ => (0, 0),
        };
        let tx_end = tx_start.checked_add(tx_len)?;
        if tx_start >= 2
            && tx_end.checked_add(2) == Some(mid_end)
            && data.get(tx_end) == Some(&0x62)
        {
            let groupno = *data.get(tx_end + 1)?;
            let tx_bytes = data.get(tx_start..tx_end)?;
            if tx_bytes == [0x01, 0x02, 0x03, 0x04] {
                push_if(&mut tokens, "groupno", groupno, 0);
                parsed_fields = true;
            } else if let Ok(tx_str) = core::str::from_utf8(tx_bytes)
                && tx_bytes.iter().all(|b| (0x20..=0x7E).contains(b))
            {
                push_str_if(&mut tokens, "txid", tx_str, "");
                push_if(&mut tokens, "groupno", groupno, 0);
                parsed_fields = true;
            }
        }
    }
    if !parsed_fields {
        push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);
    }
    push_hex(
        &mut tokens,
        "crc",
        u64::from(crc),
        u64::from(expected_crc),
        4,
    );

    Some(ProtocolDissection {
        protocol: Protocol::Sml,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
