//! 5G NR E1 Application Protocol (E1AP, 3GPP TS 38.463, ITU-T X.691 APER) reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `e1ap` SCTP packets on port `38462`
//! (PPID `64`). It strictly validates APER `E1AP-PDU` framing, open-type length determinants,
//! and every `ProtocolIE-Field` boundary, reconstructs `e1setupreq`, `e1setupresp`, `reset`,
//! `bearerctxsetupreq`, `transid`, and `gnbcuupname`, and preserves unknown IEs in
//! `residual_payload`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::push_str_mod;

/// Parses an ITU-T X.691 APER length determinant (`< 16384`), returning `(len, consumed)`.
fn parse_aper_len(bytes: &[u8]) -> Option<(usize, usize)> {
    let b0 = *bytes.first()?;
    if (b0 & 0x80) == 0 {
        Some((b0 as usize, 1))
    } else if (b0 & 0xC0) == 0x80 {
        let b1 = *bytes.get(1)?;
        Some((u16::from_be_bytes([b0 & 0x3F, b1]) as usize, 2))
    } else {
        None
    }
}

/// Decodes `PrintableString (SIZE(1..150, ...))` (`gNB-CU-UP-Name` / `gNB-CU-CP-Name`).
fn decode_e1ap_name(val: &[u8]) -> Option<&str> {
    let b0 = *val.first()?;
    let b1 = *val.get(1)?;
    if (b0 & 0x80) != 0 {
        return None;
    }
    let len = (((b0 as usize) << 1) | ((b1 as usize) >> 7)) + 1;
    let text_bytes = val.get(2..)?;
    if text_bytes.len() != len {
        return None;
    }
    core::str::from_utf8(text_bytes).ok()
}

/// Decodes an ASN.1 APER constrained unsigned 32-bit integer (`INTEGER (0..4294967295)`).
fn decode_aper_u32(val: &[u8]) -> Option<u32> {
    let b0 = *val.first()?;
    let byte_len = ((b0 >> 6) & 0x03) as usize + 1;
    let slice = val.get(1..)?;
    if slice.len() != byte_len {
        return None;
    }
    let mut acc = 0u32;
    for &b in slice {
        acc = (acc << 8) | u32::from(b);
    }
    Some(acc)
}

/// Dissects a 3GPP TS 38.463 E1AP packet over SCTP or universal carriers on port `38462`.
pub(crate) fn dissect_e1ap(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !transport.is_universal_carrier()
        || !(src_port == 38462 || dst_port == 38462)
        || payload.len() < 7
    {
        return None;
    }
    let choice_byte = payload[0];
    let proc_code = payload[1];
    let crit_byte = payload[2];
    if !matches!(choice_byte, 0x00 | 0x20 | 0x40) || crit_byte != 0x00 {
        return None;
    }
    let (body_len, len_hdr) = parse_aper_len(payload.get(3..)?)?;
    if body_len < 3 || payload.len() != 3usize.checked_add(len_hdr)?.checked_add(body_len)? {
        return None;
    }
    let body = payload.get(3 + len_hdr..)?;
    if body[0] != 0x00 {
        return None;
    }
    let ie_count = u16::from_be_bytes([body[1], body[2]]) as usize;
    let mut pos = 3usize;
    let mut ies: Vec<(u16, &[u8], &[u8])> = Vec::with_capacity(ie_count.min(32));
    for _ in 0..ie_count {
        let ie_hdr = body.get(pos..pos.checked_add(3)?)?;
        let ie_id = u16::from_be_bytes([ie_hdr[0], ie_hdr[1]]);
        if !matches!(ie_hdr[2], 0x00 | 0x40 | 0x80) {
            return None;
        }
        let (ie_len, ie_len_sz) = parse_aper_len(body.get(pos + 3..)?)?;
        let val_start = pos.checked_add(3)?.checked_add(ie_len_sz)?;
        let val_end = val_start.checked_add(ie_len)?;
        let ie_val = body.get(val_start..val_end)?;
        let full_ie = body.get(pos..val_end)?;
        ies.push((ie_id, ie_val, full_ie));
        pos = val_end;
    }
    if pos != body.len() {
        return None;
    }

    let mode_kw = match (choice_byte, proc_code) {
        (0x00, 3) => "",
        (0x20, 3) => " e1setupresp",
        (0x00, 0) => " reset",
        (0x00, 8) => " bearerctxsetupreq",
        _ => return None,
    };

    let mut trans_id: Option<u8> = None;
    let mut cu_up_name: Option<&str> = None;
    let mut residual = Vec::new();

    for (ie_id, val, full_ie) in ies {
        match (choice_byte, proc_code, ie_id) {
            (_, 3 | 0, 57) if val.len() == 2 && val[0] == 0x00 && trans_id.is_none() => {
                trans_id = Some(val[1]);
            }
            (0x00, 3, 7) if val == [0x00, 0x01] => {}
            (0x00, 3, 10) if val == [0x00] => {}
            (0x00, 3, 8) | (0x20, 3, 9) if cu_up_name.is_none() => {
                cu_up_name = Some(decode_e1ap_name(val)?);
            }
            (0x00, 0, 0) | (0x00, 0, 4) if val == [0x00, 0x00] => {}
            (0x00, 8, 2) if trans_id.is_none() => {
                let ue_id = decode_aper_u32(val)?;
                if ue_id > u32::from(u8::MAX) {
                    return None;
                }
                trans_id = Some(ue_id as u8);
            }
            _ => residual.extend_from_slice(full_ie),
        }
    }

    let mut tokens = String::from("e1ap");
    tokens.push_str(mode_kw);
    if let Some(tid) = trans_id {
        push_if(&mut tokens, "transid", tid, 1);
    }
    if let Some(name) = cu_up_name {
        push_str_mod(&mut tokens, "gnbcuupname", name);
    }

    Some(ProtocolDissection {
        protocol: Protocol::E1ap,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
