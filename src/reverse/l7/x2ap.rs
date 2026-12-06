//! 4G LTE X2 Application Protocol (X2AP, 3GPP TS 36.423, ITU-T X.691 APER) reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `x2ap` SCTP packets on port `36422`
//! (PPID `27`). It strictly validates APER `X2AP-PDU` framing, open-type length determinants,
//! and every `ProtocolIE-Field` boundary, reconstructs `x2setupreq`, `x2setupresp`, `handoverreq`,
//! `reset`, 3GPP PLMN `mcc`/`mnc`, and 20-bit macro `enbid`, and preserves extra IEs in
//! `residual_payload`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::push_str_if;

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

/// Decodes 3GPP TS 24.008 3-byte BCD PLMN octets into `(mcc, mnc)` digit strings.
fn decode_mcc_mnc(b: &[u8]) -> Option<(String, String)> {
    if b.len() != 3 {
        return None;
    }
    let mcc1 = b[0] & 0x0F;
    let mcc2 = b[0] >> 4;
    let mcc3 = b[1] & 0x0F;
    let mnc3 = b[1] >> 4;
    let mnc1 = b[2] & 0x0F;
    let mnc2 = b[2] >> 4;
    if mcc1 > 9 || mcc2 > 9 || mcc3 > 9 || mnc1 > 9 || mnc2 > 9 {
        return None;
    }
    let mcc = format!("{mcc1}{mcc2}{mcc3}");
    let mnc = if mnc3 == 0x0F {
        format!("{mnc1}{mnc2}")
    } else if mnc3 <= 9 {
        format!("{mnc1}{mnc2}{mnc3}")
    } else {
        return None;
    };
    Some((mcc, mnc))
}

/// Dissects a 3GPP TS 36.423 X2AP packet over SCTP or universal carriers on port `36422`.
pub(crate) fn dissect_x2ap(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !transport.is_universal_carrier()
        || !(src_port == 36422 || dst_port == 36422)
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
        (0x00, 6) => "",
        (0x20, 6) => " x2setupresp",
        (0x00, 0) => " handoverreq",
        (0x00, 7) => " reset",
        _ => return None,
    };

    let mut enb_id: Option<u32> = None;
    let mut mcc: Option<String> = None;
    let mut mnc: Option<String> = None;
    let mut residual = Vec::new();

    for (ie_id, val, full_ie) in ies {
        match (proc_code, ie_id) {
            (6, 21) if val.len() == 8 && val[0] == 0x00 && val[4] == 0x00 && enb_id.is_none() => {
                let (dec_mcc, dec_mnc) = decode_mcc_mnc(&val[1..4])?;
                mcc = Some(dec_mcc);
                mnc = Some(dec_mnc);
                enb_id = Some(u32::from_be_bytes([0, val[5], val[6], val[7]]) >> 4);
            }
            (0, 10) if val.len() == 2 && enb_id.is_none() => {
                enb_id = Some(u32::from(u16::from_be_bytes([val[0], val[1]]) & 0x0FFF));
            }
            (0 | 7, 5) if val == [0x00, 0x00] => {}
            _ => residual.extend_from_slice(full_ie),
        }
    }

    let mut tokens = String::from("x2ap");
    tokens.push_str(mode_kw);
    if let Some(id) = enb_id {
        push_if(&mut tokens, "enbid", id, 1);
    }
    if let Some(c) = &mcc {
        push_str_if(&mut tokens, "mcc", c, "001");
    }
    if let Some(n) = &mnc {
        push_str_if(&mut tokens, "mnc", n, "01");
    }

    Some(ProtocolDissection {
        protocol: Protocol::X2ap,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
