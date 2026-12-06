//! 5G NG-RAN Xn Application Protocol (XnAP, 3GPP TS 38.423, ITU-T X.691 APER) reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `xnap` SCTP packets on port `38422`
//! (PPID `61`). It strictly validates APER `XnAP-PDU` framing, open-type length determinants,
//! and every `ProtocolIE-Field` boundary, extracts `xnsetupreq`, `xnsetupresp`, `handoverreq`,
//! `ngreset`, 3GPP PLMN `mcc`/`mnc`, and `gnbid`, and forwards unknown IEs in `residual_payload`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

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

/// Dissects a 3GPP TS 38.423 XnAP packet over SCTP or universal carriers on port `38422`.
pub(crate) fn dissect_xnap(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !transport.is_universal_carrier()
        || !(src_port == 38422 || dst_port == 38422)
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
        (0x00, 17) => "",
        (0x20, 17) => " xnsetupresp",
        (0x00, 0) => " handoverreq",
        (0x00, 20) => " ngreset",
        _ => return None,
    };

    let mut gnb_id: Option<u32> = None;
    let mut mcc: Option<String> = None;
    let mut mnc: Option<String> = None;
    let mut residual = Vec::new();

    for (ie_id, val, full_ie) in ies {
        match (proc_code, ie_id) {
            (17, 14) if val.len() == 9 && val[0] == 0x00 && val[4] == 0x50 && gnb_id.is_none() => {
                let (dec_mcc, dec_mnc) = decode_mcc_mnc(&val[1..4])?;
                mcc = Some(dec_mcc);
                mnc = Some(dec_mnc);
                gnb_id = Some(u32::from_be_bytes([val[5], val[6], val[7], val[8]]));
            }
            (0, 23) if gnb_id.is_none() => {
                gnb_id = Some(decode_aper_u32(val)?);
            }
            (0 | 20, 7) if val == [0x00, 0x00] => {}
            (20, 56) if val == [0x00, 0x00] => {}
            _ => residual.extend_from_slice(full_ie),
        }
    }

    let mut tokens = String::from("xnap");
    tokens.push_str(mode_kw);
    if let Some(id) = gnb_id {
        push_if(&mut tokens, "gnbid", id, 1);
    }
    if let Some(c) = &mcc {
        push_str_if(&mut tokens, "mcc", c, "001");
    }
    if let Some(n) = &mnc {
        push_str_if(&mut tokens, "mnc", n, "01");
    }
    let _ = write!(tokens, "");

    Some(ProtocolDissection {
        protocol: Protocol::Xnap,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
