//! 5G NR E1 Application Protocol (E1AP, 3GPP TS 38.463, ITU-T X.691 APER) wire builder.
//!
//! This module serializes [`E1apSpec`] into valid ITU-T X.691 Aligned PER (APER) `E1AP-PDU`
//! frames transported over SCTP port `38462` (PPID `64`). It encodes `GNB-CU-UP-E1SetupRequest`
//! (the zero-argument default), `GNB-CU-UP-E1SetupResponse`, `Reset`, and
//! `BearerContextSetupRequest` containers carrying `TransactionID` and `gNB-CU-UP-Name` /
//! `gNB-CU-CP-Name` IEs, with optional raw APER IEs via `payload_bytes`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Appends an ITU-T X.691 APER open-type length determinant (`< 16384`).
fn push_aper_len(buf: &mut Vec<u8>, len: usize) {
    if len < 128 {
        buf.push(len as u8);
    } else {
        let v = 0x8000u16 | ((len as u16) & 0x3FFF);
        buf.extend_from_slice(&v.to_be_bytes());
    }
}

/// Appends a single E1AP `ProtocolIE-Field` `(id, criticality, value_bytes)`.
fn push_ie(ies: &mut Vec<Vec<u8>>, id: u16, crit: u8, val: &[u8]) {
    let mut out = Vec::with_capacity(4 + val.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.push(crit);
    push_aper_len(&mut out, val.len());
    out.extend_from_slice(val);
    ies.push(out);
}

/// Encodes an ASN.1 APER constrained unsigned 32-bit integer (`INTEGER (0..4294967295)`).
fn encode_aper_u32(val: u32) -> Vec<u8> {
    let be = val.to_be_bytes();
    let mut start = 0usize;
    while start < 3 && be[start] == 0 {
        start += 1;
    }
    let slice = &be[start..4];
    let len_m1 = (slice.len() - 1) as u8;
    let mut out = Vec::with_capacity(1 + slice.len());
    out.push(len_m1 << 6);
    out.extend_from_slice(slice);
    out
}

/// Encodes `GNB-CU-UP-Name` / `GNB-CU-CP-Name` `PrintableString (SIZE(1..150, ...))` in APER.
fn encode_e1ap_name(raw: &str) -> Vec<u8> {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let mut bytes = decoded.as_bytes();
    if bytes.is_empty() {
        bytes = b"cuup";
    }
    let clamped = &bytes[..bytes.len().min(150)];
    let lm1 = (clamped.len() - 1) as u8;
    let mut out = Vec::with_capacity(2 + clamped.len());
    out.push(lm1 >> 1);
    out.push((lm1 & 1) << 7);
    out.extend_from_slice(clamped);
    out
}

/// Scans optional raw APER `ProtocolIE-Field` bytes supplied via `payload_bytes`.
fn scan_raw_ies(raw: &[u8]) -> Option<Vec<&[u8]>> {
    if raw.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        if raw.len() - pos < 4 {
            return None;
        }
        let crit = raw[pos + 2];
        if !matches!(crit, 0x00 | 0x40 | 0x80) {
            return None;
        }
        let b0 = raw[pos + 3];
        let (val_len, hdr_len) = if (b0 & 0x80) == 0 {
            (b0 as usize, 4usize)
        } else if (b0 & 0xC0) == 0x80 && raw.len() - pos >= 5 {
            (
                u16::from_be_bytes([b0 & 0x3F, raw[pos + 4]]) as usize,
                5usize,
            )
        } else {
            return None;
        };
        let total = hdr_len.checked_add(val_len)?;
        if pos + total > raw.len() {
            return None;
        }
        out.push(&raw[pos..pos + total]);
        pos += total;
    }
    Some(out)
}

/// Builds a 3GPP TS 38.463 E1AP APER payload from `spec` and optional `payload_bytes`.
pub fn build_e1ap_payload(
    _ctx: &WireContext,
    spec: &E1apSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let (choice_byte, proc_code, crit_byte) = if spec.is_e1_setup_resp {
        (0x20u8, 3u8, 0x00u8)
    } else if spec.is_reset {
        (0x00u8, 0u8, 0x00u8)
    } else if spec.is_bearer_ctx_setup_req {
        (0x00u8, 8u8, 0x00u8)
    } else {
        let _ = spec.is_e1_setup_req;
        (0x00u8, 3u8, 0x00u8)
    };

    let mut ies: Vec<Vec<u8>> = Vec::new();
    let trans_id = spec.trans_id.unwrap_or(1);

    match (choice_byte, proc_code) {
        (0x00, 3) => {
            push_ie(&mut ies, 57, 0x00, &[0x00, trans_id]);
            push_ie(&mut ies, 7, 0x00, &[0x00, 0x01]);
            if let Some(name) = spec.gnb_cu_up_name {
                let encoded = encode_e1ap_name(name);
                push_ie(&mut ies, 8, 0x40, &encoded);
            }
            push_ie(&mut ies, 10, 0x00, &[0x00]);
        }
        (0x20, 3) => {
            push_ie(&mut ies, 57, 0x00, &[0x00, trans_id]);
            if let Some(name) = spec.gnb_cu_up_name {
                let encoded = encode_e1ap_name(name);
                push_ie(&mut ies, 9, 0x40, &encoded);
            }
        }
        (0x00, 0) => {
            push_ie(&mut ies, 57, 0x00, &[0x00, trans_id]);
            push_ie(&mut ies, 0, 0x40, &[0x00, 0x00]);
            push_ie(&mut ies, 4, 0x00, &[0x00, 0x00]);
        }
        (0x00, 8) => {
            let ue_id = encode_aper_u32(u32::from(trans_id));
            push_ie(&mut ies, 2, 0x00, &ue_id);
        }
        _ => {}
    }

    if let Some(extra_ies) = scan_raw_ies(payload_bytes) {
        for ie in extra_ies {
            ies.push(ie.to_vec());
        }
    }

    let ie_count = (ies.len().min(u16::MAX as usize)) as u16;
    let mut body = Vec::new();
    body.push(0x00);
    body.extend_from_slice(&ie_count.to_be_bytes());
    for ie in ies {
        body.extend_from_slice(&ie);
    }

    let mut out = Vec::with_capacity(5 + body.len());
    out.push(choice_byte);
    out.push(proc_code);
    out.push(crit_byte);
    push_aper_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}
