//! 5G NR F1 Application Protocol (F1AP, 3GPP TS 38.473, ITU-T X.691 APER) wire builder.
//!
//! This module serializes [`F1apSpec`] into valid ITU-T X.691 Aligned PER (APER) `F1AP-PDU`
//! frames transported over SCTP port `38472` (PPID `62`). Note that unlike XnAP and E1AP,
//! non-extensible `F1AP-PDU` encodes `InitiatingMessage` as `0x00` and `SuccessfulOutcome`
//! (`F1SetupResponse`) as `0x40`. Default zero-argument `f1ap` builds a clean `F1SetupRequest`
//! with `id-TransactionID` and `id-gNB-DU-ID` while avoiding uninitialized RRC container traps.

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

/// Appends a single F1AP `ProtocolIE-Field` `(id, criticality, value_bytes)`.
fn push_ie(ies: &mut Vec<Vec<u8>>, id: u16, crit: u8, val: &[u8]) {
    let mut out = Vec::with_capacity(4 + val.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.push(crit);
    push_aper_len(&mut out, val.len());
    out.extend_from_slice(val);
    ies.push(out);
}

/// Encodes `GNB-DU-ID ::= INTEGER (0..68719476735)` (36-bit constrained integer in APER).
fn encode_gnb_du_id(val: u64) -> Vec<u8> {
    let masked = val & 0x000F_FFFF_FFFF;
    let be = masked.to_be_bytes();
    let mut start = 3usize;
    while start < 7 && be[start] == 0 {
        start += 1;
    }
    let slice = &be[start..8];
    let len_m1 = (slice.len() - 1) as u8;
    let mut out = Vec::with_capacity(1 + slice.len());
    out.push(len_m1 << 5);
    out.extend_from_slice(slice);
    out
}

/// Encodes `GNB-DU-Name` / `GNB-CU-Name` `PrintableString (SIZE(1..150, ...))` in APER.
fn encode_f1ap_name(raw: &str) -> Vec<u8> {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let mut bytes = decoded.as_bytes();
    if bytes.is_empty() {
        bytes = b"du";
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

/// Builds a 3GPP TS 38.473 F1AP APER payload from `spec` and optional `payload_bytes`.
pub fn build_f1ap_payload(
    _ctx: &WireContext,
    spec: &F1apSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let (choice_byte, proc_code, crit_byte) = if spec.is_f1_setup_resp {
        (0x40u8, 1u8, 0x00u8)
    } else if spec.is_reset {
        (0x00u8, 0u8, 0x00u8)
    } else if spec.is_gnb_du_config_upd {
        (0x00u8, 3u8, 0x00u8)
    } else {
        let _ = spec.is_f1_setup_req;
        (0x00u8, 1u8, 0x00u8)
    };

    let mut ies: Vec<Vec<u8>> = Vec::new();
    let trans_id = spec.trans_id.unwrap_or(1);
    push_ie(&mut ies, 78, 0x00, &[0x00, trans_id]);

    match (choice_byte, proc_code) {
        (0x00, 1) => {
            let du_id = encode_gnb_du_id(spec.gnb_du_id.unwrap_or(1));
            push_ie(&mut ies, 42, 0x00, &du_id);
            if let Some(name) = spec.gnb_du_name {
                let encoded = encode_f1ap_name(name);
                push_ie(&mut ies, 45, 0x40, &encoded);
            }
        }
        (0x40, 1) => {
            if let Some(name) = spec.gnb_du_name {
                let encoded = encode_f1ap_name(name);
                push_ie(&mut ies, 82, 0x40, &encoded);
            }
        }
        (0x00, 0) => {
            push_ie(&mut ies, 0, 0x40, &[0x00, 0x00]);
            push_ie(&mut ies, 48, 0x00, &[0x00]);
        }
        (0x00, 3) => {
            if let Some(name) = spec.gnb_du_name {
                let encoded = encode_f1ap_name(name);
                push_ie(&mut ies, 45, 0x40, &encoded);
            }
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
