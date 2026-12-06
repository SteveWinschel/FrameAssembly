//! 4G LTE X2 Application Protocol (X2AP, 3GPP TS 36.423, ITU-T X.691 APER) wire builder.
//!
//! This module serializes [`X2apSpec`] into valid ITU-T X.691 Aligned PER (APER) `X2AP-PDU`
//! frames transported over SCTP port `36422` (PPID `27`). It encodes `X2SetupRequest` (the
//! zero-argument default), `X2SetupResponse`, `HandoverRequest`, and `ResetRequest` containers
//! matching S1AP APER conventions with 3GPP PLMN BCD octets and 20-bit macro `eNB-ID` fields,
//! while accepting optional extra APER `ProtocolIE-Field` slices via `payload_bytes`.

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

/// Appends a single X2AP `ProtocolIE-Field` `(id, criticality, value_bytes)`.
fn push_ie(ies: &mut Vec<Vec<u8>>, id: u16, crit: u8, val: &[u8]) {
    let mut out = Vec::with_capacity(4 + val.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.push(crit);
    push_aper_len(&mut out, val.len());
    out.extend_from_slice(val);
    ies.push(out);
}

/// Encodes `mcc` (`3` digits) and `mnc` (`2` or `3` digits) into 3GPP TS 24.008 3-byte BCD PLMN.
fn encode_plmn(mcc: Option<&str>, mnc: Option<&str>) -> [u8; 3] {
    let mut mcc_digits = [0u8, 0u8, 1u8];
    let raw_mcc = mcc.unwrap_or("001");
    let collected_mcc: Vec<u8> = raw_mcc
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .take(3)
        .map(|b| b - b'0')
        .collect();
    if collected_mcc.len() == 3 {
        mcc_digits.copy_from_slice(&collected_mcc);
    }

    let raw_mnc = mnc.unwrap_or("01");
    let collected_mnc: Vec<u8> = raw_mnc
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .take(3)
        .map(|b| b - b'0')
        .collect();

    match collected_mnc.as_slice() {
        [mnc1, mnc2] => [
            (mcc_digits[1] << 4) | mcc_digits[0],
            0xF0 | mcc_digits[2],
            (mnc2 << 4) | mnc1,
        ],
        [mnc1, mnc2, mnc3] => [
            (mcc_digits[1] << 4) | mcc_digits[0],
            (mnc3 << 4) | mcc_digits[2],
            (mnc2 << 4) | mnc1,
        ],
        _ => [0x00, 0xF1, 0x10],
    }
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

/// Builds a 3GPP TS 36.423 X2AP APER payload from `spec` and optional `payload_bytes`.
pub fn build_x2ap_payload(
    _ctx: &WireContext,
    spec: &X2apSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let (choice_byte, proc_code, crit_byte) = if spec.is_x2_setup_resp {
        (0x20u8, 6u8, 0x00u8)
    } else if spec.is_handover_req {
        (0x00u8, 0u8, 0x00u8)
    } else if spec.is_reset {
        (0x00u8, 7u8, 0x00u8)
    } else {
        let _ = spec.is_x2_setup_req;
        (0x00u8, 6u8, 0x00u8)
    };

    let mut ies: Vec<Vec<u8>> = Vec::new();
    match (choice_byte, proc_code) {
        (_, 6) => {
            let plmn = encode_plmn(spec.mcc, spec.mnc);
            let shifted = ((spec.enb_id.unwrap_or(1) & 0x000F_FFFF) << 4).to_be_bytes();
            let val = [
                0x00, plmn[0], plmn[1], plmn[2], 0x00, shifted[1], shifted[2], shifted[3],
            ];
            push_ie(&mut ies, 21, 0x00, &val);
        }
        (0x00, 0) => {
            let ue_id = ((spec.enb_id.unwrap_or(1) as u16) & 0x0FFF).to_be_bytes();
            push_ie(&mut ies, 10, 0x00, &ue_id);
            push_ie(&mut ies, 5, 0x00, &[0x00, 0x00]);
        }
        (0x00, 7) => {
            push_ie(&mut ies, 5, 0x00, &[0x00, 0x00]);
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
