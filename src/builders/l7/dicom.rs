//! DICOM Upper Layer Protocol (`dicom`) wire payload builder.
//!
//! Standard: ISO 12052 / NEMA PS3.8 (DICOM, IANA TCP 104).

use alloc::vec::Vec;

use crate::ast::DicomSpec;
use crate::builders::WireContext;

/// Default zero-modifier `dicom` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x01, 0x00, 0x00, 0x00, 0x00, 0xb9, 0x00, 0x01, 0x00, 0x00, 0x41, 0x4e, 0x59, 0x2d, 0x53, 0x43,
    0x50, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x53, 0x43, 0x55, 0x20, 0x20, 0x20,
    0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x15, 0x31, 0x2e,
    0x32, 0x2e, 0x38, 0x34, 0x30, 0x2e, 0x31, 0x30, 0x30, 0x30, 0x38, 0x2e, 0x33, 0x2e, 0x31, 0x2e,
    0x31, 0x2e, 0x31, 0x20, 0x00, 0x00, 0x2e, 0x01, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x11, 0x31,
    0x2e, 0x32, 0x2e, 0x38, 0x34, 0x30, 0x2e, 0x31, 0x30, 0x30, 0x30, 0x38, 0x2e, 0x31, 0x2e, 0x31,
    0x40, 0x00, 0x00, 0x11, 0x31, 0x2e, 0x32, 0x2e, 0x38, 0x34, 0x30, 0x2e, 0x31, 0x30, 0x30, 0x30,
    0x38, 0x2e, 0x31, 0x2e, 0x32, 0x50, 0x00, 0x00, 0x26, 0x51, 0x00, 0x00, 0x04, 0x00, 0x00, 0x40,
    0x00, 0x52, 0x00, 0x00, 0x1a, 0x31, 0x2e, 0x32, 0x2e, 0x38, 0x32, 0x36, 0x2e, 0x30, 0x2e, 0x31,
    0x2e, 0x33, 0x36, 0x38, 0x30, 0x30, 0x34, 0x33, 0x2e, 0x32, 0x2e, 0x31, 0x31, 0x34, 0x33,
];

/// Appends one DICOM Upper Layer item (`type, 0x00, len_be16, value`).
fn push_item(out: &mut Vec<u8>, item_type: u8, val: &[u8]) {
    out.push(item_type);
    out.push(0x00);
    out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    out.extend_from_slice(val);
}

/// Copies an AE title space-padded to 16 bytes.
fn push_ae16(out: &mut Vec<u8>, ae: &str) {
    let mut buf = [b' '; 16];
    let bytes = ae.as_bytes();
    let n = bytes.len().min(16);
    buf[..n].copy_from_slice(&bytes[..n]);
    out.extend_from_slice(&buf);
}

/// Builds a `dicom` wire payload from `spec` and `payload_bytes`.
pub fn build_dicom_payload(
    _ctx: &WireContext<'_>,
    spec: &DicomSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == DicomSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let pdutype = spec.pdutype.unwrap_or(1);
    let mut inner = Vec::with_capacity(192);
    match pdutype {
        1 | 2 => {
            inner.extend_from_slice(&spec.dicomver.unwrap_or(1).to_be_bytes());
            inner.extend_from_slice(&0u16.to_be_bytes());
            push_ae16(&mut inner, spec.calledae.unwrap_or("ANY-SCP"));
            push_ae16(&mut inner, spec.callingae.unwrap_or("SCU"));
            inner.extend_from_slice(&[0u8; 32]);

            push_item(
                &mut inner,
                0x10,
                spec.appctx.unwrap_or("1.2.840.10008.3.1.1.1").as_bytes(),
            );

            let mut pc = Vec::with_capacity(64);
            pc.push(spec.pcid.unwrap_or(1));
            pc.extend_from_slice(&[0u8; 3]);
            push_item(
                &mut pc,
                0x30,
                spec.abstractsyntax
                    .unwrap_or("1.2.840.10008.1.1")
                    .as_bytes(),
            );
            push_item(
                &mut pc,
                0x40,
                spec.transfersyntax
                    .unwrap_or("1.2.840.10008.1.2")
                    .as_bytes(),
            );
            push_item(&mut inner, if pdutype == 1 { 0x20 } else { 0x21 }, &pc);

            let mut ui = Vec::with_capacity(64);
            push_item(&mut ui, 0x51, &spec.maxpdu.unwrap_or(16384).to_be_bytes());
            push_item(
                &mut ui,
                0x52,
                spec.impluid
                    .unwrap_or("1.2.826.0.1.3680043.2.1143")
                    .as_bytes(),
            );
            if let Some(implver) = spec.implver
                && !implver.is_empty()
            {
                push_item(&mut ui, 0x55, implver.as_bytes());
            }
            push_item(&mut inner, 0x50, &ui);
        }
        3 => {
            inner.extend_from_slice(&[0x00, spec.rejectresult.unwrap_or(1), 0x01, 0x01]);
        }
        4 => {
            inner.extend_from_slice(&2u32.to_be_bytes());
            inner.push(spec.pcid.unwrap_or(1));
            inner.push(0x03);
        }
        7 => {
            inner.extend_from_slice(&[0x00, 0x00, 0x00, spec.abortreason.unwrap_or(0)]);
        }
        _ => {
            inner.extend_from_slice(&[0u8; 4]);
        }
    }

    let mut out = Vec::with_capacity(6 + inner.len() + payload_bytes.len());
    out.push(pdutype);
    out.push(0x00);
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}
