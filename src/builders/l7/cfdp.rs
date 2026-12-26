//! CCSDS File Delivery Protocol (`cfdp`) Layer 7 wire payload builder.
//!
//! Standard: CCSDS 727.0-B-5 File Delivery Protocol (CFDP).

use alloc::vec::Vec;

use crate::ast::CfdpSpec;
use crate::builders::WireContext;
use crate::builders::carriers::crc16_ccitt_false;

/// Returns the minimal big-endian octet width (1..=8) needed to represent `val`.
fn min_be_width(val: u64) -> usize {
    let leading = (val.leading_zeros() / 8) as usize;
    8usize.saturating_sub(leading).max(1)
}

/// Appends the lowest `width` big-endian bytes of `val` into `out`.
fn push_be_sized(out: &mut Vec<u8>, val: u64, width: usize) {
    let be = val.to_be_bytes();
    let start = 8usize.saturating_sub(width);
    if let Some(s) = be.get(start..) {
        out.extend_from_slice(s);
    }
}

/// Builds a `cfdp` wire payload from `spec` and `payload_bytes`.
pub fn build_cfdp_payload(
    _ctx: &WireContext<'_>,
    spec: &CfdpSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x07;
    let pdutype = spec.pdutype.unwrap_or(0) & 0x01;
    let direction = spec.direction.unwrap_or(0) & 0x01;
    let transmode = spec.transmode.unwrap_or(0) & 0x01;
    let crcflag = spec.crcflag.unwrap_or(false);
    let srcentity = spec.srcentity.unwrap_or(1);
    let dstentity = spec.dstentity.unwrap_or(2);
    let txseq = spec.txseq.unwrap_or(1);
    let entity_len = min_be_width(srcentity.max(dstentity));
    let txseq_len = min_be_width(txseq);

    let b0 = (version << 5)
        | (pdutype << 4)
        | (direction << 3)
        | (transmode << 2)
        | (u8::from(crcflag) << 1);
    let b3 =
        (u8::try_from(entity_len - 1).unwrap_or(0) << 4) | u8::try_from(txseq_len - 1).unwrap_or(0);

    let mut data_field = Vec::with_capacity(12);
    if pdutype == 0 {
        data_field.push(spec.directive.unwrap_or(4));
        data_field.extend_from_slice(&[0x00; 9]);
    }
    if crcflag {
        data_field.extend_from_slice(&[0x00, 0x00]);
    }
    let pdulen = spec
        .pdulen
        .unwrap_or_else(|| u16::try_from(data_field.len()).unwrap_or(u16::MAX));

    let mut out =
        Vec::with_capacity(4 + entity_len * 2 + txseq_len + data_field.len() + payload_bytes.len());
    out.push(b0);
    out.extend_from_slice(&pdulen.to_be_bytes());
    out.push(b3);
    push_be_sized(&mut out, srcentity, entity_len);
    push_be_sized(&mut out, txseq, txseq_len);
    push_be_sized(&mut out, dstentity, entity_len);
    out.extend_from_slice(&data_field);

    if crcflag && out.len() >= 2 {
        let crc_end = out.len() - 2;
        if let Some(prefix) = out.get(..crc_end) {
            let crc = crc16_ccitt_false(prefix).to_be_bytes();
            if let Some(slot) = out.get_mut(crc_end..) {
                slot.copy_from_slice(&crc);
            }
        }
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
