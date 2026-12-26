//! IBM WebSphere MQ (`mq`) Layer 7 wire payload builder.
//!
//! Standard: IBM MQ Transmission Segment Header (TSH, TCP 1414).

use alloc::vec::Vec;

use crate::ast::MqSpec;
use crate::builders::WireContext;

/// Default 8-byte Logical Unit of Work ID.
pub(crate) const DEFAULT_LUWID: [u8; 8] = [0x00; 8];

/// Appends a `u32` in big-endian (`byteorder != 2`) or little-endian (`byteorder == 2`).
fn push_u32(out: &mut Vec<u8>, v: u32, le: bool) {
    if le {
        out.extend_from_slice(&v.to_le_bytes());
    } else {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Appends an `i16` in big-endian (`byteorder != 2`) or little-endian (`byteorder == 2`).
fn push_i16(out: &mut Vec<u8>, v: i16, le: bool) {
    if le {
        out.extend_from_slice(&v.to_le_bytes());
    } else {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Builds a `mq` wire payload from `spec` and `payload_bytes`.
pub fn build_mq_payload(
    _ctx: &WireContext<'_>,
    spec: &MqSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let sid_raw = spec.structid.unwrap_or("TSH ");
    let mut sid = [b' '; 4];
    let sid_bytes = sid_raw.as_bytes();
    let sn = sid_bytes.len().min(4);
    sid[..sn].copy_from_slice(&sid_bytes[..sn]);
    let is_tshm = sid == *b"TSHM" || spec.convid.is_some() || spec.reqid.is_some();
    let seg_len: u32 = if is_tshm { 36 } else { 28 };
    let byteorder = spec.byteorder.unwrap_or(1);
    let le = byteorder == 2;
    let mut body = Vec::with_capacity(seg_len as usize + payload_bytes.len());
    body.extend_from_slice(&sid);
    push_u32(&mut body, seg_len, le);
    body.push(byteorder);
    body.push(spec.segtype.unwrap_or(1));
    body.push(spec.cflags1.unwrap_or(1));
    body.push(spec.cflags2.unwrap_or(0));
    let mut luwid = DEFAULT_LUWID;
    if let Some(lw) = spec.luwid.as_deref() {
        let ln = lw.len().min(8);
        luwid[..ln].copy_from_slice(&lw[..ln]);
    }
    body.extend_from_slice(&luwid);
    push_u32(&mut body, spec.encoding.unwrap_or(0), le);
    push_i16(&mut body, spec.ccsid.unwrap_or(0), le);
    body.extend_from_slice(&[0x00, 0x00]);
    if is_tshm {
        push_u32(&mut body, spec.convid.unwrap_or(0), le);
        push_u32(&mut body, spec.reqid.unwrap_or(0), le);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
