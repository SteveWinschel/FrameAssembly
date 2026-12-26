//! Tarantool IPROTO Binary Protocol (`tarantool`) Layer 7 wire payload builder.
//!
//! Standard: Tarantool IPROTO Spec (<https://www.tarantool.io/en/doc/latest/reference/internals/iproto/>).

use alloc::vec::Vec;

use crate::ast::TarantoolSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tarantool` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] =
    &[0xCE, 0x00, 0x00, 0x00, 0x05, 0x82, 0x00, 0x40, 0x01, 0x01];

/// Appends a MessagePack unsigned integer (up to `u32`).
fn mp_u32(out: &mut Vec<u8>, v: u32) {
    if v <= 0x7F {
        out.push(v as u8);
    } else if v <= 0xFF {
        out.push(0xCC);
        out.push(v as u8);
    } else if v <= 0xFFFF {
        out.push(0xCD);
        out.extend_from_slice(&(v as u16).to_be_bytes());
    } else {
        out.push(0xCE);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Appends a MessagePack unsigned integer (up to `u64`).
fn mp_u64(out: &mut Vec<u8>, v: u64) {
    if let Ok(v32) = u32::try_from(v) {
        mp_u32(out, v32);
    } else {
        out.push(0xCF);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Builds a `tarantool` wire payload from `spec` and `payload_bytes`.
pub fn build_tarantool_payload(
    _ctx: &WireContext<'_>,
    spec: &TarantoolSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TarantoolSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut frame = Vec::with_capacity(48);
    let hdr_cnt: u8 = 2 + u8::from(spec.schemaid.is_some());
    frame.push(0x80 | hdr_cnt);
    frame.push(0x00);
    mp_u32(&mut frame, u32::from(spec.reqtype.unwrap_or(0x40)));
    frame.push(0x01);
    mp_u64(&mut frame, spec.sync.unwrap_or(1));
    if let Some(schema) = spec.schemaid {
        frame.push(0x05);
        mp_u32(&mut frame, schema);
    }

    if let Some(raw_body) = spec.body.as_deref() {
        frame.extend_from_slice(raw_body);
    } else {
        let bcnt = u8::from(spec.spaceid.is_some())
            + u8::from(spec.indexid.is_some())
            + u8::from(spec.limit.is_some())
            + u8::from(spec.offset.is_some());
        if bcnt > 0 {
            frame.push(0x80 | bcnt);
            if let Some(v) = spec.spaceid {
                frame.push(0x10);
                mp_u32(&mut frame, v);
            }
            if let Some(v) = spec.indexid {
                frame.push(0x11);
                mp_u32(&mut frame, v);
            }
            if let Some(v) = spec.limit {
                frame.push(0x12);
                mp_u32(&mut frame, v);
            }
            if let Some(v) = spec.offset {
                frame.push(0x13);
                mp_u32(&mut frame, v);
            }
        }
    }

    let mut out = Vec::with_capacity(5 + frame.len() + payload_bytes.len());
    out.push(0xCE);
    out.extend_from_slice(&u32::try_from(frame.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(&frame);
    out.extend_from_slice(payload_bytes);
    out
}
