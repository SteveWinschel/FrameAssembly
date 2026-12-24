//! DJI UAV Drone Control Protocol (`djiuav`) wire payload builder.
//!
//! Standard: DJI Phantom / UAV TCP Control Wire Format (TCP `2001`).

use crate::ast::DjiuavSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default BCD time bytes (`20261221153000`).
const DEFAULT_DATA: &[u8] = &[0x20, 0x26, 0x12, 0x21, 0x15, 0x30, 0x00];

/// Encodes a `0..=99` decimal integer into packed BCD.
fn to_bcd(val: u8) -> u8 {
    let clamped = val.min(99);
    ((clamped / 10) << 4) | (clamped % 10)
}

/// Builds a `djiuav` wire payload from `spec` and `payload_bytes`.
pub fn build_djiuav_payload(
    _ctx: &WireContext<'_>,
    spec: &DjiuavSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let magic = spec.magic.unwrap_or(0x55BB);
    let flags = spec.flags.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(1);
    let pdutype = spec.pdutype.unwrap_or(4);

    let data_buf: Vec<u8> = if let Some(d) = spec.data.as_deref() {
        d.to_vec()
    } else if spec.year.is_some()
        || spec.month.is_some()
        || spec.day.is_some()
        || spec.hour.is_some()
        || spec.minute.is_some()
    {
        let y = spec.year.unwrap_or(2026);
        let century = to_bcd((y / 100).min(99) as u8);
        let yr = to_bcd((y % 100) as u8);
        alloc::vec![
            century,
            yr,
            to_bcd(spec.month.unwrap_or(12)),
            to_bcd(spec.day.unwrap_or(21)),
            to_bcd(spec.hour.unwrap_or(15)),
            to_bcd(spec.minute.unwrap_or(30)),
            0x00,
        ]
    } else {
        DEFAULT_DATA.to_vec()
    };

    let total_len = 8usize
        .saturating_add(data_buf.len())
        .min(usize::from(u8::MAX)) as u8;
    let mut out = Vec::with_capacity(usize::from(total_len) + payload_bytes.len());
    out.extend_from_slice(&magic.to_be_bytes());
    out.push(total_len);
    out.push(flags);
    out.extend_from_slice(&seqno.to_le_bytes());
    out.push(pdutype);
    out.extend_from_slice(&data_buf);
    let mut csum = out.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    if spec.badcsum.unwrap_or(false) {
        csum ^= 0xFF;
    }
    out.push(csum);
    out.extend_from_slice(payload_bytes);
    out
}
