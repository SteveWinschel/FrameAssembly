//! M17 Amateur Radio Digital Voice (`m17`) Layer 7 wire payload builder.
//!
//! Standard: M17 Protocol Specification v1.0 (<https://spec.m17project.org/>).

use alloc::vec::Vec;

use crate::ast::M17Spec;
use crate::builders::WireContext;

/// Default 6-byte destination callsign (broadcast `ALL`).
pub(crate) const DEFAULT_LICH_DST: [u8; 6] = [0xFF; 6];
/// Default 6-byte source callsign placeholder.
pub(crate) const DEFAULT_LICH_SRC: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
/// Default 16-byte Codec2 voice payload.
pub(crate) const DEFAULT_AUDIO: [u8; 16] = [0x00; 16];

/// Computes the CRC-16/M17 checksum (poly `0x5935`, init `0xFFFF`, MSB-first).
pub(crate) fn crc16_m17(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x5935;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Copies up to `N` bytes from `src` into a zero-padded fixed array.
fn copy_padded<const N: usize>(src: &[u8], fill: u8) -> [u8; N] {
    let mut out = [fill; N];
    let n = src.len().min(N);
    out[..n].copy_from_slice(&src[..n]);
    out
}

/// Builds a `m17` wire payload from `spec` and `payload_bytes`.
pub fn build_m17_payload(
    _ctx: &WireContext<'_>,
    spec: &M17Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(54 + payload_bytes.len());
    let magic = copy_padded::<4>(spec.magic.unwrap_or("M17 ").as_bytes(), b' ');
    body.extend_from_slice(&magic);
    body.extend_from_slice(&spec.streamid.unwrap_or(0x1234).to_be_bytes());
    let dst = spec
        .lichdst
        .as_deref()
        .map_or(DEFAULT_LICH_DST, |b| copy_padded::<6>(b, 0x00));
    let src = spec
        .lichsrc
        .as_deref()
        .map_or(DEFAULT_LICH_SRC, |b| copy_padded::<6>(b, 0x00));
    body.extend_from_slice(&dst);
    body.extend_from_slice(&src);
    body.extend_from_slice(&spec.typefield.unwrap_or(5).to_be_bytes());
    body.extend_from_slice(&[0u8; 14]);
    body.extend_from_slice(&spec.framenum.unwrap_or(0).to_be_bytes());
    let audio = spec
        .audio
        .as_deref()
        .map_or(DEFAULT_AUDIO, |b| copy_padded::<16>(b, 0x00));
    body.extend_from_slice(&audio);
    let crc = crc16_m17(&body);
    body.extend_from_slice(&crc.to_be_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
