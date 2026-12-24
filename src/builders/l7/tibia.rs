//! Tibia MMORPG Protocol (`tibia`) wire payload builder.
//!
//! Standard: CipSoft Tibia Login/Game TCP Protocol (TCP 7171 / 7172).

use alloc::vec::Vec;

use crate::ast::TibiaSpec;
use crate::builders::WireContext;

/// Default zero-modifier `tibia` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x12, 0x00, 0x01, 0x00, 0x02, 0x5c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Computes the standard RFC 1950 Adler-32 checksum over `data`.
pub(crate) fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Builds a `tibia` wire payload from `spec` and `payload_bytes`.
pub fn build_tibia_payload(
    _ctx: &WireContext<'_>,
    spec: &TibiaSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TibiaSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut inner = Vec::with_capacity(32);
    inner.push(spec.cmd.unwrap_or(1));
    inner.extend_from_slice(&spec.oscode.unwrap_or(512).to_le_bytes());
    inner.extend_from_slice(&spec.clientver.unwrap_or(860).to_le_bytes());
    inner.extend_from_slice(&spec.datsig.unwrap_or(0).to_le_bytes());
    inner.extend_from_slice(&spec.sprsig.unwrap_or(0).to_le_bytes());
    inner.extend_from_slice(&spec.picsig.unwrap_or(0).to_le_bytes());
    inner.push(0);

    if spec.account.is_some() || spec.charname.is_some() {
        let acc = spec.account.unwrap_or("").as_bytes();
        let chr = spec.charname.unwrap_or("").as_bytes();
        inner.extend_from_slice(&(acc.len() as u16).to_le_bytes());
        inner.extend_from_slice(acc);
        inner.extend_from_slice(&(chr.len() as u16).to_le_bytes());
        inner.extend_from_slice(chr);
    }
    if let Some(ref extra) = spec.bodyhex {
        inner.extend_from_slice(extra);
    }

    let mut out = Vec::with_capacity(6 + inner.len() + payload_bytes.len());
    if spec.useadler || spec.adler32.is_some() {
        let csum = spec.adler32.unwrap_or_else(|| adler32(&inner));
        out.extend_from_slice(&((4 + inner.len()) as u16).to_le_bytes());
        out.extend_from_slice(&csum.to_le_bytes());
    } else {
        out.extend_from_slice(&(inner.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(&inner);
    out.extend_from_slice(payload_bytes);
    out
}
