//! EUROCONTROL ASTERIX (`asterix`) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire EUROCONTROL ASTERIX Data Blocks over UDP
//! or TCP port `8600` from [`AsterixSpec`]. Each packet encodes the 3-byte ASTERIX header
//! (`cat`, 16-bit big-endian total length `6`) followed by the 1-byte FSPEC (`0x80`, Data Item
//! `010` present) and the 2-byte Data Source Identifier `[sac, sic]`, guaranteeing
//! `be_u16(b, 1) == b.len()` with zero malformed fields.
//!
//! Canonical `.frasm` syntax:
//! `a -> b asterix [cat <u8>] [sac <u8>] [sic <u8>]`

use alloc::vec::Vec;

use crate::ast::AsterixSpec;
use crate::builders::WireContext;

/// Default ASTERIX Category (`48`, Monoradar Target Reports).
pub(crate) const DEFAULT_CAT: u8 = 48;

/// Default ASTERIX System Area Code (`1`).
pub(crate) const DEFAULT_SAC: u8 = 1;

/// Default ASTERIX System Identification Code (`2`).
pub(crate) const DEFAULT_SIC: u8 = 2;

/// Canonical single-item ASTERIX FSPEC (`0x80`: FRN 1 Data Source Identifier `SAC/SIC`).
pub(crate) const ASTERIX_FSPEC_SAC_SIC: u8 = 0x80;

/// Builds a 6-byte EUROCONTROL ASTERIX Data Block payload from [`AsterixSpec`].
pub fn build_asterix_payload(
    ctx: &WireContext<'_>,
    spec: &AsterixSpec,
    payload: &[u8],
) -> Vec<u8> {
    let _ = (ctx, payload);
    let cat = spec.cat.unwrap_or(DEFAULT_CAT);
    let sac = spec.sac.unwrap_or(DEFAULT_SAC);
    let sic = spec.sic.unwrap_or(DEFAULT_SIC);

    alloc::vec![cat, 0x00, 0x06, ASTERIX_FSPEC_SAC_SIC, sac, sic]
}
