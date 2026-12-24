//! SeedLink Seismology Waveform Streaming (`seedlink`) Layer 7 wire payload builder.
//!
//! Standard: GEOFON SeedLink v3.1 Spec (<https://www.seiscomp.de/doc/apps/seedlink.html>).

use alloc::vec::Vec;

use crate::ast::SeedlinkSpec;
use crate::builders::WireContext;

/// Default zero-modifier `seedlink` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x48, 0x45, 0x4C, 0x4C, 0x4F, 0x0D, 0x0A];

/// Builds a `seedlink` wire payload from `spec` and `payload_bytes`.
pub fn build_seedlink_payload(
    _ctx: &WireContext<'_>,
    spec: &SeedlinkSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let _ = spec;
    let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
    body.extend_from_slice(DEFAULT_BODY);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
