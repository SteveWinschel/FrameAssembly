//! Cisco ERSPAN Type III Marker Packet (`erspanmarker`) Layer 7 wire payload builder.
//!
//! Standard: Cisco ERSPAN3 Marker Packet Header.

use alloc::vec::Vec;

use crate::ast::ErspanmarkerSpec;
use crate::builders::WireContext;

/// Fixed 64-byte Cisco ERSPAN Type III Marker Packet length.
pub(crate) const HEADER_LEN: usize = 64;

/// Builds an `erspanmarker` wire payload from `spec` and `payload_bytes`.
pub fn build_erspanmarker_payload(
    _ctx: &WireContext<'_>,
    spec: &ErspanmarkerSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(0) & 0x0F;
    let mtype = spec.mtype.unwrap_or(0) & 0x0F;
    let ssid = spec.ssid.unwrap_or(0);
    let granularity = spec.granularity.unwrap_or(0);
    let utcoffset = spec.utcoffset.unwrap_or(0);
    let asicts = spec.asicts.unwrap_or(0) & 0x0000_FFFF_FFFF_FFFF;
    let utcsec = spec.utcsec.unwrap_or(0);
    let utcusec = spec.utcusec.unwrap_or(0);
    let seqno = spec.seqno.unwrap_or(0);

    let mut out = Vec::with_capacity(HEADER_LEN + payload_bytes.len());
    out.push(version);
    out.push(mtype);
    out.push(0);
    out.push(ssid);
    out.push(granularity);
    out.push(utcoffset);
    let ts_bytes = asicts.to_be_bytes();
    out.extend_from_slice(&ts_bytes[2..8]);
    out.extend_from_slice(&utcsec.to_be_bytes());
    out.extend_from_slice(&utcusec.to_be_bytes());
    out.extend_from_slice(&seqno.to_be_bytes());
    out.resize(HEADER_LEN, 0);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
