//! FiveCo Legacy Register Access Protocol (`fivecolegacy`) Layer 7 wire payload builder.
//!
//! Standard: FiveCo Legacy Register Access spec (UDP 7010 / TCP 8004,8010).

use alloc::vec::Vec;

use crate::ast::FivecolegacySpec;
use crate::builders::WireContext;

/// Computes the 16-bit one's-complement checksum stored big-endian (`0xFFFE` for `DEFAULT_BODY`).
pub(crate) fn compute_checksum_bytes(frame_without_csum: &[u8]) -> [u8; 2] {
    let sum = frame_without_csum
        .iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(u16::from(b)));
    (!sum).to_be_bytes()
}

/// Builds a `fivecolegacy` wire payload from `spec` and `payload_bytes`.
pub fn build_fivecolegacy_payload(
    _ctx: &WireContext<'_>,
    spec: &FivecolegacySpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref().unwrap_or(&[]);
    let mut hdr = [0u8; 6];
    if let Some(raw_hdr) = spec.header.as_deref() {
        let n = raw_hdr.len().min(6);
        hdr[..n].copy_from_slice(&raw_hdr[..n]);
    } else {
        let fct = u16::from(spec.fct.unwrap_or(1));
        let regid = u16::from(spec.regid.unwrap_or(0));
        let datalen = u16::try_from(data.len()).unwrap_or(u16::MAX);
        hdr[0..2].copy_from_slice(&fct.to_be_bytes());
        hdr[2..4].copy_from_slice(&regid.to_be_bytes());
        hdr[4..6].copy_from_slice(&datalen.to_be_bytes());
    }
    if let Some(fct) = spec.fct {
        hdr[0..2].copy_from_slice(&u16::from(fct).to_be_bytes());
    }
    if let Some(regid) = spec.regid {
        hdr[2..4].copy_from_slice(&u16::from(regid).to_be_bytes());
    }
    if let Some(datalen) = spec.datalen {
        hdr[4..6].copy_from_slice(&datalen.to_be_bytes());
    }

    let mut out = Vec::with_capacity(8 + data.len() + payload_bytes.len());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let csum_bytes = match spec.checksum {
        Some(val) => val.to_le_bytes(),
        None => compute_checksum_bytes(&out),
    };
    out.extend_from_slice(&csum_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
