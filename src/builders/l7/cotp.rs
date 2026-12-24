//! ISO 8073 / X.224 COTP (`cotp`) Layer 7 wire payload builder.
//!
//! Standard: ISO/IEC 8073 / ITU-T X.224.

use alloc::vec::Vec;

use crate::ast::CotpSpec;
use crate::builders::WireContext;

/// Default calling TSAP selector (`0100`).
pub(crate) const DEF_SRCTSAP: &[u8] = &[0x01, 0x00];

/// Default called TSAP selector (`0102`).
pub(crate) const DEF_DSTTSAP: &[u8] = &[0x01, 0x02];

/// Builds a `cotp` wire payload from `spec` and `payload_bytes`.
pub fn build_cotp_payload(
    _ctx: &WireContext<'_>,
    spec: &CotpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let dstref = spec.dstref.unwrap_or(0);
    let srcref = spec.srcref.unwrap_or(1);
    let tpdusize = spec.tpdusize.unwrap_or(10);
    let srctsap = spec.srctsap.as_deref().unwrap_or(DEF_SRCTSAP);
    let dsttsap = spec.dsttsap.as_deref().unwrap_or(DEF_DSTTSAP);
    let apdu = spec.apduhex.as_deref().unwrap_or(&[]);

    let mut opts = Vec::with_capacity(7 + srctsap.len() + dsttsap.len());
    opts.extend_from_slice(&[0xC0, 0x01, tpdusize]);
    if !srctsap.is_empty() {
        let sl = srctsap.len().min(32);
        opts.push(0xC1);
        opts.push(u8::try_from(sl).unwrap_or(32));
        if let Some(s) = srctsap.get(..sl) {
            opts.extend_from_slice(s);
        }
    }
    if !dsttsap.is_empty() {
        let dl = dsttsap.len().min(32);
        opts.push(0xC2);
        opts.push(u8::try_from(dl).unwrap_or(32));
        if let Some(s) = dsttsap.get(..dl) {
            opts.extend_from_slice(s);
        }
    }
    let li = u8::try_from(6usize.saturating_add(opts.len())).unwrap_or(u8::MAX);
    let total = u16::try_from(
        5usize
            .saturating_add(usize::from(li))
            .saturating_add(apdu.len()),
    )
    .unwrap_or(u16::MAX);
    let mut body = Vec::with_capacity(usize::from(total) + payload_bytes.len());
    body.extend_from_slice(&[0x03, 0x00]);
    body.extend_from_slice(&total.to_be_bytes());
    body.push(li);
    body.push(0xE0);
    body.extend_from_slice(&dstref.to_be_bytes());
    body.extend_from_slice(&srcref.to_be_bytes());
    body.push(0x00); // Class 0
    body.extend_from_slice(&opts);
    body.extend_from_slice(apdu);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
