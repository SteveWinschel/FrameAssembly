//! MPEG DSM-CC (`dsmcc`) wire payload builder.
//!
//! Standard: ISO/IEC 13818-6 (TCP/UDP `13819`).

use crate::ast::DsmccSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `dsmcc` wire payload from `spec` and `payload_bytes`.
pub fn build_dsmcc_payload(
    _ctx: &WireContext<'_>,
    spec: &DsmccSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let disc = spec.discriminator.unwrap_or(0x11);
    let dsctype = spec.dsctype.unwrap_or(3);
    let msgid = spec.msgid.unwrap_or(0x4000);
    let txid = spec.txid.unwrap_or(1);
    let reserved = spec.reserved.unwrap_or(0);
    let adaptlen = spec.adaptlen.unwrap_or(0);
    let data = spec.data.as_deref().unwrap_or(&[]);

    let mut body = Vec::with_capacity(8 + data.len());
    if !data.is_empty() {
        body.extend_from_slice(data);
    } else if spec.moduleid.is_some() || spec.modulever.is_some() || spec.blocknum.is_some() {
        body.extend_from_slice(&spec.moduleid.unwrap_or(0).to_be_bytes());
        body.push(spec.modulever.unwrap_or(0));
        body.push(0);
        body.extend_from_slice(&spec.blocknum.unwrap_or(0).to_be_bytes());
    }

    let mut out = Vec::with_capacity(12 + usize::from(adaptlen) + body.len() + payload_bytes.len());
    out.push(disc);
    out.push(dsctype);
    out.extend_from_slice(&msgid.to_be_bytes());
    out.extend_from_slice(&txid.to_be_bytes());
    out.push(reserved);
    out.push(adaptlen);
    out.extend_from_slice(&(body.len().min(usize::from(u16::MAX)) as u16).to_be_bytes());
    out.resize(12 + usize::from(adaptlen), 0);
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
