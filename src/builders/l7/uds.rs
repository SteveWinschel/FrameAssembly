//! ISO 14229-1 Unified Diagnostic Services over DoIP (`uds`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::UdsSpec;
use crate::builders::WireContext;

/// Builds a DoIP v2 (`0x02FD`, payload type `0x8001`) diagnostic message carrying a UDS PDU.
pub fn build_uds_payload(_ctx: &WireContext<'_>, spec: &UdsSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let sid = spec.sid.unwrap_or(0x10);
    let subfunc = spec.subfunc.unwrap_or(0x01);
    let sa = spec.sa.unwrap_or(0x0E80);
    let ta = spec.ta.unwrap_or(0x0001);
    let data = spec.data.as_deref().unwrap_or(&[]);
    let doip_len = u32::try_from(6usize.saturating_add(data.len())).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(14 + data.len() + payload_bytes.len());
    out.extend_from_slice(&[0x02, 0xFD]);
    out.extend_from_slice(&0x8001u16.to_be_bytes());
    out.extend_from_slice(&doip_len.to_be_bytes());
    out.extend_from_slice(&sa.to_be_bytes());
    out.extend_from_slice(&ta.to_be_bytes());
    out.push(sid);
    out.push(subfunc);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
