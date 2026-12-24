//! ASAM MCD-1 XCP on Ethernet v1.4 (`xcp`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::XcpSpec;
use crate::builders::WireContext;

/// Builds an XCP on Ethernet packet (`LE u16 len`, `LE u16 counter`, `cmd`, `mode`, optional `data`).
pub fn build_xcp_payload(_ctx: &WireContext<'_>, spec: &XcpSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let counter = spec.counter.unwrap_or(0);
    let cmd = spec.cmd.unwrap_or(0xFF);
    let mode = spec.mode.unwrap_or(0x00);
    let data = spec.data.as_deref().unwrap_or(&[]);
    let xcp_len = u16::try_from(2usize.saturating_add(data.len())).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(6 + data.len() + payload_bytes.len());
    out.extend_from_slice(&xcp_len.to_le_bytes());
    out.extend_from_slice(&counter.to_le_bytes());
    out.push(cmd);
    out.push(mode);
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
