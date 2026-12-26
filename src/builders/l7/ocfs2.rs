//! Oracle Cluster File System 2 (O2NET) (`ocfs2`) Layer 7 wire payload builder.
//!
//! Standard: Linux kernel fs/ocfs2/cluster/tcp_internal.h (O2NET TCP 7777).

use alloc::vec::Vec;

use crate::ast::Ocfs2Spec;
use crate::builders::WireContext;

/// Builds a `ocfs2` wire payload from `spec` and `payload_bytes`.
pub fn build_ocfs2_payload(
    _ctx: &WireContext<'_>,
    spec: &Ocfs2Spec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let data = spec.data.as_deref();
    let datalen = spec
        .datalen
        .unwrap_or_else(|| data.map_or(0, |d| d.len().min(u16::MAX as usize) as u16));
    let tail_len = data.map_or(8, <[u8]>::len);
    let mut body = Vec::with_capacity(24 + tail_len + payload_bytes.len());
    body.extend_from_slice(&spec.magic.unwrap_or(0xFA55).to_be_bytes());
    body.extend_from_slice(&datalen.to_be_bytes());
    body.extend_from_slice(&spec.msgtype.unwrap_or(1).to_be_bytes());
    body.extend_from_slice(&spec.pad.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.sysstatus.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.status.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.key.unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&spec.msgnum.unwrap_or(0).to_be_bytes());
    if let Some(d) = data {
        body.extend_from_slice(d);
    } else {
        body.extend_from_slice(&[0u8; 8]);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
