//! RSerPool Component Status Protocol (`compstatus`) Layer 7 wire payload builder.
//!
//! Standard: RSerPool / RSPLIB Component Status Protocol (UDP 2960).

use alloc::vec::Vec;

use crate::ast::CompstatusSpec;
use crate::builders::WireContext;

/// Appends a NUL-padded 128-byte UTF-8 string field to `out`.
fn push_str128(out: &mut Vec<u8>, s: &str) {
    let mut buf = [0u8; 128];
    let sb = s.as_bytes();
    let n = sb.len().min(128);
    if let Some(src) = sb.get(..n)
        && let Some(dst) = buf.get_mut(..n)
    {
        dst.copy_from_slice(src);
    }
    out.extend_from_slice(&buf);
}

/// Builds a `compstatus` wire payload from `spec` and `payload_bytes`.
pub fn build_compstatus_payload(
    _ctx: &WireContext<'_>,
    spec: &CompstatusSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let has_metrics = spec.workload.is_some() || spec.assoccount.is_some();
    let default_len = if has_metrics { 292u16 } else { 288u16 };
    let length = spec.length.unwrap_or(default_len);
    let mut out = Vec::with_capacity(usize::from(default_len) + payload_bytes.len());
    out.push(spec.msgtype.unwrap_or(1));
    out.push(spec.flags.unwrap_or(0));
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&spec.version.unwrap_or(0x0200).to_be_bytes());
    out.extend_from_slice(&spec.senderid.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.senderts.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&spec.interval.unwrap_or(0).to_be_bytes());
    push_str128(&mut out, spec.location.unwrap_or(""));
    push_str128(&mut out, spec.status.unwrap_or(""));
    if has_metrics {
        out.extend_from_slice(&spec.workload.unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&spec.assoccount.unwrap_or(0).to_be_bytes());
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
