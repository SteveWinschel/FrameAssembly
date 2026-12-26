//! AUTOSAR Diagnostic Log and Trace (`dlt`) Layer 7 wire payload builder.
//!
//! Standard: AUTOSAR R20-11 Diagnostic Log and Trace (DLT) (UDP/TCP 3490).

use alloc::vec::Vec;

use crate::ast::DltSpec;
use crate::builders::WireContext;

/// Appends a fixed 4-byte ASCII identifier padded with trailing NUL bytes.
fn push_id4(out: &mut Vec<u8>, s: &str) {
    let mut buf = [0u8; 4];
    let sb = s.as_bytes();
    let n = sb.len().min(4);
    if let Some(src) = sb.get(..n)
        && let Some(dst) = buf.get_mut(..n)
    {
        dst.copy_from_slice(src);
    }
    out.extend_from_slice(&buf);
}

/// Builds a `dlt` wire payload from `spec` and `payload_bytes`.
pub fn build_dlt_payload(
    _ctx: &WireContext<'_>,
    spec: &DltSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let body_bytes = spec.body.as_deref().unwrap_or(&[]);
    let length = spec.length.unwrap_or_else(|| {
        u16::try_from(26usize.saturating_add(body_bytes.len())).unwrap_or(u16::MAX)
    });
    let mut out = Vec::with_capacity(26 + body_bytes.len() + payload_bytes.len());
    out.push(spec.htyp.unwrap_or(0x35));
    out.push(spec.mcnt.unwrap_or(0));
    out.extend_from_slice(&length.to_be_bytes());
    push_id4(&mut out, spec.ecuid.unwrap_or("ECU1"));
    out.extend_from_slice(&spec.sessionid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.timestamp.unwrap_or(100).to_be_bytes());
    out.push(spec.msin.unwrap_or(0x41));
    out.push(spec.noar.unwrap_or(1));
    push_id4(&mut out, spec.appid.unwrap_or("APP1"));
    push_id4(&mut out, spec.ctxid.unwrap_or("CTX1"));
    out.extend_from_slice(body_bytes);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
