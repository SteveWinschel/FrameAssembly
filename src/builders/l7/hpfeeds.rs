//! HPFEEDS Honeypot Feeds Protocol (`hpfeeds`) Layer 7 wire payload builder.
//!
//! Standard: Honeynet Project HPFEEDS Wire Protocol (TCP 10000).

use alloc::vec::Vec;

use crate::ast::HpfeedsSpec;
use crate::builders::WireContext;

/// Default broker nonce bytes.
pub(crate) const DEFAULT_NONCE: &[u8] = &[0x01, 0x02, 0x03, 0x04];

/// Appends a 1-byte-length-prefixed byte slice onto `out`.
fn push_lp_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let len = b.len().min(255);
    out.push(len as u8);
    out.extend_from_slice(&b[..len]);
}

/// Builds an `hpfeeds` wire payload from `spec` and `payload_bytes`.
pub fn build_hpfeeds_payload(
    _ctx: &WireContext<'_>,
    spec: &HpfeedsSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let opcode = spec.opcode.unwrap_or(1);
    let mut body = Vec::with_capacity(32);
    match opcode {
        0 => body.extend_from_slice(spec.errmsg.unwrap_or("").as_bytes()),
        1 => {
            push_lp_str(&mut body, spec.server.unwrap_or("srv1"));
            body.extend_from_slice(spec.nonce.as_deref().unwrap_or(DEFAULT_NONCE));
        }
        2 => {
            push_lp_str(&mut body, spec.ident.unwrap_or(""));
            body.extend_from_slice(spec.secret.as_deref().unwrap_or(&[]));
        }
        3..=5 => {
            push_lp_str(&mut body, spec.ident.unwrap_or(""));
            push_lp_str(&mut body, spec.channel.unwrap_or(""));
        }
        _ => {}
    }
    let total_len = u32::try_from(5usize.saturating_add(body.len())).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(5 + body.len() + payload_bytes.len());
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(opcode);
    out.extend_from_slice(&body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
