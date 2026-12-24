//! Erlang Distribution Protocol (`erldp`) Layer 7 wire payload builder.
//!
//! Standard: Erlang/OTP Distribution Protocol (TCP dynamic via EPMD).

use alloc::vec::Vec;

use crate::ast::ErldpSpec;
use crate::builders::WireContext;

/// Builds an `erldp` wire payload from `spec` and `payload_bytes`.
pub fn build_erldp_payload(
    _ctx: &WireContext<'_>,
    spec: &ErldpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let tag = spec
        .tag
        .unwrap_or("n")
        .as_bytes()
        .first()
        .copied()
        .unwrap_or(b'n');
    let ver = spec.version.unwrap_or(5);
    let flags = spec.flags.unwrap_or(0);
    let node = spec.nodename.unwrap_or("node@host").as_bytes();
    let len = spec
        .length
        .unwrap_or_else(|| u16::try_from(7usize.saturating_add(node.len())).unwrap_or(u16::MAX));

    let mut out = Vec::with_capacity(9 + node.len() + payload_bytes.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.push(tag);
    out.extend_from_slice(&ver.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(node);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
