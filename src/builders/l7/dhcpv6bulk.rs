//! DHCPv6 Bulk Leasequery Protocol (`dhcpv6bulk`) Layer 7 wire payload builder.
//!
//! Standard: RFC 5460 DHCPv6 Bulk Leasequery (TCP 547).

use alloc::vec::Vec;

use crate::ast::Dhcpv6bulkSpec;
use crate::builders::WireContext;

/// Default 8-byte zero options trailer.
pub(crate) const DEFAULT_OPTS: &[u8] = &[0u8; 8];

/// Builds a `dhcpv6bulk` wire payload from `spec` and `payload_bytes`.
pub fn build_dhcpv6bulk_payload(
    _ctx: &WireContext<'_>,
    spec: &Dhcpv6bulkSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or(14);
    let xid = spec.xid.unwrap_or(0).to_be_bytes();
    let opts = spec.options.as_deref().unwrap_or(DEFAULT_OPTS);
    let size = spec
        .size
        .unwrap_or_else(|| u16::try_from(4usize.saturating_add(opts.len())).unwrap_or(u16::MAX));

    let mut out = Vec::with_capacity(6 + opts.len() + payload_bytes.len());
    out.extend_from_slice(&size.to_be_bytes());
    out.push(msgtype);
    out.extend_from_slice(&xid[1..4]);
    out.extend_from_slice(opts);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
