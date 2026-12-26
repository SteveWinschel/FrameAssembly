//! Network Status (NETSTAT) (`netstat`) Layer 7 wire payload builder.
//!
//! Standard: RFC 866 / IANA Service Port 15 (<https://www.iana.org/assignments/service-names-port-numbers/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::NetstatSpec;
use crate::builders::WireContext;

/// Builds a `netstat` wire payload from `spec` and `payload_bytes`.
pub fn build_netstat_payload(
    _ctx: &WireContext<'_>,
    spec: &NetstatSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut text = String::new();
    if let Some(resp) = spec.response {
        text.push_str(resp);
        if !resp.ends_with('\n') {
            text.push_str("\r\n");
        }
    } else {
        let proto = spec.proto.unwrap_or("tcp");
        let local = spec.localaddr.unwrap_or("10.0.0.2:80");
        let remote = spec.remoteaddr.unwrap_or("10.0.0.1:49152");
        let state = spec.state.unwrap_or("ESTABLISHED");
        let _ = write!(text, "{proto} 0 0 {local} {remote} {state}\r\n");
    }
    let mut body = Vec::with_capacity(text.len() + payload_bytes.len());
    body.extend_from_slice(text.as_bytes());
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
