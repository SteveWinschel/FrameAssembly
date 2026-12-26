//! IEN 116 Host Name Server (`nameserver`) Layer 7 wire payload builder.
//!
//! Standard: IEN 116 (<https://www.rfc-editor.org/ien/ien116.txt>).

use alloc::vec::Vec;

use crate::ast::NameserverSpec;
use crate::builders::WireContext;

/// Builds a `nameserver` wire payload from `spec` and `payload_bytes`.
pub fn build_nameserver_payload(
    _ctx: &WireContext<'_>,
    spec: &NameserverSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let opcode = spec.opcode.unwrap_or(1);
    let default_entry = match opcode {
        2 => "@",
        3 => ";",
        _ => "!",
    };
    let entry = spec
        .entrytype
        .and_then(|s| s.as_bytes().first().copied())
        .unwrap_or_else(|| default_entry.as_bytes()[0]);
    let mut data = Vec::with_capacity(32);
    data.push(entry);
    if opcode == 2
        && let Some(ip) = spec.hostaddr
        && spec.hostname.is_none()
    {
        data.extend_from_slice(&ip.octets());
    } else {
        data.extend_from_slice(spec.hostname.unwrap_or("host.local").as_bytes());
        data.push(0x0A);
    }
    let bytecount = spec
        .bytecount
        .unwrap_or_else(|| data.len().min(u8::MAX as usize) as u8);
    let mut body = Vec::with_capacity(2 + data.len() + payload_bytes.len());
    body.push(opcode);
    body.push(bytecount);
    body.extend_from_slice(&data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
