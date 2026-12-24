//! GDB Remote Serial Protocol (`gdb`) Layer 7 wire payload builder.
//!
//! Standard: GNU GDB Remote Serial Protocol (Appendix E).

use alloc::format;
use alloc::vec::Vec;

use crate::ast::GdbSpec;
use crate::builders::WireContext;

/// Computes the GDB RSP modulo-256 additive byte checksum.
pub(crate) fn gdb_checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// Builds a `gdb` wire payload from `spec` and `payload_bytes`.
pub fn build_gdb_payload(
    _ctx: &WireContext<'_>,
    spec: &GdbSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let ack = spec.ackchar.unwrap_or("");
    let cmd = spec.command.unwrap_or("g");
    let cmd_bytes = cmd.as_bytes();
    let csum_str = match spec.checksum {
        Some(s) if s.len() == 2 => alloc::string::String::from(s),
        _ => format!("{:02x}", gdb_checksum(cmd_bytes)),
    };

    let mut out = Vec::with_capacity(ack.len() + 4 + cmd_bytes.len() + payload_bytes.len());
    out.extend_from_slice(ack.as_bytes());
    out.push(b'$');
    out.extend_from_slice(cmd_bytes);
    out.push(b'#');
    out.extend_from_slice(csum_str.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
