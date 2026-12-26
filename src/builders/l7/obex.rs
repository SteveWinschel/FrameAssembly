//! OBEX (Object Exchange) over TCP/IP (`obex`) Layer 7 wire payload builder.
//!
//! Standard: IrDA / Bluetooth SIG OBEX 1.5 (TCP/UDP 650).

use alloc::vec::Vec;

use crate::ast::ObexSpec;
use crate::builders::WireContext;

/// Builds a `obex` wire payload from `spec` and `payload_bytes`.
pub fn build_obex_payload(
    _ctx: &WireContext<'_>,
    spec: &ObexSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let opcode = spec.opcode.unwrap_or(0x80);
    let data = spec.data.as_deref().unwrap_or(&[]);
    let is_connect = opcode == 0x80 || opcode == 0x00;
    let base_len = if is_connect { 7 } else { 3 };
    let total_len = (base_len + data.len()).min(u16::MAX as usize) as u16;
    let pktlen = spec.pktlen.unwrap_or(total_len);
    let mut body = Vec::with_capacity(base_len + data.len() + payload_bytes.len());
    body.push(opcode);
    body.extend_from_slice(&pktlen.to_be_bytes());
    if is_connect {
        body.push(spec.version.unwrap_or(0x10));
        body.push(spec.flags.unwrap_or(0));
        body.extend_from_slice(&spec.maxpkt.unwrap_or(1024).to_be_bytes());
    }
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
