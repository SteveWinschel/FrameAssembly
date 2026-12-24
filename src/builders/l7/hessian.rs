//! Hessian 2.0 Binary RPC (`hessian`) Layer 7 wire payload builder.
//!
//! Standard: Caucho Hessian 2.0 Web Services Protocol (<http://hessian.caucho.com/doc/hessian-ws.html>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::HessianSpec;
use crate::builders::WireContext;

/// Builds a `hessian` wire payload from `spec` and `payload_bytes`.
pub fn build_hessian_payload(
    _ctx: &WireContext<'_>,
    spec: &HessianSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let hmajor = spec.hmajor.unwrap_or(2);
    let hminor = spec.hminor.unwrap_or(0);
    let op = spec.op.unwrap_or("C");
    let method = spec.method.unwrap_or("ping");
    let argcount = spec.argcount.unwrap_or(0) & 0x0F;
    let status = spec.status.unwrap_or(0);

    let mut rpc = Vec::with_capacity(16 + method.len());
    rpc.extend_from_slice(&[b'H', hmajor, hminor]);
    let op_byte = op.as_bytes().first().copied().unwrap_or(b'C');
    rpc.push(op_byte);
    if op_byte == b'C' {
        let mb = method.as_bytes();
        if mb.len() <= 31 {
            rpc.push(mb.len() as u8);
            rpc.extend_from_slice(mb);
        }
        rpc.push(0x90 | argcount);
    }

    let mut head = String::new();
    if status != 0 {
        let _ = write!(
            head,
            "HTTP/1.1 {status} OK\r\nContent-Type: application/x-hessian\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            rpc.len()
        );
    } else {
        let uri = spec.uri.unwrap_or("/hessian");
        let host = spec.hosthdr.unwrap_or("rpc.example.test");
        let _ = write!(
            head,
            "POST {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/x-hessian\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            rpc.len()
        );
    }
    let mut out = Vec::with_capacity(head.len() + rpc.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&rpc);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
