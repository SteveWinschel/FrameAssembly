//! Apache JServ Protocol v1.3 (`ajp13`) Layer 7 wire payload builder.
//!
//! Standard: Apache Tomcat AJP/1.3 Wire Protocol (TCP 8009).

use alloc::vec::Vec;

use crate::ast::Ajp13Spec;
use crate::builders::WireContext;

/// Appends a length-prefixed, NUL-terminated AJP/1.3 string to `out`.
fn push_ajp_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    out.extend_from_slice(&(u16::try_from(len).unwrap_or(u16::MAX)).to_be_bytes());
    if let Some(sl) = bytes.get(..len) {
        out.extend_from_slice(sl);
    }
    out.push(0x00);
}

/// Builds an `ajp13` wire payload from `spec` and `payload_bytes`.
pub fn build_ajp13_payload(
    _ctx: &WireContext<'_>,
    spec: &Ajp13Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let magic = spec.magic.unwrap_or(0x1234);
    let code = spec.code.unwrap_or(2);
    let has_fwd_fields = spec.method.is_some()
        || spec.httpver.is_some()
        || spec.uri.is_some()
        || spec.remoteaddr.is_some()
        || spec.remotehost.is_some()
        || spec.servername.is_some()
        || spec.serverport.is_some()
        || spec.isssl.is_some()
        || spec.hdrcount.is_some();

    let mut msg = Vec::with_capacity(64);
    msg.push(code);
    if code == 2 || has_fwd_fields {
        msg.push(spec.method.unwrap_or(2));
        push_ajp_str(&mut msg, spec.httpver.unwrap_or("HTTP/1.1"));
        push_ajp_str(&mut msg, spec.uri.unwrap_or("/"));
        push_ajp_str(&mut msg, spec.remoteaddr.unwrap_or("10.0.0.1"));
        push_ajp_str(&mut msg, spec.remotehost.unwrap_or("client"));
        push_ajp_str(&mut msg, spec.servername.unwrap_or("localhost"));
        msg.extend_from_slice(&spec.serverport.unwrap_or(80).to_be_bytes());
        msg.push(u8::from(spec.isssl.unwrap_or(false)));
        let hdrcount = spec.hdrcount.unwrap_or(0).min(64);
        msg.extend_from_slice(&hdrcount.to_be_bytes());
        for _ in 0..hdrcount {
            // Predefined Host header ID (0xA009) with empty value string.
            msg.extend_from_slice(&[0xA0, 0x09, 0x00, 0x00, 0x00]);
        }
        msg.push(0xFF);
    }

    let length = spec
        .length
        .unwrap_or_else(|| u16::try_from(msg.len()).unwrap_or(u16::MAX));
    let mut body = Vec::with_capacity(4 + msg.len() + payload_bytes.len());
    body.extend_from_slice(&magic.to_be_bytes());
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(&msg);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
