//! Apache Ignite Thin Client Protocol (`ignite`) Layer 7 wire payload builder.
//!
//! Standard: Apache Ignite Binary Client Protocol (<https://ignite.apache.org/docs/latest/thin-clients/binary-client-protocol>).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::IgniteSpec;
use crate::builders::WireContext;

/// Appends an Apache Ignite binary protocol UTF-8 string (`0x09` + LE `u32` len + bytes).
fn push_ignite_str(out: &mut Vec<u8>, raw: Option<&str>) {
    match raw {
        Some(text) => {
            let dec = crate::parser::unescape_string(text).unwrap_or_else(|_| String::from(text));
            let bytes = dec.as_bytes();
            out.push(0x09);
            out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        None => out.push(0x65),
    }
}

/// Builds an `ignite` wire payload from `spec` and `payload_bytes`.
pub fn build_ignite_payload(
    _ctx: &WireContext<'_>,
    spec: &IgniteSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if spec.opcode.is_some() || spec.reqid.is_some() || spec.body.is_some() {
        let opcode = spec.opcode.unwrap_or(0);
        let reqid = spec.reqid.unwrap_or(0);
        let body = spec.body.as_deref().unwrap_or(&[]);
        let msg_len = u32::try_from(10usize.saturating_add(body.len())).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(14 + body.len() + payload_bytes.len());
        out.extend_from_slice(&msg_len.to_le_bytes());
        out.extend_from_slice(&opcode.to_le_bytes());
        out.extend_from_slice(&reqid.to_le_bytes());
        out.extend_from_slice(body);
        if !payload_bytes.is_empty() {
            out.extend_from_slice(payload_bytes);
        }
        return out;
    }

    let optype = spec.optype.unwrap_or(1);
    let vermajor = spec.vermajor.unwrap_or(1);
    let verminor = spec.verminor.unwrap_or(7);
    let verpatch = spec.verpatch.unwrap_or(0);
    let clientcode = spec.clientcode.unwrap_or(2);
    let mut frame = Vec::with_capacity(16);
    frame.push(optype);
    frame.extend_from_slice(&vermajor.to_le_bytes());
    frame.extend_from_slice(&verminor.to_le_bytes());
    frame.extend_from_slice(&verpatch.to_le_bytes());
    frame.push(clientcode);
    if spec.user.is_some() || spec.passwd.is_some() {
        push_ignite_str(&mut frame, spec.user);
        push_ignite_str(&mut frame, spec.passwd);
    }

    let mut out = Vec::with_capacity(4 + frame.len() + payload_bytes.len());
    out.extend_from_slice(&u32::try_from(frame.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(&frame);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
