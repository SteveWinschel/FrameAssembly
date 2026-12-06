//! Apache Cassandra Query Language (CQL Binary Protocol v4) Layer 7 wire payload builder.
//!
//! This module serializes [`CqlSpec`] into Apache Cassandra CQL Binary Protocol v4 frames
//! transported over TCP port `9042`. It constructs the 9-byte v4 envelope (`0x04` request /
//! `0x84` response, `flags = 0`, 16-bit big-endian `stream`, `opcode`, and 32-bit body length)
//! for `OPTIONS` (default), `SUPPORTED`, `STARTUP`, `READY`, `QUERY`, `RESULT`, and
//! `AUTH_RESPONSE`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::*;
use crate::builders::WireContext;

/// Appends a CQL `[string]` (`u16` BE length + UTF-8 octets).
fn push_cql_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&bytes[..len]);
}

/// Appends a CQL `[long string]` (`i32` BE length + UTF-8 octets).
fn push_cql_long_str(out: &mut Vec<u8>, raw: &str) {
    let decoded = crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw));
    let bytes = decoded.as_bytes();
    let len = bytes.len().min(i32::MAX as usize);
    out.extend_from_slice(&(len as u32).to_be_bytes());
    out.extend_from_slice(&bytes[..len]);
}

/// Builds a CQL Binary Protocol v4 frame payload from `spec` and optional `payload_bytes`.
pub fn build_cql_payload(_ctx: &WireContext, spec: &CqlSpec<'_>, payload_bytes: &[u8]) -> Vec<u8> {
    let stream = spec.stream_id.unwrap_or(0);
    let mut body = Vec::new();

    let (version_byte, opcode) = if spec.is_supported {
        body.extend_from_slice(&1u16.to_be_bytes());
        push_cql_str(&mut body, "CQL_VERSION");
        body.extend_from_slice(&1u16.to_be_bytes());
        push_cql_str(&mut body, "3.0.0");
        (0x84u8, 0x06u8)
    } else if spec.is_startup {
        body.extend_from_slice(&1u16.to_be_bytes());
        push_cql_str(&mut body, "CQL_VERSION");
        push_cql_str(&mut body, "3.0.0");
        (0x04u8, 0x01u8)
    } else if spec.is_ready {
        (0x84u8, 0x02u8)
    } else if spec.is_query
        || (!spec.is_options && !spec.is_result && !spec.is_auth_response && spec.query.is_some())
    {
        let q = spec.query.unwrap_or("SELECT * FROM system.local");
        push_cql_long_str(&mut body, q);
        body.extend_from_slice(&0x0001u16.to_be_bytes());
        body.push(0x00);
        (0x04u8, 0x07u8)
    } else if spec.is_result {
        body.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        (0x84u8, 0x08u8)
    } else if spec.is_auth_response {
        let token_bytes = if payload_bytes.is_empty() {
            &b"\x00user\x00pass"[..]
        } else {
            payload_bytes
        };
        body.extend_from_slice(&(token_bytes.len() as u32).to_be_bytes());
        body.extend_from_slice(token_bytes);
        (0x04u8, 0x0Fu8)
    } else {
        let _ = spec.is_options;
        (0x04u8, 0x05u8)
    };

    if !spec.is_auth_response && !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }

    let mut out = Vec::with_capacity(9 + body.len());
    out.push(version_byte);
    out.push(0x00);
    out.extend_from_slice(&stream.to_be_bytes());
    out.push(opcode);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}
