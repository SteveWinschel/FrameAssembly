//! Apache Cassandra Query Language (CQL Binary Protocol v4) Layer 7 reverse decompiler.
//!
//! This module implements fuzz-safe reverse dissection for `cql` packets on TCP port `9042`.
//! It validates the 9-byte CQL v4 framing header (`version` `0x04`/`0x84`, `flags == 0`,
//! `stream_id`, known `opcode`, exact 32-bit body length == remaining slice length), decodes
//! `options`, `supported`, `startup`, `ready`, `query`, `result`, and `authresponse` PDUs, and
//! restores custom `streamid` and CQL query strings for lossless roundtripping.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, push_if};

use super::{checked_be_u16, checked_be_u32, push_str_if};

/// Expected canonical `STARTUP` body (`{"CQL_VERSION": "3.0.0"}`).
const CQL_STARTUP_BODY: [u8; 22] = [
    0x00, 0x01, 0x00, 0x0B, b'C', b'Q', b'L', b'_', b'V', b'E', b'R', b'S', b'I', b'O', b'N', 0x00,
    0x05, b'3', b'.', b'0', b'.', b'0',
];

/// Expected canonical `SUPPORTED` body (`{"CQL_VERSION": ["3.0.0"]}`).
const CQL_SUPPORTED_BODY: [u8; 24] = [
    0x00, 0x01, 0x00, 0x0B, b'C', b'Q', b'L', b'_', b'V', b'E', b'R', b'S', b'I', b'O', b'N', 0x00,
    0x01, 0x00, 0x05, b'3', b'.', b'0', b'.', b'0',
];

/// Dissects a Cassandra CQL Binary Protocol v4 frame over TCP or universal carriers on port `9042`.
pub(crate) fn dissect_cql(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if !(transport == TransportProto::Tcp || transport.is_universal_carrier())
        || !(src_port == 9042 || dst_port == 9042)
        || payload.len() < 9
    {
        return None;
    }

    let ver = payload[0];
    if payload[1] != 0x00 || !matches!(ver, 0x04 | 0x84) {
        return None;
    }
    let stream_id = checked_be_u16(payload, 2)?;
    let opcode = payload[4];
    let body_len = checked_be_u32(payload, 5)? as usize;
    if payload.len() != 9usize.checked_add(body_len)? {
        return None;
    }
    let body = payload.get(9..)?;

    let mut tokens = String::from("cql");
    let mut residual = Vec::new();

    match (ver, opcode) {
        (0x04, 0x05) => {
            if !body.is_empty() {
                tokens.push_str(" options");
                residual.extend_from_slice(body);
            }
        }
        (0x84, 0x06) => {
            let rem = body.strip_prefix(CQL_SUPPORTED_BODY.as_slice())?;
            tokens.push_str(" supported");
            residual.extend_from_slice(rem);
        }
        (0x04, 0x01) => {
            let rem = body.strip_prefix(CQL_STARTUP_BODY.as_slice())?;
            tokens.push_str(" startup");
            residual.extend_from_slice(rem);
        }
        (0x84, 0x02) => {
            tokens.push_str(" ready");
            residual.extend_from_slice(body);
        }
        (0x04, 0x07) => {
            if body.len() < 7 {
                return None;
            }
            let qlen = checked_be_u32(body, 0)? as usize;
            let qend = 4usize.checked_add(qlen)?;
            let qstr = core::str::from_utf8(body.get(4..qend)?).ok()?;
            let tail = body.get(qend..)?;
            if tail.get(..3) != Some(&[0x00, 0x01, 0x00]) {
                return None;
            }
            tokens.push_str(" query");
            push_str_if(&mut tokens, "query", qstr, "SELECT * FROM system.local");
            residual.extend_from_slice(tail.get(3..)?);
        }
        (0x84, 0x08) => {
            if body.get(..4) != Some(&[0x00, 0x00, 0x00, 0x01]) {
                return None;
            }
            tokens.push_str(" result");
            residual.extend_from_slice(body.get(4..)?);
        }
        (0x04, 0x0F) => {
            if body.len() < 4 {
                return None;
            }
            let tlen = checked_be_u32(body, 0)? as usize;
            let tok = body.get(4..)?;
            if tok.len() != tlen {
                return None;
            }
            tokens.push_str(" authresponse");
            if tok != b"\x00user\x00pass" {
                residual.extend_from_slice(tok);
            }
        }
        _ => return None,
    }

    push_if(&mut tokens, "streamid", stream_id, 0);
    let _ = write!(tokens, "");

    Some(ProtocolDissection {
        protocol: Protocol::Cql,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
