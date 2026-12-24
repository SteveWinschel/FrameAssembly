//! Firebird SQL Database Remote Protocol (`gdsdb`) wire payload builder.
//!
//! Standard: Firebird / InterBase Wire Protocol (TCP 3050).

use alloc::vec::Vec;

use crate::ast::GdsdbSpec;
use crate::builders::WireContext;

/// Appends an XDR 4-byte-aligned length-prefixed UTF-8 string into `out`.
fn push_xdr_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes[..len as usize]);
    let pad = (4 - (bytes.len() % 4)) % 4;
    out.resize(out.len() + pad, 0u8);
}

/// Builds a `gdsdb` wire payload from `spec` and `payload_bytes`.
pub fn build_gdsdb_payload(
    _ctx: &WireContext<'_>,
    spec: &GdsdbSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let opcode = spec.opcode.unwrap_or(3);
    let protocolver = spec.protocolver.unwrap_or(10);
    let arch = spec.arch.unwrap_or(4);
    let conntype = spec.conntype.unwrap_or(2);
    let objhandle = spec.objhandle.unwrap_or(0);
    let path = spec.path.unwrap_or("");
    let username = spec.username.unwrap_or("");
    let dialect = spec.dialect.unwrap_or(3);
    let sqltext = spec.sqltext.unwrap_or("");
    let extra = spec.body.as_deref().unwrap_or(&[]);

    let extended = objhandle != 0
        || dialect != 3
        || !path.is_empty()
        || !username.is_empty()
        || !sqltext.is_empty()
        || !extra.is_empty();

    let mut body = Vec::with_capacity(
        24 + path.len() + username.len() + sqltext.len() + extra.len() + payload_bytes.len(),
    );
    body.extend_from_slice(&opcode.to_be_bytes());
    body.extend_from_slice(&protocolver.to_be_bytes());
    body.extend_from_slice(&arch.to_be_bytes());
    body.extend_from_slice(&conntype.to_be_bytes());

    if extended {
        body.extend_from_slice(&objhandle.to_be_bytes());
        body.extend_from_slice(&dialect.to_be_bytes());
        push_xdr_str(&mut body, path);
        push_xdr_str(&mut body, username);
        push_xdr_str(&mut body, sqltext);
        let blen = u32::try_from(extra.len()).unwrap_or(u32::MAX);
        body.extend_from_slice(&blen.to_be_bytes());
        body.extend_from_slice(&extra[..blen as usize]);
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
