//! Couchbase Binary Protocol (Memcached Extended) (`couchbase`) wire payload builder.
//!
//! Standard: Couchbase Server Data Service Binary Protocol (TCP 11210).

use alloc::vec::Vec;

use crate::ast::CouchbaseSpec;
use crate::builders::WireContext;

/// Default zero-modifier `couchbase` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x80, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x66, 0x6f, 0x6f,
];

/// Builds a `couchbase` wire payload from `spec` and `payload_bytes`.
pub fn build_couchbase_payload(
    _ctx: &WireContext<'_>,
    spec: &CouchbaseSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == CouchbaseSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let magic = spec.magic.unwrap_or(0x80);
    let opcode = if spec.selectbucket {
        0x89
    } else {
        spec.opcode.unwrap_or(0x00)
    };
    let key = spec.keyname.unwrap_or("foo").as_bytes();
    let value = spec.valuebytes.as_deref().unwrap_or(&[]);

    let mut auto_extras = [0u8; 8];
    let extras: &[u8] = if let Some(ref ex) = spec.extrashex {
        ex.as_slice()
    } else if spec.docflags.is_some() || spec.expiration.is_some() {
        auto_extras[..4].copy_from_slice(&spec.docflags.unwrap_or(0).to_be_bytes());
        auto_extras[4..].copy_from_slice(&spec.expiration.unwrap_or(0).to_be_bytes());
        &auto_extras
    } else {
        &[]
    };

    let keylen = spec.keylen.unwrap_or(key.len() as u16);
    let total_body = extras.len() + key.len() + value.len();
    let bodylen = spec.bodylen.unwrap_or(total_body as u32);
    let is_resp = matches!(magic, 0x81 | 0x18);
    let vbucket_or_status = if is_resp {
        spec.statuscode.unwrap_or(0)
    } else {
        spec.vbucket.unwrap_or(0)
    };

    let mut out = Vec::with_capacity(24 + total_body + payload_bytes.len());
    out.push(magic);
    out.push(opcode);
    if matches!(magic, 0x08 | 0x18) {
        out.push(0);
        out.push(keylen as u8);
    } else {
        out.extend_from_slice(&keylen.to_be_bytes());
    }
    out.push(extras.len() as u8);
    out.push(spec.datatype.unwrap_or(0));
    out.extend_from_slice(&vbucket_or_status.to_be_bytes());
    out.extend_from_slice(&bodylen.to_be_bytes());
    out.extend_from_slice(&spec.opaque.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.cas.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(extras);
    out.extend_from_slice(key);
    out.extend_from_slice(value);
    out.extend_from_slice(payload_bytes);
    out
}
