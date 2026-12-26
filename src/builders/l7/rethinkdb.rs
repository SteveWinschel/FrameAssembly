//! RethinkDB V1_0 Wire Protocol (`rethinkdb`) Layer 7 wire payload builder.
//!
//! Standard: RethinkDB Driver Protocol Spec (<https://rethinkdb.com/docs/writing-drivers/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::RethinkdbSpec;
use crate::builders::WireContext;

/// RethinkDB V1_0 protocol magic value (little-endian on wire).
pub(crate) const RETHINKDB_V1_MAGIC: u32 = 0x34C2_BDC3;

/// Builds a `rethinkdb` wire payload from `spec` and `payload_bytes`.
pub fn build_rethinkdb_payload(
    _ctx: &WireContext<'_>,
    spec: &RethinkdbSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(112 + payload_bytes.len());
    if spec.token.is_some() || spec.queryjson.is_some() {
        let token = spec.token.unwrap_or(1);
        let q = spec.queryjson.unwrap_or("[1,[1]]").as_bytes();
        body.extend_from_slice(&token.to_le_bytes());
        body.extend_from_slice(&(q.len() as u32).to_le_bytes());
        body.extend_from_slice(q);
    } else {
        let magic = spec.magic.unwrap_or(RETHINKDB_V1_MAGIC);
        let protover = spec.protoversion.unwrap_or(0);
        let authmethod = spec.authmethod.unwrap_or("SCRAM-SHA-256");
        let user = spec.user.unwrap_or("admin");
        let mut json = String::new();
        let _ = write!(
            json,
            "{{\"protocol_version\":{protover},\"authentication_method\":\"{authmethod}\",\"authentication\":\"n,,n={user},r=nonce\"}}"
        );
        body.extend_from_slice(&magic.to_le_bytes());
        body.extend_from_slice(json.as_bytes());
        body.push(0x00);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
