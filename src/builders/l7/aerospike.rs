//! Aerospike Wire Protocol (`aerospike`) Layer 7 wire payload builder.
//!
//! Standard: Aerospike Wire Protocol Docs (<https://github.com/aerospike/aerospike-server>).

use alloc::vec::Vec;

use crate::ast::AerospikeSpec;
use crate::builders::WireContext;

/// Builds an `aerospike` wire payload from `spec` and `payload_bytes`.
pub fn build_aerospike_payload(
    _ctx: &WireContext<'_>,
    spec: &AerospikeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let asver = spec.asver.unwrap_or(2);
    let astype = spec.astype.unwrap_or(1);
    let mut body = Vec::new();
    match astype {
        1 => body.extend_from_slice(spec.info.unwrap_or("version").as_bytes()),
        3 => {
            if let Some(raw) = spec.body.as_deref()
                && !raw.is_empty()
            {
                body.extend_from_slice(raw);
            } else {
                body.push(spec.hdrsz.unwrap_or(22));
                body.push(spec.info1.unwrap_or(0));
                body.push(spec.info2.unwrap_or(0));
                body.push(0); // info3
                body.push(0); // unused
                body.push(spec.resultcode.unwrap_or(0));
                body.resize(22, 0);
                if let Some(ns) = spec.namespace
                    && !ns.is_empty()
                {
                    let nb = ns.as_bytes();
                    body.extend_from_slice(&(nb.len() as u32 + 1).to_be_bytes());
                    body.push(0); // AS_FIELD_NAMESPACE
                    body.extend_from_slice(nb);
                }
            }
        }
        _ => {
            if let Some(raw) = spec.body.as_deref() {
                body.extend_from_slice(raw);
            }
        }
    }
    let sz_be = (body.len() as u64).to_be_bytes();
    let mut out = Vec::with_capacity(8 + body.len() + payload_bytes.len());
    out.push(asver);
    out.push(astype);
    out.extend_from_slice(&sz_be[2..8]);
    out.extend_from_slice(&body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
