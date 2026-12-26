//! Open vSwitch Database Management (OVSDB) (`ovsdb`) Layer 7 wire payload builder.
//!
//! Standard: RFC 7047 (<https://datatracker.ietf.org/doc/html/rfc7047>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OvsdbSpec;
use crate::builders::WireContext;

/// Builds a `ovsdb` wire payload from `spec` and `payload_bytes`.
pub fn build_ovsdb_payload(
    _ctx: &WireContext<'_>,
    spec: &OvsdbSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let rpcid = spec.rpcid.unwrap_or(1);
    let mut json = String::new();
    if let Some(err) = spec.error {
        let _ = write!(json, "{{\"result\":null,\"error\":{err},\"id\":{rpcid}}}");
    } else if let Some(res) = spec.result {
        let _ = write!(json, "{{\"result\":{res},\"error\":null,\"id\":{rpcid}}}");
    } else {
        let method = spec.method.unwrap_or("list_dbs");
        if let Some(params) = spec.params {
            let _ = write!(
                json,
                "{{\"method\":\"{method}\",\"params\":{params},\"id\":{rpcid}}}"
            );
        } else if let Some(db) = spec.dbname {
            let _ = write!(
                json,
                "{{\"method\":\"{method}\",\"params\":[\"{db}\"],\"id\":{rpcid}}}"
            );
        } else {
            let _ = write!(
                json,
                "{{\"method\":\"{method}\",\"params\":[],\"id\":{rpcid}}}"
            );
        }
    }
    let mut out = Vec::with_capacity(json.len() + payload_bytes.len());
    out.extend_from_slice(json.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
