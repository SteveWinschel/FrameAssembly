//! Message Session Relay Protocol (`msrp`) wire payload builder.
//!
//! Standard: RFC 4975.

use crate::ast::MsrpSpec;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Builds a `msrp` wire payload from `spec` and `payload_bytes`.
pub fn build_msrp_payload(
    _ctx: &WireContext<'_>,
    spec: &MsrpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let txid = spec.txid.unwrap_or("d93m");
    let topath = spec.topath.unwrap_or("msrp://bob.example:2855/s;tcp");
    let frompath = spec.frompath.unwrap_or("msrp://alice.example:2855/s;tcp");
    let msgid = spec.msgid.unwrap_or("1234");
    let contenttype = spec.contenttype.unwrap_or("text/plain");
    let body = spec.body.unwrap_or("hello");
    let contflag = spec.contflag.unwrap_or("$");

    let start_line = if let Some(status) = spec.status {
        let reason = spec.reason.unwrap_or("OK");
        format!("MSRP {txid} {status} {reason}\r\n")
    } else {
        let method = if spec.report {
            "REPORT"
        } else if spec.auth {
            "AUTH"
        } else {
            let _ = spec.send;
            "SEND"
        };
        format!("MSRP {txid} {method}\r\n")
    };
    let blen = body.len();
    let msg = format!(
        "{start_line}To-Path: {topath}\r\nFrom-Path: {frompath}\r\nMessage-ID: {msgid}\r\nByte-Range: 1-{blen}/{blen}\r\nContent-Type: {contenttype}\r\n\r\n{body}\r\n-------{txid}{contflag}\r\n"
    );
    let mut out = Vec::with_capacity(msg.len() + payload_bytes.len());
    out.extend_from_slice(msg.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
