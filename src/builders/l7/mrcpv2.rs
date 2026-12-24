//! Media Resource Control Protocol v2 (`mrcpv2`) wire payload builder.
//!
//! Standard: RFC 6787.

use crate::ast::Mrcpv2Spec;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Builds a `mrcpv2` wire payload from `spec` and `payload_bytes`.
pub fn build_mrcpv2_payload(
    _ctx: &WireContext<'_>,
    spec: &Mrcpv2Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut method = "STOP";
    if spec.speak {
        method = "SPEAK";
    }
    if spec.recognize {
        method = "RECOGNIZE";
    }
    if spec.definegrammar {
        method = "DEFINE-GRAMMAR";
    }
    if spec.getparams {
        method = "GET-PARAMS";
    }
    if spec.setparams {
        method = "SET-PARAMS";
    }
    if spec.bargein {
        method = "BARGE-IN-OCCURRED";
    }
    if spec.stop {
        method = "STOP";
    }
    if let Some(m) = spec.method {
        method = m;
    }

    let reqid = spec.reqid.unwrap_or(1);
    let channelid = spec.channelid.unwrap_or("1@speechrecog");
    let body = spec.body.unwrap_or("");
    let ct_hdr = match spec.contenttype {
        Some(ct) => format!("Content-Type: {ct}\r\n"),
        None => alloc::string::String::new(),
    };
    let rest = format!(
        "Channel-Identifier: {channelid}\r\n{ct_hdr}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let start_tail = match spec.status {
        Some(st) => format!("{reqid} {st} COMPLETE"),
        None => format!("{method} {reqid}"),
    };
    let mut total_len = 9 + 2 + 1 + start_tail.len() + 2 + rest.len();
    for _ in 0..3 {
        let candidate = format!("MRCP/2.0 {total_len} {start_tail}\r\n{rest}");
        if candidate.len() == total_len {
            let mut out = Vec::with_capacity(candidate.len() + payload_bytes.len());
            out.extend_from_slice(candidate.as_bytes());
            if !payload_bytes.is_empty() {
                out.extend_from_slice(payload_bytes);
            }
            return out;
        }
        total_len = candidate.len();
    }
    let final_msg = format!("MRCP/2.0 {total_len} {start_tail}\r\n{rest}");
    let mut out = Vec::with_capacity(final_msg.len() + payload_bytes.len());
    out.extend_from_slice(final_msg.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
