//! Open Control Protocol (OCP.1 / AES70) (`ocp1`) wire payload builder.
//!
//! Standard: AES70-3 OCP.1 (TCP/UDP `65000`).

use crate::ast::Ocp1Spec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Parses an OCP.1 message type keyword or numeric byte.
fn parse_msgtype(val: &str) -> u8 {
    match val {
        "cmdnoresp" => 0,
        "cmdresp" => 1,
        "notification" => 2,
        "response" => 3,
        "keepalive" => 4,
        other => other.parse::<u8>().unwrap_or(4),
    }
}

/// Builds an `ocp1` wire payload from `spec` and `payload_bytes`.
pub fn build_ocp1_payload(
    _ctx: &WireContext<'_>,
    spec: &Ocp1Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let syncval = spec.syncval.unwrap_or(0x3B);
    let version = spec.version.unwrap_or(1);
    let msgtype = spec.msgtype.map_or(4, parse_msgtype);
    let msgcount = spec.msgcount.unwrap_or(1);
    let data = spec.data.as_deref().unwrap_or(&[]);

    let mut body = Vec::with_capacity(12 + data.len());
    if msgtype == 4 {
        if let Some(hbms) = spec.heartbeatms.filter(|&v| v != 0) {
            body.extend_from_slice(&hbms.to_be_bytes());
        } else {
            body.extend_from_slice(&spec.heartbeat.unwrap_or(1000).to_be_bytes());
        }
    } else {
        let pdu_len = 8usize.saturating_add(data.len()) as u32;
        body.extend_from_slice(&pdu_len.to_be_bytes());
        body.extend_from_slice(&spec.targetono.unwrap_or(1).to_be_bytes());
        body.extend_from_slice(&spec.methodlevel.unwrap_or(1).to_be_bytes());
        body.extend_from_slice(&spec.methodidx.unwrap_or(1).to_be_bytes());
        body.extend_from_slice(data);
    }

    let size_after_sync = 9usize.saturating_add(body.len()) as u32;
    let mut out = Vec::with_capacity(1 + size_after_sync as usize + payload_bytes.len());
    out.push(syncval);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&size_after_sync.to_be_bytes());
    out.push(msgtype);
    out.extend_from_slice(&msgcount.to_be_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
