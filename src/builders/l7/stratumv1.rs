//! Stratum v1 Mining JSON-RPC (`stratumv1`) Layer 7 wire payload builder.
//!
//! Standard: Stratum v1 Protocol Spec (<https://en.bitcoin.it/wiki/Stratum_mining_protocol>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Stratumv1Spec;
use crate::builders::WireContext;

/// Default zero-modifier `stratumv1` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x7B, 0x22, 0x69, 0x64, 0x22, 0x3A, 0x31, 0x2C, 0x22, 0x6D, 0x65, 0x74, 0x68, 0x6F, 0x64, 0x22,
    0x3A, 0x22, 0x6D, 0x69, 0x6E, 0x69, 0x6E, 0x67, 0x2E, 0x73, 0x75, 0x62, 0x73, 0x63, 0x72, 0x69,
    0x62, 0x65, 0x22, 0x2C, 0x22, 0x70, 0x61, 0x72, 0x61, 0x6D, 0x73, 0x22, 0x3A, 0x5B, 0x22, 0x6D,
    0x69, 0x6E, 0x65, 0x72, 0x2F, 0x31, 0x2E, 0x30, 0x22, 0x5D, 0x7D, 0x0A,
];

/// Unescapes a `.frasm` string modifier value.
fn dec(raw: &str) -> String {
    crate::parser::unescape_string(raw).unwrap_or_else(|_| String::from(raw))
}

/// Builds a `stratumv1` wire payload from `spec` and `payload_bytes`.
pub fn build_stratumv1_payload(
    _ctx: &WireContext<'_>,
    spec: &Stratumv1Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == Stratumv1Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let id = spec.rpcid.unwrap_or(1);
    let mut line = String::with_capacity(96);
    if let Some(res) = spec.result.map(dec) {
        let _ = writeln!(line, "{{\"id\":{id},\"result\":{res},\"error\":null}}");
    } else {
        let default_method = if spec.jobid.is_some() {
            "mining.submit"
        } else if spec.worker.is_some() {
            "mining.authorize"
        } else {
            "mining.subscribe"
        };
        let method = spec
            .method
            .map(dec)
            .unwrap_or_else(|| String::from(default_method));
        let params = if let Some(p) = spec.params.map(dec) {
            p
        } else if method == "mining.submit" {
            let w = spec.worker.map(dec).unwrap_or_default();
            let j = spec.jobid.map(dec).unwrap_or_default();
            alloc::format!("[\"{w}\",\"{j}\"]")
        } else if method == "mining.authorize" {
            let w = spec.worker.map(dec).unwrap_or_default();
            alloc::format!("[\"{w}\",\"x\"]")
        } else {
            let ua = spec
                .useragent
                .map(dec)
                .unwrap_or_else(|| String::from("miner/1.0"));
            alloc::format!("[\"{ua}\"]")
        };
        let _ = writeln!(
            line,
            "{{\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}"
        );
    }

    let mut out = Vec::with_capacity(line.len() + payload_bytes.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
