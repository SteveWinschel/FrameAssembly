//! Automatic Multicast Tunneling (AMT) (`amt`) wire builder.
//!
//! Standard: RFC 7450.

use crate::ast::AmtSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Builds a `amt` wire payload from `spec` and `payload_bytes`.
pub fn build_amt_payload(_ctx: &WireContext<'_>, spec: &AmtSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let ver = spec.version.unwrap_or(0) & 0x0F;
    let mut msgtype = spec.msgtype.unwrap_or(1) & 0x0F;
    if spec.discovery == Some(true) {
        msgtype = 1;
    }
    if spec.adv == Some(true) {
        msgtype = 2;
    }
    if spec.request == Some(true) {
        msgtype = 3;
    }
    if spec.query == Some(true) {
        msgtype = 4;
    }
    if spec.update == Some(true) {
        msgtype = 5;
    }
    if spec.data == Some(true) {
        msgtype = 6;
    }
    if spec.teardown == Some(true) {
        msgtype = 7;
    }
    let nonce = spec.nonce.unwrap_or(1);
    let pflag = spec.pflag.unwrap_or(false);
    let lflag = spec.lflag.unwrap_or(false);
    let mut body = Vec::with_capacity(12 + payload_bytes.len());
    body.push((ver << 4) | msgtype);
    body.push((u8::from(pflag) << 7) | u8::from(lflag));
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&nonce.to_be_bytes());
    if msgtype == 2
        && let Some(IpAddr::V4(v4)) = spec.relayip
    {
        body.extend_from_slice(&v4.octets());
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
