//! Canon BJNP Printing/Scanning Protocol (`bjnp`) wire builder.
//!
//! Standard: Canon BJNP Protocol (UDP 8611-8614).

use crate::ast::BjnpSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Builds a `bjnp` wire payload from `spec` and `payload_bytes`.
pub fn build_bjnp_payload(
    _ctx: &WireContext<'_>,
    spec: &BjnpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let magic = spec.magic.unwrap_or("BJNP");
    let mut devtype = spec.devtype.unwrap_or(2);
    if spec.response == Some(true) {
        devtype |= 0x80;
    }
    let mut cmdcode = spec.cmdcode.unwrap_or(1);
    if spec.discover == Some(true) {
        cmdcode = 1;
    }
    if spec.printjob == Some(true) {
        cmdcode = 2;
    }
    if spec.getstatus == Some(true) {
        cmdcode = 32;
    }
    let seqno = spec.seqno.unwrap_or(0);
    let sid = spec.sessionid.unwrap_or(1);
    let data = spec.body.as_deref().unwrap_or(&[]);
    let paylen = spec.paylen.unwrap_or(data.len() as u32);
    let mut body = Vec::with_capacity(16 + data.len() + payload_bytes.len());
    for i in 0..4 {
        body.push(magic.as_bytes().get(i).copied().unwrap_or(b' '));
    }
    body.push(devtype);
    body.push(cmdcode);
    body.extend_from_slice(&[0, 0]);
    body.extend_from_slice(&seqno.to_be_bytes());
    body.extend_from_slice(&sid.to_be_bytes());
    body.extend_from_slice(&paylen.to_be_bytes());
    body.extend_from_slice(data);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
