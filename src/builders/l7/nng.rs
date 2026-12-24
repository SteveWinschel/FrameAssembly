//! NNG / nanomsg Scalability Protocols (SP) (`nng`) Layer 7 wire payload builder.
//!
//! Standard: nanomsg SP TCP Transport RFC (<https://raw.githubusercontent.com/nanomsg/nanomsg/master/rfc/sp-tcp-mapping-01.txt>).

use alloc::vec::Vec;

use crate::ast::NngSpec;
use crate::builders::WireContext;

/// Default zero-modifier `nng` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x00, 0x53, 0x50, 0x00, 0x00, 0x30, 0x00, 0x00];

/// Default 4-byte SP TCP handshake magic (`\x00SP\x00`).
const DEFAULT_MAGIC: &[u8] = &[0x00, 0x53, 0x50, 0x00];

/// Builds a `nng` wire payload from `spec` and `payload_bytes`.
pub fn build_nng_payload(_ctx: &WireContext<'_>, spec: &NngSpec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == NngSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let mut magic = [0u8; 4];
    let src_m = spec.spmagic.as_deref().unwrap_or(DEFAULT_MAGIC);
    let mn = src_m.len().min(4);
    magic[..mn].copy_from_slice(&src_m[..mn]);

    let msgdata = spec.msgdata.as_deref().unwrap_or(&[]);
    let extra = if msgdata.is_empty() && spec.msglen.is_none() {
        0
    } else {
        8 + msgdata.len()
    };
    let mut out = Vec::with_capacity(8 + extra + payload_bytes.len());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&spec.spproto.unwrap_or(0x0030).to_be_bytes());
    out.extend_from_slice(&spec.spreserved.unwrap_or(0).to_be_bytes());
    if extra > 0 {
        let msglen = spec.msglen.unwrap_or(msgdata.len() as u64);
        out.extend_from_slice(&msglen.to_be_bytes());
        out.extend_from_slice(msgdata);
    }
    out.extend_from_slice(payload_bytes);
    out
}
