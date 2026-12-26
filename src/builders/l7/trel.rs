//! Thread Radio Encapsulation Link (TREL) (`trel`) Layer 7 wire payload builder.
//!
//! Standard: Thread 1.3+ TREL Specification (openthread.io).

use alloc::vec::Vec;

use crate::ast::TrelSpec;
use crate::builders::WireContext;

/// Default zero-modifier `trel` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Default 8-byte extended source MAC address preserved in `DEFAULT_BODY`.
const DEFAULT_SRC: &[u8] = &[0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];

/// Default 24-byte zero encapsulated frame preserved in `DEFAULT_BODY`.
const DEFAULT_DATA: &[u8] = &[0u8; 24];

/// Builds a `trel` wire payload from `spec` and `payload_bytes`.
pub fn build_trel_payload(
    _ctx: &WireContext<'_>,
    spec: &TrelSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == TrelSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let version = spec.version.unwrap_or(0) & 0x07;
    let ackreq = spec.ackreq.unwrap_or(false);
    let default_type = if spec.dstaddr.is_some() { 1 } else { 0 };
    let ptype = spec.r#type.unwrap_or(default_type) & 0x03;
    let mut src = [0u8; 8];
    let sb = spec.srcaddr.as_deref().unwrap_or(DEFAULT_SRC);
    let sn = sb.len().min(8);
    src[..sn].copy_from_slice(&sb[..sn]);
    let data = spec.data.as_deref().unwrap_or(DEFAULT_DATA);

    let has_dst = ptype == 1 || ptype == 2 || spec.dstaddr.is_some();
    let mut out =
        Vec::with_capacity(16 + if has_dst { 8 } else { 0 } + data.len() + payload_bytes.len());
    out.push((version << 5) | (u8::from(ackreq) << 2) | ptype);
    out.push(spec.channel.unwrap_or(1));
    out.extend_from_slice(&spec.panid.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&spec.packetno.unwrap_or(1).to_be_bytes());
    out.extend_from_slice(&src);
    if has_dst {
        let mut dst = [0u8; 8];
        if let Some(db) = spec.dstaddr.as_deref() {
            let dn = db.len().min(8);
            dst[..dn].copy_from_slice(&db[..dn]);
        }
        out.extend_from_slice(&dst);
    }
    out.extend_from_slice(data);
    out.extend_from_slice(payload_bytes);
    out
}
