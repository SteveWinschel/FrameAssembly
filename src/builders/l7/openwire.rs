//! Apache ActiveMQ OpenWire (`openwire`) Layer 7 wire payload builder.
//!
//! Standard: Apache ActiveMQ OpenWire v12 Wire Format Specification.

use alloc::vec::Vec;

use crate::ast::OpenwireSpec;
use crate::builders::WireContext;

/// Builds a `openwire` wire payload from `spec` and `payload_bytes`.
pub fn build_openwire_payload(
    _ctx: &WireContext<'_>,
    spec: &OpenwireSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut magic = [b' '; 8];
    let mb = spec.magic.unwrap_or("ActiveMQ").as_bytes();
    let mn = mb.len().min(8);
    magic[..mn].copy_from_slice(&mb[..mn]);
    let has_ext = spec.cmdid.is_some()
        || spec.respreq.is_some()
        || spec.corrid.is_some()
        || spec.tight.is_some()
        || spec.cache.is_some()
        || spec.data.is_some();
    let data = spec.data.as_deref().unwrap_or(&[]);
    let length = spec.length.unwrap_or(if has_ext {
        (21 + data.len()) as u32
    } else {
        12
    });
    let mut body =
        Vec::with_capacity(17 + if has_ext { 9 + data.len() } else { 0 } + payload_bytes.len());
    body.extend_from_slice(&length.to_be_bytes());
    body.push(spec.command.unwrap_or(1));
    body.extend_from_slice(&magic);
    body.extend_from_slice(&spec.version.unwrap_or(12).to_be_bytes());
    if has_ext {
        body.extend_from_slice(&spec.cmdid.unwrap_or(0).to_be_bytes());
        let flags = u8::from(spec.respreq.unwrap_or(false))
            | (u8::from(spec.tight.unwrap_or(false)) << 1)
            | (u8::from(spec.cache.unwrap_or(false)) << 2);
        body.push(flags);
        body.extend_from_slice(&spec.corrid.unwrap_or(0).to_be_bytes());
        body.extend_from_slice(data);
    }
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
