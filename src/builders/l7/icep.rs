//! ZeroC IceP (`icep`) Layer 7 wire payload builder.
//!
//! Standard: ZeroC Ice Protocol Specification (IceP, TCP/UDP 4061).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::IcepSpec;
use crate::builders::WireContext;

/// Appends a ZeroC Ice size-prefixed UTF-8 string.
fn push_ice_str(out: &mut Vec<u8>, raw: Option<&str>) {
    let dec = match raw {
        Some(s) => crate::parser::unescape_string(s).unwrap_or_else(|_| String::from(s)),
        None => String::new(),
    };
    let bytes = dec.as_bytes();
    if bytes.len() < 255 {
        out.push(u8::try_from(bytes.len()).unwrap_or(0));
    } else {
        out.push(0xFF);
        out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_le_bytes());
    }
    out.extend_from_slice(bytes);
}

/// Builds an `icep` wire payload from `spec` and `payload_bytes`.
pub fn build_icep_payload(
    _ctx: &WireContext<'_>,
    spec: &IcepSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let protomajor = spec.protomajor.unwrap_or(1);
    let protominor = spec.protominor.unwrap_or(0);
    let encmajor = spec.encmajor.unwrap_or(1);
    let encminor = spec.encminor.unwrap_or(0);
    let has_req = spec.reqid.is_some()
        || spec.idname.is_some()
        || spec.operation.is_some()
        || spec.opmode.is_some();
    let msgtype = spec.msgtype.unwrap_or(if has_req { 0 } else { 3 });
    let compression = spec.compression.unwrap_or(0);

    let mut req_body = Vec::new();
    if has_req || msgtype == 0 {
        let reqid = spec.reqid.unwrap_or(1);
        req_body.extend_from_slice(&reqid.to_le_bytes());
        push_ice_str(&mut req_body, spec.idname);
        req_body.push(0x00); // Identity.category = ""
        req_body.push(0x00); // facet = []
        push_ice_str(&mut req_body, spec.operation);
        req_body.push(spec.opmode.unwrap_or(0));
        req_body.push(0x00); // context = {}
        req_body.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0x01, 0x00]); // empty params encapsulation
    }

    let size = u32::try_from(14usize.saturating_add(req_body.len())).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(14 + req_body.len() + payload_bytes.len());
    out.extend_from_slice(b"IceP");
    out.push(protomajor);
    out.push(protominor);
    out.push(encmajor);
    out.push(encminor);
    out.push(msgtype);
    out.push(compression);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&req_body);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
