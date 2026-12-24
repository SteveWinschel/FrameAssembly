//! OpenDOF Protocol Stack (`dof`) wire payload builder.
//!
//! Standard: OpenDOF / Panasonic DOF Network Protocol (UDP 3567/5567).

use alloc::vec::Vec;

use crate::ast::DofSpec;
use crate::builders::WireContext;

/// Default DNP v0 zero padding bytes.
pub(crate) const DEFAULT_PADDING: &[u8] = &[0x00; 7];

/// Builds a `dof` wire payload from `spec` and `payload_bytes`.
pub fn build_dof_payload(_ctx: &WireContext<'_>, spec: &DofSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let flagpresent = spec.flagpresent.unwrap_or(true);
    let dnpflags = spec.dnpflags.unwrap_or(0);
    let dnpseq = spec.dnpseq.unwrap_or(0);
    let srcdnpport = spec.srcdnpport.unwrap_or(0);
    let dstdnpport = spec.dstdnpport.unwrap_or(0);
    let dppversion = spec.dppversion.unwrap_or(2);
    let appid = spec.appid.unwrap_or(0);
    let opcode = spec.opcode.unwrap_or(0);

    let needs_v1 = dnpflags != 0
        || dnpseq != 0
        || srcdnpport != 0
        || dstdnpport != 0
        || dppversion != 2
        || appid != 0
        || opcode != 0;
    let dnpversion = if needs_v1 {
        spec.dnpversion.filter(|&v| v >= 1).unwrap_or(1) & 0x7f
    } else {
        spec.dnpversion.unwrap_or(0) & 0x7f
    };

    let mut body = Vec::with_capacity(24 + payload_bytes.len());
    body.push((u8::from(flagpresent) << 7) | dnpversion);

    if dnpversion >= 1 || needs_v1 {
        body.push(dnpflags);
        body.extend_from_slice(&dnpseq.to_be_bytes());
        body.extend_from_slice(&srcdnpport.to_be_bytes());
        body.extend_from_slice(&dstdnpport.to_be_bytes());
        body.push(dppversion);
        body.extend_from_slice(&appid.to_be_bytes());
        body.push(opcode);
        if let Some(pad) = &spec.padding {
            body.extend_from_slice(pad);
        }
    } else {
        let pad = spec.padding.as_deref().unwrap_or(DEFAULT_PADDING);
        body.extend_from_slice(pad);
    }

    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
