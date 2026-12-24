//! M2 Application Protocol (`m2ap`) wire payload builder.
//!
//! Standard: 3GPP TS 36.443.

use crate::ast::M2apSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default APER open-type ProtocolIE container bytes.
const DEFAULT_IE: &[u8] = &[];

/// Builds a `m2ap` wire payload from `spec` and `payload_bytes`.
pub fn build_m2ap_payload(
    _ctx: &WireContext<'_>,
    spec: &M2apSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut choice = 0u8;
    let mut proccode = 0u8;
    if spec.initiating {
        choice = 0;
    }
    if spec.success {
        choice = 1;
    }
    if spec.unsuccess {
        choice = 2;
    }
    if spec.sessionstart {
        proccode = 0;
    }
    if spec.sessionstop {
        proccode = 1;
    }
    if spec.schedinfo {
        proccode = 2;
    }
    if spec.errorind {
        proccode = 3;
    }
    if spec.reset {
        proccode = 4;
    }
    if spec.m2setup {
        proccode = 7;
    }
    if spec.setup {
        proccode = 7;
    }
    if spec.setupresp {
        choice = 1;
        proccode = 7;
    }
    if spec.enbupd {
        proccode = 8;
    }
    if spec.mceupd {
        proccode = 9;
    }
    if let Some(p) = spec.proccode {
        proccode = p;
    }
    let crit = match spec.criticality {
        Some("ignore") => 1u8,
        Some("notify") => 2u8,
        _ => 0u8,
    };
    let container = if let Some(ref raw) = spec.iebytes {
        raw.clone()
    } else {
        DEFAULT_IE.to_vec()
    };
    let mut body = Vec::with_capacity(5 + container.len() + payload_bytes.len());
    body.push(choice << 5);
    body.push(proccode);
    body.push(crit << 6);
    if container.len() < 0x80 {
        body.push(container.len() as u8);
    } else {
        let capped = container.len().min(0x3FFF);
        body.push(0x80 | ((capped >> 8) as u8));
        body.push((capped & 0xFF) as u8);
        body.extend_from_slice(&container[..capped]);
        if !payload_bytes.is_empty() {
            body.extend_from_slice(payload_bytes);
        }
        return body;
    }
    body.extend_from_slice(&container);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
