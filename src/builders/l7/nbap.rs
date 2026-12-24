//! Node B Application Part (`nbap`) wire payload builder.
//!
//! Standard: 3GPP TS 25.433.

use crate::ast::NbapSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default APER open-type ProtocolIE container bytes.
const DEFAULT_IE: &[u8] = &[0x00, 0x00, 0x01, 0x00, 0x77, 0x40, 0x01, 0x00];

/// Builds a `nbap` wire payload from `spec` and `payload_bytes`.
pub fn build_nbap_payload(
    _ctx: &WireContext<'_>,
    spec: &NbapSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut choice = 0u8;
    let mut proccode = 19u8;
    if spec.initiating {
        choice = 0;
    }
    if spec.success {
        choice = 1;
    }
    if spec.unsuccess {
        choice = 2;
    }
    if spec.audit {
        proccode = 2;
    }
    if spec.cellsetup {
        proccode = 4;
    }
    if spec.setup {
        proccode = 4;
    }
    if spec.setupresp {
        choice = 1;
        proccode = 4;
    }
    if spec.errorind {
        proccode = 12;
    }
    if spec.reset {
        proccode = 19;
    }
    if spec.rlsetup {
        proccode = 21;
    }
    if spec.rlreconf {
        proccode = 22;
    }
    if spec.rldelete {
        proccode = 24;
    }
    if spec.resstatus {
        proccode = 29;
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
