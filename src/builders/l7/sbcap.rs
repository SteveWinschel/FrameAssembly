//! SBc Application Part (`sbcap`) wire payload builder.
//!
//! Standard: 3GPP TS 29.168.

use crate::ast::SbcapSpec;
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Default APER open-type ProtocolIE container bytes.
const DEFAULT_IE: &[u8] = &[];

/// Appends one APER-style ProtocolIE entry `(id, criticality=ignore, len, value)` to `out`.
fn push_ie(out: &mut Vec<u8>, id: u16, val: &[u8]) {
    let take = val.len().min(255);
    out.extend_from_slice(&id.to_be_bytes());
    out.push(0x40);
    out.push(take as u8);
    out.extend_from_slice(&val[..take]);
}

/// Builds a `sbcap` wire payload from `spec` and `payload_bytes`.
pub fn build_sbcap_payload(
    _ctx: &WireContext<'_>,
    spec: &SbcapSpec<'_>,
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
    if spec.setup {
        proccode = 0;
    }
    if spec.setupresp {
        choice = 1;
        proccode = 0;
    }
    if spec.writereplace {
        proccode = 0;
    }
    if spec.stopwarning {
        proccode = 1;
    }
    if spec.pwsrestart {
        proccode = 2;
    }
    if spec.pwscancel {
        proccode = 3;
    }
    if spec.reset {
        proccode = 4;
    }
    if spec.errorind {
        proccode = 5;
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
        let mut ie_buf = Vec::new();
        let mut ie_count = 0u8;
        if let Some(v) = spec.msgid {
            push_ie(&mut ie_buf, 5, &v.to_be_bytes());
            ie_count += 1;
        }
        if let Some(v) = spec.serialnum {
            push_ie(&mut ie_buf, 11, &v.to_be_bytes());
            ie_count += 1;
        }
        if ie_count > 0 {
            let mut out = Vec::with_capacity(3 + ie_buf.len());
            out.extend_from_slice(&[0x00, 0x00, ie_count]);
            out.extend_from_slice(&ie_buf);
            out
        } else {
            DEFAULT_IE.to_vec()
        }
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
