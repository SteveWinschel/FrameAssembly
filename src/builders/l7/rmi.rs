//! Java Remote Method Invocation (JRMI) (`rmi`) wire payload builder.
//!
//! Standard: Oracle Java RMI Wire Protocol (JRMI, IANA TCP 1099).

use alloc::vec::Vec;

use crate::ast::RmiSpec;
use crate::builders::WireContext;

/// Default zero-modifier `rmi` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x4a, 0x52, 0x4d, 0x49, 0x00, 0x02, 0x4b];

/// Builds an `rmi` wire payload from `spec` and `payload_bytes`.
pub fn build_rmi_payload(
    _ctx: &WireContext<'_>,
    spec: &RmiSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == RmiSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let rmiver = spec.rmiver.unwrap_or(2);
    let rmiproto = if spec.singleop {
        0x4c
    } else if spec.multiplex {
        0x4d
    } else if spec.streamproto {
        0x4b
    } else {
        spec.rmiproto.unwrap_or(0x4b)
    };

    let mut out = Vec::with_capacity(32 + payload_bytes.len());
    out.extend_from_slice(b"JRMI");
    out.extend_from_slice(&rmiver.to_be_bytes());
    out.push(rmiproto);

    if spec.endpoint.is_some() || spec.endport.is_some() {
        let ep = spec.endpoint.unwrap_or("").as_bytes();
        out.extend_from_slice(&(ep.len() as u16).to_be_bytes());
        out.extend_from_slice(ep);
        out.extend_from_slice(&spec.endport.unwrap_or(0).to_be_bytes());
    }

    if spec.msgop.is_some()
        || spec.sermagic.is_some()
        || spec.server.is_some()
        || spec.objid.is_some()
        || spec.serdata.is_some()
    {
        out.push(spec.msgop.unwrap_or(0x50));
        if spec.sermagic.is_some()
            || spec.server.is_some()
            || spec.objid.is_some()
            || spec.serdata.is_some()
        {
            out.extend_from_slice(&spec.sermagic.unwrap_or(0xaced).to_be_bytes());
            out.extend_from_slice(&spec.server.unwrap_or(5).to_be_bytes());
            out.extend_from_slice(&spec.objid.unwrap_or(0).to_be_bytes());
            if let Some(ref data) = spec.serdata {
                out.extend_from_slice(data);
            }
        }
    }

    out.extend_from_slice(payload_bytes);
    out
}
