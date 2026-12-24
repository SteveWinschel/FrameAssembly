//! VMware ESXi Heartbeat (`vmwarehb`) reverse decompiler.
//!
//! Standard: VMware vSphere/ESXi Heartbeat UDP 902 (Wireshark packet-vmware-hb.c).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `vmwarehb` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_vmwarehb(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::vmwarehb::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Vmwarehb,
            tokens: String::from("vmwarehb"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
