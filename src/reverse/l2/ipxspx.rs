//! Novell Sequenced Packet Exchange (SPX) (`ipxspx`) reverse decompiler.
//!
//! Standard: Novell IPX/SPX (EtherType 0x8137, IPX Packet Type 5).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ipxspx` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipxspx(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::ipxspx::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ipxspx,
            tokens: String::from("ipxspx"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
