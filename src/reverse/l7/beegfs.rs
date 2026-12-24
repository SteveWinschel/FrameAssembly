//! BeeGFS NetMessage Protocol (`beegfs`) reverse decompiler.
//!
//! Standard: BeeGFS Open-Source NetMessage Header (<https://git.beegfs.com/pub/v7>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `beegfs` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_beegfs(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::beegfs::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Beegfs,
            tokens: String::from("beegfs"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
