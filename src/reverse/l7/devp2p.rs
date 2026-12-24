//! Ethereum devp2p RLPx (`devp2p`) reverse decompiler.
//!
//! Standard: Ethereum devp2p RLPx Spec (<https://github.com/ethereum/devp2p/blob/master/rlpx.md>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `devp2p` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_devp2p(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::devp2p::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Devp2p,
            tokens: String::from("devp2p"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
