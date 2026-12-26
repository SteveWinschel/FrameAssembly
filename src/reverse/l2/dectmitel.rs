//! Aastra/Mitel DECT-over-Ethernet (0xA000) (`dectmitel`) reverse decompiler.
//!
//! Standard: Mitel DECT-over-Ethernet (EtherType 0xA000).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `dectmitel` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dectmitel(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    let mut tokens = String::from("dectmitel");
    if let Some(last_nz) = body.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " dectdata \"{}\"",
            bytes_to_hex_lower(&body[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Dectmitel,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
