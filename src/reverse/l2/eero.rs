//! eero Mesh Ethernet Protocol (0x9104) (`eero`) reverse decompiler.
//!
//! Standard: eero Mesh L2 (EtherType 0x9104).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect an `eero` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_eero(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    let etype = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let data = body.get(2..46)?;
    let mut tokens = String::from("eero");
    if etype != 1 {
        let _ = write!(tokens, " etype {etype}");
    }
    if let Some(last_nz) = data.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " edata \"{}\"",
            bytes_to_hex_lower(&data[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Eero,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
