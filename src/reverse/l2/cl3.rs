//! CableLabs Layer-3 Protocol (CL3, 0xB4E3) (`cl3`) reverse decompiler.
//!
//! Standard: CableLabs Dual-Channel Wi-Fi CL3 (EtherType 0xB4E3).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `cl3` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cl3(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::cl3::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    let version = (body[0] >> 4) & 0x0F;
    let cmd = body[1];
    if (body[0] & 0x0F) != 1 {
        return None;
    }
    let mut tokens = String::from("cl3");
    if version != 1 {
        let _ = write!(tokens, " version {version}");
    }
    if cmd != 0 {
        let _ = write!(tokens, " cmd {cmd}");
    }
    if body.get(2..) != def.get(2..) {
        let data = body.get(2..)?;
        if let Some(last_nz) = data.iter().rposition(|&b| b != 0) {
            let _ = write!(
                tokens,
                " cl3data \"{}\"",
                bytes_to_hex_lower(&data[..=last_nz])
            );
        }
    }
    Some(ProtocolDissection {
        protocol: Protocol::Cl3,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
