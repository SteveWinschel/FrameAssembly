//! Fortinet FGCP Cluster Session Sync (`fgcpsess`) reverse decompiler.
//!
//! Standard: Fortinet FortiGate Cluster Protocol Session Sync (EtherType 0x8893).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `fgcpsess` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fgcpsess(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::fgcpsess::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    let magic = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let sesstype = u16::from_be_bytes(body.get(2..4)?.try_into().ok()?);
    let inner = body.get(4..)?;

    let mut tokens = String::from("fgcpsess");
    if magic != 0 {
        let _ = write!(tokens, " magic {magic}");
    }
    if sesstype != 0 {
        let _ = write!(tokens, " sesstype {sesstype}");
    }
    if inner != &def[4..]
        && let Some(last_nz) = inner.iter().rposition(|&b| b != 0)
    {
        let _ = write!(
            tokens,
            " innerip \"{}\"",
            bytes_to_hex_lower(&inner[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Fgcpsess,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
