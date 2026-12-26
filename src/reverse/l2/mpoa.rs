//! ATM MPOA over Ethernet (0x884C) (`mpoa`) reverse decompiler.
//!
//! Standard: ATM Forum AF-MPOA-0087 (EtherType 0x884C).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect an `mpoa` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_mpoa(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    let tag = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let data = body.get(2..46)?;
    let mut tokens = String::from("mpoa");
    if tag != 1 {
        let _ = write!(tokens, " tag {tag}");
    }
    if let Some(last_nz) = data.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " mpoadata \"{}\"",
            bytes_to_hex_lower(&data[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Mpoa,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
