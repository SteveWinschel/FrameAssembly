//! ENEA LINX Inter-Process Communication (0x8911) (`linx`) reverse decompiler.
//!
//! Standard: ENEA LINX Ethernet CM (EtherType 0x8911).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `linx` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_linx(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    let hdrword = u16::from_be_bytes(body.get(0..2)?.try_into().ok()?);
    let data = body.get(2..46)?;
    let mut tokens = String::from("linx");
    if hdrword != 0 {
        let _ = write!(tokens, " hdrword {hdrword}");
    }
    if let Some(last_nz) = data.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " linxdata \"{}\"",
            bytes_to_hex_lower(&data[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Linx,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
