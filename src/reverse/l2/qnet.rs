//! QNX6 QNET LWL4 Protocol (0x8204) (`qnet`) reverse decompiler.
//!
//! Standard: QNX Neutrino QNET Ethernet LWL4 (EtherType 0x8204).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower};

/// Attempts to dissect a `qnet` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_qnet(payload: &[u8]) -> Option<ProtocolDissection> {
    let body = payload.get(..46)?;
    let ver = body[0];
    let flags = body[1];
    let data = body.get(2..46)?;
    let mut tokens = String::from("qnet");
    if ver != 1 {
        let _ = write!(tokens, " ver {ver}");
    }
    if flags != 0 {
        let _ = write!(tokens, " flags {flags}");
    }
    if let Some(last_nz) = data.iter().rposition(|&b| b != 0) {
        let _ = write!(
            tokens,
            " lwl4data \"{}\"",
            bytes_to_hex_lower(&data[..=last_nz])
        );
    }
    Some(ProtocolDissection {
        protocol: Protocol::Qnet,
        tokens,
        residual_payload: payload.get(46..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
