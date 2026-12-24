//! NTRIP v1/v2 GNSS Corrections (`ntrip`) reverse decompiler.
//!
//! Standard: RTCM 10410.1 NTRIP v2 (<https://igs.bkg.bund.de/root_ftp/NTRIP/documentation/NtripDocumentation.pdf>).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect a `ntrip` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ntrip(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l7::ntrip::DEFAULT_BODY;
    if payload.starts_with(def) {
        return Some(ProtocolDissection {
            protocol: Protocol::Ntrip,
            tokens: String::from("ntrip"),
            residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
            explicit_transport: None,
        });
    }
    None
}
