//! AUTOSAR PDU Transport (`pdutransport`) reverse decompiler.
//!
//! Standard: AUTOSAR Specification of Socket Adaptor / PDU Transport.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default AUTOSAR PDU payload bytes.
const DEFAULT_DATA: &[u8] = &[0x01, 0x02, 0x03, 0x04];

/// Attempts to dissect a `pdutransport` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_pdutransport(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 8 {
        return None;
    }
    let pduid = c_be_u32(payload, 0)?;
    let length = usize::try_from(c_be_u32(payload, 4)?).ok()?;
    let end = 8usize.checked_add(length)?;
    let data = payload.get(8..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("pdutransport");
    push_if(&mut tokens, "pduid", pduid, 1);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Pdutransport,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
