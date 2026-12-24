//! ZVT Kassenschnittstelle (German POS EFT) (`zvt`) reverse decompiler.
//!
//! Standard: ZVT Protocol Specification v13.10 (Electronic Cash Terminal Interface).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Default ZVT APDU data bytes (4 zero bytes).
const DEFAULT_DATA: &[u8] = &[0u8; 4];

/// Attempts to dissect a `zvt` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zvt(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let ccrc = *payload.first()?;
    if !matches!(ccrc, 0x04 | 0x05 | 0x06 | 0x80 | 0x84) {
        return None;
    }
    let aprc = *payload.get(1)?;
    let length = usize::from(*payload.get(2)?);
    let end = 3usize.checked_add(length)?;
    let data = payload.get(3..end)?;
    let residual = payload.get(end..)?;

    let mut tokens = String::from("zvt");
    push_if(&mut tokens, "ccrc", ccrc, 6);
    push_if(&mut tokens, "aprc", aprc, 0);
    push_bytes_if(&mut tokens, "data", data, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Zvt,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
