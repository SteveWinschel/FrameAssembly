//! IEEE 802.2 LLC / SNAP Raw Fallback (`llc`) reverse decompiler.
//!
//! Standard: IEEE 802.2 / ISO/IEC 8802-2 (802.3 length <= 1500 or EtherType 0x8870).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::c_be_u16;
use crate::reverse::{bytes_to_hex_lower, push_if};

/// Dissects an IEEE 802.3 length-framed 802.2 LLC/SNAP frame into canonical `llc` `.frasm` tokens.
pub(crate) fn dissect_llc(length_field: u16, payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 3 {
        return None;
    }
    let eff_len = usize::from(length_field).min(payload.len()).max(3);
    let dsap = *payload.first()?;
    let ssap = *payload.get(1)?;
    let ctrl = *payload.get(2)?;
    let mut tokens = String::from("llc");
    push_if(&mut tokens, "dsap", dsap, 0);
    push_if(&mut tokens, "ssap", ssap, 0);
    push_if(&mut tokens, "ctrl", ctrl, 3);
    let mut hdr_end = 3usize;
    if dsap == 0xAA && ssap == 0xAA && payload.len() >= 8 {
        let oui = payload.get(3..6)?;
        if oui != [0, 0, 0] {
            let _ = write!(tokens, " oui \"{}\"", bytes_to_hex_lower(oui));
        }
        let pid = c_be_u16(payload, 6)?;
        if pid != 0x88B5 {
            let _ = write!(tokens, " pid 0x{pid:04x}");
        }
        hdr_end = 8;
    }
    let residual = if dsap == 0
        && ssap == 0
        && ctrl == 3
        && length_field == 0x0014
        && (payload == crate::builders::l2::llc::DEFAULT_BODY
            || payload == &crate::builders::l2::llc::DEFAULT_BODY[..20])
    {
        alloc::vec::Vec::new()
    } else if eff_len > hdr_end {
        payload.get(hdr_end..eff_len).unwrap_or(&[]).to_vec()
    } else {
        alloc::vec::Vec::new()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Llc,
        tokens,
        residual_payload: residual,
        explicit_transport: None,
    })
}
