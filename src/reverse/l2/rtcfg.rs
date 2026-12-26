//! RTnet Real-Time Configuration Protocol (0x9022) (`rtcfg`) reverse decompiler.
//!
//! Standard: RTnet RTcfg (EtherType 0x9022).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, push_if};

/// Attempts to dissect a `rtcfg` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_rtcfg(payload: &[u8]) -> Option<ProtocolDissection> {
    let b0 = *payload.first()?;
    let version = (b0 >> 5) & 0x07;
    let msgtype = b0 & 0x1F;
    if msgtype > 15 {
        return None;
    }
    let def = crate::builders::l2::rtcfg::DEFAULT_BODY;
    let mut tokens = String::from("rtcfg");
    push_if(&mut tokens, "msgtype", msgtype, 1);
    push_if(&mut tokens, "version", version, 0);
    let residual_payload = if payload.len() >= def.len()
        && payload
            .get(1..def.len())
            .is_some_and(|s| s.iter().all(|&b| b == 0))
    {
        payload.get(def.len()..).unwrap_or(&[]).to_vec()
    } else {
        let rtdata = payload.get(1..).unwrap_or(&[]);
        let _ = write!(tokens, " rtdata \"{}\"", bytes_to_hex_lower(rtdata));
        Vec::new()
    };
    Some(ProtocolDissection {
        protocol: Protocol::Rtcfg,
        tokens,
        residual_payload,
        explicit_transport: None,
    })
}
