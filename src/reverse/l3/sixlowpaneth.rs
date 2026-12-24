//! 6LoWPAN over Ethernet (0xA0ED) (`sixlowpaneth`) reverse decompiler.
//!
//! Standard: RFC 4944 / EtherType 0xA0ED.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `sixlowpaneth` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_sixlowpaneth(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::sixlowpaneth::DEFAULT_BODY;
    let dispatch = *payload.first()?;
    let lpdata = payload.get(1..).unwrap_or(&[]);
    let mut tokens = String::from("sixlowpaneth");
    push_if(&mut tokens, "dispatch", dispatch, 0x41);
    push_bytes_if(&mut tokens, "lpdata", lpdata, &def[1..]);
    Some(ProtocolDissection {
        protocol: Protocol::Sixlowpaneth,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
