//! GSM Radio Link Protocol (via GSMTAP) (`gsmrlp`) reverse decompiler.
//!
//! Standard: 3GPP TS 24.022.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::gsmrlp::DEFAULT_BODY;
use crate::reverse::carriers::{c_be_u32, parse_gsmtap_v2, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Expected GSMTAP v2 interface type for `gsmrlp`.
const GSM_TYPE: u8 = 20;

/// Default GSMTAP v2 sub-type matching `DEFAULT_BODY`.
const DEF_SUB_TYPE: u8 = 0;

/// Attempts to dissect a `gsmrlp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gsmrlp(payload: &[u8]) -> Option<ProtocolDissection> {
    let (gsm_type, subtype, arfcn, inner) = parse_gsmtap_v2(payload)?;
    if gsm_type != GSM_TYPE || *payload.get(1)? != 4 {
        return None;
    }
    let timeslot = *payload.get(3)?;
    let framenum = c_be_u32(payload, 8)?;
    let mut tokens = String::from("gsmrlp");
    push_if(&mut tokens, "timeslot", timeslot, 0);
    push_if(&mut tokens, "arfcn", arfcn, 1);
    push_if(&mut tokens, "subtype", subtype, DEF_SUB_TYPE);
    push_if(&mut tokens, "framenum", framenum, 100);
    push_bytes_if(
        &mut tokens,
        "rawhex",
        inner,
        DEFAULT_BODY.get(16..).unwrap_or(&[]),
    );
    Some(ProtocolDissection {
        protocol: Protocol::Gsmrlp,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
