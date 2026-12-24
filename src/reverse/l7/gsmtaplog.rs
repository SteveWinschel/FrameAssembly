//! Osmocom GSMTAP Log (`gsmtaplog`) reverse decompiler.
//!
//! Standard: libosmocore GSMTAP_TYPE_OSMOCORE_LOG.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::builders::l7::gsmtaplog::DEFAULT_BODY;
use crate::reverse::carriers::{c_be_u32, parse_gsmtap_v2, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Expected GSMTAP v2 interface type for `gsmtaplog`.
const GSM_TYPE: u8 = 16;

/// Default GSMTAP v2 sub-type matching `DEFAULT_BODY`.
const DEF_SUB_TYPE: u8 = 0;

/// Attempts to dissect a `gsmtaplog` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gsmtaplog(payload: &[u8]) -> Option<ProtocolDissection> {
    let (gsm_type, subtype, arfcn, inner) = parse_gsmtap_v2(payload)?;
    if gsm_type != GSM_TYPE || *payload.get(1)? != 4 {
        return None;
    }
    let timeslot = *payload.get(3)?;
    let framenum = c_be_u32(payload, 8)?;
    let mut tokens = String::from("gsmtaplog");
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
        protocol: Protocol::Gsmtaplog,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
