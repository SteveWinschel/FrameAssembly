//! Xerox XNS Sequenced Packet Protocol (SPP) (`xnsspp`) reverse decompiler.
//!
//! Standard: Xerox Network Systems SPP (EtherType 0x0600, IDP Packet Type 5).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `xnsspp` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_xnsspp(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::xnsspp::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(..30) != def.get(..30)
        || body.get(31) != def.get(31)
        || body.get(36..) != def.get(36..)
    {
        return None;
    }
    let connctrl = *body.get(30)?;
    let srcconn = u16::from_be_bytes(body.get(32..34)?.try_into().ok()?);
    let dstconn = u16::from_be_bytes(body.get(34..36)?.try_into().ok()?);

    let mut tokens = String::from("xnsspp");
    push_if(&mut tokens, "connctrl", connctrl, 0);
    push_if(&mut tokens, "srcconn", srcconn, 0);
    push_if(&mut tokens, "dstconn", dstconn, 512);
    Some(ProtocolDissection {
        protocol: Protocol::Xnsspp,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
