//! B.A.T.M.A.N. Layer 3 Gateway Tunnel (`batgw`) reverse decompiler.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 GW Tunnel (UDP 4306).

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bytes_if;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `batgw` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_batgw(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l3::batgw::DEFAULT_BODY;
    let gwtype = *payload.first()?;
    let inner = payload.get(1..).unwrap_or(&[]);
    let mut tokens = String::from("batgw");
    push_if(&mut tokens, "gwtype", gwtype, 1);
    push_bytes_if(&mut tokens, "innerip", inner, &def[1..]);
    Some(ProtocolDissection {
        protocol: Protocol::Batgw,
        tokens,
        residual_payload: Vec::new(),
        explicit_transport: None,
    })
}
