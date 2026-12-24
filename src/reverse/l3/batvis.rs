//! B.A.T.M.A.N. Layer 3 Visualization (`batvis`) reverse decompiler.
//!
//! Standard: draft-wunderlich-openmesh-manet-routing-00 VIS (UDP 4307).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if, push_ip_if};

/// Attempts to dissect a `batvis` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_batvis(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let ip_b: [u8; 4] = payload.get(0..4)?.try_into().ok()?;
    let senderip = Ipv4Addr::from(ip_b);
    let visver = *payload.get(4)?;
    let gwflags = *payload.get(5)?;
    let tqmax = *payload.get(6)?;
    let mut tokens = String::from("batvis");
    push_ip_if(
        &mut tokens,
        "senderip",
        senderip,
        Ipv4Addr::new(10, 0, 0, 1),
    );
    push_if(&mut tokens, "visver", visver, 23);
    push_if(&mut tokens, "gwflags", gwflags, 0);
    push_if(&mut tokens, "tqmax", tqmax, 255);
    Some(ProtocolDissection {
        protocol: Protocol::Batvis,
        tokens,
        residual_payload: payload.get(7..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
