//! Novell Sequenced Packet Exchange (SPX) (`ipxspx`) reverse decompiler.
//!
//! Standard: Novell IPX/SPX (EtherType 0x8137, IPX Packet Type 5).

use alloc::string::String;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;

/// Attempts to dissect an `ipxspx` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ipxspx(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::ipxspx::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(..30) != def.get(..30) || body[31] != def[31] || body.get(36..) != def.get(36..) {
        return None;
    }
    let connctrl = body[30];
    let srcconn = u16::from_be_bytes(body.get(32..34)?.try_into().ok()?);
    let dstconn = u16::from_be_bytes(body.get(34..36)?.try_into().ok()?);

    let mut tokens = String::from("ipxspx");
    if connctrl != 0 {
        let _ = write!(tokens, " connctrl {connctrl}");
    }
    if srcconn != 0 {
        let _ = write!(tokens, " srcconn {srcconn}");
    }
    if dstconn != 512 {
        let _ = write!(tokens, " dstconn {dstconn}");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Ipxspx,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
