//! RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`) reverse decompiler.
//!
//! Standard: IBTA Annex A16 RoCEv1 (EtherType 0x8915).

use alloc::string::String;
use core::fmt::Write as _;
use core::net::Ipv6Addr;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, push_if};

/// Attempts to dissect a `roce` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_roce(payload: &[u8]) -> Option<ProtocolDissection> {
    let def = crate::builders::l2::roce::DEFAULT_BODY;
    let body = payload.get(..def.len())?;
    if body.get(40..) != def.get(40..) {
        return None;
    }
    let word0 = u32::from_be_bytes(body.get(0..4)?.try_into().ok()?);
    let grhver = ((word0 >> 28) & 0x0F) as u8;
    let tclass = ((word0 >> 20) & 0xFF) as u8;
    let flabel = word0 & 0x000F_FFFF;
    let paylen = u16::from_be_bytes(body.get(4..6)?.try_into().ok()?);
    let nxthdr = *body.get(6)?;
    let hlim = *body.get(7)?;
    let sgid = Ipv6Addr::from(<[u8; 16]>::try_from(body.get(8..24)?).ok()?);
    let dgid = Ipv6Addr::from(<[u8; 16]>::try_from(body.get(24..40)?).ok()?);
    let def_dgid = Ipv6Addr::from(<[u8; 16]>::try_from(def.get(24..40)?).ok()?);

    let mut tokens = String::from("roce");
    push_if(&mut tokens, "grhver", grhver, 6);
    push_if(&mut tokens, "tclass", tclass, 0);
    push_if(&mut tokens, "flabel", flabel, 0x000A);
    push_if(&mut tokens, "paylen", paylen, 0x1B00);
    push_if(&mut tokens, "nxthdr", nxthdr, 0);
    push_if(&mut tokens, "hlim", hlim, 0);
    if sgid != Ipv6Addr::UNSPECIFIED {
        let _ = write!(tokens, " sgid {sgid}");
    }
    if dgid != def_dgid {
        let _ = write!(tokens, " dgid {dgid}");
    }
    Some(ProtocolDissection {
        protocol: Protocol::Roce,
        tokens,
        residual_payload: payload.get(def.len()..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
