//! CORBA Unreliable Multicast GIOP (MIOP) (`miop`) reverse decompiler.
//!
//! Standard: OMG CORBA Unreliable Multicast Inter-ORB Protocol (MIOP / UMIOP).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::c_be_u32;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `miop` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_miop(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 20 || payload.get(..4) != Some(b"MIOP") {
        return None;
    }
    let version = *payload.get(4)?;
    let flags = *payload.get(5)?;
    let pktnum = c_be_u32(payload, 8)?;
    let numpkts = c_be_u32(payload, 12)?;
    let uid_len = usize::try_from(c_be_u32(payload, 16)?).ok()?;
    let end = 20usize.checked_add(uid_len)?;
    let uniqueid = core::str::from_utf8(payload.get(20..end)?).ok()?;

    let mut tokens = String::from("miop");
    push_if(&mut tokens, "version", version, 0x10);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "pktnum", pktnum, 0);
    push_if(&mut tokens, "numpkts", numpkts, 1);
    push_str_if(&mut tokens, "uniqueid", uniqueid, "id01");

    Some(ProtocolDissection {
        protocol: Protocol::Miop,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
