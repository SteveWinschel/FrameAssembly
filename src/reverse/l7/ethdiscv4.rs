//! Ethereum Node Discovery v4 (discv4) (`ethdiscv4`) reverse decompiler.
//!
//! Standard: Ethereum devp2p discv4 Spec (<https://github.com/ethereum/devp2p/blob/master/discv4.md>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::ethdiscv4::{DEFAULT_BODY, DEFAULT_RLPDATA};
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::push_bytes_if;

/// Attempts to dissect an `ethdiscv4` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ethdiscv4(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 98 {
        return None;
    }
    let dochash = payload.get(0..32)?;
    let sig = payload.get(32..97)?;
    let pktkind = *payload.get(97)?;
    if !(1..=6).contains(&pktkind) {
        return None;
    }

    let mut out = String::from("ethdiscv4");
    push_bytes_if(&mut out, "dochash", dochash, DEFAULT_BODY.get(0..32)?);
    push_bytes_if(&mut out, "sig", sig, DEFAULT_BODY.get(32..97)?);
    if pktkind != 1 {
        let _ = write!(out, " pktkind {pktkind}");
    }

    let tail = payload.get(98..)?;
    let residual_payload = if tail.starts_with(DEFAULT_RLPDATA) {
        tail.get(DEFAULT_RLPDATA.len()..).unwrap_or(&[]).to_vec()
    } else if tail.is_empty() {
        out.push_str(" rlpdata \"\"");
        Vec::new()
    } else {
        push_bytes_if(&mut out, "rlpdata", tail, DEFAULT_RLPDATA);
        Vec::new()
    };

    Some(ProtocolDissection {
        protocol: Protocol::Ethdiscv4,
        tokens: out,
        residual_payload,
        explicit_transport: None,
    })
}
