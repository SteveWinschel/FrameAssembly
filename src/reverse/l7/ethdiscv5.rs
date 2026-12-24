//! Ethereum Node Discovery v5 (discv5) (`ethdiscv5`) reverse decompiler.
//!
//! Standard: Ethereum devp2p discv5.1 Spec (<https://github.com/ethereum/devp2p/blob/master/discv5/discv5-wire.md>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::builders::l7::ethdiscv5::DEFAULT_BODY;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};

/// Attempts to dissect an `ethdiscv5` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_ethdiscv5(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 39 || payload.get(16..22) != Some(b"discv5") {
        return None;
    }
    let version = c_be_u16(payload, 22)?;
    let flag = *payload.get(24)?;
    if version != 1 || flag > 2 {
        return None;
    }
    let authsize = usize::from(c_be_u16(payload, 37)?);
    let auth_end = 39usize.checked_add(authsize)?;
    if auth_end > payload.len() {
        return None;
    }

    let mut out = String::from("ethdiscv5");
    push_bytes_if(
        &mut out,
        "maskingiv",
        payload.get(0..16)?,
        DEFAULT_BODY.get(0..16)?,
    );
    if flag != 0 {
        let _ = write!(out, " flag {flag}");
    }
    push_bytes_if(
        &mut out,
        "nonce",
        payload.get(25..37)?,
        DEFAULT_BODY.get(25..37)?,
    );
    let authdata = payload.get(39..auth_end)?;
    if !authdata.is_empty() {
        push_bytes_if(&mut out, "authdata", authdata, &[]);
    }
    let tail = payload.get(auth_end..)?;
    let residual_payload = if !tail.is_empty() {
        push_bytes_if(&mut out, "msgdata", tail, &[]);
        Vec::new()
    } else {
        Vec::new()
    };

    Some(ProtocolDissection {
        protocol: Protocol::Ethdiscv5,
        tokens: out,
        residual_payload,
        explicit_transport: None,
    })
}
