//! Monero Levin P2P Protocol (`monero`) reverse decompiler.
//!
//! Standard: Monero P2P Levin Bucket Header Specification (TCP 18080).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, c_le_u64, push_bool_if, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if};

/// Default 8-byte Monero mainnet Levin signature.
const DEFAULT_SIG: &[u8] = &[0x01, 0x21, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01];
/// Default Epee portable-storage body bytes.
const DEFAULT_DATA: &[u8] = &[0x01, 0x11, 0x01, 0x01, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00];

/// Attempts to dissect a `monero` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_monero(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 33 || payload.get(..8) != Some(DEFAULT_SIG) {
        return None;
    }
    let body_len = usize::try_from(c_le_u64(payload, 8)?).ok()?;
    let end = 33usize.checked_add(body_len)?;
    let body = payload.get(33..end)?;
    let expectresp = *payload.get(16)? != 0;
    let command = c_le_u32(payload, 17)?;
    let retcode = i32::from_le_bytes(c_le_u32(payload, 21)?.to_le_bytes());
    let flags = c_le_u32(payload, 25)?;
    let version = c_le_u32(payload, 29)?;

    let mut tokens = String::from("monero");
    push_bool_if(&mut tokens, "expectresp", expectresp, false);
    push_if(&mut tokens, "command", command, 1007);
    push_if(&mut tokens, "retcode", retcode, 0);
    push_if(&mut tokens, "flags", flags, 1);
    push_if(&mut tokens, "version", version, 1);
    push_bytes_if(&mut tokens, "body", body, DEFAULT_DATA);

    Some(ProtocolDissection {
        protocol: Protocol::Monero,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
