//! Kerberos Set/Change Password Protocol (`kpasswd`, RFC 3244) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe reverse dissector for RFC 3244 Kerberos Set/Change
//! Password (`kpasswd`) packets carried over UDP or TCP port `464`. Unwraps the optional 4-byte
//! TCP record mark length prefix, parses `message length`, `version`, and `AP-REQ` (`0x6E`) /
//! `AP-REP` (`0x6F`) direction tags, extracts `resultcode` from unencrypted `eTYPE-NULL`
//! `EncKrbPrivPart` payloads when present, preserves TCP transport overrides, and places
//! trailing bytes cleanly in `residual_payload`.

use alloc::string::String;

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, be_u16, be_u32, push_if, sd_tp};

/// Searches a `KRB-PRIV` slice for the synthetic `eTYPE-NULL` `EncKrbPrivPart` user-data `u16` result code.
fn extract_kpasswd_result_code(krb_priv: &[u8]) -> u16 {
    /// Fixed DER prefix emitted by `build_krb_priv` immediately before the 2-byte `resultcode`.
    const MARKER: [u8; 8] = [0x7C, 0x08, 0x30, 0x06, 0xA0, 0x04, 0x04, 0x02];
    for idx in 0..krb_priv.len().saturating_sub(9) {
        if krb_priv.get(idx..idx + 8) == Some(&MARKER) {
            return be_u16(krb_priv, idx + 8);
        }
    }
    0
}

/// Dissects an RFC 3244 `kpasswd` UDP or TCP PDU (`port == 464`).
pub(crate) fn dissect_kpasswd(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let valid_tp = transport == TransportProto::Udp
        || transport == TransportProto::Tcp
        || transport.is_universal_carrier();
    if !valid_tp || (src_port != 464 && dst_port != 464) || payload.len() < 6 {
        return None;
    }

    let (body, base_off) = if transport == TransportProto::Tcp && payload.len() >= 10 {
        let rec_len = be_u32(payload, 0) as usize;
        let inner_len = usize::from(be_u16(payload, 4));
        if rec_len >= 6 && rec_len == inner_len && 4usize.checked_add(rec_len)? <= payload.len() {
            (payload.get(4..)?, 4usize)
        } else {
            (payload, 0usize)
        }
    } else {
        (payload, 0usize)
    };

    let msg_len = usize::from(be_u16(body, 0));
    let version = be_u16(body, 2);
    let ap_len = usize::from(be_u16(body, 4));
    if msg_len < 6 || msg_len > body.len() || 6usize.checked_add(ap_len)? > msg_len {
        return None;
    }

    let ap_slice = body.get(6..6 + ap_len)?;
    let server_src = src_port == 464 && dst_port != 464;
    let is_reply = match ap_slice.first() {
        Some(&0x6F) => true,
        Some(&0x6E) => false,
        _ => server_src,
    };

    let krb_priv = body.get(6 + ap_len..msg_len)?;
    let result_code = extract_kpasswd_result_code(krb_priv);

    let mut tokens = String::from("kpasswd");
    if is_reply && !server_src {
        tokens.push_str(" reply");
    } else if !is_reply && server_src {
        tokens.push_str(" request");
    }
    push_if(&mut tokens, "version", version, 1);
    push_if(&mut tokens, "resultcode", result_code, 0);

    let explicit_tp =
        (transport == TransportProto::Tcp || transport.is_universal_carrier()).then_some(transport);
    let end = base_off.checked_add(msg_len)?;
    let residual = payload.get(end..)?.to_vec();
    Some(sd_tp(Protocol::Kpasswd, tokens, residual, explicit_tp))
}
