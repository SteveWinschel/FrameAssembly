//! Kerberos Set/Change Password Protocol (`kpasswd`, RFC 3244) Layer 7 wire builder.
//!
//! Synthesizes RFC 3244 Kerberos Change/Set Password (`kpasswd`) packets carried over UDP port
//! `464` or TCP port `464` (prepended with the 4-byte RFC 3244 TCP record mark length when
//! `transport tcp` is active). Serializes valid ASN.1 DER `AP-REQ` (`0x6E`) or `AP-REP`
//! (`0x6F`) tokens alongside a `KRB-PRIV` (`0x75`) carrying an `eTYPE-NULL` `EncKrbPrivPart`
//! (`0x7C`) encoding the 16-bit big-endian `resultcode`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b kpasswd [request | reply] [version <u16>] [resultcode <u16>]`

use alloc::vec::Vec;

use crate::ast::{KpasswdSpec, TransportProto};
use crate::builders::WireContext;

/// Appends an ASN.1 DER Tag-Length-Value triplet.
fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + val.len());
    out.push(tag);
    let len = val.len();
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(val);
    out
}

/// Encodes an unsigned integer as an ASN.1 DER `INTEGER` (`0x02`).
fn der_int(val: u32) -> Vec<u8> {
    let be = val.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(3);
    let mut body = be[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0x00);
    }
    der_tlv(0x02, &body)
}

/// Builds a minimal valid RFC 4120 `EncryptedData` (`etype = 17` or `0` with explicit bytes).
fn der_encrypted_data(etype: u32, cipher: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(16 + cipher.len());
    inner.extend_from_slice(&der_tlv(0xA0, &der_int(etype)));
    inner.extend_from_slice(&der_tlv(0xA2, &der_tlv(0x04, cipher)));
    der_tlv(0x30, &inner)
}

/// Builds a minimal RFC 4120 DER `AP-REQ` (`[APPLICATION 14] = 0x6E`).
fn build_ap_req() -> Vec<u8> {
    let enc_dummy = der_encrypted_data(17, &[0x00, 0x01, 0x02, 0x03]);
    let sname = der_tlv(
        0x30,
        &[
            der_tlv(0xA0, &der_int(1)),
            der_tlv(0xA1, &der_tlv(0x30, &der_tlv(0x1B, b"kadmin"))),
        ]
        .concat(),
    );
    let tkt_seq = [
        der_tlv(0xA0, &der_int(5)),
        der_tlv(0xA1, &der_tlv(0x1B, b"EXAMPLE.COM")),
        der_tlv(0xA2, &sname),
        der_tlv(0xA3, &enc_dummy),
    ]
    .concat();
    let ticket = der_tlv(0x61, &der_tlv(0x30, &tkt_seq));

    let ap_seq = [
        der_tlv(0xA0, &der_int(5)),
        der_tlv(0xA1, &der_int(14)),
        der_tlv(0xA2, &der_tlv(0x03, &[0x00, 0x00, 0x00, 0x00, 0x00])),
        der_tlv(0xA3, &ticket),
        der_tlv(0xA4, &enc_dummy),
    ]
    .concat();
    der_tlv(0x6E, &der_tlv(0x30, &ap_seq))
}

/// Builds a minimal RFC 4120 DER `AP-REP` (`[APPLICATION 15] = 0x6F`).
fn build_ap_rep() -> Vec<u8> {
    let enc_dummy = der_encrypted_data(17, &[0x00, 0x01, 0x02, 0x03]);
    let ap_seq = [
        der_tlv(0xA0, &der_int(5)),
        der_tlv(0xA1, &der_int(15)),
        der_tlv(0xA2, &enc_dummy),
    ]
    .concat();
    der_tlv(0x6F, &der_tlv(0x30, &ap_seq))
}

/// Builds a `KRB-PRIV` (`[APPLICATION 21] = 0x75`) wrapping an `eTYPE-NULL` `EncKrbPrivPart` with `resultcode`.
fn build_krb_priv(result_code: u16) -> Vec<u8> {
    let user_data = der_tlv(0x04, &result_code.to_be_bytes());
    let enc_priv_part = der_tlv(0x7C, &der_tlv(0x30, &der_tlv(0xA0, &user_data)));
    let enc_data = der_encrypted_data(0, &enc_priv_part);
    let priv_seq = [
        der_tlv(0xA0, &der_int(5)),
        der_tlv(0xA1, &der_int(21)),
        der_tlv(0xA3, &enc_data),
    ]
    .concat();
    der_tlv(0x75, &der_tlv(0x30, &priv_seq))
}

/// Builds an RFC 3244 Kerberos Set/Change Password (`kpasswd`) UDP or TCP payload (`port == 464`).
pub fn build_kpasswd_payload(
    ctx: &WireContext,
    spec: &KpasswdSpec,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let server_src = ctx.src_port == 464 && ctx.dst_port != 464;
    let is_reply = match spec.msg_type {
        Some("reply") => true,
        Some("request") => false,
        _ => server_src,
    };
    let version = spec.version.unwrap_or(0x0001);
    let result_code = spec.result_code.unwrap_or(0);

    let ap_token = if is_reply {
        build_ap_rep()
    } else {
        build_ap_req()
    };
    let krb_priv = build_krb_priv(result_code);
    let msg_len = (6 + ap_token.len() + krb_priv.len()) as u16;
    let ap_len = ap_token.len() as u16;

    let mut msg = Vec::with_capacity(usize::from(msg_len));
    msg.extend_from_slice(&msg_len.to_be_bytes());
    msg.extend_from_slice(&version.to_be_bytes());
    msg.extend_from_slice(&ap_len.to_be_bytes());
    msg.extend_from_slice(&ap_token);
    msg.extend_from_slice(&krb_priv);

    let mut out = Vec::with_capacity(4 + msg.len() + payload_bytes.len());
    if ctx.transport == Some(TransportProto::Tcp) {
        out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(&msg);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
