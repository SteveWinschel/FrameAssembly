//! Ethereum Node Discovery v5 (discv5) (`ethdiscv5`) Layer 7 wire payload builder.
//!
//! Standard: Ethereum devp2p discv5.1 Spec (<https://github.com/ethereum/devp2p/blob/master/discv5/discv5-wire.md>).

use alloc::vec::Vec;

use crate::ast::Ethdiscv5Spec;
use crate::builders::WireContext;

/// Default zero-modifier `ethdiscv5` wire payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x64, 0x69, 0x73, 0x63, 0x76, 0x35, 0x00, 0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0x07, 0x08, 0x09, 0x0A, 0x0B, 0x00, 0x00,
];

/// Builds an `ethdiscv5` wire payload from `spec` and `payload_bytes`.
pub fn build_ethdiscv5_payload(
    _ctx: &WireContext<'_>,
    spec: &Ethdiscv5Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let mut maskingiv = [0u8; 16];
    if let Some(src) = spec.maskingiv.as_deref() {
        let n = src.len().min(16);
        maskingiv[..n].copy_from_slice(&src[..n]);
    } else if let Some(def_iv) = DEFAULT_BODY.get(0..16) {
        maskingiv.copy_from_slice(def_iv);
    }

    let mut protocolid = *b"discv5";
    if let Some(s) = spec.protocolid {
        let raw = crate::parser::ident::unescape_bytes(s).unwrap_or_else(|_| s.as_bytes().to_vec());
        protocolid = [0u8; 6];
        let n = raw.len().min(6);
        protocolid[..n].copy_from_slice(&raw[..n]);
    }

    let version = spec.version.unwrap_or(1);
    let flag = spec.flag.unwrap_or(0);

    let mut nonce = [0u8; 12];
    if let Some(src) = spec.nonce.as_deref() {
        let n = src.len().min(12);
        nonce[..n].copy_from_slice(&src[..n]);
    } else if let Some(def_nonce) = DEFAULT_BODY.get(25..37) {
        nonce.copy_from_slice(def_nonce);
    }

    let authdata = spec.authdata.as_deref().unwrap_or(&[]);
    let authsize = spec
        .authsize
        .unwrap_or_else(|| u16::try_from(authdata.len()).unwrap_or(u16::MAX));
    let msgdata = spec.msgdata.as_deref().unwrap_or(&[]);

    let mut out = Vec::with_capacity(39 + authdata.len() + msgdata.len() + payload_bytes.len());
    out.extend_from_slice(&maskingiv);
    out.extend_from_slice(&protocolid);
    out.extend_from_slice(&version.to_be_bytes());
    out.push(flag);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&authsize.to_be_bytes());
    out.extend_from_slice(authdata);
    out.extend_from_slice(msgdata);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
