//! Ethereum devp2p RLPx (`devp2p`) Layer 7 wire payload builder.
//!
//! Standard: Ethereum devp2p RLPx Spec (<https://github.com/ethereum/devp2p/blob/master/rlpx.md>).

use alloc::vec::Vec;

use crate::ast::Devp2pSpec;
use crate::builders::WireContext;

/// Default 16-byte RLPx auth ciphertext placeholder.
pub(crate) const DEFAULT_AUTHDATA: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];

/// Builds a `devp2p` wire payload from `spec` and `payload_bytes`.
pub fn build_devp2p_payload(
    _ctx: &WireContext<'_>,
    spec: &Devp2pSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let authdata = spec.authdata.as_deref().unwrap_or(DEFAULT_AUTHDATA);
    let authsize = spec
        .authsize
        .unwrap_or_else(|| u16::try_from(authdata.len()).unwrap_or(u16::MAX));
    let has_hello = spec.rlpver.is_some() || spec.clientid.is_some() || spec.listenport.is_some();

    let mut out = Vec::with_capacity(2 + authdata.len() + 32 + payload_bytes.len());
    out.extend_from_slice(&authsize.to_be_bytes());
    out.extend_from_slice(authdata);
    if has_hello {
        let client_b = spec.clientid.unwrap_or("").as_bytes();
        let clen = client_b.len().min(255);
        out.extend_from_slice(b"RLPX");
        out.push(spec.rlpver.unwrap_or(5));
        out.extend_from_slice(&spec.listenport.unwrap_or(30303).to_be_bytes());
        out.push(u8::try_from(clen).unwrap_or(255));
        if let Some(s) = client_b.get(..clen) {
            out.extend_from_slice(s);
        }
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
