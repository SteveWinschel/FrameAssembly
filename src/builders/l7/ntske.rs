//! RFC 8915 Network Time Security Key Establishment (`ntske`) wire payload builder.

use alloc::vec::Vec;

use crate::ast::{NtskeSpec, TlsSpec};
use crate::builders::WireContext;

/// Builds an `ntske` payload (TLS 1.3 ClientHello with ALPN `ntske/1`, or raw RFC 8915 record).
pub fn build_ntske_payload(
    ctx: &WireContext<'_>,
    spec: &NtskeSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if spec.rawrecord.unwrap_or(false) {
        let critical = if spec.critical.unwrap_or(true) {
            0x8000u16
        } else {
            0
        };
        let rectype = spec.rectype.unwrap_or(1) & 0x7FFF;
        let val: u16 = if rectype == 4 {
            spec.aead.unwrap_or(15)
        } else {
            spec.nextproto.unwrap_or(0)
        };
        let mut out = Vec::with_capacity(10 + payload_bytes.len());
        out.extend_from_slice(&(critical | rectype).to_be_bytes());
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&val.to_be_bytes());
        out.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // End of Message
        out.extend_from_slice(payload_bytes);
        return out;
    }
    let tls_spec = TlsSpec {
        is_client_hello: true,
        ciphersuite: Some(0x1301),
        alpn: Some(spec.alpn.unwrap_or("ntske/1")),
        sni: spec.sni,
        ..TlsSpec::default()
    };
    super::tls::build_tls_payload(ctx, &tls_spec, payload_bytes)
}
