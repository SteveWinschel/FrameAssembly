//! GSMA SGP32 eSIM RSP (`sgp32`) HTTP JSON wire payload builder.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Sgp32Spec;
use crate::builders::WireContext;

/// Default ES9+ HTTP endpoint path.
pub(crate) const DEFAULT_ENDPOINT: &str = "/gsma/rsp3/es9plus/initiateAuthentication";
/// Default `X-Admin-Protocol` header value.
pub(crate) const DEFAULT_ADMIN_PROTO: &str = "gsma/rsp/v3.0.0";
/// Default base64 eUICC challenge.
pub(crate) const DEFAULT_CHALLENGE: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
/// Default base64 EUICCInfo1.
pub(crate) const DEFAULT_EUICC_INFO1: &str = "vyA=";

/// Builds a `sgp32` HTTP POST JSON payload.
pub fn build_sgp32_payload(
    _ctx: &WireContext<'_>,
    spec: &Sgp32Spec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let endpoint = spec.endpoint.unwrap_or(DEFAULT_ENDPOINT);
    let smdp = spec.smdp.unwrap_or("smdp.example.com");
    let adminproto = spec.adminproto.unwrap_or(DEFAULT_ADMIN_PROTO);
    let challenge = spec.challenge.unwrap_or(DEFAULT_CHALLENGE);
    let euiccinfo1 = spec.euiccinfo1.unwrap_or(DEFAULT_EUICC_INFO1);
    let body = format!(
        "{{\"euiccChallenge\":\"{challenge}\",\"euiccInfo1\":\"{euiccinfo1}\",\"smdpAddress\":\"{smdp}\"}}"
    );
    let mut head = String::new();
    let _ = write!(
        head,
        "POST {endpoint} HTTP/1.1\r\nHost: {smdp}\r\nContent-Type: application/json\r\nX-Admin-Protocol: {adminproto}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len() + payload_bytes.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}
