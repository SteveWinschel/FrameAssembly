//! Online Certificate Status Protocol (OCSP, RFC 6960) Layer 7 AST definitions.
//!
//! Defines the [`OcspSpec`] AST specification for RFC 6960 X.509 certificate revocation status
//! queries and responses transported over HTTP (`POST /ocsp`, TCP destination port `80` by
//! default). An `ocsp` statement supports explicit `request` (`OCSPRequest` ASN.1 DER envelope
//! wrapped in `POST /ocsp HTTP/1.1` with `Content-Type: application/ocsp-request`) and `response`
//! (`OCSPResponse` ASN.1 DER envelope with embedded `BasicOCSPResponse` wrapped in `HTTP/1.1 200 OK`
//! with `Content-Type: application/ocsp-response`) modes, `certstatus` (`good`, `revoked`, or
//! `unknown`), hex certificate `serial` numbers, 20-byte hex `issuerkeyhash` digests, HTTP `uri`
//! paths, and `hosthdr` headers.
//!
//! Canonical `.frasm` syntax:
//! `c -> s ocsp [request|response] [certstatus <good|revoked|unknown>] [serial <hex>] [issuerkeyhash <hex>] [uri <str>] [hosthdr <str>]`

/// RFC 6960 Online Certificate Status Protocol (`ocsp`) over HTTP specification.
///
/// Syntax mapping: `ocsp [request|response] [certstatus <good|revoked|unknown>] [serial <hex>] [issuerkeyhash <hex>] [uri <str>] [hosthdr <str>]`
#[doc(alias = "ocsp")]
#[doc(alias = "OCSP")]
#[doc(alias = "RFC 6960")]
#[doc(alias = "RFC6960")]
#[doc(alias = "certstatus")]
#[doc(alias = "serial")]
#[doc(alias = "issuerkeyhash")]
#[doc(alias = "request")]
#[doc(alias = "response")]
#[doc(alias = "uri")]
#[doc(alias = "hosthdr")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OcspSpec<'a> {
    /// OCSP message direction or mode (`request` or `response`).
    pub kind: Option<&'a str>,
    /// SingleResponse `certStatus` choice (`good`, `revoked`, or `unknown`).
    pub cert_status: Option<&'a str>,
    /// Target certificate serial number as a hex string (default `"01"`).
    pub serial: Option<&'a str>,
    /// 20-byte SHA-1 issuer public key hash as a hex string (default `0x22` repeated).
    pub issuer_key_hash: Option<&'a str>,
    /// HTTP request target URI path (default `"/ocsp"`).
    pub uri: Option<&'a str>,
    /// HTTP `Host` header value (default `"ocsp.example.com"`).
    pub host_hdr: Option<&'a str>,
}
