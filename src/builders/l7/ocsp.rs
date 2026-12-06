//! Online Certificate Status Protocol (OCSP, RFC 6960) Layer 7 wire builder.
//!
//! Serializes RFC 6960 X.509 certificate revocation status requests (`OCSPRequest`) and responses
//! (`OCSPResponse` embedding `BasicOCSPResponse`) as valid ASN.1 DER structures wrapped inside
//! HTTP/1.1 `POST /ocsp` (`Content-Type: application/ocsp-request`) and `HTTP/1.1 200 OK`
//! (`Content-Type: application/ocsp-response`) messages. Supports `request` and `response` modes,
//! `good`/`revoked`/`unknown` `CertStatus` choices, variable-length positive DER certificate
//! serial integers, custom 20-byte SHA-1 `issuerKeyHash` values, custom HTTP `uri` paths, and
//! custom `Host` headers.

use alloc::format;
use alloc::vec::Vec;

use crate::ast::OcspSpec;
use crate::builders::WireContext;

/// SHA-1 AlgorithmIdentifier DER (`SEQUENCE { OID 1.3.14.3.2.26, NULL }`).
const SHA1_ALG_ID: &[u8] = &[
    0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
];

/// sha256WithRSAEncryption AlgorithmIdentifier DER (`SEQUENCE { OID 1.2.840.113549.1.1.11, NULL }`).
const SHA256_RSA_ALG_ID: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];

/// `id-pkix-ocsp-basic` OID (`1.3.6.1.5.5.7.48.1.1`) DER-encoded TLV.
const OID_OCSP_BASIC: &[u8] = &[
    0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
];

/// Canonical GeneralizedTime `20260101000000Z` DER-encoded TLV.
const GEN_TIME_2026: &[u8] = &[
    0x18, 0x0f, b'2', b'0', b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
    b'0', b'Z',
];

/// Wraps `body` in an ASN.1 DER TLV with the specified tag byte and definite length encoding.
fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 128 {
        out.push(len as u8);
    } else {
        let len_bytes = (len as u64).to_be_bytes();
        let first_nz = len_bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(len_bytes.len() - 1);
        let slice = &len_bytes[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(body);
    out
}

/// Decodes hex nibbles from `raw` ignoring `"0x"`, `":"`, `"-"`, and ASCII whitespace.
fn decode_hex_digits(raw: &str) -> Vec<u8> {
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    let nibbles: Vec<u8> = clean
        .bytes()
        .filter_map(|b| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        })
        .collect();
    if nibbles.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(nibbles.len().div_ceil(2));
    let mut idx = 0;
    if nibbles.len() % 2 == 1 {
        out.push(nibbles[0]);
        idx = 1;
    }
    while idx + 1 < nibbles.len() {
        out.push((nibbles[idx] << 4) | nibbles[idx + 1]);
        idx += 2;
    }
    out
}

/// Decodes a fixed-size `len`-byte digest from optional hex input or repeats `default_byte`.
fn decode_fixed_hash(raw: Option<&str>, len: usize, default_byte: u8) -> Vec<u8> {
    let Some(s) = raw else {
        return alloc::vec![default_byte; len];
    };
    let mut bytes = decode_hex_digits(s);
    if bytes.is_empty() {
        return alloc::vec![default_byte; len];
    }
    bytes.resize(len, 0x00);
    bytes
}

/// Encodes an optional hex certificate serial number as minimal signed positive DER `INTEGER` octets.
fn encode_serial_der_octets(raw: Option<&str>) -> Vec<u8> {
    let mut bytes = match raw {
        Some(s) => decode_hex_digits(s),
        None => Vec::new(),
    };
    if bytes.is_empty() {
        return alloc::vec![0x01];
    }
    while bytes.len() > 1 && bytes[0] == 0x00 {
        bytes.remove(0);
    }
    if (bytes[0] & 0x80) != 0 {
        bytes.insert(0, 0x00);
    }
    bytes
}

/// Builds a shared RFC 6960 `CertID` DER SEQUENCE using SHA-1 hashes and the target serial.
fn build_cert_id(spec: &OcspSpec<'_>) -> Vec<u8> {
    let issuer_name_hash = der_tlv(0x04, &[0x11; 20]);
    let key_hash_bytes = decode_fixed_hash(spec.issuer_key_hash, 20, 0x22);
    let issuer_key_hash = der_tlv(0x04, &key_hash_bytes);
    let serial_octets = encode_serial_der_octets(spec.serial);
    let serial_tlv = der_tlv(0x02, &serial_octets);

    let mut cert_id_body = Vec::with_capacity(64);
    cert_id_body.extend_from_slice(SHA1_ALG_ID);
    cert_id_body.extend_from_slice(&issuer_name_hash);
    cert_id_body.extend_from_slice(&issuer_key_hash);
    cert_id_body.extend_from_slice(&serial_tlv);
    der_tlv(0x30, &cert_id_body)
}

/// Builds an ASN.1 DER `OCSPRequest` PDU.
fn build_ocsp_request_der(spec: &OcspSpec<'_>) -> Vec<u8> {
    let cert_id = build_cert_id(spec);
    let request = der_tlv(0x30, &cert_id);
    let request_list = der_tlv(0x30, &request);
    let tbs_request = der_tlv(0x30, &request_list);
    der_tlv(0x30, &tbs_request)
}

/// Builds an ASN.1 DER `OCSPResponse` PDU embedding a `BasicOCSPResponse`.
fn build_ocsp_response_der(spec: &OcspSpec<'_>) -> Vec<u8> {
    let cert_id = build_cert_id(spec);
    let cert_status_tlv: Vec<u8> = match spec.cert_status {
        Some("revoked") => der_tlv(0xa1, GEN_TIME_2026),
        Some("unknown") => alloc::vec![0x82, 0x00],
        _ => alloc::vec![0x80, 0x00],
    };

    let mut single_resp_body = Vec::with_capacity(cert_id.len() + cert_status_tlv.len() + 20);
    single_resp_body.extend_from_slice(&cert_id);
    single_resp_body.extend_from_slice(&cert_status_tlv);
    single_resp_body.extend_from_slice(GEN_TIME_2026);
    let single_resp = der_tlv(0x30, &single_resp_body);
    let responses = der_tlv(0x30, &single_resp);

    let key_hash_bytes = decode_fixed_hash(spec.issuer_key_hash, 20, 0x22);
    let key_hash_octet = der_tlv(0x04, &key_hash_bytes);
    let responder_id = der_tlv(0xa2, &key_hash_octet);

    let mut resp_data_body = Vec::with_capacity(responder_id.len() + 20 + responses.len());
    resp_data_body.extend_from_slice(&responder_id);
    resp_data_body.extend_from_slice(GEN_TIME_2026);
    resp_data_body.extend_from_slice(&responses);
    let tbs_response_data = der_tlv(0x30, &resp_data_body);

    let mut sig_bytes = Vec::with_capacity(33);
    sig_bytes.push(0x00);
    sig_bytes.extend_from_slice(&[0xaa; 32]);
    let signature = der_tlv(0x03, &sig_bytes);

    let mut basic_body =
        Vec::with_capacity(tbs_response_data.len() + SHA256_RSA_ALG_ID.len() + signature.len());
    basic_body.extend_from_slice(&tbs_response_data);
    basic_body.extend_from_slice(SHA256_RSA_ALG_ID);
    basic_body.extend_from_slice(&signature);
    let basic_ocsp_response = der_tlv(0x30, &basic_body);

    let resp_octet = der_tlv(0x04, &basic_ocsp_response);
    let mut resp_bytes_seq_body = Vec::with_capacity(OID_OCSP_BASIC.len() + resp_octet.len());
    resp_bytes_seq_body.extend_from_slice(OID_OCSP_BASIC);
    resp_bytes_seq_body.extend_from_slice(&resp_octet);
    let resp_bytes_seq = der_tlv(0x30, &resp_bytes_seq_body);
    let resp_bytes_explicit = der_tlv(0xa0, &resp_bytes_seq);

    let mut ocsp_resp_body = Vec::with_capacity(3 + resp_bytes_explicit.len());
    ocsp_resp_body.extend_from_slice(&[0x0a, 0x01, 0x00]); // ENUMERATED successful(0)
    ocsp_resp_body.extend_from_slice(&resp_bytes_explicit);
    der_tlv(0x30, &ocsp_resp_body)
}

/// Builds an OCSP-over-HTTP (`ocsp`, RFC 6960) Layer 7 payload from [`WireContext`] and [`OcspSpec`].
pub fn build_ocsp_payload(ctx: &WireContext, spec: &OcspSpec<'_>, _payload: &[u8]) -> Vec<u8> {
    let is_server_src = matches!(ctx.src_port, 80 | 443 | 8080 | 8443)
        || (ctx.src_port < 1024 && ctx.dst_port >= 1024);
    let is_response = match spec.kind {
        Some("response") => true,
        Some("request") => false,
        _ => is_server_src || spec.cert_status.is_some(),
    };

    let der = if is_response {
        build_ocsp_response_der(spec)
    } else {
        build_ocsp_request_der(spec)
    };

    let header = if is_response {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\n\r\n",
            der.len()
        )
    } else {
        let uri = spec.uri.unwrap_or("/ocsp");
        let host = spec.host_hdr.unwrap_or("ocsp.example.com");
        format!(
            "POST {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\n\r\n",
            der.len()
        )
    };

    let mut out = Vec::with_capacity(header.len() + der.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&der);
    out
}
