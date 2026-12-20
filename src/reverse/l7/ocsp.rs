//! Online Certificate Status Protocol (OCSP, RFC 6960) Layer 7 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 6960 `ocsp`
//! transactions carried over HTTP/1.1 (`POST /ocsp` with `Content-Type: application/ocsp-request`
//! and `HTTP/1.1 200 OK` with `Content-Type: application/ocsp-response`). It validates the
//! canonical ASN.1 DER envelope (`OCSPRequest` and `OCSPResponse` / `BasicOCSPResponse`) with
//! strict bounds checking and zero panicking unwrap calls, recovering `request`/`response` overrides,
//! `certstatus`, certificate `serial`, 20-byte `issuerkeyhash`, `uri`, and `hosthdr` modifiers.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::l7::{push_str_mod, split_crlf_headers};
use crate::reverse::{ProtocolDissection, bytes_to_hex_lower, sd};

/// SHA-1 AlgorithmIdentifier DER body (`OID 1.3.14.3.2.26 + NULL`).
const SHA1_ALG_BODY: &[u8] = &[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];

/// sha256WithRSAEncryption AlgorithmIdentifier DER body (`OID 1.2.840.113549.1.1.11 + NULL`).
const SHA256_RSA_ALG_BODY: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];

/// `id-pkix-ocsp-basic` OID (`1.3.6.1.5.5.7.48.1.1`) value bytes.
const OID_OCSP_BASIC_VAL: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// Canonical GeneralizedTime `20260101000000Z` value bytes.
const GEN_TIME_2026_VAL: &[u8] = b"20260101000000Z";

/// Parses a definite-length ASN.1 DER TLV cleanly, returning `(tag, value, remaining)`.
fn parse_der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = b.first()?;
    let &len_byte = b.get(1)?;
    let (len, hdr_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = b.get(2..2 + count)?;
        let mut val = 0usize;
        for &byte in len_bytes {
            val = (val << 8) | (byte as usize);
        }
        (val, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    let body = b.get(hdr_len..end)?;
    let rest = b.get(end..)?;
    Some((tag, body, rest))
}

/// Parses an RFC 6960 `CertID` SEQUENCE body into `(issuer_key_hash, serial_octets)`.
fn parse_cert_id_body(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let (t1, alg_body, rest) = parse_der_tlv(body)?;
    if t1 != 0x30 || alg_body != SHA1_ALG_BODY {
        return None;
    }
    let (t2, name_hash, rest) = parse_der_tlv(rest)?;
    if t2 != 0x04 || name_hash != [0x11u8; 20] {
        return None;
    }
    let (t3, key_hash, rest) = parse_der_tlv(rest)?;
    if t3 != 0x04 || key_hash.len() != 20 {
        return None;
    }
    let (t4, serial, rest) = parse_der_tlv(rest)?;
    if t4 != 0x02 || serial.is_empty() || !rest.is_empty() {
        return None;
    }
    Some((key_hash, serial))
}

/// Parses an ASN.1 DER `OCSPRequest` PDU into `(issuer_key_hash, serial_octets)`.
fn parse_ocsp_request_der(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (t0, ocsp_req_body, rest0) = parse_der_tlv(der)?;
    if t0 != 0x30 || !rest0.is_empty() {
        return None;
    }
    let (t1, tbs_body, rest1) = parse_der_tlv(ocsp_req_body)?;
    if t1 != 0x30 || !rest1.is_empty() {
        return None;
    }
    let (t2, req_list_body, rest2) = parse_der_tlv(tbs_body)?;
    if t2 != 0x30 || !rest2.is_empty() {
        return None;
    }
    let (t3, req_body, rest3) = parse_der_tlv(req_list_body)?;
    if t3 != 0x30 || !rest3.is_empty() {
        return None;
    }
    let (t4, cert_id_body, rest4) = parse_der_tlv(req_body)?;
    if t4 != 0x30 || !rest4.is_empty() {
        return None;
    }
    parse_cert_id_body(cert_id_body)
}

/// Parses an ASN.1 DER `OCSPResponse` PDU into `(cert_status, issuer_key_hash, serial_octets)`.
fn parse_ocsp_response_der(der: &[u8]) -> Option<(&'static str, &[u8], &[u8])> {
    let (t0, ocsp_resp_body, rest0) = parse_der_tlv(der)?;
    if t0 != 0x30 || !rest0.is_empty() {
        return None;
    }
    let (t_stat, stat_val, rest_stat) = parse_der_tlv(ocsp_resp_body)?;
    if t_stat != 0x0a || stat_val != [0x00] {
        return None;
    }
    let (t_rb, rb_explicit, rest_rb) = parse_der_tlv(rest_stat)?;
    if t_rb != 0xa0 || !rest_rb.is_empty() {
        return None;
    }
    let (t_seq, rb_seq, rest_seq) = parse_der_tlv(rb_explicit)?;
    if t_seq != 0x30 || !rest_seq.is_empty() {
        return None;
    }
    let (t_oid, oid_val, rest_oid) = parse_der_tlv(rb_seq)?;
    if t_oid != 0x06 || oid_val != OID_OCSP_BASIC_VAL {
        return None;
    }
    let (t_oct, basic_der, rest_oct) = parse_der_tlv(rest_oid)?;
    if t_oct != 0x04 || !rest_oct.is_empty() {
        return None;
    }

    let (t_basic, basic_body, rest_basic) = parse_der_tlv(basic_der)?;
    if t_basic != 0x30 || !rest_basic.is_empty() {
        return None;
    }
    let (t_tbs, tbs_body, rest_tbs) = parse_der_tlv(basic_body)?;
    if t_tbs != 0x30 {
        return None;
    }
    let (t_sig_alg, sig_alg_body, rest_sig_alg) = parse_der_tlv(rest_tbs)?;
    if t_sig_alg != 0x30 || sig_alg_body != SHA256_RSA_ALG_BODY {
        return None;
    }
    let (t_sig, sig_val, rest_sig) = parse_der_tlv(rest_sig_alg)?;
    if t_sig != 0x03
        || !rest_sig.is_empty()
        || sig_val.first() != Some(&0x00)
        || sig_val.get(1..) != Some(&[0xaau8; 32])
    {
        return None;
    }

    let (t_rid, rid_body, rest_rid) = parse_der_tlv(tbs_body)?;
    if t_rid != 0xa2 {
        return None;
    }
    let (t_rkh, rkh_val, rest_rkh) = parse_der_tlv(rid_body)?;
    if t_rkh != 0x04 || rkh_val.len() != 20 || !rest_rkh.is_empty() {
        return None;
    }
    let (t_prod, prod_val, rest_prod) = parse_der_tlv(rest_rid)?;
    if t_prod != 0x18 || prod_val != GEN_TIME_2026_VAL {
        return None;
    }
    let (t_resps, resps_body, rest_resps) = parse_der_tlv(rest_prod)?;
    if t_resps != 0x30 || !rest_resps.is_empty() {
        return None;
    }
    let (t_sr, sr_body, rest_sr) = parse_der_tlv(resps_body)?;
    if t_sr != 0x30 || !rest_sr.is_empty() {
        return None;
    }

    let (t_cid, cid_body, rest_cid) = parse_der_tlv(sr_body)?;
    if t_cid != 0x30 {
        return None;
    }
    let (key_hash, serial) = parse_cert_id_body(cid_body)?;
    if key_hash != rkh_val {
        return None;
    }
    let (t_cs, cs_body, rest_cs) = parse_der_tlv(rest_cid)?;
    let cert_status = match t_cs {
        0x80 if cs_body.is_empty() => "good",
        0xa1 => {
            let (t_rev, rev_time, rest_rev) = parse_der_tlv(cs_body)?;
            if t_rev != 0x18 || rev_time != GEN_TIME_2026_VAL || !rest_rev.is_empty() {
                return None;
            }
            "revoked"
        }
        0x82 if cs_body.is_empty() => "unknown",
        _ => return None,
    };
    let (t_tu, tu_val, rest_tu) = parse_der_tlv(rest_cs)?;
    if t_tu != 0x18 || tu_val != GEN_TIME_2026_VAL || !rest_tu.is_empty() {
        return None;
    }

    Some((cert_status, key_hash, serial))
}

/// Appends canonical `serial` and `issuerkeyhash` modifiers when they differ from wire defaults.
fn append_cert_id_mods(tokens: &mut String, key_hash: &[u8], serial_octets: &[u8]) {
    let trimmed_serial = if serial_octets.len() > 1
        && serial_octets.first() == Some(&0x00)
        && serial_octets.get(1).is_some_and(|b| (b & 0x80) != 0)
    {
        &serial_octets[1..]
    } else {
        serial_octets
    };
    let serial_hex = bytes_to_hex_lower(trimmed_serial);
    if serial_hex != "01" {
        let _ = write!(tokens, " serial \"{serial_hex}\"");
    }
    if key_hash != [0x22u8; 20] {
        let _ = write!(
            tokens,
            " issuerkeyhash \"{}\"",
            bytes_to_hex_lower(key_hash)
        );
    }
}

/// Decompiles an RFC 6960 OCSP-over-HTTP (`ocsp`) payload into a [`ProtocolDissection`].
pub(crate) fn dissect_ocsp(
    payload: &[u8],
    src_port: u16,
    dst_port: u16,
) -> Option<ProtocolDissection> {
    let (head, body) = split_crlf_headers(payload)?;
    let mut lines = head.split("\r\n");
    let start_line = lines.next()?;

    let mut content_type: Option<&str> = None;
    let mut host: Option<&str> = None;
    let mut content_length: Option<usize> = None;

    for line in lines {
        let (name, val) = line.split_once(':')?;
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("content-type") {
            content_type = Some(val);
        } else if name.eq_ignore_ascii_case("host") {
            host = Some(val);
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = val.parse::<usize>().ok();
        }
    }

    if let Some(expected) = content_length
        && expected != body.len()
    {
        return None;
    }

    let is_server_src =
        matches!(src_port, 80 | 443 | 8080 | 8443) || (src_port < 1024 && dst_port >= 1024);

    if let Some(uri) = start_line
        .strip_prefix("POST ")
        .and_then(|s| s.strip_suffix(" HTTP/1.1"))
    {
        if !content_type.is_some_and(|ct| ct.eq_ignore_ascii_case("application/ocsp-request")) {
            return None;
        }
        let (key_hash, serial_octets) = parse_ocsp_request_der(body)?;
        let mut tokens = String::from("ocsp");
        if is_server_src {
            tokens.push_str(" request");
        }
        append_cert_id_mods(&mut tokens, key_hash, serial_octets);
        if uri != "/ocsp" {
            push_str_mod(&mut tokens, "uri", uri);
        }
        if let Some(h) = host
            && h != "ocsp.example.com"
        {
            push_str_mod(&mut tokens, "hosthdr", h);
        }
        return Some(sd(Protocol::Ocsp, tokens, Vec::new()));
    }

    if start_line == "HTTP/1.1 200 OK"
        && content_type.is_some_and(|ct| ct.eq_ignore_ascii_case("application/ocsp-response"))
    {
        let (cert_status, key_hash, serial_octets) = parse_ocsp_response_der(body)?;
        let mut tokens = String::from("ocsp");
        if !is_server_src {
            tokens.push_str(" response");
        }
        if cert_status != "good" {
            let _ = write!(tokens, " certstatus {cert_status}");
        }
        append_cert_id_mods(&mut tokens, key_hash, serial_octets);
        return Some(sd(Protocol::Ocsp, tokens, Vec::new()));
    }

    None
}
