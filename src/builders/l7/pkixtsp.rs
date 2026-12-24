//! PKIX Time-Stamp Protocol (PKIX-TSP) (`pkixtsp`) wire payload builder.
//!
//! Standard: RFC 3161 (HTTP `application/timestamp-query` / `application/timestamp-reply`).

use alloc::format;
use alloc::vec::Vec;

use crate::ast::PkixtspSpec;
use crate::builders::WireContext;
use crate::builders::carriers::wrap_der_tlv;

/// Default zero-modifier `pkixtsp` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[
    0x50, 0x4f, 0x53, 0x54, 0x20, 0x2f, 0x74, 0x73, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x31, 0x2e,
    0x31, 0x0d, 0x0a, 0x48, 0x6f, 0x73, 0x74, 0x3a, 0x20, 0x74, 0x73, 0x2e, 0x65, 0x78, 0x61, 0x6d,
    0x70, 0x6c, 0x65, 0x0d, 0x0a, 0x43, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x54, 0x79, 0x70,
    0x65, 0x3a, 0x20, 0x61, 0x70, 0x70, 0x6c, 0x69, 0x63, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x2f, 0x74,
    0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x2d, 0x71, 0x75, 0x65, 0x72, 0x79, 0x0d, 0x0a,
    0x43, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x2d, 0x4c, 0x65, 0x6e, 0x67, 0x74, 0x68, 0x3a, 0x20,
    0x35, 0x34, 0x0d, 0x0a, 0x0d, 0x0a, 0x30, 0x34, 0x02, 0x01, 0x01, 0x30, 0x2f, 0x30, 0x0b, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
    0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
];

/// Encodes an unsigned integer minimally as a positive ASN.1 DER INTEGER value.
fn encode_uint_der(val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let mut out = Vec::with_capacity(be.len() - start + 1);
    if (be[start] & 0x80) != 0 {
        out.push(0);
    }
    out.extend_from_slice(&be[start..]);
    out
}

/// Encodes a dotted OID string (e.g., `"1.2.840.1"`) into ASN.1 DER OID value bytes.
fn encode_oid_value(dotted: &str) -> Option<Vec<u8>> {
    let mut arcs = dotted.split('.').map(|p| p.parse::<u64>().ok());
    let first = arcs.next()??;
    let second = arcs.next()??;
    if first > 2 || (first < 2 && second >= 40) {
        return None;
    }
    let mut out = Vec::new();
    let mut push_arc = |mut v: u64| {
        let mut buf = [0u8; 10];
        let mut i = buf.len() - 1;
        buf[i] = (v & 0x7f) as u8;
        v >>= 7;
        while v > 0 && i > 0 {
            i -= 1;
            buf[i] = 0x80 | ((v & 0x7f) as u8);
            v >>= 7;
        }
        out.extend_from_slice(&buf[i..]);
    };
    push_arc(first.checked_mul(40)?.checked_add(second)?);
    for arc in arcs {
        push_arc(arc?);
    }
    Some(out)
}

/// Returns the DER OID bytes for the configured hash algorithm.
fn hash_alg_oid(alg: &str) -> &'static [u8] {
    match alg {
        "sha1" => &[0x2b, 0x0e, 0x03, 0x02, 0x1a],
        "sha384" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
        "sha512" => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
        _ => &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    }
}

/// Builds a `pkixtsp` wire payload from `spec` and `payload_bytes`.
pub fn build_pkixtsp_payload(
    _ctx: &WireContext<'_>,
    spec: &PkixtspSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == PkixtspSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let (header, der) = if spec.isreply {
        let mut st_inner = wrap_der_tlv(0x02, &[spec.pkistatus.unwrap_or(0)]);
        if let Some(s) = spec.statusstr
            && !s.is_empty()
        {
            st_inner.extend_from_slice(&wrap_der_tlv(0x30, &wrap_der_tlv(0x0c, s.as_bytes())));
        }
        if let Some(fi) = spec.failinfo
            && fi != 0
        {
            let mut bs = Vec::with_capacity(5);
            bs.push(0);
            bs.extend_from_slice(&fi.to_be_bytes());
            st_inner.extend_from_slice(&wrap_der_tlv(0x03, &bs));
        }
        let resp = wrap_der_tlv(0x30, &wrap_der_tlv(0x30, &st_inner));
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\n\r\n",
            resp.len()
        );
        (hdr, resp)
    } else {
        let ver = spec.tspver.unwrap_or(1);
        let alg = hash_alg_oid(spec.hashalg.unwrap_or("sha256"));
        let default_imprint = [0xaau8; 32];
        let imprint = spec.imprinthex.as_deref().unwrap_or(&default_imprint);

        let alg_seq = wrap_der_tlv(0x30, &wrap_der_tlv(0x06, alg));
        let mut mi_inner = alg_seq;
        mi_inner.extend_from_slice(&wrap_der_tlv(0x04, imprint));
        let mi_seq = wrap_der_tlv(0x30, &mi_inner);

        let mut req_inner = wrap_der_tlv(0x02, &[ver]);
        req_inner.extend_from_slice(&mi_seq);
        if let Some(pol) = spec.reqpolicy
            && !pol.is_empty()
            && let Some(oid_bytes) = encode_oid_value(pol)
        {
            req_inner.extend_from_slice(&wrap_der_tlv(0x06, &oid_bytes));
        }
        if let Some(nonce) = spec.tspnonce
            && nonce != 0
        {
            req_inner.extend_from_slice(&wrap_der_tlv(0x02, &encode_uint_der(nonce)));
        }
        if spec.certreq {
            req_inner.extend_from_slice(&wrap_der_tlv(0x01, &[0xff]));
        }
        let req = wrap_der_tlv(0x30, &req_inner);
        let host = spec.hosthdr.unwrap_or("ts.example");
        let uri = spec.uripath.unwrap_or("/ts");
        let hdr = format!(
            "POST {uri} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/timestamp-query\r\nContent-Length: {}\r\n\r\n",
            req.len()
        );
        (hdr, req)
    };

    let mut out = Vec::with_capacity(header.len() + der.len() + payload_bytes.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&der);
    out.extend_from_slice(payload_bytes);
    out
}
