//! IEC 61850-90-5 Routable GOOSE / Sampled Values (`rgoose`) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire IEC 61850-90-5 R-GOOSE and R-SV frames over
//! UDP port `102` from [`RgooseSpec`]. Each frame encodes the 2-byte RFC 1240 CLTP prefix
//! (`0x01 0x40`), the 23-byte IEC 61850-90-5 Session Header (`0xA1` for GOOSE or `0xA2` for SV),
//! the 4-byte payload length, the encapsulated GOOSE/SV item (`pduTag`, `simulation`, `appid`,
//! `apduLen`, ASN.1 BER `goosePdu` or `savPdu`), and the trailing `0x85 0x00` HMAC tag.
//!
//! Canonical `.frasm` syntax:
//! `a -> b rgoose [sv] [spduid <u32>] [gocbref <str>] [datset <str>] [goid <str>] [stnum <u32>] [sqnum <u32>]`

use alloc::string::String;
use alloc::vec::Vec;

use crate::ast::RgooseSpec;
use crate::builders::WireContext;

/// Default Session Protocol Data Unit number (`1`).
pub(crate) const DEFAULT_SPDU_ID: u32 = 1;

/// Default GOOSE Control Block reference string (`"IED1/LLN0$GO$gcb01"`).
pub(crate) const DEFAULT_GOCB_REF: &str = "IED1/LLN0$GO$gcb01";

/// Default GOOSE data set reference string (`"IED1/LLN0$ds01"`).
pub(crate) const DEFAULT_DAT_SET: &str = "IED1/LLN0$ds01";

/// Default R-GOOSE identifier (`"gcb01"`).
pub(crate) const DEFAULT_GO_ID: &str = "gcb01";

/// Default R-SV `svID` identifier (`"IED1MU01"`).
pub(crate) const DEFAULT_SV_ID: &str = "IED1MU01";

/// Default state counter / configuration revision (`1`).
pub(crate) const DEFAULT_ST_NUM: u32 = 1;

/// Default sequence counter / sample count (`0`).
pub(crate) const DEFAULT_SQ_NUM: u32 = 0;

/// Default R-GOOSE APPID (`0x1000`).
pub(crate) const DEFAULT_RGOOSE_APPID: u16 = 0x1000;

/// Default R-SV APPID (`0x4000`).
pub(crate) const DEFAULT_RSV_APPID: u16 = 0x4000;

/// Decodes C-style escape sequences in a string field, falling back to raw text.
fn decode_str_field(s: &str) -> String {
    crate::parser::unescape_string(s).unwrap_or_else(|_| String::from(s))
}

/// Appends an ASN.1 BER indefinite-free length octet sequence to `out`.
fn push_ber_len(out: &mut Vec<u8>, len: usize) {
    if len <= 0x7F {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

/// Appends a single-tag ASN.1 BER TLV (`tag || ber_len || value`) to `out`.
fn push_ber_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    push_ber_len(out, value.len());
    out.extend_from_slice(value);
}

/// Appends a minimal big-endian unsigned integer as an ASN.1 BER TLV to `out`.
fn push_ber_uint(out: &mut Vec<u8>, tag: u8, val: u32) {
    let bytes = val.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(3);
    push_ber_tlv(out, tag, &bytes[start..]);
}

/// Builds the ASN.1 BER `goosePdu` (`0x61`) for IEC 61850-90-5 R-GOOSE frames.
fn build_goose_apdu(spec: &RgooseSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let gocb_ref = decode_str_field(spec.gocb_ref.unwrap_or(DEFAULT_GOCB_REF));
    let dat_set = decode_str_field(spec.dat_set.unwrap_or(DEFAULT_DAT_SET));
    let go_id = decode_str_field(spec.go_id.unwrap_or(DEFAULT_GO_ID));
    let st_num = spec.st_num.unwrap_or(DEFAULT_ST_NUM);
    let sq_num = spec.sq_num.unwrap_or(DEFAULT_SQ_NUM);

    let mut body = Vec::with_capacity(96 + payload.len());
    push_ber_tlv(&mut body, 0x80, gocb_ref.as_bytes());
    push_ber_uint(&mut body, 0x81, 2000);
    push_ber_tlv(&mut body, 0x82, dat_set.as_bytes());
    push_ber_tlv(&mut body, 0x83, go_id.as_bytes());
    push_ber_tlv(&mut body, 0x84, &[0u8; 8]);
    push_ber_uint(&mut body, 0x85, st_num);
    push_ber_uint(&mut body, 0x86, sq_num);
    push_ber_tlv(&mut body, 0x87, &[0x00]);
    push_ber_tlv(&mut body, 0x88, &[0x01]);
    push_ber_tlv(&mut body, 0x89, &[0x00]);

    let num_entries: u32 = if payload.is_empty() { 2 } else { 1 };
    push_ber_uint(&mut body, 0x8A, num_entries);

    let mut all_data = Vec::with_capacity(8 + payload.len());
    if payload.is_empty() {
        all_data.extend_from_slice(&[0x83, 0x01, 0x01, 0x83, 0x01, 0x00]);
    } else {
        push_ber_tlv(&mut all_data, 0x89, payload);
    }
    push_ber_tlv(&mut body, 0xAB, &all_data);

    let mut pdu = Vec::with_capacity(4 + body.len());
    push_ber_tlv(&mut pdu, 0x61, &body);
    pdu
}

/// Builds the ASN.1 BER `savPdu` (`0x60`) for IEC 61850-90-5 R-SV frames.
fn build_sv_apdu(spec: &RgooseSpec<'_>, payload: &[u8]) -> Vec<u8> {
    let sv_id = decode_str_field(spec.go_id.unwrap_or(DEFAULT_SV_ID));
    let smp_cnt = (spec.sq_num.unwrap_or(DEFAULT_SQ_NUM) as u16).to_be_bytes();
    let conf_rev = spec.st_num.unwrap_or(DEFAULT_ST_NUM).to_be_bytes();

    let mut asdu = Vec::with_capacity(96 + payload.len());
    push_ber_tlv(&mut asdu, 0x80, sv_id.as_bytes());
    if let Some(ds) = spec.dat_set {
        let ds_decoded = decode_str_field(ds);
        push_ber_tlv(&mut asdu, 0x81, ds_decoded.as_bytes());
    }
    push_ber_tlv(&mut asdu, 0x82, &smp_cnt);
    push_ber_tlv(&mut asdu, 0x83, &conf_rev);
    push_ber_tlv(&mut asdu, 0x85, &[0x02]);
    if payload.is_empty() {
        push_ber_tlv(&mut asdu, 0x87, &[0u8; 64]);
    } else {
        push_ber_tlv(&mut asdu, 0x87, payload);
    }

    let mut asdu_seq = Vec::with_capacity(4 + asdu.len());
    push_ber_tlv(&mut asdu_seq, 0x30, &asdu);

    let mut sav_body = Vec::with_capacity(8 + asdu_seq.len());
    push_ber_tlv(&mut sav_body, 0x80, &[0x01]);
    push_ber_tlv(&mut sav_body, 0xA2, &asdu_seq);

    let mut pdu = Vec::with_capacity(4 + sav_body.len());
    push_ber_tlv(&mut pdu, 0x60, &sav_body);
    pdu
}

/// Builds an IEC 61850-90-5 R-GOOSE or R-SV UDP payload from [`RgooseSpec`].
pub fn build_rgoose_payload(
    ctx: &WireContext<'_>,
    spec: &RgooseSpec<'_>,
    payload: &[u8],
) -> Vec<u8> {
    let _ = ctx;
    let spdu_num = spec.spdu_id.unwrap_or(DEFAULT_SPDU_ID);
    let (session_si, pdu_tag, appid, apdu) = if spec.sv {
        (
            0xA2u8,
            0x82u8,
            DEFAULT_RSV_APPID,
            build_sv_apdu(spec, payload),
        )
    } else {
        (
            0xA1u8,
            0x81u8,
            DEFAULT_RGOOSE_APPID,
            build_goose_apdu(spec, payload),
        )
    };

    let mut item = Vec::with_capacity(6 + apdu.len());
    item.push(pdu_tag);
    item.push(0x00);
    item.extend_from_slice(&appid.to_be_bytes());
    let apdu_len = u16::try_from(2 + apdu.len()).unwrap_or(u16::MAX);
    item.extend_from_slice(&apdu_len.to_be_bytes());
    item.extend_from_slice(&apdu);

    let payload_len = item.len() as u32;
    let spdu_len = 17u32
        .saturating_add(4)
        .saturating_add(payload_len)
        .saturating_add(2);

    let mut out = Vec::with_capacity(33 + item.len());
    // RFC 1240 CLTP (LI = 1, TPDU-NR = 0x40)
    out.extend_from_slice(&[0x01, 0x40]);
    // IEC 61850-90-5 Session Header (23 bytes following tag + len)
    out.push(session_si);
    out.push(0x17);
    out.push(0x80);
    out.push(0x15);
    out.extend_from_slice(&spdu_len.to_be_bytes());
    out.extend_from_slice(&spdu_num.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    // Security information (currKeyTime 4B + nextKeyTime 2B + keyId 4B + initVecLen 1B = 11B)
    out.extend_from_slice(&[0u8; 11]);
    // Payload length + encapsulated GOOSE/SV item + empty HMAC tag
    out.extend_from_slice(&payload_len.to_be_bytes());
    out.extend_from_slice(&item);
    out.extend_from_slice(&[0x85, 0x00]);
    out
}
