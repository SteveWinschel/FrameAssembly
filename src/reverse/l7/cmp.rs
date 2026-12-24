//! Certificate Management Protocol (CMP) (`cmp`) reverse decompiler.
//!
//! Standard: RFC 4210 / RFC 6712 (TCP 829).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Decodes a minimal big-endian unsigned integer from DER INTEGER value bytes.
fn decode_uint_be(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        acc = acc.checked_shl(8)?.checked_add(u64::from(b))?;
    }
    Some(acc)
}

/// Extracts a CommonName UTF8String from a `[4] EXPLICIT Name` GeneralName TLV.
fn decode_dir_name_cn(val: &[u8]) -> Option<&str> {
    let (ntag, name, _) = read_der_tlv(val, 0)?;
    if ntag != 0x30 {
        return None;
    }
    let (rtag, rdn, _) = read_der_tlv(name, 0)?;
    if rtag != 0x31 {
        return None;
    }
    let (atag, atv, _) = read_der_tlv(rdn, 0)?;
    if atag != 0x30 {
        return None;
    }
    let (otag, oid, next) = read_der_tlv(atv, 0)?;
    if otag != 0x06 || oid != [0x55, 0x04, 0x03] {
        return None;
    }
    let (stag, sbytes, _) = read_der_tlv(atv, next)?;
    if !matches!(stag, 0x0c | 0x13 | 0x16) {
        return None;
    }
    core::str::from_utf8(sbytes).ok()
}

/// Attempts to dissect a `cmp` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cmp(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 7 {
        return None;
    }
    let frame_len = usize::try_from(c_be_u32(payload, 0)?).ok()?;
    let frame_end = 4usize.checked_add(frame_len)?;
    if frame_end > payload.len() || frame_len < 3 {
        return None;
    }
    let tcp_type = *payload.get(4)?;
    if !matches!(tcp_type, 0 | 1 | 2 | 3 | 5 | 6) {
        return None;
    }
    let der = payload.get(5..frame_end)?;
    if der.first() != Some(&0x30) {
        return None;
    }

    let mut tokens = String::from("cmp");
    push_if(&mut tokens, "tcpmsgtype", tcp_type, 0);

    // Exact Wave 1 zero-modifier default body (`30 00 00 00`).
    if der == [0x30, 0x00, 0x00, 0x00] {
        return Some(ProtocolDissection {
            protocol: Protocol::Cmp,
            tokens,
            residual_payload: payload.get(frame_end..)?.to_vec(),
            explicit_transport: None,
        });
    }

    let (mtag, msg_val, msg_end) = read_der_tlv(der, 0)?;
    if mtag != 0x30 || msg_end != der.len() {
        return None;
    }

    let mut parsed_structured = false;
    if let Some((htag, hdr_val, body_off)) = read_der_tlv(msg_val, 0)
        && htag == 0x30
        && let Some((pvtag, pv_val, mut hpos)) = read_der_tlv(hdr_val, 0)
        && pvtag == 0x02
        && let Some(pvno_u64) = decode_uint_be(pv_val)
        && let Ok(pvno) = u8::try_from(pvno_u64)
        && let Some((stag, sender_val, next)) = read_der_tlv(hdr_val, hpos)
        && stag == 0xa4
        && let Some(sender_cn) = decode_dir_name_cn(sender_val)
        && let Some((rtag, recip_val, next2)) = read_der_tlv(hdr_val, next)
        && rtag == 0xa4
        && let Some(recip_cn) = decode_dir_name_cn(recip_val)
    {
        parsed_structured = true;
        push_if(&mut tokens, "pvno", pvno, 2);
        push_str_if(&mut tokens, "senderdn", sender_cn, "");
        push_str_if(&mut tokens, "recipientdn", recip_cn, "");
        hpos = next2;
        while hpos < hdr_val.len() {
            let (tag, inner, npos) = read_der_tlv(hdr_val, hpos)?;
            match tag {
                0xa4 => {
                    let (ot, ov, _) = read_der_tlv(inner, 0)?;
                    if ot == 0x04 {
                        push_bytes_if(&mut tokens, "txid", ov, &[]);
                    }
                }
                0xa5 => {
                    let (ot, ov, _) = read_der_tlv(inner, 0)?;
                    if ot == 0x04 {
                        push_bytes_if(&mut tokens, "sendernonce", ov, &[]);
                    }
                }
                0xa6 => {
                    let (ot, ov, _) = read_der_tlv(inner, 0)?;
                    if ot == 0x04 {
                        push_bytes_if(&mut tokens, "recipnonce", ov, &[]);
                    }
                }
                0xa7 => {
                    if let Some((sqt, sqv, _)) = read_der_tlv(inner, 0)
                        && sqt == 0x30
                        && let Some((ft, fv, _)) = read_der_tlv(sqv, 0)
                        && ft == 0x0c
                        && let Ok(s) = core::str::from_utf8(fv)
                    {
                        push_str_if(&mut tokens, "freetext", s, "");
                    }
                }
                _ => {}
            }
            hpos = npos;
        }
        if let Some((btag, bval, _)) = read_der_tlv(msg_val, body_off)
            && (0xa0..=0xba).contains(&btag)
        {
            push_if(&mut tokens, "bodytype", btag - 0xa0, 0);
            if let Some((t1, v1, _)) = read_der_tlv(bval, 0)
                && t1 == 0x30
                && let Some((t2, v2, _)) = read_der_tlv(v1, 0)
            {
                if t2 == 0x02
                    && let Some(st) = decode_uint_be(v2)
                    && let Ok(st_u8) = u8::try_from(st)
                {
                    push_if(&mut tokens, "pkistatus", st_u8, 0);
                } else if t2 == 0x30
                    && let Some((t3, v3, _)) = read_der_tlv(v2, 0)
                    && t3 == 0x02
                    && let Some(pr) = decode_uint_be(v3)
                    && let Ok(pr_u32) = u32::try_from(pr)
                {
                    push_if(&mut tokens, "pollref", pr_u32, 0);
                }
            }
        }
    }

    if !parsed_structured {
        push_bytes_if(&mut tokens, "pkider", der, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Cmp,
        tokens,
        residual_payload: payload.get(frame_end..)?.to_vec(),
        explicit_transport: None,
    })
}
