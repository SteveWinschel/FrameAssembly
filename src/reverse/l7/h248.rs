//! ITU-T H.248.1 Binary (`h248`) reverse decompiler.
//!
//! Standard: ITU-T H.248.1 Binary (ASN.1 BER).

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_flag_if, read_der_tlv};
use crate::reverse::{ProtocolDissection, push_if, push_ip_if, push_str_if};
use alloc::string::String;
use core::fmt::Write as _;
use core::net::Ipv4Addr;

/// Decodes minimal big-endian bytes into `u32`.
fn decode_be_u32(raw: &[u8]) -> Option<u32> {
    if raw.is_empty() || raw.len() > 4 {
        return None;
    }
    let mut acc = 0u32;
    for &b in raw {
        acc = (acc << 8) | u32::from(b);
    }
    Some(acc)
}

/// Attempts to dissect a `h248` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_h248(payload: &[u8]) -> Option<ProtocolDissection> {
    let (t0, v0, end) = read_der_tlv(payload, 0)?;
    if t0 != 0x30 {
        return None;
    }
    let (t1, v1, e1) = read_der_tlv(v0, 0)?;
    if t1 != 0xA1 || e1 != v0.len() {
        return None;
    }
    let (tv, vv, p) = read_der_tlv(v1, 0)?;
    if tv != 0x80 || vv.len() != 1 {
        return None;
    }
    let version = *vv.first()?;
    let (tm, vm, p) = read_der_tlv(v1, p)?;
    if tm != 0xA1 {
        return None;
    }
    let (tip4, vip4, _) = read_der_tlv(vm, 0)?;
    if tip4 != 0xA0 {
        return None;
    }
    let (ta, va, mp) = read_der_tlv(vip4, 0)?;
    if ta != 0x80 || va.len() != 4 {
        return None;
    }
    let &[a, b, c, d] = va else {
        return None;
    };
    let midip = Ipv4Addr::new(a, b, c, d);
    let (tp, vp, _) = read_der_tlv(vip4, mp)?;
    if tp != 0x81 || vp.len() != 2 {
        return None;
    }
    let midport = c_be_u16(vp, 0)?;

    let (tmb, vmb, _) = read_der_tlv(v1, p)?;
    if tmb != 0xA2 {
        return None;
    }
    let (tx_tag, tx_val, _) = read_der_tlv(vmb, 0)?;
    let mut tokens = String::from("h248");
    push_if(&mut tokens, "version", version, 1);
    push_ip_if(&mut tokens, "midip", midip, Ipv4Addr::new(10, 0, 0, 1));
    push_if(&mut tokens, "midport", midport, 2945);

    match tx_tag {
        0xA1 => {}
        0xA2 => push_flag_if(&mut tokens, "txreply", true),
        0xA3 => push_flag_if(&mut tokens, "txpending", true),
        0xA4 => push_flag_if(&mut tokens, "txack", true),
        _ => return None,
    }
    if tx_tag == 0xA3 || tx_tag == 0xA4 {
        let (tid_t, tid_v, _) = read_der_tlv(tx_val, 0)?;
        if tid_t != 0x80 {
            return None;
        }
        push_if(&mut tokens, "txid", decode_be_u32(tid_v)?, 1);
    } else {
        let (ta0, va0, _) = read_der_tlv(tx_val, 0)?;
        if ta0 != 0xA0 {
            return None;
        }
        let (tid_t, tid_v, tp2) = read_der_tlv(va0, 0)?;
        if tid_t != 0x80 {
            return None;
        }
        push_if(&mut tokens, "txid", decode_be_u32(tid_v)?, 1);
        let (tact_seq, vact_seq, _) = read_der_tlv(va0, tp2)?;
        if tact_seq != 0xA1 {
            return None;
        }
        let (tact, vact, _) = read_der_tlv(vact_seq, 0)?;
        if tact != 0x30 {
            return None;
        }
        let (tctx, vctx, mut ap) = read_der_tlv(vact, 0)?;
        if tctx != 0x80 {
            return None;
        }
        push_if(&mut tokens, "ctxid", decode_be_u32(vctx)?, 0);
        while ap < vact.len() {
            let (tag, val, next) = read_der_tlv(vact, ap)?;
            match tag {
                0x81 => {
                    let s = core::str::from_utf8(val).ok()?;
                    push_str_if(&mut tokens, "termid", s, "\0");
                }
                0xA2 => {
                    let (tec, vec_b, ep) = read_der_tlv(val, 0)?;
                    if tec == 0x80 && vec_b.len() == 2 {
                        let ec = c_be_u16(vec_b, 0)?;
                        let _ = write!(tokens, " errcode {ec}");
                        if ep < val.len()
                            && let Some((tet, vet, _)) = read_der_tlv(val, ep)
                            && tet == 0x81
                            && let Ok(s) = core::str::from_utf8(vet)
                        {
                            push_str_if(&mut tokens, "errtext", s, "\0");
                        }
                    }
                }
                _ => return None,
            }
            ap = next;
        }
    }

    Some(ProtocolDissection {
        protocol: Protocol::H248,
        tokens,
        residual_payload: payload.get(end..)?.to_vec(),
        explicit_transport: None,
    })
}
