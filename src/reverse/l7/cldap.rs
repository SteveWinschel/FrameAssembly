//! Connectionless LDAP (CLDAP) (`cldap`) reverse decompiler.
//!
//! Standard: RFC 1798 / RFC 3893 / MS-ADTS 6.3.3.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{push_bool_if, push_flag_if, read_der_tlv};
use crate::reverse::{push_if, push_str_if};
use alloc::string::String;

/// Decodes an unsigned big-endian ASN.1 BER INTEGER slice into `u32`.
fn decode_ber_u32(b: &[u8]) -> Option<u32> {
    if b.is_empty() || b.len() > 5 {
        return None;
    }
    let mut v = 0u32;
    for &byte in b {
        v = v.checked_shl(8)?.checked_add(u32::from(byte))?;
    }
    Some(v)
}

/// Attempts to dissect a `cldap` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_cldap(payload: &[u8]) -> Option<ProtocolDissection> {
    let (seq_tag, seq_val, end_off) = read_der_tlv(payload, 0)?;
    if seq_tag != 0x30 {
        return None;
    }
    let (id_tag, id_val, off1) = read_der_tlv(seq_val, 0)?;
    if id_tag != 0x02 {
        return None;
    }
    let msgid = decode_ber_u32(id_val)?;
    let (op_tag, op_val, _) = read_der_tlv(seq_val, off1)?;
    // Guard UDP 389 shared with LDAP: claim only CLDAP Search ops (0x63..=0x65).
    if !matches!(op_tag, 0x63..=0x65) {
        return None;
    }
    let mut tokens = String::from("cldap");
    push_if(&mut tokens, "msgid", msgid, 1);
    match op_tag {
        0x63 => {
            let (t_dn, v_dn, p) = read_der_tlv(op_val, 0)?;
            if t_dn != 0x04 {
                return None;
            }
            if let Ok(dn) = core::str::from_utf8(v_dn) {
                push_str_if(&mut tokens, "basedn", dn, "");
            }
            let (_, v_sc, p) = read_der_tlv(op_val, p)?;
            let (_, v_dr, p) = read_der_tlv(op_val, p)?;
            let (_, v_sz, p) = read_der_tlv(op_val, p)?;
            let (_, v_tm, p) = read_der_tlv(op_val, p)?;
            let (_, v_to, p) = read_der_tlv(op_val, p)?;
            let (t_fl, v_fl, _) = read_der_tlv(op_val, p)?;
            push_if(&mut tokens, "scope", v_sc.first().copied().unwrap_or(0), 0);
            push_if(&mut tokens, "deref", v_dr.first().copied().unwrap_or(0), 0);
            push_if(
                &mut tokens,
                "sizelimit",
                decode_ber_u32(v_sz).unwrap_or(0),
                0,
            );
            push_if(
                &mut tokens,
                "timelimit",
                decode_ber_u32(v_tm).unwrap_or(0),
                0,
            );
            push_bool_if(
                &mut tokens,
                "typesonly",
                v_to.first().copied().unwrap_or(0) != 0,
                false,
            );
            if t_fl == 0x87
                && let Ok(fl) = core::str::from_utf8(v_fl)
            {
                push_str_if(&mut tokens, "filter", fl, "objectclass");
            }
        }
        0x64 => {
            push_flag_if(&mut tokens, "searchres", true);
            let (t_dn, v_dn, _) = read_der_tlv(op_val, 0)?;
            if t_dn == 0x04
                && let Ok(dn) = core::str::from_utf8(v_dn)
            {
                push_str_if(&mut tokens, "basedn", dn, "");
            }
        }
        0x65 => {
            push_flag_if(&mut tokens, "searchdone", true);
            let (_, v_rc, p) = read_der_tlv(op_val, 0)?;
            push_if(
                &mut tokens,
                "resultcode",
                v_rc.first().copied().unwrap_or(0),
                0,
            );
            if let Some((0x04, v_dn, _)) = read_der_tlv(op_val, p)
                && let Ok(dn) = core::str::from_utf8(v_dn)
            {
                push_str_if(&mut tokens, "basedn", dn, "");
            }
        }
        _ => return None,
    }
    Some(ProtocolDissection {
        protocol: Protocol::Cldap,
        tokens,
        residual_payload: payload.get(end_off..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
