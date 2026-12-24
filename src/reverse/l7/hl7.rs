//! Health Level Seven v2.x (HL7 over MLLP) (`hl7`) reverse decompiler.
//!
//! Standard: HL7 v2.x over MLLP (IANA TCP 2575).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_str_if};

/// Attempts to dissect an `hl7` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_hl7(payload: &[u8]) -> Option<ProtocolDissection> {
    let (mllp, msg_bytes, residual_start) = if payload.first() == Some(&0x0B) {
        let end_pos = payload.windows(2).position(|w| w == [0x1C, 0x0D])?;
        (true, payload.get(1..end_pos)?, end_pos.checked_add(2)?)
    } else if payload.starts_with(b"MSH|") {
        (false, payload, payload.len())
    } else {
        return None;
    };

    let msg = core::str::from_utf8(msg_bytes).ok()?;
    let (msh_line, rest_raw) = msg.split_once('\r')?;
    if !msh_line.starts_with("MSH|^~\\&|") {
        return None;
    }
    let fields: alloc::vec::Vec<&str> = msh_line.split('|').collect();
    if fields.len() != 12 {
        return None;
    }
    let sendingapp = *fields.get(2)?;
    let sendingfac = *fields.get(3)?;
    let recvapp = *fields.get(4)?;
    let recvfac = *fields.get(5)?;
    let msgtime = *fields.get(6)?;
    let msgtype = *fields.get(8)?;
    let controlid = *fields.get(9)?;
    let procid = *fields.get(10)?;
    let hl7ver = *fields.get(11)?;

    let mut ackcode = "";
    let mut rest = rest_raw.trim_end_matches('\r');
    if let Some(after_msa) = rest.strip_prefix("MSA|") {
        let (msa_line, tail) = match after_msa.split_once('\r') {
            Some((l, t)) => (l, t),
            None => (after_msa, ""),
        };
        ackcode = msa_line.split('|').next().unwrap_or("");
        rest = tail.trim_end_matches('\r');
    }

    let mut tokens = String::from("hl7");
    push_str_if(&mut tokens, "sendingapp", sendingapp, "SEND");
    push_str_if(&mut tokens, "sendingfac", sendingfac, "FAC");
    push_str_if(&mut tokens, "recvapp", recvapp, "RECV");
    push_str_if(&mut tokens, "recvfac", recvfac, "FAC");
    push_str_if(&mut tokens, "msgtime", msgtime, "20260101000000");
    push_str_if(&mut tokens, "msgtype", msgtype, "ADT^A01");
    push_str_if(&mut tokens, "controlid", controlid, "1");
    push_str_if(&mut tokens, "procid", procid, "P");
    push_str_if(&mut tokens, "hl7ver", hl7ver, "2.5");
    push_bool_if(&mut tokens, "mllp", mllp, true);
    push_str_if(&mut tokens, "ackcode", ackcode, "");
    push_str_if(&mut tokens, "segments", rest, "");

    Some(ProtocolDissection {
        protocol: Protocol::Hl7,
        tokens,
        residual_payload: payload.get(residual_start..)?.to_vec(),
        explicit_transport: None,
    })
}
