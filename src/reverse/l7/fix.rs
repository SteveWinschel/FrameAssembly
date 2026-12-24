//! Financial Information eXchange (FIX) (`fix`) reverse decompiler.
//!
//! Standard: FIX Protocol 4.0-5.0SP2 (FIX Trading Community).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::push_bool_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Parses a decimal ASCII slice into `u64` without panicking.
fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    core::str::from_utf8(bytes).ok()?.parse::<u64>().ok()
}

/// Attempts to dissect a `fix` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_fix(payload: &[u8]) -> Option<ProtocolDissection> {
    if !payload.starts_with(b"8=FIX.") && !payload.starts_with(b"8=FIXT.") {
        return None;
    }
    let first_soh = payload.iter().position(|&b| b == 0x01)?;
    let beginstring = core::str::from_utf8(payload.get(2..first_soh)?).ok()?;

    let after_8 = payload.get(first_soh + 1..)?;
    if !after_8.starts_with(b"9=") {
        return None;
    }
    let second_soh_rel = after_8.iter().position(|&b| b == 0x01)?;
    let body_len = usize::try_from(parse_ascii_u64(after_8.get(2..second_soh_rel)?)?).ok()?;
    let body_start = first_soh
        .checked_add(1)?
        .checked_add(second_soh_rel)?
        .checked_add(1)?;
    let body_end = body_start.checked_add(body_len)?;
    let body = payload.get(body_start..body_end)?;

    let trailer = payload.get(body_end..)?;
    if !trailer.starts_with(b"10=") {
        return None;
    }
    let trailer_soh = trailer.iter().position(|&b| b == 0x01)?;
    let csum_bytes = trailer.get(3..trailer_soh)?;
    if csum_bytes.len() != 3 {
        return None;
    }
    let wire_csum = u8::try_from(parse_ascii_u64(csum_bytes)?).ok()?;
    let mut calc_csum: u8 = 0;
    for &b in payload.get(..body_end)? {
        calc_csum = calc_csum.wrapping_add(b);
    }
    let badfixcsum = wire_csum != calc_csum;
    let residual_start = body_end.checked_add(trailer_soh)?.checked_add(1)?;

    let mut msgtype = "";
    let mut msgseqnum = 1u64;
    let mut sendercomp = "";
    let mut targetcomp = "";
    let mut sendingtime = "";
    let mut encryptmethod = 0u8;
    let mut heartbeat = 30u32;
    let mut symbol = "";
    let mut side = 1u8;
    let mut orderqty = 0u64;
    let mut price = "";
    let mut clordid = "";

    let mut pos = 0usize;
    while pos < body.len() {
        let rem = body.get(pos..)?;
        let end_rel = rem.iter().position(|&b| b == 0x01)?;
        let field = rem.get(..end_rel)?;
        let eq = field.iter().position(|&b| b == b'=')?;
        let tag = core::str::from_utf8(field.get(..eq)?).ok()?;
        let val = core::str::from_utf8(field.get(eq + 1..)?).ok()?;
        match tag {
            "35" => msgtype = val,
            "34" => msgseqnum = val.parse::<u64>().ok()?,
            "49" => sendercomp = val,
            "56" => targetcomp = val,
            "52" => sendingtime = val,
            "98" => encryptmethod = val.parse::<u8>().ok()?,
            "108" => heartbeat = val.parse::<u32>().ok()?,
            "55" => symbol = val,
            "54" => side = val.parse::<u8>().ok()?,
            "38" => orderqty = val.parse::<u64>().ok()?,
            "44" => price = val,
            "11" => clordid = val,
            _ => return None,
        }
        pos = pos.checked_add(end_rel + 1)?;
    }

    let mut tokens = String::from("fix");
    push_str_if(&mut tokens, "beginstring", beginstring, "FIX.4.2");
    push_str_if(&mut tokens, "msgtype", msgtype, "A");
    push_if(&mut tokens, "msgseqnum", msgseqnum, 1);
    push_str_if(&mut tokens, "sendercomp", sendercomp, "CLIENT");
    push_str_if(&mut tokens, "targetcomp", targetcomp, "BROKER");
    push_str_if(
        &mut tokens,
        "sendingtime",
        sendingtime,
        "20260101-00:00:00.000",
    );
    push_if(&mut tokens, "encryptmethod", encryptmethod, 0);
    push_if(&mut tokens, "heartbeat", heartbeat, 30);
    push_str_if(&mut tokens, "symbol", symbol, "");
    push_if(&mut tokens, "side", side, 1);
    push_if(&mut tokens, "orderqty", orderqty, 0);
    push_str_if(&mut tokens, "price", price, "");
    push_str_if(&mut tokens, "clordid", clordid, "");
    push_bool_if(&mut tokens, "badfixcsum", badfixcsum, false);

    Some(ProtocolDissection {
        protocol: Protocol::Fix,
        tokens,
        residual_payload: payload.get(residual_start..)?.to_vec(),
        explicit_transport: None,
    })
}
