//! MEGACO/H.248 Text (`megaco`) reverse decompiler.
//!
//! Standard: RFC 3525 / ITU-T H.248.1.

use crate::ast::Protocol;
use crate::reverse::carriers::push_flag_if;
use crate::reverse::{ProtocolDissection, push_if, push_str_if};
use alloc::string::String;

/// Attempts to dissect a `megaco` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_megaco(payload: &[u8]) -> Option<ProtocolDissection> {
    let text = core::str::from_utf8(payload).ok()?;
    let rest = text.strip_prefix("MEGACO/")?;
    let end_brace = rest.rfind('}')?;
    let core_len = 7 + end_brace + 1;
    let main = rest.get(..end_brace)?.trim_end();

    let (ver_s, after_ver) = main.split_once(' ')?;
    let version: u8 = ver_s.parse().ok()?;
    let (mid, after_mid) = after_ver.split_once(' ')?;
    let (tx_kw, after_tx) = after_mid.split_once(" = ")?;
    let is_reply = match tx_kw {
        "Transaction" => false,
        "Reply" => true,
        _ => return None,
    };
    let (txid_s, after_txid) = after_tx.split_once(" { Context = ")?;
    let txid: u32 = txid_s.parse().ok()?;
    let (ctx, after_ctx) = after_txid.split_once(" { ")?;
    let (verb, after_verb) = after_ctx.split_once(" = ")?;
    let (termid, after_term) = after_verb.split_once(" { ")?;

    let mut tokens = String::from("megaco");
    match verb {
        "AuditValue" => {}
        "Modify" => push_flag_if(&mut tokens, "modify", true),
        "Add" => push_flag_if(&mut tokens, "add", true),
        "Subtract" => push_flag_if(&mut tokens, "subtract", true),
        "ServiceChange" => push_flag_if(&mut tokens, "servicechange", true),
        "Notify" => push_flag_if(&mut tokens, "notify", true),
        _ => return None,
    }
    push_flag_if(&mut tokens, "reply", is_reply);
    push_if(&mut tokens, "version", version, 1);
    push_str_if(&mut tokens, "mid", mid, "[10.0.0.1]:2944");
    push_if(&mut tokens, "txid", txid, 1);
    push_str_if(&mut tokens, "ctx", ctx, "-");
    push_str_if(&mut tokens, "termid", termid, "ROOT");
    if let Some(m_after) = after_term.strip_prefix("Media { LocalControl { Mode = ")
        && let Some((mode, _)) = m_after.split_once(" }")
    {
        push_str_if(&mut tokens, "mode", mode, "sendreceive");
    }

    Some(ProtocolDissection {
        protocol: Protocol::Megaco,
        tokens,
        residual_payload: payload.get(core_len..)?.to_vec(),
        explicit_transport: None,
    })
}
