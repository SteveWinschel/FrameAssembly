//! MEGACO/H.248 Text (`megaco`) wire payload builder.
//!
//! Standard: RFC 3525 / ITU-T H.248.1.

use crate::ast::MegacoSpec;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Builds a `megaco` wire payload from `spec` and `payload_bytes`.
pub fn build_megaco_payload(
    _ctx: &WireContext<'_>,
    spec: &MegacoSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let mid = spec.mid.unwrap_or("[10.0.0.1]:2944");
    let txid = spec.txid.unwrap_or(1);
    let ctx = spec.ctx.unwrap_or("-");
    let termid = spec.termid.unwrap_or("ROOT");
    let verb = if spec.modify {
        "Modify"
    } else if spec.add {
        "Add"
    } else if spec.subtract {
        "Subtract"
    } else if spec.servicechange {
        "ServiceChange"
    } else if spec.notify {
        "Notify"
    } else {
        let _ = spec.auditvalue;
        "AuditValue"
    };
    let tx_kw = if spec.reply { "Reply" } else { "Transaction" };
    let inner = match spec.mode {
        Some(m) if m != "sendreceive" => format!("Media {{ LocalControl {{ Mode = {m} }} }}"),
        _ => alloc::string::String::from("Audit { }"),
    };
    let msg = format!(
        "MEGACO/{version} {mid} {tx_kw} = {txid} {{ Context = {ctx} {{ {verb} = {termid} {{ {inner} }} }} }}"
    );
    let mut out = Vec::with_capacity(msg.len() + payload_bytes.len());
    out.extend_from_slice(msg.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
