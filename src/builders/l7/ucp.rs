//! EMI/UCP SMSC Protocol (`ucp`) wire payload builder.
//!
//! Standard: CMG/Logica EMI/UCP v4.x.

use crate::ast::UcpSpec;
use crate::builders::WireContext;
use alloc::format;
use alloc::vec::Vec;

/// Builds a `ucp` wire payload from `spec` and `payload_bytes`.
pub fn build_ucp_payload(
    _ctx: &WireContext<'_>,
    spec: &UcpSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let trn = spec.trn.unwrap_or(1).min(99);
    let is_res = spec.resack || spec.nack || spec.optype == Some("R");
    let optype = if is_res { "R" } else { "O" };
    let ot = spec.ot.unwrap_or(31).min(99);
    let adc = spec.adc.unwrap_or("1234");
    let pid = spec.pid.unwrap_or("0539");

    let data = if is_res {
        if spec.nack || spec.errcode.is_some() {
            format!(
                "N/{:02}/{}",
                spec.errcode.unwrap_or(1).min(99),
                spec.msg.unwrap_or("")
            )
        } else {
            format!("A/{}", spec.msg.unwrap_or(""))
        }
    } else if ot == 60 {
        format!(
            "{}////{}//{}",
            adc,
            spec.username.unwrap_or(""),
            spec.password.unwrap_or("")
        )
    } else if spec.oadc.is_some() || spec.msg.is_some() {
        format!(
            "{}/{}////{}",
            adc,
            spec.oadc.unwrap_or(""),
            spec.msg.unwrap_or("")
        )
    } else {
        format!("{adc}/{pid}")
    };

    let body_len = 2 + 1 + 5 + 1 + 1 + 1 + 2 + 1 + data.len() + 1 + 2;
    let prefix = format!("{trn:02}/{body_len:05}/{optype}/{ot:02}/{data}/");
    let ck: u8 = prefix.bytes().fold(0u8, u8::wrapping_add);
    let mut out = Vec::with_capacity(prefix.len() + 4 + payload_bytes.len());
    out.push(0x02);
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(format!("{ck:02X}").as_bytes());
    out.push(0x03);
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
