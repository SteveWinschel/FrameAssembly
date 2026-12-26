//! Open Charge Point Protocol (OCPP 1.6J/2.0.1) (`ocpp`) Layer 7 wire payload builder.
//!
//! Standard: Open Charge Alliance OCPP 1.6J / 2.0.1 (<https://openchargealliance.org/protocols/open-charge-point-protocol/>).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::OcppSpec;
use crate::builders::WireContext;

/// Default OCPP BootNotification JSON body.
pub(crate) const DEFAULT_JSON_BODY: &str =
    "{\"chargePointVendor\":\"Vendor\",\"chargePointModel\":\"M1\"}";

/// Builds a `ocpp` wire payload from `spec` and `payload_bytes`.
pub fn build_ocpp_payload(
    _ctx: &WireContext<'_>,
    spec: &OcppSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let msgtype = spec.msgtype.unwrap_or(2);
    let uniq = spec.msguniqid.unwrap_or("19223201");
    let jsonbody = spec.jsonbody.unwrap_or(DEFAULT_JSON_BODY);
    let mut text = String::new();
    match msgtype {
        3 => {
            let _ = write!(text, "[3,\"{uniq}\",{jsonbody}]");
        }
        4 => {
            let errcode = spec.errcode.unwrap_or("InternalError");
            let errdesc = spec.errdesc.unwrap_or("");
            let _ = write!(
                text,
                "[4,\"{uniq}\",\"{errcode}\",\"{errdesc}\",{jsonbody}]"
            );
        }
        _ => {
            let action = spec.action.unwrap_or("BootNotification");
            let _ = write!(text, "[2,\"{uniq}\",\"{action}\",{jsonbody}]");
        }
    }
    let mut out = Vec::with_capacity(text.len() + payload_bytes.len());
    out.extend_from_slice(text.as_bytes());
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
