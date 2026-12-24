//! GSMA SGP32 eSIM RSP (`sgp32`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::l7::split_crlf_headers;
use crate::reverse::{ProtocolDissection, push_str_if, sd};

/// Extracts a JSON string value for `"key":"value"` from a flat object body.
fn json_str<'a>(body: &'a str, key: &str) -> Option<&'a str> {
    let needle = alloc::format!("\"{key}\":\"");
    let after = body.split_once(&needle)?.1;
    after.split_once('"').map(|(v, _)| v)
}

/// Dissects HTTP JSON `sgp32` ES9+/ESipa messages strictly before generic `http`.
pub(crate) fn dissect_sgp32(payload: &[u8]) -> Option<ProtocolDissection> {
    let (hdrs, body_bytes) = split_crlf_headers(payload)?;
    let start = hdrs.lines().next()?;
    let endpoint = start.strip_prefix("POST ")?.split(' ').next()?;
    let mut adminproto = "";
    let mut smdp = "";
    for line in hdrs.lines() {
        if let Some(v) = line.strip_prefix("X-Admin-Protocol: ") {
            adminproto = v.trim();
        } else if let Some(v) = line.strip_prefix("Host: ") {
            smdp = v.trim();
        }
    }
    if !adminproto.starts_with("gsma/rsp/v3.") && !endpoint.starts_with("/gsma/rsp3/") {
        return None;
    }
    let body = core::str::from_utf8(body_bytes).ok()?;
    let challenge = json_str(body, "euiccChallenge").unwrap_or("");
    let euiccinfo1 = json_str(body, "euiccInfo1").unwrap_or("");
    let mut t = String::from("sgp32");
    push_str_if(
        &mut t,
        "endpoint",
        endpoint,
        crate::builders::l7::sgp32::DEFAULT_ENDPOINT,
    );
    push_str_if(&mut t, "smdp", smdp, "smdp.example.com");
    push_str_if(
        &mut t,
        "adminproto",
        adminproto,
        crate::builders::l7::sgp32::DEFAULT_ADMIN_PROTO,
    );
    push_str_if(
        &mut t,
        "challenge",
        challenge,
        crate::builders::l7::sgp32::DEFAULT_CHALLENGE,
    );
    push_str_if(
        &mut t,
        "euiccinfo1",
        euiccinfo1,
        crate::builders::l7::sgp32::DEFAULT_EUICC_INFO1,
    );
    Some(sd(Protocol::Sgp32, t, alloc::vec::Vec::new()))
}
