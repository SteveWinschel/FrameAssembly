//! Tailscale DERP (`derp`) reverse decompiler.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u32, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Dissects Tailscale DERP magic-framed packets or HTTP `Upgrade: derp` handshakes.
pub(crate) fn dissect_derp(payload: &[u8]) -> Option<ProtocolDissection> {
    const UPGRADE: &[u8] =
        b"GET /derp HTTP/1.1\r\nHost: derp.example\r\nConnection: Upgrade\r\nUpgrade: derp\r\n\r\n";
    if let Some(rest) = payload.strip_prefix(UPGRADE) {
        return Some(sd(
            Protocol::Derp,
            String::from("derp upgrade"),
            rest.to_vec(),
        ));
    }
    if payload.len() < 13 || !payload.starts_with(crate::builders::l7::derp::DERP_MAGIC) {
        return None;
    }
    let frametype = payload[8];
    let flen = usize::try_from(c_be_u32(payload, 9)?).ok()?;
    let end = 13usize.checked_add(flen)?;
    let key = payload.get(13..end)?;
    let mut t = String::from("derp");
    push_if(&mut t, "frametype", frametype, 1);
    push_bytes_if(
        &mut t,
        "serverkey",
        key,
        &crate::builders::l7::derp::DEFAULT_SERVER_KEY,
    );
    Some(sd(
        Protocol::Derp,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
