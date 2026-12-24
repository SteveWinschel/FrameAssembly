//! SoulSeek Peer-to-Peer Protocol (`slsk`) wire payload builder.
//!
//! Standard: SoulSeek Binary TCP Protocol (TCP 2234 / 2240 / 5534).

use alloc::vec::Vec;

use crate::ast::SlskSpec;
use crate::builders::WireContext;

/// Default zero-modifier `slsk` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];

/// Appends a SoulSeek `u32_le len` + UTF-8 string to `out`.
fn push_slsk_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

/// Builds a `slsk` wire payload from `spec` and `payload_bytes`.
pub fn build_slsk_payload(
    _ctx: &WireContext<'_>,
    spec: &SlskSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    if *spec == SlskSpec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let code = spec.msgcode.unwrap_or(1);
    let mut body = Vec::new();
    if let Some(ref raw) = spec.bodyhex
        && !raw.is_empty()
    {
        body.extend_from_slice(raw);
    } else {
        match code {
            1 if spec.username.is_some() || spec.password.is_some() || spec.clientver.is_some() => {
                push_slsk_str(&mut body, spec.username.unwrap_or(""));
                push_slsk_str(&mut body, spec.password.unwrap_or(""));
                body.extend_from_slice(&spec.clientver.unwrap_or(160).to_le_bytes());
            }
            2 if spec.waitport.is_some() => {
                body.extend_from_slice(&spec.waitport.unwrap_or(2234).to_le_bytes());
            }
            3 if spec.username.is_some() => {
                push_slsk_str(&mut body, spec.username.unwrap_or(""));
            }
            13 if spec.roomname.is_some() => {
                push_slsk_str(&mut body, spec.roomname.unwrap_or(""));
            }
            22 if spec.roomname.is_some() || spec.chattext.is_some() => {
                push_slsk_str(&mut body, spec.roomname.unwrap_or(""));
                push_slsk_str(&mut body, spec.chattext.unwrap_or(""));
            }
            26 if spec.token.is_some() || spec.query.is_some() => {
                body.extend_from_slice(&spec.token.unwrap_or(1).to_le_bytes());
                push_slsk_str(&mut body, spec.query.unwrap_or(""));
            }
            _ => {}
        }
    }

    let msg_len = (4 + body.len()) as u32;
    let mut out = Vec::with_capacity(8 + body.len() + payload_bytes.len());
    out.extend_from_slice(&msg_len.to_le_bytes());
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(payload_bytes);
    out
}
