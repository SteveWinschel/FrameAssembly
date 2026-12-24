//! FOUNDATION Fieldbus HSE (`ff`) wire payload builder.
//!
//! Standard: FF-588 / IEC 61158-6-5 (High Speed Ethernet).

use alloc::vec::Vec;

use crate::ast::FfSpec;
use crate::builders::WireContext;

/// Default FDA trailer option bitmask (`msg_num` | `invoke_id`).
pub(crate) const DEFAULT_OPTS: u8 = 0xc0;

/// Builds a `ff` wire payload from `spec` and `payload_bytes`.
pub fn build_ff_payload(_ctx: &WireContext<'_>, spec: &FfSpec, payload_bytes: &[u8]) -> Vec<u8> {
    let version = spec.version.unwrap_or(1);
    let protoid = spec.protoid.unwrap_or(3) & 0x3f;
    let msgclass = spec.msgclass.unwrap_or(0) & 0x03;
    let confirmed = spec.confirmed.unwrap_or(true);
    let service = spec.service.unwrap_or(3) & 0x7f;
    let fdaaddr = spec.fdaaddr.unwrap_or(1);
    let msgnum = spec.msgnum.unwrap_or(1);
    let invokeid = spec.invokeid.unwrap_or(1);
    let timestamp = spec.timestamp.unwrap_or(0);
    let extctrl = spec.extctrl.unwrap_or(0);

    let mut opts = match spec.opts {
        Some(explicit) => explicit,
        None => {
            let mut auto = DEFAULT_OPTS;
            if timestamp != 0 {
                auto |= 0x20;
            }
            if extctrl != 0 {
                auto |= 0x08;
            }
            auto
        }
    };
    if let Some(pad) = spec.padlen {
        opts = (opts & !0x07) | (pad & 0x07);
    }
    let padlen = usize::from(opts & 0x07);

    let mut trailer = Vec::with_capacity(20);
    if (opts & 0x80) != 0 {
        trailer.extend_from_slice(&msgnum.to_be_bytes());
    }
    if (opts & 0x40) != 0 {
        trailer.extend_from_slice(&invokeid.to_be_bytes());
    }
    if (opts & 0x20) != 0 {
        trailer.extend_from_slice(&timestamp.to_be_bytes());
    }
    if (opts & 0x08) != 0 {
        trailer.extend_from_slice(&extctrl.to_be_bytes());
    }

    let msg_len = 12 + 8 + padlen + trailer.len();
    let mut body = Vec::with_capacity(msg_len + payload_bytes.len());
    body.push(version);
    body.push(opts);
    body.push((protoid << 2) | msgclass);
    body.push((u8::from(confirmed) << 7) | service);
    body.extend_from_slice(&fdaaddr.to_be_bytes());
    body.extend_from_slice(&(msg_len as u32).to_be_bytes());
    body.resize(20 + padlen, 0u8);
    body.extend_from_slice(&trailer);
    if !payload_bytes.is_empty() {
        body.extend_from_slice(payload_bytes);
    }
    body
}
