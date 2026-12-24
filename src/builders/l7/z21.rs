//! Roco Z21 Digital Model Railway LAN Protocol (`z21`) wire payload builder.
//!
//! Standard: Roco/Fleischmann Z21 LAN Protocol (UDP 21105 / 21106).

use alloc::vec::Vec;

use crate::ast::Z21Spec;
use crate::builders::WireContext;

/// Default zero-modifier `z21` payload verified against `sharkd 4.6.10`.
pub(crate) const DEFAULT_BODY: &[u8] = &[0x04, 0x00, 0x10, 0x00];

/// Builds a `z21` wire payload from `spec` and `payload_bytes`.
pub fn build_z21_payload(_ctx: &WireContext<'_>, spec: &Z21Spec, payload_bytes: &[u8]) -> Vec<u8> {
    if *spec == Z21Spec::default() {
        let mut body = Vec::with_capacity(DEFAULT_BODY.len() + payload_bytes.len());
        body.extend_from_slice(DEFAULT_BODY);
        body.extend_from_slice(payload_bytes);
        return body;
    }

    let has_lanx = spec.xheader.is_some()
        || spec.xdb0.is_some()
        || spec.locoaddr.is_some()
        || spec.speed.is_some()
        || spec.direction
        || spec.funcnum.is_some()
        || spec.funcstate.is_some()
        || spec.turnoutaddr.is_some();
    let cmd = spec.z21cmd.unwrap_or(if has_lanx {
        0x0040
    } else if spec.bcastflags.is_some() {
        0x0050
    } else {
        0x0010
    });

    let mut data = Vec::new();
    if let Some(ref raw) = spec.bodyhex
        && !raw.is_empty()
    {
        data.extend_from_slice(raw);
    } else if cmd == 0x0040 || has_lanx {
        let xhdr = spec.xheader.unwrap_or(if spec.turnoutaddr.is_some() {
            0x53
        } else {
            0xe4
        });
        data.push(xhdr);
        if xhdr == 0x53 {
            let ta = spec.turnoutaddr.unwrap_or(1);
            data.extend_from_slice(&ta.to_be_bytes());
            data.push(spec.xdb0.unwrap_or(0x88));
        } else {
            let xdb0 = spec
                .xdb0
                .unwrap_or(if spec.funcnum.is_some() || spec.funcstate.is_some() {
                    0xf8
                } else {
                    0x13
                });
            data.push(xdb0);
            data.extend_from_slice(&spec.locoaddr.unwrap_or(3).to_be_bytes());
            if xdb0 == 0xf8 {
                let fb = ((spec.funcstate.unwrap_or(0) & 0x03) << 6)
                    | (spec.funcnum.unwrap_or(0) & 0x3f);
                data.push(fb);
            } else {
                let sp = (u8::from(spec.direction) << 7) | (spec.speed.unwrap_or(0) & 0x7f);
                data.push(sp);
            }
        }
        let xor = data.iter().fold(0u8, |acc, &b| acc ^ b);
        data.push(xor);
    } else if cmd == 0x0050 || spec.bcastflags.is_some() {
        data.extend_from_slice(&spec.bcastflags.unwrap_or(0).to_le_bytes());
    } else if cmd == 0x0010 && spec.serialno.is_some() {
        data.extend_from_slice(&spec.serialno.unwrap_or(0).to_le_bytes());
    }

    let total_len = (4 + data.len()) as u16;
    let mut out = Vec::with_capacity(4 + data.len() + payload_bytes.len());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&data);
    out.extend_from_slice(payload_bytes);
    out
}
