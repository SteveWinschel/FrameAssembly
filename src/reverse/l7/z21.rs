//! Roco Z21 Digital Model Railway LAN Protocol (`z21`) reverse decompiler.
//!
//! Standard: Roco/Fleischmann Z21 LAN Protocol (UDP 21105 / 21106).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_le_u16, c_le_u32, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_hex, push_if};

/// Attempts to dissect a `z21` UDP payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_z21(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let total_len = usize::from(c_le_u16(payload, 0)?);
    let cmd = c_le_u16(payload, 2)?;
    if total_len < 4 || total_len > payload.len() {
        return None;
    }
    if !(0x0010..=0x00c4).contains(&cmd) {
        return None;
    }
    let data = payload.get(4..total_len)?;

    let mut tokens = String::from("z21");
    push_hex(&mut tokens, "z21cmd", u64::from(cmd), 0x0010, 4);

    if cmd == 0x0040 && data.len() >= 5 {
        let chk_body = data.get(..data.len() - 1)?;
        let xor = chk_body.iter().fold(0u8, |acc, &b| acc ^ b);
        if data.last() == Some(&xor) {
            let xhdr = *chk_body.first()?;
            if xhdr == 0x53 && chk_body.len() == 4 {
                push_hex(&mut tokens, "xheader", u64::from(xhdr), 0, 2);
                push_if(&mut tokens, "turnoutaddr", c_be_u16(chk_body, 1)?, 1);
                push_hex(&mut tokens, "xdb0", u64::from(*chk_body.get(3)?), 0, 2);
            } else if chk_body.len() == 5 {
                let xdb0 = *chk_body.get(1)?;
                let loco = c_be_u16(chk_body, 2)?;
                let b4 = *chk_body.get(4)?;
                push_hex(&mut tokens, "xheader", u64::from(xhdr), 0, 2);
                push_hex(&mut tokens, "xdb0", u64::from(xdb0), 0, 2);
                push_if(&mut tokens, "locoaddr", loco, 3);
                if xdb0 == 0xf8 {
                    push_if(&mut tokens, "funcstate", (b4 >> 6) & 0x03, 0);
                    push_if(&mut tokens, "funcnum", b4 & 0x3f, 0);
                } else {
                    push_flag_if(&mut tokens, "direction", (b4 & 0x80) != 0);
                    push_if(&mut tokens, "speed", b4 & 0x7f, 0);
                }
            } else {
                push_bytes_if(&mut tokens, "bodyhex", data, &[]);
            }
        } else {
            push_bytes_if(&mut tokens, "bodyhex", data, &[]);
        }
    } else if cmd == 0x0050 && data.len() == 4 {
        push_hex(
            &mut tokens,
            "bcastflags",
            u64::from(c_le_u32(data, 0)?),
            0,
            8,
        );
    } else if cmd == 0x0010 && data.len() == 4 {
        push_if(&mut tokens, "serialno", c_le_u32(data, 0)?, 0);
    } else {
        push_bytes_if(&mut tokens, "bodyhex", data, &[]);
    }

    Some(ProtocolDissection {
        protocol: Protocol::Z21,
        tokens,
        residual_payload: payload.get(total_len..)?.to_vec(),
        explicit_transport: None,
    })
}
