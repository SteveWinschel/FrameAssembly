//! Roughtime Secure Time Synchronization Protocol (`roughtime`) reverse decompiler.
//!
//! Standard: IETF `draft-ietf-ntp-roughtime` / Google Roughtime (UDP 2002 / 2003).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_le_u32, c_le_u64, push_bytes_if, push_flag_if};
use crate::reverse::{ProtocolDissection, push_if, push_str_if};

/// Attempts to dissect a `roughtime` packet back into canonical `.frasm` tokens.
pub(crate) fn dissect_roughtime(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 12 {
        return None;
    }
    let (legacy, map_start, map_end) = if payload.get(..8) == Some(b"ROUGHTIM") {
        let mlen = usize::try_from(c_le_u32(payload, 8)?).ok()?;
        let end = 12usize.checked_add(mlen)?;
        if end > payload.len() {
            return None;
        }
        (false, 12usize, end)
    } else {
        let nt = c_le_u32(payload, 0)?;
        if !(1..=16).contains(&nt) {
            return None;
        }
        let search_end = payload.len().min(68);
        if !payload.get(4..search_end)?.windows(4).any(|w| w == b"NONC") {
            return None;
        }
        (true, 0usize, payload.len())
    };

    let map = payload.get(map_start..map_end)?;
    let num_tags = usize::try_from(c_le_u32(map, 0)?).ok()?;
    if !(1..=16).contains(&num_tags) {
        return None;
    }
    let offsets_count = num_tags - 1;
    let tags_off = 4usize.checked_add(offsets_count.checked_mul(4)?)?;
    let vals_off = tags_off.checked_add(num_tags.checked_mul(4)?)?;
    if vals_off > map.len() {
        return None;
    }

    let mut offsets: Vec<usize> = Vec::with_capacity(num_tags);
    offsets.push(0);
    for i in 0..offsets_count {
        offsets.push(usize::try_from(c_le_u32(map, 4 + i * 4)?).ok()?);
    }

    let mut tokens = String::from("roughtime");
    push_flag_if(&mut tokens, "legacy", legacy);
    let mut vals_total = 0usize;
    for i in 0..num_tags {
        let tag = map.get(tags_off + i * 4..tags_off + i * 4 + 4)?;
        let start = vals_off.checked_add(offsets[i])?;
        let end = if i + 1 < num_tags {
            vals_off.checked_add(offsets[i + 1])?
        } else {
            map.len()
        };
        if end < start || end > map.len() {
            return None;
        }
        let val = map.get(start..end)?;
        vals_total = vals_total.max(end);
        match tag {
            b"CERT" => push_bytes_if(&mut tokens, "certhex", val, &[]),
            b"MIDP" if val.len() >= 8 => push_if(&mut tokens, "midpoint", c_le_u64(val, 0)?, 0),
            b"NONC" => push_bytes_if(&mut tokens, "nonce", val, &[0xaau8; 64]),
            [b'P', b'A', b'D', 0xff] => push_if(&mut tokens, "padlen", val.len() as u32, 0),
            b"RADI" if val.len() >= 4 => push_if(&mut tokens, "radius", c_le_u32(val, 0)?, 1),
            b"ROOT" => push_bytes_if(&mut tokens, "roothex", val, &[]),
            [b'S', b'I', b'G', 0x00] => push_bytes_if(&mut tokens, "sighex", val, &[]),
            [b'S', b'R', b'V', 0x00] => push_bytes_if(&mut tokens, "srvhash", val, &[]),
            [b'V', b'E', b'R', 0x00] => {
                let mut s = String::new();
                for (j, chunk) in val.as_chunks::<4>().0.iter().enumerate() {
                    if j > 0 {
                        s.push(',');
                    }
                    let v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    let _ = write!(s, "{v}");
                }
                push_str_if(&mut tokens, "verlist", &s, "");
            }
            _ => {}
        }
    }

    let residual = if legacy {
        payload.get(vals_total..)?
    } else {
        payload.get(map_end..)?
    };
    Some(ProtocolDissection {
        protocol: Protocol::Roughtime,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
