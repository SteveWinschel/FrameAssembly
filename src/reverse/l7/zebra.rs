//! Quagga / FRRouting Zebra Protocol (ZAPI) (`zebra`) reverse decompiler.
//!
//! Standard: Quagga / FRRouting ZAPI IPC Wire Protocol (TCP 2600).

use alloc::string::String;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_hex, push_if, push_ip_if, push_str_if};

/// Attempts to dissect a `zebra` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_zebra(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 4 {
        return None;
    }
    let zapilen = c_be_u16(payload, 0)?;
    let marker = *payload.get(2)?;
    if !matches!(marker, 0xfe | 0xff) {
        return None;
    }
    let (ver, vrfid, cmd, hdr_len) = if marker == 0xfe {
        if payload.len() == 4 || zapilen == 4 {
            (0u8, 0u16, u16::from(*payload.get(3)?), 4usize)
        } else {
            let ver = *payload.get(3)?;
            if !(1..=6).contains(&ver) {
                return None;
            }
            if ver >= 3 {
                (ver, c_be_u16(payload, 4)?, c_be_u16(payload, 6)?, 8usize)
            } else {
                (ver, 0u16, c_be_u16(payload, 4)?, 6usize)
            }
        }
    } else {
        let ver = *payload.get(3)?;
        if !(1..=6).contains(&ver) {
            return None;
        }
        if ver >= 3 {
            (ver, c_be_u16(payload, 4)?, c_be_u16(payload, 6)?, 8usize)
        } else {
            (ver, 0u16, c_be_u16(payload, 4)?, 6usize)
        }
    };
    if payload.len() < hdr_len {
        return None;
    }

    let zlen_usize = usize::from(zapilen);
    let (body, residual, len_override) = if zlen_usize >= hdr_len && zlen_usize <= payload.len() {
        (
            payload.get(hdr_len..zlen_usize)?,
            payload.get(zlen_usize..)?,
            false,
        )
    } else {
        (payload.get(hdr_len..)?, &[][..], true)
    };

    let mut tokens = String::from("zebra");
    push_if(&mut tokens, "zapiver", ver, 2);
    let def_marker: u8 = if ver == 0 { 0xfe } else { 0xff };
    push_hex(
        &mut tokens,
        "zapimarker",
        u64::from(marker),
        u64::from(def_marker),
        2,
    );
    push_if(&mut tokens, "zapicmd", cmd, 1);
    if ver >= 3 {
        push_if(&mut tokens, "vrfid", vrfid, 0);
    }

    if body.len() == 24 && cmd != 7 {
        let name_raw = body.get(..20)?;
        let nul = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        let name = core::str::from_utf8(name_raw.get(..nul)?).ok()?;
        let ifindex = c_be_u32(body, 20)?;
        push_str_if(&mut tokens, "ifname", name, "eth0");
        push_if(&mut tokens, "ifindex", ifindex, 1);
    } else if body.len() >= 15 && body.get(2) == Some(&0x07) {
        let rtype = *body.first()?;
        let rflags = *body.get(1)?;
        let pfx_len = *body.get(3)?;
        if pfx_len > 32 {
            return None;
        }
        let pfx_bytes = usize::from(pfx_len).div_ceil(8);
        let mut pfx = [0u8; 4];
        let pfx_slice = body.get(4..4usize.checked_add(pfx_bytes)?)?;
        pfx[..pfx_bytes].copy_from_slice(pfx_slice);
        let nh_off = 4usize.checked_add(pfx_bytes)?;
        let nh_cnt = *body.get(nh_off)?;
        let nh_type = *body.get(nh_off + 1)?;
        if nh_cnt != 1 || nh_type != 1 {
            return None;
        }
        let nh_ip_slice = body.get(nh_off + 2..nh_off + 6)?;
        let nh_ip = Ipv4Addr::new(
            nh_ip_slice[0],
            nh_ip_slice[1],
            nh_ip_slice[2],
            nh_ip_slice[3],
        );
        let dist = *body.get(nh_off + 6)?;
        let metric = c_be_u32(body, nh_off + 7)?;
        push_if(&mut tokens, "routetype", rtype, 0);
        push_if(&mut tokens, "routeflags", rflags, 0);
        push_ip_if(
            &mut tokens,
            "prefix4",
            Ipv4Addr::from(pfx),
            Ipv4Addr::new(10, 0, 0, 0),
        );
        push_if(&mut tokens, "prefixlen", pfx_len, 24);
        push_ip_if(&mut tokens, "nexthop4", nh_ip, Ipv4Addr::new(10, 0, 0, 1));
        push_if(&mut tokens, "distance", dist, 0);
        push_if(&mut tokens, "metric", metric, 0);
    }

    if len_override {
        push_if(
            &mut tokens,
            "zapilen",
            zapilen,
            (hdr_len + body.len()) as u16,
        );
    }

    Some(ProtocolDissection {
        protocol: Protocol::Zebra,
        tokens,
        residual_payload: residual.to_vec(),
        explicit_transport: None,
    })
}
