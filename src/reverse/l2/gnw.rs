//! ETSI GeoNetworking (ITS-G5 / V2X) (`gnw`) reverse decompiler.
//!
//! Standard: ETSI EN 302 636-4-1 v1.4.1.

use crate::ast::Protocol;
use crate::reverse::ProtocolDissection;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{push_hex, push_if, push_mac_if};
use alloc::string::String;

/// Attempts to dissect a `gnw` payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_gnw(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 36 {
        return None;
    }
    let b0 = *payload.first()?;
    let ver = (b0 >> 4) & 0x0F;
    let basicnh = b0 & 0x0F;
    let lifetime = *payload.get(2)?;
    let rhl = *payload.get(3)?;
    let commonnh = (*payload.get(4)? >> 4) & 0x0F;
    let ht_hst = *payload.get(5)?;
    let htype = (ht_hst >> 4) & 0x0F;
    let hstype = ht_hst & 0x0F;
    let tcval = *payload.get(6)?;
    let flags = *payload.get(7)?;
    let mhl = *payload.get(10)?;
    let gm = payload.get(14..20)?;
    let gnaddr = [gm[0], gm[1], gm[2], gm[3], gm[4], gm[5]];
    let lat = c_be_u32(payload, 24)? as i32;
    let lon = c_be_u32(payload, 28)? as i32;
    let raw_spd = c_be_u16(payload, 32)? & 0x7FFF;
    let speed = if (raw_spd & 0x4000) != 0 {
        (raw_spd | 0x8000) as i16
    } else {
        raw_spd as i16
    };
    let heading = c_be_u16(payload, 34)?;
    let mut tokens = String::from("gnw");
    push_if(&mut tokens, "version", ver, 1);
    push_if(&mut tokens, "basicnh", basicnh, 1);
    push_hex(&mut tokens, "lifetime", u64::from(lifetime), 0x52, 2);
    push_if(&mut tokens, "rhl", rhl, 1);
    push_if(&mut tokens, "commonnh", commonnh, 0);
    push_if(&mut tokens, "htype", htype, 1);
    push_if(&mut tokens, "hstype", hstype, 0);
    push_if(&mut tokens, "tcval", tcval, 0);
    push_if(&mut tokens, "flags", flags, 0);
    push_if(&mut tokens, "mhl", mhl, 1);
    push_mac_if(&mut tokens, "gnaddr", gnaddr, [0; 6]);
    push_if(&mut tokens, "lat", lat, 0);
    push_if(&mut tokens, "lon", lon, 0);
    push_if(&mut tokens, "speed", speed, 0);
    push_if(&mut tokens, "heading", heading, 0);
    Some(ProtocolDissection {
        protocol: Protocol::Gnw,
        tokens,
        residual_payload: payload.get(36..).unwrap_or(&[]).to_vec(),
        explicit_transport: None,
    })
}
