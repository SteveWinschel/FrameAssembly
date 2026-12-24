//! AUTOSAR SOME/IP Service Discovery (`someipsd`) reverse decompiler.

use alloc::string::String;
use core::fmt::Write as _;
use core::net::Ipv4Addr;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, c_be_u32};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Dissects SOME/IP-SD (`0xFFFF8100`) messages strictly before generic `someip` on UDP `30490`.
pub(crate) fn dissect_someipsd(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 44 || c_be_u32(payload, 0)? != 0xFFFF_8100 || c_be_u16(payload, 8)? == 0 {
        return None;
    }
    if payload[12] != 0x01 || payload[14] != 0x02 {
        return None;
    }
    let flags = payload[16];
    let entries_len = usize::try_from(c_be_u32(payload, 20)?).ok()?;
    if entries_len < 16 {
        return None;
    }
    let entrytype = payload[24];
    let serviceid = c_be_u16(payload, 28)?;
    let instanceid = c_be_u16(payload, 30)?;
    let majorver = payload[32];
    let ttl =
        (u32::from(payload[33]) << 16) | (u32::from(payload[34]) << 8) | u32::from(payload[35]);
    let minorver = c_be_u32(payload, 36)?;
    let opts_off = 24usize.checked_add(entries_len)?;
    let opts_len = usize::try_from(c_be_u32(payload, opts_off)?).ok()?;
    let end = opts_off.checked_add(4)?.checked_add(opts_len)?;
    let mut t = String::from("someipsd");
    push_if(&mut t, "entrytype", entrytype, 0);
    push_if(&mut t, "serviceid", serviceid, 0x1234);
    push_if(&mut t, "instanceid", instanceid, 0xFFFF);
    push_if(&mut t, "majorver", majorver, 1);
    push_if(&mut t, "ttl", ttl, 0x00FF_FFFF);
    push_if(&mut t, "minorver", minorver, 0xFFFF_FFFF);
    push_if(&mut t, "flags", flags, 0xC0);
    if opts_len == 12 && payload.get(opts_off + 6..opts_off + 8) == Some(&[0x04, 0x00]) {
        let ip = Ipv4Addr::new(
            payload[opts_off + 8],
            payload[opts_off + 9],
            payload[opts_off + 10],
            payload[opts_off + 11],
        );
        let port = c_be_u16(payload, opts_off + 14)?;
        let _ = write!(t, " endpointip {ip}");
        push_if(&mut t, "endpointport", port, 30509);
    }
    Some(sd(
        Protocol::Someipsd,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
