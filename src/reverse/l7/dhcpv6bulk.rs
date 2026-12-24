//! DHCPv6 Bulk Leasequery Protocol (`dhcpv6bulk`) reverse decompiler.
//!
//! Standard: RFC 5460 DHCPv6 Bulk Leasequery (TCP 547).

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::carriers::{c_be_u16, push_bytes_if};
use crate::reverse::{ProtocolDissection, push_if, sd};

/// Attempts to dissect a `dhcpv6bulk` wire payload back into canonical `.frasm` tokens.
pub(crate) fn dissect_dhcpv6bulk(payload: &[u8]) -> Option<ProtocolDissection> {
    if payload.len() < 6 {
        return None;
    }
    let size = usize::from(c_be_u16(payload, 0)?);
    let msgtype = payload[2];
    if size < 4 || !(14..=17).contains(&msgtype) {
        return None;
    }
    let end = 2usize.checked_add(size)?;
    let opts = payload.get(6..end)?;
    let xid = u32::from_be_bytes([0, payload[3], payload[4], payload[5]]);

    let mut t = String::from("dhcpv6bulk");
    push_if(&mut t, "msgtype", msgtype, 14);
    push_if(&mut t, "xid", xid, 0);
    push_bytes_if(
        &mut t,
        "options",
        opts,
        crate::builders::l7::dhcpv6bulk::DEFAULT_OPTS,
    );
    Some(sd(
        Protocol::Dhcpv6bulk,
        t,
        payload.get(end..).unwrap_or(&[]).to_vec(),
    ))
}
