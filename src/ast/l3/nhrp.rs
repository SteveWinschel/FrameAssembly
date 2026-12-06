//! Next Hop Resolution Protocol (RFC 2332) and Cisco DMVPN GRE encapsulation AST definitions.
//!
//! This module defines [`NhrpSpec`], representing RFC 2332 Next Hop Resolution Protocol packets.
//! By default (`direct_ip == false`), NHRP frames are encapsulated inside Cisco DMVPN GRE packets
//! with GRE protocol type `0x2001` over IP protocol `47`. Setting `directip` switches encapsulation
//! directly onto IP protocol `54`. Messages carry a 20-byte fixed header, RFC 1071 checksum, and
//! CIE or inner IP traffic indication payload.

use std::net::IpAddr;

/// Next Hop Resolution Protocol (RFC 2332) specification over GRE `0x2001` or IP protocol `54`.
///
/// Syntax mapping: `nhrp [resolutionreq|resolutionrep|registrationreq|registrationrep|purgereq|trafficind] [directip] [reqid <u32>] [nbma <ip>] [protoaddr <ip>]`
#[doc(alias = "nhrp")]
#[doc(alias = "dmvpn")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NhrpSpec<'a> {
    /// NHRP packet type (`resolutionreq`, `resolutionrep`, `registrationreq`, `registrationrep`, `purgereq`, or `trafficind`; default `resolutionreq`).
    pub msg_type: Option<&'a str>,
    /// Encapsulate directly over IP protocol `54` instead of Cisco DMVPN GRE protocol `0x2001` (`directip`).
    pub direct_ip: bool,
    /// 32-bit NHRP Request ID in the mandatory header (`reqid <u32>`, default `1`).
    pub req_id: Option<u32>,
    /// Non-Broadcast Multi-Access source/client address (`nbma <ip>`, default statement source IP).
    pub nbma: Option<IpAddr>,
    /// Protocol address in the mandatory header / CIE (`protoaddr <ip>`, default statement source IP).
    pub proto_addr: Option<IpAddr>,
}
