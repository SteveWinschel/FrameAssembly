//! Dynamic Host Configuration Protocol (DHCPv4 / DHCPv6) (RFC 2131 / RFC 2132 / RFC 8415) Layer 7 wire packet builder.
//!
//! This module synthesizes deterministic on-the-wire Dynamic Host Configuration Protocol (DHCPv4 / DHCPv6) frames over UDP ports 67/68 (DHCPv4) and UDP ports 546/547 (DHCPv6).
//! The wire encoder constructs a 236-byte BOOTP fixed header (op, htype, hlen, hops, 32-bit xid, secs, flags, ciaddr, yiaddr, siaddr, giaddr, 16-byte chaddr, 64-byte sname, 128-byte file), 4-byte RFC 1497 magic cookie 0x63825363, and TLV DHCP options (Option 53 Message Type, Option 1 Subnet Mask, Option 3 Router, Option 6 DNS, Option 12 Hostname, Option 51 Lease Time, 0xFF End), or 4-byte DHCPv6 msg-type + 24-bit transaction-id header. When optional fields in [`DhcpSpec`]
//! are omitted in the `.frasm` source, RFC-compliant default values are automatically populated.
//!
//! Canonical `.frasm` syntax:
//! `a -> b dhcp [discover | offer | request | ack | release | solicit | advertise | reply] [xid <u32>] [ciaddr <ip>] [yiaddr <ip>] [siaddr <ip>] [chaddr <mac>] [hostname <str>] [dnsserver <ip>] [router <ip>] [subnetmask <ip>] [leasetime <u32>]`

use crate::ast::*;
use crate::builders::WireContext;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Returns `true` when raw DHCPv4 TLV option bytes `opts` already carry option `target_code`.
fn dhcpv4_options_contain(opts: &[u8], target_code: u8) -> bool {
    let mut pos = 0usize;
    while pos < opts.len() {
        let code = opts[pos];
        if code == 255 {
            break;
        }
        if code == 0 {
            pos += 1;
            continue;
        }
        let Some(&opt_len) = opts.get(pos + 1) else {
            break;
        };
        if code == target_code {
            return true;
        }
        let Some(next) = pos
            .checked_add(2)
            .and_then(|p| p.checked_add(usize::from(opt_len)))
        else {
            break;
        };
        pos = next;
    }
    false
}

/// Builds an RFC 2131 DHCPv4 or RFC 8415 DHCPv6 payload, returning payload, source port, and destination port.
/// Syntax mapping: `dhcp [discover | offer | request | ack | release | solicit | advertise | reply] [xid <u32>] [ciaddr <ip>] [yiaddr <ip>] [siaddr <ip>] [chaddr <mac>] [hostname <str>] [dnsserver <ip>] [router <ip>] [subnetmask <ip>] [leasetime <u32>]`
#[doc(alias = "DHCP")]
#[doc(alias = "DHCPV4")]
#[doc(alias = "DHCPV6")]
#[doc(alias = "RFC2131")]
#[doc(alias = "RFC8415")]
#[doc(alias = "BOOTP")]
pub fn build_dhcp_payload(
    ctx: &WireContext,
    spec: &DhcpSpec,
    payload_bytes: &[u8],
) -> (Vec<u8>, u16, u16) {
    if !ctx.src_ip.is_ipv6() && !ctx.dst_ip.is_ipv6() {
        // DHCPv4 (BOOTP)
        let is_server_msg = spec.is_offer || spec.is_ack || spec.is_advertise || spec.is_reply;
        let op = if is_server_msg { 2u8 } else { 1u8 };
        let xid = spec.xid.unwrap_or(0x12345678);

        let mut pkt = Vec::with_capacity(300);
        pkt.push(op); // op
        pkt.push(1); // htype: Ethernet
        pkt.push(6); // hlen: 6
        pkt.push(0); // hops: 0
        pkt.extend_from_slice(&xid.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes()); // secs
        let flags = if spec.is_discover || spec.is_solicit {
            0x8000u16
        } else {
            0u16
        };
        pkt.extend_from_slice(&flags.to_be_bytes());

        // ciaddr (Client IP)
        if let Some(IpAddr::V4(v4)) = spec.ciaddr {
            pkt.extend_from_slice(&v4.octets());
        } else {
            pkt.extend_from_slice(&[0, 0, 0, 0]);
        }

        // yiaddr ("Your" client IP)
        if let Some(IpAddr::V4(v4)) = spec.yiaddr {
            pkt.extend_from_slice(&v4.octets());
        } else {
            pkt.extend_from_slice(&[0, 0, 0, 0]);
        }

        // siaddr (Server IP)
        if let Some(IpAddr::V4(v4)) = spec.siaddr {
            pkt.extend_from_slice(&v4.octets());
        } else {
            pkt.extend_from_slice(&[0, 0, 0, 0]);
        }

        // giaddr (Relay agent IP)
        pkt.extend_from_slice(&[0, 0, 0, 0]);

        // chaddr (Client hardware address: 16 bytes)
        let default_chaddr = if is_server_msg && ctx.dst_mac != [0xFF; 6] {
            ctx.dst_mac
        } else {
            ctx.src_mac
        };
        let chaddr = spec.chaddr.unwrap_or(default_chaddr);
        pkt.extend_from_slice(&chaddr);
        pkt.extend_from_slice(&[0u8; 10]);

        // sname (Server host name: 64 bytes)
        pkt.extend_from_slice(&[0u8; 64]);
        // file (Boot file name: 128 bytes)
        pkt.extend_from_slice(&[0u8; 128]);

        // Magic Cookie (RFC 1497: 99, 130, 83, 99)
        pkt.extend_from_slice(&[99, 130, 83, 99]);

        // Option 53: DHCP Message Type
        let msg_type = if spec.is_discover || spec.is_solicit {
            1u8 // DHCPDISCOVER
        } else if spec.is_offer || spec.is_advertise {
            2u8 // DHCPOFFER
        } else if spec.is_request {
            3u8 // DHCPREQUEST
        } else if spec.is_ack || spec.is_reply {
            5u8 // DHCPACK
        } else if spec.is_release {
            7u8 // DHCPRELEASE
        } else {
            1u8 // Default DHCPDISCOVER
        };
        pkt.extend_from_slice(&[53, 1, msg_type]);

        // Option 1: Subnet Mask
        if let Some(IpAddr::V4(v4)) = spec.subnet_mask {
            pkt.extend_from_slice(&[1, 4]);
            pkt.extend_from_slice(&v4.octets());
        }

        // Option 3: Router
        if let Some(IpAddr::V4(v4)) = spec.router {
            pkt.extend_from_slice(&[3, 4]);
            pkt.extend_from_slice(&v4.octets());
        }

        // Option 6: DNS Server
        if let Some(IpAddr::V4(v4)) = spec.dns_server {
            pkt.extend_from_slice(&[6, 4]);
            pkt.extend_from_slice(&v4.octets());
        }

        // Option 12: Hostname
        if let Some(hostname) = spec.hostname {
            let bytes = hostname.as_bytes();
            let slice = &bytes[..bytes.len().min(255)];
            pkt.push(12);
            pkt.push(slice.len() as u8);
            pkt.extend_from_slice(slice);
        }

        // Option 50: Requested IP Address (RFC 2131 / RFC 2132 §9.1)
        let req_ip = if !is_server_msg {
            match spec.yiaddr {
                Some(IpAddr::V4(v4)) => Some(v4),
                _ if msg_type == 3 => match spec.ciaddr.or(Some(ctx.src_ip)) {
                    Some(IpAddr::V4(v4)) if !v4.is_unspecified() => Some(v4),
                    _ => Some(core::net::Ipv4Addr::new(192, 168, 1, 100)),
                },
                _ => None,
            }
        } else {
            None
        };
        if let Some(v4) = req_ip {
            pkt.extend_from_slice(&[50, 4]);
            pkt.extend_from_slice(&v4.octets());
        }

        // Option 51: IP Address Lease Time (mandatory on OFFER/ACK)
        let eff_lease = spec.lease_time.or(if matches!(msg_type, 2 | 5) {
            Some(3600)
        } else {
            None
        });
        if let Some(lease) = eff_lease {
            pkt.extend_from_slice(&[51, 4]);
            pkt.extend_from_slice(&lease.to_be_bytes());
        }

        // Option 54: Server Identifier (mandatory on OFFER/ACK/REQUEST/RELEASE)
        let server_id = match spec.siaddr {
            Some(IpAddr::V4(v4)) => Some(v4),
            _ if matches!(msg_type, 2 | 5) => match ctx.src_ip {
                IpAddr::V4(v4) if !v4.is_unspecified() => Some(v4),
                _ => Some(core::net::Ipv4Addr::new(192, 168, 1, 1)),
            },
            _ if matches!(msg_type, 3 | 7) => match ctx.dst_ip {
                IpAddr::V4(v4)
                    if !v4.is_unspecified()
                        && !v4.is_multicast()
                        && v4 != core::net::Ipv4Addr::BROADCAST =>
                {
                    Some(v4)
                }
                _ => Some(core::net::Ipv4Addr::new(192, 168, 1, 1)),
            },
            _ => None,
        };
        if let Some(v4) = server_id {
            pkt.extend_from_slice(&[54, 4]);
            pkt.extend_from_slice(&v4.octets());
        }

        // Option 55: Parameter Request List (Subnet Mask, Router, DNS, Domain, Lease Time, Server ID)
        if matches!(msg_type, 1 | 3) && !dhcpv4_options_contain(payload_bytes, 55) {
            pkt.extend_from_slice(&[55, 6, 1, 3, 6, 15, 51, 54]);
        }

        if !payload_bytes.is_empty() {
            pkt.extend_from_slice(payload_bytes);
        }

        // Option 255: End
        pkt.push(255);

        let (sport, dport) = if is_server_msg { (67, 68) } else { (68, 67) };
        (pkt, sport, dport)
    } else {
        // DHCPv6 (RFC 8415)
        let msg_type = if spec.is_solicit || spec.is_discover {
            1u8 // SOLICIT
        } else if spec.is_advertise || spec.is_offer {
            2u8 // ADVERTISE
        } else if spec.is_request {
            3u8 // REQUEST
        } else if spec.is_reply || spec.is_ack {
            7u8 // REPLY
        } else if spec.is_release {
            8u8 // RELEASE
        } else {
            1u8 // Default SOLICIT
        };
        let is_v6_server_msg = matches!(msg_type, 2 | 7);

        let xid = spec.xid.unwrap_or(0x123456);
        let mut pkt = alloc::vec![
            msg_type,
            // 3-byte Transaction ID
            (xid >> 16) as u8,
            (xid >> 8) as u8,
            xid as u8,
        ];

        // Option 1: Client Identifier (DUID-LL)
        let chaddr = spec.chaddr.unwrap_or(
            if is_v6_server_msg
                && ctx.dst_mac != [0xFF; 6]
                && ctx.dst_mac != [0x33, 0x33, 0x00, 0x01, 0x00, 0x02]
            {
                ctx.dst_mac
            } else {
                ctx.src_mac
            },
        );
        pkt.extend_from_slice(&[0, 1, 0, 10]); // Option 1, len 10
        pkt.extend_from_slice(&[0, 3, 0, 1]); // DUID-LL (type 3), HW type 1
        pkt.extend_from_slice(&chaddr);

        // Option 2: Server Identifier (DUID-LL, mandatory on ADVERTISE & REPLY per RFC 8415 §18.3.9)
        if is_v6_server_msg {
            pkt.extend_from_slice(&[0, 2, 0, 10]); // Option 2, len 10
            pkt.extend_from_slice(&[0, 3, 0, 1]); // DUID-LL (type 3), HW type 1
            pkt.extend_from_slice(&ctx.src_mac);
        }

        // Option 3: IA_NA with nested Option 5 IAADDR when yiaddr is IPv6 (RFC 8415 §21.4 / §21.6)
        if let Some(IpAddr::V6(v6)) = spec.yiaddr {
            let lease = spec.lease_time.unwrap_or(3600);
            let t1 = lease / 2;
            let t2 = ((u64::from(lease) * 4) / 5) as u32;
            pkt.extend_from_slice(&[0, 3, 0, 40]); // Option 3 IA_NA, len 40
            pkt.extend_from_slice(&1u32.to_be_bytes()); // IAID = 1
            pkt.extend_from_slice(&t1.to_be_bytes());
            pkt.extend_from_slice(&t2.to_be_bytes());
            pkt.extend_from_slice(&[0, 5, 0, 24]); // Nested Option 5 IAADDR, len 24
            pkt.extend_from_slice(&v6.octets());
            pkt.extend_from_slice(&lease.to_be_bytes()); // preferred-lifetime
            pkt.extend_from_slice(&lease.to_be_bytes()); // valid-lifetime
        }

        // Option 23: DNS Recursive Name Server (RFC 3646) when dns_server is IPv6
        if let Some(IpAddr::V6(v6)) = spec.dns_server {
            pkt.extend_from_slice(&[0, 23, 0, 16]);
            pkt.extend_from_slice(&v6.octets());
        }

        // Option 39: Client FQDN (RFC 4704) when hostname is specified
        if let Some(hostname) = spec.hostname {
            let hb = hostname.as_bytes();
            let slice = &hb[..hb.len().min(253)];
            let opt_len = (1 + slice.len()) as u16;
            pkt.extend_from_slice(&39u16.to_be_bytes());
            pkt.extend_from_slice(&opt_len.to_be_bytes());
            pkt.push(0); // Flags = 0
            pkt.extend_from_slice(slice);
        }

        if !payload_bytes.is_empty() {
            pkt.extend_from_slice(payload_bytes);
        }

        let (sport, dport) = if is_v6_server_msg {
            (547, 546)
        } else {
            (546, 547)
        };
        (pkt, sport, dport)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn test_dhcpv4_prelease_broadcast_and_dhcpv6_multicast() {
        let l2 = L2Modifiers::default();
        let l3 = L3Modifiers::default();
        let l4 = L4Modifiers::default();
        let v4_pre = WireContext {
            src_ip: "0.0.0.0".parse().unwrap(),
            dst_ip: "255.255.255.255".parse().unwrap(),
            src_mac: [0x02, 0, 0, 0, 0, 1],
            dst_mac: [0xFF; 6],
            transport: None,
            src_port: 68,
            dst_port: 67,
            seq: None,
            ack: None,
            l2: &l2,
            l3: &l3,
            l4: &l4,
            src_is_server: false,
        };
        let disc = DhcpSpec {
            is_discover: true,
            ..DhcpSpec::default()
        };
        let (disc_pkt, sp, dp) = build_dhcp_payload(&v4_pre, &disc, &[]);
        assert_eq!((sp, dp), (68, 67));
        assert_eq!(disc_pkt[0], 1);
        assert_eq!(&disc_pkt[10..12], &0x8000_u16.to_be_bytes());
        assert_eq!(&disc_pkt[12..16], &[0, 0, 0, 0]);
        assert_eq!(&disc_pkt[28..34], &[0x02, 0, 0, 0, 0, 1]);

        let req = DhcpSpec {
            is_request: true,
            ..DhcpSpec::default()
        };
        let (req_pkt, rsp, rdp) = build_dhcp_payload(&v4_pre, &req, &[]);
        assert_eq!((rsp, rdp), (68, 67));
        assert_eq!(req_pkt[0], 1);
        assert_eq!(&req_pkt[12..16], &[0, 0, 0, 0]);
        assert!(dhcpv4_options_contain(&req_pkt[240..], 53));
        assert!(dhcpv4_options_contain(&req_pkt[240..], 54));

        let v6_mcast = WireContext {
            src_ip: "fe80::1".parse().unwrap(),
            dst_ip: "ff02::1:2".parse().unwrap(),
            src_mac: [0x02, 0, 0, 0, 0, 2],
            dst_mac: [0x33, 0x33, 0x00, 0x01, 0x00, 0x02],
            ..v4_pre
        };
        let sol = DhcpSpec {
            is_solicit: true,
            ..DhcpSpec::default()
        };
        let (sol_pkt, v6sp, v6dp) = build_dhcp_payload(&v6_mcast, &sol, &[]);
        assert_eq!((v6sp, v6dp), (546, 547));
        assert_eq!(sol_pkt[0], 1);
        assert_eq!(&sol_pkt[12..18], &[0x02, 0, 0, 0, 0, 2]);
    }
}
