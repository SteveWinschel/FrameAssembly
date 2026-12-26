//! Layer 7 application, network management, telemetry, web, security, VoIP, telecom, storage,
//! database, message broker, and industrial OT protocol PCAP-to-`.frasm` decompilers.
//!
//! This module organizes all 808 Layer 7 protocol dissectors (across core modules, `snmp1`,
//! `snmp2`, `snmp3`, and domain-sharded dispatchers [`dispatch_tcp`], [`dispatch_udp`], and
//! [`dispatch_sctp`]) mirroring `src/ast/l7/`, `src/parser/l7/`, and `src/builders/l7/`. The
//! top-level [`dissect_l7`] dispatcher routes TCP, UDP, SCTP, DCCP, and UDP-Lite application
//! payloads across three domain tiers:
//! 1. **Infrastructure, Naming, Management & Telemetry**: `snmp1`, `snmp2`, `snmp3`, `dns`,
//!    `mdns`, `llmnr`, `nbns`, `nbss`, `nbdgm`, `dhcp`, `ntp`, `ptp`, `radius`, `tacacs`, `syslog`,
//!    `netflow`, `ipfix`, `sflow`, `collectd`, `agentx`, `ipmi`, `gtpc`, `pfcp`, `portmap`, `slp`,
//!    `zabbix`.
//! 2. **Web, Security, Remote Access, Telecom, Media & VoIP**: `ntlm`, `doh`, `ocsp`, `http`,
//!    `http2`, `grpc`, `websocket`, `proxyproto`, `icap`, `tls`, `dtls`, `quic`, `tftp`, `ftp`,
//!    `netconf`, `ssh`, `telnet`, `whois`, `dcerpc`, `rdp`, `socks`, `vnc`, `wsdiscovery`, `irc`,
//!    `sip`, `rtp`, `rtcp`, `turn`, `stun`, `ssdp`, `rtsp`, `srt`, `twamp`, `h323`, `sccp`,
//!    `mgcp`, `rocev2`, `bittorrent`.
//! 3. **Mail, Directory, Storage, Databases, Telecom Control, Messaging & Industrial OT**: `smtp`,
//!    `imap`, `pop3`, `kerberos`, `kpasswd`, `ldap`, `smb`, `smb1`, `nfs`, `p9`, `redis`,
//!    `memcached`, `mysql`, `postgres`, `mssql`, `cql`, `drda`, `kafka`, `mongodb`, `tns`, `iscsi`,
//!    `isns`, `nvmetcp`, `mqtt`, `coap`, `amqp`, `rtps`, `zep`, `matter`, `diameter`, `ngap`,
//!    `s1ap`, `m3ua`, `smpp`, `xnap`, `f1ap`, `e1ap`, `x2ap`, `modbus`, `bacnet`, `dnp3`, `s7comm`,
//!    `s7commplus`, `mms`, `iec104`, `ethernetip`, `opcua`, `synchrophasor`, `hartip`, `fins`,
//!    `melsec`, `someip`, `doip`, `c1222`, `gesrtp`, `rocplus`, `bsap`, `knxnetip`, `ams`, `dlms`,
//!    `rgoose`, `pcom`, `lon`, `asterix`.

pub(crate) mod agentx;
pub(crate) mod amqp;
pub(crate) mod ams;
pub(crate) mod asterix;
pub(crate) mod bacnet;
pub(crate) mod bittorrent;
pub(crate) mod bsap;
pub(crate) mod c1222;
pub(crate) mod coap;
pub(crate) mod collectd;
pub(crate) mod cql;
pub(crate) mod dcerpc;
pub(crate) mod dhcp;
pub(crate) mod diameter;
pub(crate) mod dlms;
pub(crate) mod dnp3;
pub(crate) mod dns;
pub(crate) mod doh;
pub(crate) mod doip;
pub(crate) mod drda;
pub(crate) mod dtls;
pub(crate) mod e1ap;
pub(crate) mod ethernetip;
pub(crate) mod f1ap;
pub(crate) mod fins;
pub(crate) mod ftp;
pub(crate) mod gesrtp;
pub(crate) mod grpc;
pub(crate) mod gtpc;
pub(crate) mod h323;
pub(crate) mod hartip;
pub(crate) mod http;
pub(crate) mod http2;
pub(crate) mod icap;
pub(crate) mod iec104;
pub(crate) mod imap;
pub(crate) mod ipfix;
pub(crate) mod ipmi;
pub(crate) mod irc;
pub(crate) mod iscsi;
pub(crate) mod isns;
pub(crate) mod kafka;
pub(crate) mod kerberos;
pub(crate) mod knxnetip;
pub(crate) mod kpasswd;
pub(crate) mod ldap;
pub(crate) mod llmnr;
pub(crate) mod lon;
pub(crate) mod m3ua;
pub(crate) mod matter;
pub(crate) mod mdns;
pub(crate) mod melsec;
pub(crate) mod memcached;
pub(crate) mod mgcp;
pub(crate) mod mms;
pub(crate) mod modbus;
pub(crate) mod mongodb;
pub(crate) mod mqtt;
pub(crate) mod mssql;
pub(crate) mod mysql;
pub(crate) mod nbdgm;
pub(crate) mod nbns;
pub(crate) mod nbss;
pub(crate) mod netconf;
pub(crate) mod netflow;
pub(crate) mod nfs;
pub(crate) mod ngap;
pub(crate) mod ntlm;
pub(crate) mod ntp;
pub(crate) mod nvmetcp;
pub(crate) mod ocsp;
pub(crate) mod opcua;
pub(crate) mod p9;
pub(crate) mod pcom;
pub(crate) mod pfcp;
pub(crate) mod pop3;
pub(crate) mod portmap;
pub(crate) mod postgres;
pub(crate) mod proxyproto;
pub(crate) mod ptp;
pub(crate) mod quic;
pub(crate) mod radius;
pub(crate) mod rdp;
pub(crate) mod redis;
pub(crate) mod rgoose;
pub(crate) mod rocev2;
pub(crate) mod rocplus;
pub(crate) mod rtcp;
pub(crate) mod rtp;
pub(crate) mod rtps;
pub(crate) mod rtsp;
pub(crate) mod s1ap;
pub(crate) mod s7comm;
pub(crate) mod s7commplus;
pub(crate) mod sccp;
pub(crate) mod sflow;
pub(crate) mod sip;
pub(crate) mod slp;
pub(crate) mod smb;
pub(crate) mod smb1;
pub(crate) mod smpp;
pub(crate) mod smtp;
pub(crate) mod snmp1;
pub(crate) mod snmp2;
pub(crate) mod snmp3;
pub(crate) mod socks;
pub(crate) mod someip;
pub(crate) mod srt;
pub(crate) mod ssdp;
pub(crate) mod ssh;
pub(crate) mod stun;
pub(crate) mod synchrophasor;
pub(crate) mod syslog;
pub(crate) mod tacacs;
pub(crate) mod telnet;
pub(crate) mod tftp;
pub(crate) mod tls;
pub(crate) mod tns;
pub(crate) mod turn;
pub(crate) mod twamp;
pub(crate) mod vnc;
pub(crate) mod websocket;
pub(crate) mod whois;
pub(crate) mod wsdiscovery;
pub(crate) mod x2ap;
pub(crate) mod xnap;
pub(crate) mod zabbix;
pub(crate) mod zep;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::net::{IpAddr, Ipv4Addr};

use crate::ast::{Protocol, TransportProto};
use crate::reverse::{ProtocolDissection, escape_frasm_string, push_if};

/// Outer L2/L3 endpoint addresses and framing flags passed into [`dissect_l7`] for default-address elision.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct L7EndpointCtx {
    /// Source IPv4 or IPv6 address from the outer IP header, if present.
    pub src_ip: Option<IpAddr>,
    /// Destination IPv4 or IPv6 address from the outer IP header, if present.
    pub dst_ip: Option<IpAddr>,
    /// Outer Ethernet source MAC address.
    pub src_mac: [u8; 6],
    /// Outer Ethernet destination MAC address.
    pub dst_mac: [u8; 6],
    /// Whether the original capture lacked Ethernet MAC headers (`RAW`/`IPV4`/`IPV6`/`NULL`/`LOOP`).
    pub is_l3_only: bool,
    /// Whether the original capture carried a real destination MAC (`true` only on `ETHERNET`).
    pub has_dst_mac: bool,
    /// Optional RFC 9260 SCTP Payload Protocol Identifier extracted from a `DATA` chunk.
    pub sctp_ppid: Option<u32>,
}

/// Dispatches a TCP, UDP, or universal-L4 application-layer payload across all Layer 7 protocol dissectors.
pub(crate) fn dissect_l7(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    is_ipv6: bool,
    ep_ctx: L7EndpointCtx,
) -> Option<ProtocolDissection> {
    if payload.is_empty() {
        return None;
    }
    let mut out = match transport {
        TransportProto::Tcp => dispatch_tcp::dissect_tcp_protocols(src_port, dst_port, payload),
        TransportProto::Udp => dispatch_udp::dissect_udp_protocols(src_port, dst_port, payload),
        TransportProto::Sctp => {
            dispatch_sctp::dissect_sctp_protocols(src_port, dst_port, ep_ctx.sctp_ppid, payload)
        }
        TransportProto::Dccp | TransportProto::Udplite => None,
    }
    .or_else(|| dissect_infra(transport, payload, src_port, dst_port, is_ipv6, ep_ctx))
    .or_else(|| dissect_web(transport, payload, src_port, dst_port, ep_ctx))
    .or_else(|| dissect_data_ot(transport, src_port, dst_port, payload))?;
    if out.explicit_transport.is_none() {
        let meta = crate::ast::registry::protocol_meta(out.protocol);
        let needs_explicit = (transport.is_universal_carrier()
            && !(transport == TransportProto::Sctp
                && crate::backend::is_native_sctp(&out.protocol)))
            || (matches!(
                meta.transport,
                crate::ast::registry::TransportClass::L7DualTcpUdp
            ) && ((transport == TransportProto::Tcp && !meta.default_tcp)
                || (transport == TransportProto::Udp && meta.default_tcp)));
        if needs_explicit {
            out.explicit_transport = Some(transport);
        }
    }
    Some(out)
}

/// Invokes `f` if `sp` or `dp` matches any port in `ports`.
fn on_ports(
    sp: u16,
    dp: u16,
    ports: &[u16],
    f: impl FnOnce() -> Option<ProtocolDissection>,
) -> Option<ProtocolDissection> {
    ports.iter().any(|&p| sp == p || dp == p).then(f).flatten()
}

/// Dispatches Layer 7 infrastructure, SNMP, AAA, naming, time, cellular control, and flow telemetry protocols.
fn dissect_infra(
    transport: TransportProto,
    payload: &[u8],
    sp: u16,
    dp: u16,
    is_ipv6: bool,
    ep_ctx: L7EndpointCtx,
) -> Option<ProtocolDissection> {
    if matches!(transport, TransportProto::Tcp) {
        return on_ports(sp, dp, &[53], || dns::dissect_dns(payload, true))
            .or_else(|| on_ports(sp, dp, &[5355], || llmnr::dissect_llmnr(payload, true)))
            .or_else(|| on_ports(sp, dp, &[49], || tacacs::dissect_tacacs(payload)))
            .or_else(|| {
                on_ports(sp, dp, &[514, 1514, 6514], || {
                    syslog::dissect_syslog(payload, true)
                })
            })
            .or_else(|| {
                on_ports(sp, dp, &[161, 162, 10161, 10162], || {
                    snmp3::dissect_snmp3(payload, transport)
                        .or_else(|| snmp2::dissect_snmp2(payload, transport))
                        .or_else(|| {
                            snmp1::dissect_snmp1(payload, transport, is_ipv6, ep_ctx.src_ip)
                        })
                })
            })
            .or_else(|| on_ports(sp, dp, &[123], || ntp::dissect_ntp(payload, transport)))
            .or_else(|| {
                on_ports(sp, dp, &[1812, 1813, 1645, 1646, 3799], || {
                    radius::dissect_radius(payload, transport, ep_ctx.src_ip)
                })
            })
            .or_else(|| {
                on_ports(sp, dp, &[705], || {
                    agentx::dissect_agentx(transport, sp, dp, payload)
                })
            })
            .or_else(|| {
                on_ports(sp, dp, &[464], || {
                    kpasswd::dissect_kpasswd(transport, sp, dp, payload)
                })
            });
    }
    if transport.is_universal_carrier()
        && let Some(d) = on_ports(sp, dp, &[49], || tacacs::dissect_tacacs(payload))
            .or_else(|| {
                on_ports(sp, dp, &[705], || {
                    agentx::dissect_agentx(transport, sp, dp, payload)
                })
            })
            .or_else(|| {
                on_ports(sp, dp, &[464], || {
                    kpasswd::dissect_kpasswd(transport, sp, dp, payload)
                })
            })
    {
        return Some(d);
    }
    netflow::dissect_netflow(payload, sp, dp)
        .or_else(|| ipfix::dissect_ipfix(payload, sp, dp))
        .or_else(|| sflow::dissect_sflow(payload, sp, dp))
        .or_else(|| {
            on_ports(sp, dp, &[161, 162, 10161, 10162], || {
                snmp3::dissect_snmp3(payload, transport)
                    .or_else(|| snmp2::dissect_snmp2(payload, transport))
                    .or_else(|| snmp1::dissect_snmp1(payload, transport, is_ipv6, ep_ctx.src_ip))
            })
        })
        .or_else(|| on_ports(sp, dp, &[53], || dns::dissect_dns(payload, false)))
        .or_else(|| on_ports(sp, dp, &[5353], || mdns::dissect_mdns(payload)))
        .or_else(|| on_ports(sp, dp, &[5355], || llmnr::dissect_llmnr(payload, false)))
        .or_else(|| on_ports(sp, dp, &[137], || nbns::dissect_nbns(payload)))
        .or_else(|| {
            on_ports(sp, dp, &[138], || {
                nbdgm::dissect_nbdgm(transport, sp, dp, payload)
            })
        })
        .or_else(|| {
            on_ports(sp, dp, &[67, 68, 546, 547], || {
                dhcp::dissect_dhcp(payload, is_ipv6, ep_ctx)
            })
        })
        .or_else(|| on_ports(sp, dp, &[123], || ntp::dissect_ntp(payload, transport)))
        .or_else(|| on_ports(sp, dp, &[319, 320], || ptp::dissect_ptp(payload)))
        .or_else(|| {
            on_ports(sp, dp, &[1812, 1813, 1645, 1646, 3799], || {
                radius::dissect_radius(payload, transport, ep_ctx.src_ip)
            })
        })
        .or_else(|| {
            on_ports(sp, dp, &[514, 1514, 6514], || {
                syslog::dissect_syslog(payload, false)
            })
        })
        .or_else(|| {
            on_ports(sp, dp, &[464], || {
                kpasswd::dissect_kpasswd(transport, sp, dp, payload)
            })
        })
        .or_else(|| {
            on_ports(sp, dp, &[705], || {
                agentx::dissect_agentx(transport, sp, dp, payload)
            })
        })
        .or_else(|| on_ports(sp, dp, &[623], || ipmi::dissect_ipmi(payload)))
        .or_else(|| on_ports(sp, dp, &[2123], || gtpc::dissect_gtpc(payload)))
        .or_else(|| on_ports(sp, dp, &[8805], || pfcp::dissect_pfcp(payload)))
        .or_else(|| {
            on_ports(sp, dp, &[25826], || {
                collectd::dissect_collectd(transport, sp, dp, payload)
            })
        })
}

/// Dispatches Layer 7 web, cloud-native, security, remote access, telecom, media, and VoIP protocols.
fn dissect_web(
    transport: TransportProto,
    payload: &[u8],
    src_port: u16,
    dst_port: u16,
    ep_ctx: L7EndpointCtx,
) -> Option<ProtocolDissection> {
    let dst_ip = ep_ctx.dst_ip;
    let src_ip = ep_ctx.src_ip;
    let any_port = |ps: &[u16]| ps.contains(&src_port) || ps.contains(&dst_port);
    let p80 = any_port(&[80, 8080, 8000]);
    let p443 = any_port(&[443, 8443, 6443]);
    let p_sip = any_port(&[5060, 5061]);
    let p_grpc = any_port(&[50051, 50001, 2379, 9339, 9559, 7233, 8001]);
    let p_rtcp = any_port(&[5005, 50005, 10001, 10003, 60001]);
    let p_vnc = (5900..=5909).contains(&src_port) || (5900..=5909).contains(&dst_port);
    let p_irc = any_port(&[6665, 6666, 6667, 6668, 6669, 6697]);
    let is_h2 = payload.starts_with(http2::H2_PREFACE);
    let is_http = http::is_http_signature(payload);
    let is_ntlm = ntlm::is_ntlm_http_signature(payload);
    let is_sip = sip::is_sip_signature(payload);
    let is_tls = tls::is_tls_signature(payload);
    let is_grpc_h2 = grpc::is_http2_grpc_signature(payload);
    let is_stun_magic = payload.len() >= 20 && payload.get(4..8) == Some(&[0x21, 0x12, 0xA4, 0x42]);
    let try_h2 = |b: &[u8]| http2::dissect_http2(b, src_port, dst_port, dst_ip);
    let try_ws = |b: &[u8]| websocket::dissect_websocket(b, src_port, dst_port);
    if transport == TransportProto::Tcp || transport.is_universal_carrier() {
        let tcp_match = None
            .or_else(|| proxyproto::dissect_proxyproto(transport, src_port, dst_port, payload))
            .or_else(|| {
                p_grpc
                    .then(|| grpc::dissect_grpc(payload, src_port, dst_port, true))
                    .flatten()
            })
            .or_else(|| {
                is_grpc_h2
                    .then(|| grpc::dissect_grpc(payload, src_port, dst_port, p_grpc))
                    .flatten()
            })
            .or_else(|| {
                (p80 && is_ntlm)
                    .then(|| ntlm::dissect_ntlm(payload))
                    .flatten()
            })
            .or_else(|| {
                p80.then(|| doh::dissect_doh(payload, src_port, dst_port, dst_ip))
                    .flatten()
            })
            .or_else(|| {
                p80.then(|| ocsp::dissect_ocsp(payload, src_port, dst_port))
                    .flatten()
            })
            .or_else(|| (p80 && is_h2).then(|| try_h2(payload)).flatten())
            .or_else(|| {
                (p80 && is_http)
                    .then(|| http::dissect_http(payload, dst_ip, dst_port))
                    .flatten()
            })
            .or_else(|| p80.then(|| try_h2(payload)).flatten())
            .or_else(|| p80.then(|| try_ws(payload)).flatten())
            .or_else(|| {
                p80.then(|| http::dissect_http(payload, dst_ip, dst_port))
                    .flatten()
            })
            .or_else(|| {
                (p443 && is_ntlm)
                    .then(|| ntlm::dissect_ntlm(payload))
                    .flatten()
            })
            .or_else(|| {
                p443.then(|| doh::dissect_doh(payload, src_port, dst_port, dst_ip))
                    .flatten()
            })
            .or_else(|| {
                p443.then(|| ocsp::dissect_ocsp(payload, src_port, dst_port))
                    .flatten()
            })
            .or_else(|| (p443 && is_h2).then(|| try_h2(payload)).flatten())
            .or_else(|| {
                (p443 && is_tls)
                    .then(|| tls::dissect_tls(payload))
                    .flatten()
            })
            .or_else(|| p443.then(|| try_h2(payload)).flatten())
            .or_else(|| p443.then(|| try_ws(payload)).flatten())
            .or_else(|| {
                (p443 && is_http)
                    .then(|| http::dissect_http(payload, dst_ip, dst_port))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[21, 2121])
                    .then(|| ftp::dissect_ftp(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[830])
                    .then(|| netconf::dissect_netconf(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[22, 2222, 830])
                    .then(|| ssh::dissect_ssh(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[4000])
                    .then(|| rocplus::dissect_rocplus(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[23, 2323, 2001, 4000])
                    .then(|| telnet::dissect_telnet(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[43])
                    .then(|| whois::dissect_whois(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[554, 8554])
                    .then(|| rtsp::dissect_rtsp(payload, transport))
                    .flatten()
            })
            .or_else(|| {
                p_sip
                    .then(|| sip::dissect_sip(payload, transport, src_ip))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[135])
                    .then(|| dcerpc::dissect_dcerpc(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[3389])
                    .then(|| rdp::dissect_rdp(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[1080])
                    .then(|| socks::dissect_socks(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                p_vnc
                    .then(|| vnc::dissect_vnc(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                p_irc
                    .then(|| irc::dissect_irc(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[1720])
                    .then(|| h323::dissect_h323(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[2000])
                    .then(|| sccp::dissect_sccp(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[3478])
                    .then(|| turn::dissect_turn(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                (transport.is_universal_carrier() && any_port(&[3478, 19302]))
                    .then(|| stun::dissect_stun(payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[2427, 2727])
                    .then(|| mgcp::dissect_mgcp(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[862])
                    .then(|| twamp::dissect_twamp(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[1344])
                    .then(|| icap::dissect_icap(transport, payload, dst_ip))
                    .flatten()
            })
            .or_else(|| {
                any_port(&[10050, 10051])
                    .then(|| zabbix::dissect_zabbix(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                (transport.is_universal_carrier() && p_rtcp)
                    .then(|| rtcp::dissect_rtcp(payload))
                    .flatten()
            })
            .or_else(|| {
                (transport.is_universal_carrier() && any_port(&[3702]))
                    .then(|| {
                        wsdiscovery::dissect_wsdiscovery(transport, src_port, dst_port, payload)
                    })
                    .flatten()
            })
            .or_else(|| {
                (transport.is_universal_carrier() && any_port(&[4791]))
                    .then(|| rocev2::dissect_rocev2(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                (transport.is_universal_carrier() && any_port(&[1900]))
                    .then(|| ssdp::dissect_ssdp(payload))
                    .flatten()
            })
            .or_else(|| is_h2.then(|| try_h2(payload)).flatten())
            .or_else(|| is_tls.then(|| tls::dissect_tls(payload)).flatten())
            .or_else(|| {
                dtls::is_dtls_signature(payload)
                    .then(|| dtls::dissect_dtls(transport, payload))
                    .flatten()
            })
            .or_else(|| {
                (payload.starts_with(b"SSH-2.0-") || payload.starts_with(b"SSH-1.99-"))
                    .then(|| ssh::dissect_ssh(payload))
                    .flatten()
            })
            .or_else(|| netconf::dissect_netconf(payload))
            .or_else(|| {
                rtsp::is_rtsp_signature(payload)
                    .then(|| rtsp::dissect_rtsp(payload, transport))
                    .flatten()
            })
            .or_else(|| {
                is_sip
                    .then(|| sip::dissect_sip(payload, transport, src_ip))
                    .flatten()
            })
            .or_else(|| {
                mgcp::is_mgcp_signature(payload)
                    .then(|| mgcp::dissect_mgcp(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                icap::is_icap_signature(payload)
                    .then(|| icap::dissect_icap(transport, payload, dst_ip))
                    .flatten()
            })
            .or_else(|| {
                zabbix::is_zabbix_signature(payload)
                    .then(|| zabbix::dissect_zabbix(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| is_ntlm.then(|| ntlm::dissect_ntlm(payload)).flatten())
            .or_else(|| doh::dissect_doh(payload, src_port, dst_port, dst_ip))
            .or_else(|| ocsp::dissect_ocsp(payload, src_port, dst_port))
            .or_else(|| {
                is_http
                    .then(|| http::dissect_http(payload, dst_ip, dst_port))
                    .flatten()
            })
            .or_else(|| {
                (payload.starts_with(b"Domain Name: ")
                    && find_subslice(payload, b"\r\nRegistrar: ").is_some())
                .then(|| whois::dissect_whois(payload))
                .flatten()
            })
            .or_else(|| {
                is_stun_magic
                    .then(|| turn::dissect_turn(transport, src_port, dst_port, payload))
                    .flatten()
            })
            .or_else(|| {
                (transport.is_universal_carrier() && is_stun_magic)
                    .then(|| stun::dissect_stun(payload))
                    .flatten()
            })
            .or_else(|| {
                transport
                    .is_universal_carrier()
                    .then(|| {
                        wsdiscovery::dissect_wsdiscovery(transport, src_port, dst_port, payload)
                    })
                    .flatten()
            });
        if tcp_match.is_some() || transport == TransportProto::Tcp {
            return tcp_match;
        }
    }

    let p_quic = p443
        || any_port(&[4433, 853, 179])
        || (any_port(&[5684])
            && ((payload[0] & 0x80) != 0 || payload.get(6..11) == Some(b"COAP_")));
    let p_rtp = any_port(&[5004, 50004, 10000, 10002, 60000]);
    None.or_else(|| {
        (any_port(&[4433, 5684, 5349, 853, 6514]) || dtls::is_dtls_signature(payload))
            .then(|| dtls::dissect_dtls(transport, payload))
            .flatten()
    })
    .or_else(|| p_quic.then(|| quic::dissect_quic(payload)).flatten())
    .or_else(|| {
        (any_port(&[69]) || (any_port(&[50100]) && any_port(&[54120])))
            .then(|| tftp::dissect_tftp(payload))
            .flatten()
    })
    .or_else(|| {
        p_sip
            .then(|| sip::dissect_sip(payload, transport, src_ip))
            .flatten()
    })
    .or_else(|| {
        any_port(&[554, 8554])
            .then(|| rtsp::dissect_rtsp(payload, transport))
            .flatten()
    })
    .or_else(|| p_rtp.then(|| rtp::dissect_rtp(payload)).flatten())
    .or_else(|| p_rtcp.then(|| rtcp::dissect_rtcp(payload)).flatten())
    .or_else(|| {
        any_port(&[3478])
            .then(|| turn::dissect_turn(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| {
        any_port(&[3478, 19302])
            .then(|| stun::dissect_stun(payload))
            .flatten()
    })
    .or_else(|| {
        any_port(&[1719])
            .then(|| h323::dissect_h323(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| {
        any_port(&[2427, 2727])
            .then(|| mgcp::dissect_mgcp(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| {
        any_port(&[862])
            .then(|| twamp::dissect_twamp(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| {
        any_port(&[3702])
            .then(|| wsdiscovery::dissect_wsdiscovery(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| {
        any_port(&[4791])
            .then(|| rocev2::dissect_rocev2(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| {
        any_port(&[1900])
            .then(|| ssdp::dissect_ssdp(payload))
            .flatten()
    })
    .or_else(|| {
        (payload.starts_with(b"M-SEARCH * HTTP/1.1\r\n")
            || payload.starts_with(b"NOTIFY * HTTP/1.1\r\n"))
        .then(|| ssdp::dissect_ssdp(payload))
        .flatten()
    })
    .or_else(|| {
        rtsp::is_rtsp_signature(payload)
            .then(|| rtsp::dissect_rtsp(payload, transport))
            .flatten()
    })
    .or_else(|| {
        is_sip
            .then(|| sip::dissect_sip(payload, transport, src_ip))
            .flatten()
    })
    .or_else(|| {
        mgcp::is_mgcp_signature(payload)
            .then(|| mgcp::dissect_mgcp(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| wsdiscovery::dissect_wsdiscovery(transport, src_port, dst_port, payload))
    .or_else(|| {
        is_stun_magic
            .then(|| turn::dissect_turn(transport, src_port, dst_port, payload))
            .flatten()
    })
    .or_else(|| is_stun_magic.then(|| stun::dissect_stun(payload)).flatten())
    .or_else(|| {
        (payload.starts_with(&[0x06, 0x00, 0xFF]) && matches!(payload.get(3), Some(0x06 | 0x07)))
            .then(|| ipmi::dissect_ipmi(payload))
            .flatten()
    })
    .or_else(|| {
        icap::is_icap_signature(payload)
            .then(|| icap::dissect_icap(transport, payload, dst_ip))
            .flatten()
    })
    .or_else(|| {
        zabbix::is_zabbix_signature(payload)
            .then(|| zabbix::dissect_zabbix(transport, src_port, dst_port, payload))
            .flatten()
    })
}

/// Dispatches Layer 7 mail, directory, storage, database, cache, telecom, messaging, and OT protocols.
fn dissect_data_ot(
    transport: TransportProto,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    let any_port = |ps: &[u16]| ps.contains(&src_port) || ps.contains(&dst_port);

    // 1. Port-prioritized dispatch across Data, Database, Telecom, and Industrial OT protocols.
    if any_port(&[25, 465, 587, 2525])
        && let Some(d) = smtp::dissect_smtp(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[143, 993])
        && let Some(d) = imap::dissect_imap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[110, 995])
        && let Some(d) = pop3::dissect_pop3(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[445, 139]) {
        if let Some(d) = smb1::dissect_smb1(transport, src_port, dst_port, payload) {
            return Some(d);
        }
        if any_port(&[139])
            && let Some(d) = nbss::dissect_nbss(transport, src_port, dst_port, payload)
        {
            return Some(d);
        }
        if let Some(d) = smb::dissect_smb(transport, src_port, dst_port, payload) {
            return Some(d);
        }
    }
    if any_port(&[6379, 26379])
        && let Some(d) = redis::dissect_redis(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[3306])
        && let Some(d) = mysql::dissect_mysql(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[5432, 6432, 9999])
        && let Some(d) = postgres::dissect_postgres(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[1433])
        && let Some(d) = mssql::dissect_mssql(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[9092])
        && let Some(d) = kafka::dissect_kafka(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[27017])
        && let Some(d) = mongodb::dissect_mongodb(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[1521, 2483, 2484])
        && let Some(d) = tns::dissect_tns(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[3260])
        && let Some(d) = iscsi::dissect_iscsi(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[4420, 8009])
        && let Some(d) = nvmetcp::dissect_nvmetcp(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[88])
        && let Some(d) = kerberos::dissect_kerberos(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[389, 636, 3268])
        && let Some(d) = ldap::dissect_ldap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[2049])
        && let Some(d) = nfs::dissect_nfs(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[11211, 11212])
        && let Some(d) = memcached::dissect_memcached(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[1883, 8883])
        && let Some(d) = mqtt::dissect_mqtt(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[5672, 5671])
        && let Some(d) = amqp::dissect_amqp(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[3868])
        && let Some(d) = diameter::dissect_diameter(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[38412])
        && let Some(d) = ngap::dissect_ngap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[36412])
        && let Some(d) = s1ap::dissect_s1ap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[102]) {
        if let Some(d) = rgoose::dissect_rgoose(transport, src_port, dst_port, payload) {
            return Some(d);
        }
        if let Some(d) = s7comm::dissect_s7comm(transport, src_port, dst_port, payload) {
            return Some(d);
        }
        if let Some(d) = s7commplus::dissect_s7commplus(transport, src_port, dst_port, payload) {
            return Some(d);
        }
        if let Some(d) = mms::dissect_mms(transport, src_port, dst_port, payload) {
            return Some(d);
        }
    }
    if any_port(&[4840])
        && let Some(d) = opcua::dissect_opcua(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[5683, 5684])
        && let Some(d) = coap::dissect_coap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[47808])
        && let Some(d) = bacnet::dissect_bacnet(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[502])
        && let Some(d) = modbus::dissect_modbus(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[20000])
        && let Some(d) = dnp3::dissect_dnp3(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[44818, 2222])
        && let Some(d) = ethernetip::dissect_ethernetip(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[2404])
        && let Some(d) = iec104::dissect_iec104(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[4712, 4713])
        && let Some(d) =
            synchrophasor::dissect_synchrophasor(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[5094])
        && let Some(d) = hartip::dissect_hartip(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[9600])
        && let Some(d) = fins::dissect_fins(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[5000, 5007])
        && let Some(d) = melsec::dissect_melsec(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[30490])
        && let Some(d) = someip::dissect_someip(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[13400])
        && let Some(d) = doip::dissect_doip(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[1153])
        && let Some(d) = c1222::dissect_c1222(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[18245])
        && let Some(d) = gesrtp::dissect_gesrtp(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[4000])
        && let Some(d) = rocplus::dissect_rocplus(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[111])
        && let Some(d) = portmap::dissect_portmap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[6881])
        && let Some(d) = bittorrent::dissect_bittorrent(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[1234])
        && let Some(d) = bsap::dissect_bsap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[3671])
        && let Some(d) = knxnetip::dissect_knxnetip(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[48898])
        && let Some(d) = ams::dissect_ams(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[7400])
        && let Some(d) = rtps::dissect_rtps(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[4059])
        && let Some(d) = dlms::dissect_dlms(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[20256])
        && let Some(d) = pcom::dissect_pcom(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[1628])
        && let Some(d) = lon::dissect_lon(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[8600])
        && let Some(d) = asterix::dissect_asterix(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[2905])
        && let Some(d) = m3ua::dissect_m3ua(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[2775])
        && let Some(d) = smpp::dissect_smpp(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[38422])
        && let Some(d) = xnap::dissect_xnap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[38472])
        && let Some(d) = f1ap::dissect_f1ap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[38462])
        && let Some(d) = e1ap::dissect_e1ap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[36422])
        && let Some(d) = x2ap::dissect_x2ap(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[9042])
        && let Some(d) = cql::dissect_cql(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[446, 50000])
        && let Some(d) = drda::dissect_drda(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[564])
        && let Some(d) = p9::dissect_p9(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[3205])
        && let Some(d) = isns::dissect_isns(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[4200])
        && let Some(d) = srt::dissect_srt(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[427])
        && let Some(d) = slp::dissect_slp(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[17754])
        && let Some(d) = zep::dissect_zep(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }
    if any_port(&[5540])
        && let Some(d) = matter::dissect_matter(transport, src_port, dst_port, payload)
    {
        return Some(d);
    }

    // 2. Signature-based fallback for custom-port flows across Data/OT/Telecom/TPKT dissectors.
    smb::dissect_smb(transport, src_port, dst_port, payload)
        .or_else(|| postgres::dissect_postgres(transport, src_port, dst_port, payload))
        .or_else(|| s7comm::dissect_s7comm(transport, src_port, dst_port, payload))
        .or_else(|| s7commplus::dissect_s7commplus(transport, src_port, dst_port, payload))
        .or_else(|| mms::dissect_mms(transport, src_port, dst_port, payload))
        .or_else(|| {
            ((transport == TransportProto::Tcp || transport.is_universal_carrier())
                && payload.starts_with(&[0x03, 0x00]))
            .then(|| h323::dissect_h323(transport, src_port, dst_port, payload))
            .flatten()
        })
        .or_else(|| {
            (transport == TransportProto::Tcp || transport.is_universal_carrier())
                .then(|| rdp::dissect_rdp(payload))
                .flatten()
        })
        .or_else(|| {
            (transport == TransportProto::Tcp || transport.is_universal_carrier())
                .then(|| dcerpc::dissect_dcerpc(payload))
                .flatten()
        })
        .or_else(|| opcua::dissect_opcua(transport, src_port, dst_port, payload))
        .or_else(|| amqp::dissect_amqp(transport, src_port, dst_port, payload))
        .or_else(|| mqtt::dissect_mqtt(transport, src_port, dst_port, payload))
        .or_else(|| bacnet::dissect_bacnet(transport, src_port, dst_port, payload))
        .or_else(|| dnp3::dissect_dnp3(transport, src_port, dst_port, payload))
        .or_else(|| ethernetip::dissect_ethernetip(transport, src_port, dst_port, payload))
        .or_else(|| nfs::dissect_nfs(transport, src_port, dst_port, payload))
        .or_else(|| kerberos::dissect_kerberos(transport, src_port, dst_port, payload))
        .or_else(|| memcached::dissect_memcached(transport, src_port, dst_port, payload))
        .or_else(|| iec104::dissect_iec104(transport, src_port, dst_port, payload))
        .or_else(|| synchrophasor::dissect_synchrophasor(transport, src_port, dst_port, payload))
        .or_else(|| hartip::dissect_hartip(transport, src_port, dst_port, payload))
        .or_else(|| {
            matches!(transport, TransportProto::Tcp)
                .then(|| fins::dissect_fins(transport, src_port, dst_port, payload))
                .flatten()
        })
        .or_else(|| melsec::dissect_melsec(transport, src_port, dst_port, payload))
        .or_else(|| someip::dissect_someip(transport, src_port, dst_port, payload))
        .or_else(|| doip::dissect_doip(transport, src_port, dst_port, payload))
        .or_else(|| c1222::dissect_c1222(transport, src_port, dst_port, payload))
        .or_else(|| rocplus::dissect_rocplus(transport, src_port, dst_port, payload))
        .or_else(|| knxnetip::dissect_knxnetip(transport, src_port, dst_port, payload))
        .or_else(|| diameter::dissect_diameter(transport, src_port, dst_port, payload))
        .or_else(|| mongodb::dissect_mongodb(transport, src_port, dst_port, payload))
        .or_else(|| tns::dissect_tns(transport, src_port, dst_port, payload))
        .or_else(|| iscsi::dissect_iscsi(transport, src_port, dst_port, payload))
        .or_else(|| nvmetcp::dissect_nvmetcp(transport, src_port, dst_port, payload))
        .or_else(|| portmap::dissect_portmap(transport, src_port, dst_port, payload))
        .or_else(|| bittorrent::dissect_bittorrent(transport, src_port, dst_port, payload))
        .or_else(|| ams::dissect_ams(transport, src_port, dst_port, payload))
        .or_else(|| rtps::dissect_rtps(transport, src_port, dst_port, payload))
        .or_else(|| {
            (transport == TransportProto::Udp || transport.is_universal_carrier())
                .then(|| gtpc::dissect_gtpc(payload))
                .flatten()
        })
        .or_else(|| {
            (transport == TransportProto::Udp || transport.is_universal_carrier())
                .then(|| pfcp::dissect_pfcp(payload))
                .flatten()
        })
}

/// Checks whether a byte slice is valid printable ASCII suitable for a `.frasm` string literal.
pub(crate) fn is_printable_ascii_str(bytes: &[u8]) -> Option<&str> {
    let text = core::str::from_utf8(bytes).ok()?;
    text.bytes()
        .all(|byte| (0x20..=0x7E).contains(&byte))
        .then_some(text)
}

/// Formats `text` for `parse_raw_string_lit`, escaping only when raw syntax would mis-tokenize.
pub(crate) fn quote_raw_str(text: &str) -> String {
    if crate::reverse::is_valid_raw_string_body(text) {
        text.to_string()
    } else {
        escape_frasm_string(text)
    }
}

/// Appends ` <kw> "<quoted>"` to `out` when `val != default`.
pub(crate) fn push_str_if(out: &mut String, kw: &str, val: &str, default: &str) {
    if val != default {
        let _ = write!(out, " {kw} \"{}\"", quote_raw_str(val));
    }
}

/// Appends ` <kw> <v>` to `out` when `val` is `Some(v)`.
pub(crate) fn push_opt<T: core::fmt::Display>(out: &mut String, kw: &str, val: Option<T>) {
    if let Some(v) = val {
        let _ = write!(out, " {kw} {v}");
    }
}

/// Constructs a [`ProtocolDissection`] with default L4 transport.
pub(crate) fn ok_dissect(
    protocol: Protocol,
    tokens: String,
    residual_payload: Vec<u8>,
) -> Option<ProtocolDissection> {
    Some(ProtocolDissection {
        protocol,
        tokens,
        residual_payload,
        explicit_transport: None,
    })
}

/// Appends common NetFlow/IPFIX flow record fields (`srcip`, `dstip`, `proto`, `packets`, `octets`).
pub(crate) fn append_flow_record_tokens(
    tokens: &mut String,
    flow_src: Ipv4Addr,
    flow_dst: Ipv4Addr,
    proto: u8,
    packets: u32,
    octets: u32,
) {
    let _ = write!(tokens, " srcip {flow_src} dstip {flow_dst}");
    push_if(tokens, "proto", proto, 6);
    push_if(tokens, "packets", packets, 1);
    push_if(tokens, "octets", octets, 64);
}

/// Reads a checked big-endian `u16` at `offset` from `buf`.
pub(crate) fn checked_be_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

/// Reads a checked big-endian `u32` at `offset` from `buf`.
pub(crate) fn checked_be_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Reads a checked little-endian `u32` at `offset` from `buf`.
pub(crate) fn checked_le_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Checks whether a string slice can be placed inside `"..."` in `.frasm` source and round-tripped
/// verbatim through `Token::StringLit` and `parse_raw_string_lit`.
pub(crate) fn is_valid_raw_string_body(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let byte = bytes[idx];
        if byte < 0x20 || byte == 0x7f || byte == b'"' {
            return false;
        }
        if byte == b'\\' {
            if bytes
                .get(idx + 1)
                .is_none_or(|&next| next < 0x20 || next == 0x7f)
            {
                return false;
            }
            idx += 2;
            continue;
        }
        idx += 1;
    }
    crate::parser::ident::unescape_bytes(text).is_ok()
}

/// Formats a string value as a quoted `.frasm` string literal (`"..."`), preserving existing valid
/// escape sequences for `parse_raw_string_lit` and escaping raw quotes or control characters.
pub(crate) fn quote_web_str(text: &str) -> String {
    if is_valid_raw_string_body(text) {
        format!("\"{text}\"")
    } else {
        format!("\"{}\"", escape_frasm_string(text))
    }
}

/// Appends `" <key> \"<val>\""` to `tokens`.
pub(crate) fn push_str_mod(tokens: &mut String, key: &str, val: &str) {
    let _ = write!(tokens, " {key} {}", quote_web_str(val));
}

/// Appends `<key> "<str>"` if `body_bytes` is valid raw UTF-8, or returns `body_bytes` as residual payload.
pub(crate) fn attach_text_body(tokens: &mut String, key: &str, body_bytes: &[u8]) -> Vec<u8> {
    if body_bytes.is_empty() {
        return Vec::new();
    }
    if let Ok(s) = core::str::from_utf8(body_bytes)
        && is_valid_raw_string_body(s)
    {
        push_str_mod(tokens, key, s);
        Vec::new()
    } else {
        body_bytes.to_vec()
    }
}

/// Searches for the first occurrence of `needle` inside `haystack`.
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Splits a CRLF-delimited header block (`\r\n\r\n`) into its UTF-8 header text and trailing body.
pub(crate) fn split_crlf_headers(payload: &[u8]) -> Option<(&str, &[u8])> {
    let hdr_end = find_subslice(payload, b"\r\n\r\n")?;
    Some((
        core::str::from_utf8(payload.get(..hdr_end)?).ok()?,
        payload.get(hdr_end + 4..)?,
    ))
}

/// Extracts the first CRLF-terminated line from `payload` as a UTF-8 string slice.
pub(crate) fn first_crlf_line(payload: &[u8]) -> Option<&str> {
    let crlf = find_subslice(payload, b"\r\n")?;
    core::str::from_utf8(payload.get(..crlf)?).ok()
}

// Extended v3.8.0 L7 dissectors
pub(crate) mod a11;
pub(crate) mod a21;
pub(crate) mod acap;
pub(crate) mod acdr;
pub(crate) mod afp;
pub(crate) mod afs;
pub(crate) mod applemidi;
pub(crate) mod ardp;
pub(crate) mod artemis;
pub(crate) mod artnet;
pub(crate) mod ath;
pub(crate) mod atmtcp;
pub(crate) mod beep;
pub(crate) mod bicc;
pub(crate) mod bjnp;
pub(crate) mod bpv6;
pub(crate) mod bpv7;
pub(crate) mod bzr;
pub(crate) mod cbsp;
pub(crate) mod cimd;
pub(crate) mod cldap;
pub(crate) mod cmp;
pub(crate) mod cmpp;
pub(crate) mod cops;
pub(crate) mod couchbase;
pub(crate) mod cups;
pub(crate) mod cvspserver;
pub(crate) mod dblsp;
pub(crate) mod dcc;
pub(crate) mod dectmitelrfp;
pub(crate) mod dicom;
pub(crate) mod dis;
pub(crate) mod dispatch_sctp;
pub(crate) mod dispatch_tcp;
pub(crate) mod dispatch_udp;
pub(crate) mod distcc;
pub(crate) mod djiuav;
pub(crate) mod dlm3;
pub(crate) mod dlsw;
pub(crate) mod dmp;
pub(crate) mod dof;
pub(crate) mod dpp;
pub(crate) mod dsi;
pub(crate) mod dsmcc;
pub(crate) mod dua;
pub(crate) mod dvbipdc;
pub(crate) mod e2ap;
pub(crate) mod ecmp;
pub(crate) mod edonkey;
pub(crate) mod egd;
pub(crate) mod elasticsearch;
pub(crate) mod elcom;
pub(crate) mod enrp;
pub(crate) mod enttec;
pub(crate) mod epmd;
pub(crate) mod esio;
pub(crate) mod ff;
pub(crate) mod fix;
pub(crate) mod fmtp;
pub(crate) mod gadugadu;
pub(crate) mod gdsdb;
pub(crate) mod gearman;
pub(crate) mod git;
pub(crate) mod gnutella;
pub(crate) mod gprsns;
pub(crate) mod gryphon;
pub(crate) mod gsmipa;
pub(crate) mod gsmtap;
pub(crate) mod gtpprime;
pub(crate) mod gvcp;
pub(crate) mod h1;
pub(crate) mod h248;
pub(crate) mod hiqnet;
pub(crate) mod hislip;
pub(crate) mod hl7;
pub(crate) mod hnbap;
pub(crate) mod iapp;
pub(crate) mod iax2;
pub(crate) mod icp;
pub(crate) mod icq;
pub(crate) mod idmp;
pub(crate) mod ilp;
pub(crate) mod ipdc;
pub(crate) mod ipdr;
pub(crate) mod iperf3;
pub(crate) mod ipp;
pub(crate) mod ipvs;
pub(crate) mod iua;
pub(crate) mod jdwp;
pub(crate) mod kdp;
pub(crate) mod kink;
pub(crate) mod kismet;
pub(crate) mod knet;
pub(crate) mod krb4;
pub(crate) mod kt;
pub(crate) mod lcsap;
pub(crate) mod llrp;
pub(crate) mod lls;
pub(crate) mod lmp;
pub(crate) mod lpd;
pub(crate) mod lsdp;
pub(crate) mod ltp;
pub(crate) mod lwapp;
pub(crate) mod lwres;
pub(crate) mod m2ap;
pub(crate) mod m2pa;
pub(crate) mod m2ua;
pub(crate) mod m3ap;
pub(crate) mod megaco;
pub(crate) mod mikey;
pub(crate) mod mint;
pub(crate) mod mp2t;
pub(crate) mod mrcpv2;
pub(crate) mod msmms;
pub(crate) mod msnms;
pub(crate) mod msrp;
pub(crate) mod nano;
pub(crate) mod nbap;
pub(crate) mod nbd;
pub(crate) mod ncp;
pub(crate) mod ndmp;
pub(crate) mod ndps;
pub(crate) mod njack;
pub(crate) mod nmf;
pub(crate) mod nntp;
pub(crate) mod ocp1;
pub(crate) mod omapi;
pub(crate) mod opafe;
pub(crate) mod opensafetyudp;
pub(crate) mod packetbb;
pub(crate) mod pana;
pub(crate) mod pkixtsp;
pub(crate) mod pktc;
pub(crate) mod pktcmtafqdn;
pub(crate) mod pmcd;
pub(crate) mod pmproxy;
pub(crate) mod pptp;
pub(crate) mod ptpip;
pub(crate) mod q931;
pub(crate) mod quake;
pub(crate) mod quake2;
pub(crate) mod quake3;
pub(crate) mod quakeworld;
pub(crate) mod raknet;
pub(crate) mod rdpudp;
pub(crate) mod rdt;
pub(crate) mod realmrsip;
pub(crate) mod reloadframing;
pub(crate) mod rlogin;
pub(crate) mod rmi;
pub(crate) mod roughtime;
pub(crate) mod rsh;
pub(crate) mod rsync;
pub(crate) mod rtcdc;
pub(crate) mod rtmp;
pub(crate) mod rtpproxy;
pub(crate) mod rua;
pub(crate) mod rx;
pub(crate) mod s101;
pub(crate) mod s5066sis;
pub(crate) mod sabp;
pub(crate) mod sametime;
pub(crate) mod sane;
pub(crate) mod sap;
pub(crate) mod sapdiag;
pub(crate) mod saphdb;
pub(crate) mod sapigs;
pub(crate) mod sapni;
pub(crate) mod saprfc;
pub(crate) mod sbcap;
pub(crate) mod sbus;
pub(crate) mod sebek;
pub(crate) mod sgsap;
pub(crate) mod sickcolaa;
pub(crate) mod sickcolab;
pub(crate) mod sigcomp;
pub(crate) mod slimp3;
pub(crate) mod slsk;
pub(crate) mod smux;
pub(crate) mod spdy;
pub(crate) mod steamihsdiscovery;
pub(crate) mod sua;
pub(crate) mod synergy;
pub(crate) mod tapa;
pub(crate) mod tetra;
pub(crate) mod tfp;
pub(crate) mod thrift;
pub(crate) mod tibia;
pub(crate) mod tipc;
pub(crate) mod tivoconnect;
pub(crate) mod tpcp;
pub(crate) mod tplinksmarthome;
pub(crate) mod tpm;
pub(crate) mod trdp;
pub(crate) mod ts2;
pub(crate) mod tzsp;
pub(crate) mod ucp;
pub(crate) mod uftp4;
pub(crate) mod uftp5;
pub(crate) mod ulp;
pub(crate) mod uma;
pub(crate) mod v5ua;
pub(crate) mod who;
pub(crate) mod wimaxasncp;
pub(crate) mod winsrepl;
pub(crate) mod wsp;
pub(crate) mod wtp;
pub(crate) mod x11;
pub(crate) mod xdmcp;
pub(crate) mod xmcp;
pub(crate) mod xmpp;
pub(crate) mod xot;
pub(crate) mod xti;
pub(crate) mod ymsg;
pub(crate) mod z21;
pub(crate) mod z3950;
pub(crate) mod zebra;

// Extended 1,175-protocol reverse dissectors
pub(crate) mod a2s;
pub(crate) mod acme;
pub(crate) mod acn;
pub(crate) mod acse;
pub(crate) mod adb;
pub(crate) mod adbcs;
pub(crate) mod adwin;
pub(crate) mod aeron;
pub(crate) mod aerospike;
pub(crate) mod aim;
pub(crate) mod ajns;
pub(crate) mod ajp13;
pub(crate) mod alc;
pub(crate) mod amp;
pub(crate) mod ardrone;
pub(crate) mod armagetronad;
pub(crate) mod arubaerm;
pub(crate) mod atnbp;
pub(crate) mod atsvc;
pub(crate) mod autosarnm;
pub(crate) mod ax4000;
pub(crate) mod banana;
pub(crate) mod beanstalkd;
pub(crate) mod beegfs;
pub(crate) mod bfcp;
pub(crate) mod bhttp;
pub(crate) mod bitcoin;
pub(crate) mod bolt;
pub(crate) mod bootparams;
pub(crate) mod brp;
pub(crate) mod btdht;
pub(crate) mod bttracker;
pub(crate) mod btutp;
pub(crate) mod busmirroring;
pub(crate) mod caldav;
pub(crate) mod caneth;
pub(crate) mod cannelloni;
pub(crate) mod capnp;
pub(crate) mod carddav;
pub(crate) mod cast;
pub(crate) mod cattp;
pub(crate) mod cboeboe;
pub(crate) mod ccsds;
pub(crate) mod cdsclerk;
pub(crate) mod cdssolicit;
pub(crate) mod ceph;
pub(crate) mod cfdp;
pub(crate) mod chargen;
pub(crate) mod cia3093;
pub(crate) mod cigi;
pub(crate) mod clickhouse;
pub(crate) mod clusapi;
pub(crate) mod cmip;
pub(crate) mod compstatus;
pub(crate) mod comsat;
pub(crate) mod conv;
pub(crate) mod corosync;
pub(crate) mod cose;
pub(crate) mod cotp;
pub(crate) mod cp2179;
pub(crate) mod crl;
pub(crate) mod csta;
pub(crate) mod ctdb;
pub(crate) mod cwids;
pub(crate) mod dap;
pub(crate) mod daytime;
pub(crate) mod dblspdisc;
pub(crate) mod dbus;
pub(crate) mod dcomoxid;
pub(crate) mod ddtp;
pub(crate) mod dectnr;
pub(crate) mod derp;
pub(crate) mod devp2p;
pub(crate) mod dhcpv6bulk;
pub(crate) mod dictp;
pub(crate) mod discard;
pub(crate) mod disp;
pub(crate) mod dlt;
pub(crate) mod dlt645;
pub(crate) mod dmrd;
pub(crate) mod dnp3sa;
pub(crate) mod dnscrypt;
pub(crate) mod dnsserverrpc;
pub(crate) mod doirp;
pub(crate) mod dop;
pub(crate) mod doq;
pub(crate) mod dot;
pub(crate) mod dpnet;
pub(crate) mod drb;
pub(crate) mod drsuapi;
pub(crate) mod dsp;
pub(crate) mod dssetup;
pub(crate) mod dstar;
pub(crate) mod dtcpip;
pub(crate) mod dtps;
pub(crate) mod dtpt;
pub(crate) mod dubbo;
pub(crate) mod dvcs;
pub(crate) mod echonetlite;
pub(crate) mod echoproto;
pub(crate) mod edhoc;
pub(crate) mod efsrpc;
pub(crate) mod ehs;
pub(crate) mod emsmdb;
pub(crate) mod epicsca;
pub(crate) mod epm;
pub(crate) mod epm4;
pub(crate) mod erldp;
pub(crate) mod erspanmarker;
pub(crate) mod escpos;
pub(crate) mod est;
pub(crate) mod etch;
pub(crate) mod ethdiscv4;
pub(crate) mod ethdiscv5;
pub(crate) mod eventlog;
pub(crate) mod eventlog6;
pub(crate) mod fc00;
pub(crate) mod fcgi;
pub(crate) mod fhir;
pub(crate) mod findnd;
pub(crate) mod finger;
pub(crate) mod fivecolegacy;
pub(crate) mod fixsbe;
pub(crate) mod fluentd;
pub(crate) mod fmp;
pub(crate) mod forces;
pub(crate) mod fortinetsso;
pub(crate) mod fpmux;
pub(crate) mod frsapi;
pub(crate) mod frsrpc;
pub(crate) mod frstrans;
pub(crate) mod fsrvp;
pub(crate) mod ftam;
pub(crate) mod gdb;
pub(crate) mod ged125;
pub(crate) mod gemini;
pub(crate) mod gift;
pub(crate) mod giop;
pub(crate) mod glustercbk;
pub(crate) mod glusterdump;
pub(crate) mod glusterfs;
pub(crate) mod glusterhnd;
pub(crate) mod glustermgmt;
pub(crate) mod glusterpmap;
pub(crate) mod gmr1bcch;
pub(crate) mod gnmi;
pub(crate) mod gopher;
pub(crate) mod gopherplus;
pub(crate) mod gprsllc;
pub(crate) mod gprssndcp;
pub(crate) mod gquic;
pub(crate) mod graphite;
pub(crate) mod graphql;
pub(crate) mod gsmrlp;
pub(crate) mod gsmsim;
pub(crate) mod gsmtaplapd;
pub(crate) mod gsmtaplog;
pub(crate) mod gsup;
pub(crate) mod gvsp;
pub(crate) mod h223;
pub(crate) mod h245;
pub(crate) mod h501;
pub(crate) mod haystack;
pub(crate) mod hcrt;
pub(crate) mod hdfs;
pub(crate) mod hdfsdata;
pub(crate) mod hessian;
pub(crate) mod hkp;
pub(crate) mod hpfeeds;
pub(crate) mod hpjpl;
pub(crate) mod hsfz;
pub(crate) mod hsms;
pub(crate) mod hzlcst;
pub(crate) mod icep;
pub(crate) mod icpr;
pub(crate) mod idispatch;
pub(crate) mod idn;
pub(crate) mod iec101;
pub(crate) mod iec103;
pub(crate) mod iec61162450;
pub(crate) mod ieee20305;
pub(crate) mod ieee802154;
pub(crate) mod iexdeep;
pub(crate) mod ifcp;
pub(crate) mod ignite;
pub(crate) mod influxline;
pub(crate) mod initshutdown;
pub(crate) mod interlink;
pub(crate) mod iperf2;
pub(crate) mod iprovclass;
pub(crate) mod iremotewinspool;
pub(crate) mod iremunknown;
pub(crate) mod iremunknown2;
pub(crate) mod iso15118;
pub(crate) mod iso8583;
pub(crate) mod isystemactivator;
pub(crate) mod itypeinfo;
pub(crate) mod iwarpmpa;
pub(crate) mod iwbem;
pub(crate) mod iwbemcid;
pub(crate) mod iwbemcidx;
pub(crate) mod iwbemservices;
pub(crate) mod jgroups;
pub(crate) mod jmap;
pub(crate) mod jsonrpc;
pub(crate) mod jxta;
pub(crate) mod kdsp;
pub(crate) mod kermit;
pub(crate) mod klm;
pub(crate) mod lapd;
pub(crate) mod lapdm;
pub(crate) mod laplink;
pub(crate) mod lbmr;
pub(crate) mod lbmsrs;
pub(crate) mod lbtrm;
pub(crate) mod lbtru;
pub(crate) mod lct;
pub(crate) mod lg8979;
pub(crate) mod li5g;
pub(crate) mod libp2p;
pub(crate) mod lifx;
pub(crate) mod linxtcp;
pub(crate) mod lmtp;
pub(crate) mod loki;
pub(crate) mod lorapktfwd;
pub(crate) mod lsarpc;
pub(crate) mod lsc;
pub(crate) mod lsd;
pub(crate) mod ltenas;
pub(crate) mod lterrc;
pub(crate) mod lterrcudp;
pub(crate) mod m17;
pub(crate) mod manolito;
pub(crate) mod mapi;
pub(crate) mod masque;
pub(crate) mod mausb;
pub(crate) mod mavlink;
pub(crate) mod mbmssync;
pub(crate) mod mbrtu;
pub(crate) mod mbus;
pub(crate) mod mdssvc;
pub(crate) mod messenger;
pub(crate) mod mgmt;
pub(crate) mod miop;
pub(crate) mod mle;
pub(crate) mod moldudp;
pub(crate) mod moldudp64;
pub(crate) mod monero;
pub(crate) mod mq;
pub(crate) mod mqttsn;
pub(crate) mod msp;
pub(crate) mod msproxy;
pub(crate) mod mtconnect;
pub(crate) mod nameserver;
pub(crate) mod nasdaqsoup;
pub(crate) mod nats;
pub(crate) mod nbrtpmux;
pub(crate) mod nebula;
pub(crate) mod netdfs;
pub(crate) mod netdump;
pub(crate) mod netlogon;
pub(crate) mod netstat;
pub(crate) mod netsync;
pub(crate) mod nex;
pub(crate) mod nfsacl;
pub(crate) mod nfsauth;
pub(crate) mod nfsmount;
pub(crate) mod nisplus;
pub(crate) mod nispluscb;
pub(crate) mod nlm;
pub(crate) mod nmea0183;
pub(crate) mod nng;
pub(crate) mod nostr;
pub(crate) mod nsm;
pub(crate) mod nspi;
pub(crate) mod ntalk;
pub(crate) mod ntrip;
pub(crate) mod ntske;
pub(crate) mod nxp802154sniffer;
pub(crate) mod obex;
pub(crate) mod ocfs2;
pub(crate) mod ocpi;
pub(crate) mod ocpp;
pub(crate) mod odmr;
pub(crate) mod odoh;
pub(crate) mod ohttp;
pub(crate) mod oicq;
pub(crate) mod openadr;
pub(crate) mod opentsdb;
pub(crate) mod openwire;
pub(crate) mod opsi;
pub(crate) mod optommp;
pub(crate) mod osc;
pub(crate) mod oscore;
pub(crate) mod osdp;
pub(crate) mod osipres;
pub(crate) mod osises;
pub(crate) mod osmux;
pub(crate) mod otlp;
pub(crate) mod ouch;
pub(crate) mod ovsdb;
pub(crate) mod p772;
pub(crate) mod pathport;
pub(crate) mod pcli;
pub(crate) mod pcnfsd;
pub(crate) mod pdc;
pub(crate) mod pdutransport;
pub(crate) mod peekremote;
pub(crate) mod pktccc;
pub(crate) mod pmul;
pub(crate) mod pnp;
pub(crate) mod poppassd;
pub(crate) mod prometheus;
pub(crate) mod proxy;
pub(crate) mod pulsar;
pub(crate) mod qotd;
pub(crate) mod radsec;
pub(crate) mod rdaclif;
pub(crate) mod rdmap;
pub(crate) mod redbackli;
pub(crate) mod remact;
pub(crate) mod restconf;
pub(crate) mod rethinkdb;
pub(crate) mod rexd;
pub(crate) mod rexec;
pub(crate) mod rfc1413;
pub(crate) mod rfr;
pub(crate) mod rftap;
pub(crate) mod riemann;
pub(crate) mod rje;
pub(crate) mod ros;
pub(crate) mod rpcap;
pub(crate) mod rpcecho;
pub(crate) mod rquota;
pub(crate) mod rras;
pub(crate) mod rsacct;
pub(crate) mod rsmisc;
pub(crate) mod rsp;
pub(crate) mod rspgo;
pub(crate) mod rsplcy;
pub(crate) mod rstat;
pub(crate) mod rsv;
pub(crate) mod rtls;
pub(crate) mod rtse;
pub(crate) mod rudp;
pub(crate) mod rusers;
pub(crate) mod rwall;
pub(crate) mod rwhois;
pub(crate) mod sadmind;
pub(crate) mod samr;
pub(crate) mod scep;
pub(crate) mod scim;
pub(crate) mod scop;
pub(crate) mod scvp;
pub(crate) mod scylla;
pub(crate) mod seedlink;
pub(crate) mod selfm;
pub(crate) mod serf;
pub(crate) mod sgimount;
pub(crate) mod sgp22;
pub(crate) mod sgp32;
pub(crate) mod sieve;
pub(crate) mod simple;
pub(crate) mod simulcrypt;
pub(crate) mod sixlowpan;
pub(crate) mod skype;
pub(crate) mod slurm;
pub(crate) mod sml;
pub(crate) mod snpp;
pub(crate) mod soap;
pub(crate) mod socketcand;
pub(crate) mod solr;
pub(crate) mod someipsd;
pub(crate) mod soupbintcp;
pub(crate) mod spartan;
pub(crate) mod spice;
pub(crate) mod spoolss;
pub(crate) mod spray;
pub(crate) mod sprt;
pub(crate) mod srtcp;
pub(crate) mod srvsvc;
pub(crate) mod sscop;
pub(crate) mod statnotify;
pub(crate) mod statsd;
pub(crate) mod stomp;
pub(crate) mod stratumv1;
pub(crate) mod svcctl;
pub(crate) mod syncthing;
pub(crate) mod syslogtls;
pub(crate) mod systat;
pub(crate) mod t124;
pub(crate) mod t125;
pub(crate) mod tacacsudp;
pub(crate) mod tali;
pub(crate) mod talk;
pub(crate) mod tapi;
pub(crate) mod tarantool;
pub(crate) mod tcpcl;
pub(crate) mod tcpros;
pub(crate) mod timeproto;
pub(crate) mod tor;
pub(crate) mod tpkt;
pub(crate) mod trel;
pub(crate) mod trksvr;
pub(crate) mod tsch;
pub(crate) mod tsdisco;
pub(crate) mod tsdns;
pub(crate) mod tsp;
pub(crate) mod turnchannel;
pub(crate) mod tuxedo;
pub(crate) mod uaudp;
pub(crate) mod ubdp;
pub(crate) mod uds;
pub(crate) mod udt;
pub(crate) mod uhd;
pub(crate) mod umtsrrc;
pub(crate) mod unistim;
pub(crate) mod usbip;
pub(crate) mod userlog;
pub(crate) mod uucp;
pub(crate) mod vban;
pub(crate) mod vicp;
pub(crate) mod vmwarehb;
pub(crate) mod vrt;
pub(crate) mod vsip;
pub(crate) mod vsomeip;
pub(crate) mod vxi11async;
pub(crate) mod vxi11core;
pub(crate) mod vxi11intr;
pub(crate) mod w1ap;
pub(crate) mod wassp;
pub(crate) mod webdav;
pub(crate) mod wimaxmacphy;
pub(crate) mod winreg;
pub(crate) mod witness;
pub(crate) mod wkssvc;
pub(crate) mod wlan;
pub(crate) mod wow;
pub(crate) mod wtls;
pub(crate) mod x400p1;
pub(crate) mod x400p22;
pub(crate) mod x400p3;
pub(crate) mod x400p7;
pub(crate) mod xcp;
pub(crate) mod xmlrpc;
pub(crate) mod xyplex;
pub(crate) mod yami;
pub(crate) mod ypbind;
pub(crate) mod yppasswd;
pub(crate) mod ypserv;
pub(crate) mod ypxfr;
pub(crate) mod zbeeaps;
pub(crate) mod zbeebeacon;
pub(crate) mod zbeegp;
pub(crate) mod zbeenwk;
pub(crate) mod zbeezcl;
pub(crate) mod zbeezdp;
pub(crate) mod zbipbeacon;
pub(crate) mod zenoh;
pub(crate) mod ziop;
pub(crate) mod zipkin;
pub(crate) mod zmtp;
pub(crate) mod zookeeper;
pub(crate) mod zpl;
pub(crate) mod zrtp;
pub(crate) mod zvt;
