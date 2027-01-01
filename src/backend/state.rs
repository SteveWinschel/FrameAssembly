//! Shared transport-scoped port inheritance and 4-tuple TCP stream state for FrameAssembly.
//!
//! This module serves as the single `pub(crate)` source of truth shared between the forward
//! compiler backend ([`super::compile_program`]) and the reverse decompiler's Stage 5 shadow
//! emitter ([`crate::reverse::shadow_emit`]). It defines canonical endpoint-pair port tables
//! ([`EndpointPairPorts`]), strict client-port vs. server-port inheritance predicates that prevent
//! protocol-assigned client source ports (`dhcp` `68`/`546`, `mdns` `5353`) from leaking across
//! unrelated UDP protocols, builder port-override writeback helpers, and closed-TCP port rotation.

use core::hash::Hash;
use core::net::IpAddr;
use std::collections::{HashMap, VecDeque};

use crate::ast::{Direction, Protocol, SnmpPduType, TransportProto};

/// Default ephemeral client source port (`49152`, RFC 6335 dynamic/ephemeral range) assigned
/// when no port is specified or inherited.
pub(crate) const DEFAULT_SRC_PORT: u16 = 49152;

/// Maximum tracked connection/association entries retained simultaneously in memory.
///
/// Shared between the forward compiler backend and reverse decompiler shadow emitter so both
/// sides apply identical deterministic bounded eviction during unlimited streaming runs.
pub(crate) const MAX_TRACKED_CONNECTIONS: usize = 524_288;

/// Fraction denominator controlling batch eviction (`1/16` = 32,768 entries per compaction pass).
const EVICT_BATCH_DIVISOR: usize = 16;

/// Transport-layer namespace isolating TCP, UDP, and SCTP port inheritance state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum PortTransportClass {
    /// Connection-oriented TCP and L7-over-TCP protocols.
    Tcp,
    /// Datagram UDP and L3/L7-over-UDP protocols.
    Udp,
    /// Stream Control Transmission Protocol (`sctp`).
    Sctp,
    /// Datagram Congestion Control Protocol (`dccp`).
    Dccp,
    /// Lightweight User Datagram Protocol (`udplite`).
    Udplite,
}

/// Canonical endpoint-pair port state tracked across `->`, `<-`, and reversed `s -> c` statements.
#[derive(Debug, Clone, Default)]
pub(crate) struct EndpointPairPorts {
    /// Port bound to the lexicographically first host (`ep_a`, or initiator on loopback).
    pub port_a: Option<u16>,
    /// Port bound to the lexicographically second host (`ep_b`, or responder on loopback).
    pub port_b: Option<u16>,
    /// Whether `ep_b` (`true`) or `ep_a` (`false`) is the active server/responder endpoint.
    pub server_is_b: Option<bool>,
    /// Last protocol that updated the endpoint-pair port state.
    pub last_protocol: Option<Protocol>,
    /// Whether the server port was set via an explicit `srcport` or `dstport` modifier.
    pub server_port_explicit: bool,
    /// Whether the client port was set via an explicit `srcport` or `dstport` modifier.
    pub client_port_explicit: bool,
}

/// Canonical key `(ep_a_idx, ep_b_idx, transport_class)` for transport-scoped port inheritance.
pub(crate) type PortPairKey = (usize, usize, PortTransportClass);

/// Canonical 4-tuple TCP stream state machine maintaining sequence progression and teardown state.
#[derive(Debug, Clone)]
pub(crate) struct TcpStreamState {
    /// Sequence number for transmissions from endpoint 1.
    pub seq1: u32,
    /// Sequence number for transmissions from endpoint 2.
    pub seq2: u32,
    /// Whether endpoint 1 has already transmitted at least one segment on this stream.
    pub sent1: bool,
    /// Whether endpoint 2 has already transmitted at least one segment on this stream.
    pub sent2: bool,
    /// Whether `FIN` or `RST` teardown has been observed on this 4-tuple.
    pub closed: bool,
}

/// Canonical 4-tuple SCTP association state tracking verification tag and per-direction TSN progression.
#[derive(Debug, Clone)]
pub(crate) struct SctpAssocState {
    /// Active verification tag shared across the 4-tuple when omitted in subsequent statements.
    pub vtag: u32,
    /// Next TSN for transmissions from endpoint 1.
    pub tsn1: u32,
    /// Next TSN for transmissions from endpoint 2.
    pub tsn2: u32,
    /// Whether endpoint 1 has already transmitted at least one DATA chunk on this association.
    pub sent1: bool,
    /// Whether endpoint 2 has already transmitted at least one DATA chunk on this association.
    pub sent2: bool,
}

/// Canonical 4-tuple key representing two sorted socket endpoints.
pub(crate) type Canonical4Tuple = ((IpAddr, u16), (IpAddr, u16));

/// Borrowed endpoint and default-port query passed into shared port-inheritance helpers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PortQuery<'a> {
    /// Protocol of the current frame statement.
    pub protocol: &'a Protocol,
    /// Arrow direction (`->` or `<-`) relative to the statement endpoints.
    pub dir: Direction,
    /// Whether source and destination endpoints refer to the same host (`src_idx == dst_idx`).
    pub is_loopback: bool,
    /// Whether the source endpoint corresponds to `ep_b` in the canonical pair key.
    pub src_is_b: bool,
    /// Protocol default server destination port (`0` for non-port-bearing protocols).
    pub default_srv_port: u16,
}

/// Advances a 32-bit sequence or TSN high-water mark using RFC 1982 serial number arithmetic.
pub(crate) const fn modular_seq_max(cur: u32, next: u32) -> u32 {
    if (next.wrapping_sub(cur) as i32) > 0 {
        next
    } else {
        cur
    }
}

/// Canonicalizes a socket 4-tuple `(ip1, port1) <-> (ip2, port2)` and returns `(key, forward)`.
pub(crate) fn canonical_4tuple(src: (IpAddr, u16), dst: (IpAddr, u16)) -> (Canonical4Tuple, bool) {
    if src <= dst {
        ((src, dst), true)
    } else {
        ((dst, src), false)
    }
}

/// Evicts tracked TCP streams deterministically when `tcp_connections` reaches
/// [`MAX_TRACKED_CONNECTIONS`], removing closed (`FIN`/`RST`) streams first in FIFO insertion
/// order before falling back to oldest open streams.
pub(crate) fn evict_tcp_connections(
    tcp_connections: &mut HashMap<Canonical4Tuple, TcpStreamState>,
    order: &mut VecDeque<Canonical4Tuple>,
) {
    if tcp_connections.len() < MAX_TRACKED_CONNECTIONS {
        return;
    }
    let batch = (MAX_TRACKED_CONNECTIONS / EVICT_BATCH_DIVISOR).max(1);
    let target_len = MAX_TRACKED_CONNECTIONS.saturating_sub(batch);

    // Pass 1: Evict closed streams first in FIFO insertion order.
    let mut current_len = tcp_connections.len();
    order.retain(|key| {
        if current_len <= target_len {
            return tcp_connections.contains_key(key);
        }
        let is_closed = tcp_connections.get(key).is_some_and(|st| st.closed);
        if is_closed {
            tcp_connections.remove(key);
            current_len = current_len.saturating_sub(1);
            false
        } else {
            tcp_connections.contains_key(key)
        }
    });

    // Pass 2: Fall back to oldest open entries in FIFO order if still above target.
    while tcp_connections.len() > target_len {
        let Some(oldest) = order.pop_front() else {
            break;
        };
        tcp_connections.remove(&oldest);
    }
}

/// Evicts tracked SCTP associations deterministically in FIFO order when `sctp_associations`
/// reaches [`MAX_TRACKED_CONNECTIONS`].
pub(crate) fn evict_sctp_associations(
    sctp_associations: &mut HashMap<Canonical4Tuple, SctpAssocState>,
    order: &mut VecDeque<Canonical4Tuple>,
) {
    evict_per_connection_defaults(sctp_associations, order);
}

/// Evicts generic per-connection state entries deterministically in FIFO order when `map`
/// reaches [`MAX_TRACKED_CONNECTIONS`].
pub(crate) fn evict_per_connection_defaults<K, V>(map: &mut HashMap<K, V>, order: &mut VecDeque<K>)
where
    K: Eq + Hash,
{
    if map.len() < MAX_TRACKED_CONNECTIONS {
        return;
    }
    let batch = (MAX_TRACKED_CONNECTIONS / EVICT_BATCH_DIVISOR).max(1);
    let target_len = MAX_TRACKED_CONNECTIONS.saturating_sub(batch);
    while map.len() > target_len {
        let Some(oldest) = order.pop_front() else {
            break;
        };
        map.remove(&oldest);
    }
}

/// Rotates an ephemeral client `src_port` away from a torn-down (`FIN`/`RST`) TCP 4-tuple.
pub(crate) fn rotate_closed_client_port(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    tcp_connections: &HashMap<Canonical4Tuple, TcpStreamState>,
) -> u16 {
    let mut candidate = if (1024..65535).contains(&src_port) {
        src_port + 1
    } else {
        49153
    };
    for _ in 0..1024 {
        if candidate == dst_port {
            candidate = if candidate == 65535 {
                1024
            } else {
                candidate + 1
            };
            continue;
        }
        let cand_key = canonical_4tuple((src_ip, candidate), (dst_ip, dst_port)).0;
        if !tcp_connections.contains_key(&cand_key) {
            break;
        }
        candidate = if candidate == 65535 {
            1024
        } else {
            candidate + 1
        };
    }
    candidate
}

/// Returns the standard default destination port for a given protocol (`0` for non-L4-port protocols).
pub(crate) fn default_dst_port(protocol: &Protocol, pdu_type: Option<&SnmpPduType>) -> u16 {
    match protocol {
        Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite => 80,
        Protocol::Snmp1 | Protocol::Snmp2 | Protocol::Snmp3 => {
            match pdu_type.unwrap_or(&SnmpPduType::Trap) {
                SnmpPduType::Trap | SnmpPduType::Inform | SnmpPduType::Report => 162,
                SnmpPduType::Get
                | SnmpPduType::GetNext
                | SnmpPduType::GetBulk
                | SnmpPduType::Set
                | SnmpPduType::Response => 161,
            }
        }
        Protocol::Bgp => 179,
        Protocol::Openflow => 6653,
        Protocol::Vxlan => 4789,
        Protocol::Geneve => 6081,
        Protocol::Ikev2 => 500,
        Protocol::Wireguard => 51820,
        Protocol::Rip => 520,
        Protocol::Hsrp => 1985,
        Protocol::Bfd => 3784,
        Protocol::Ldp => 646,
        Protocol::Bmp => 1790,
        Protocol::Rpkirtr => 323,
        Protocol::L2tp => 1701,
        Protocol::Lisp => 4341,
        Protocol::Glbp => 3222,
        Protocol::Gtpu => 2152,
        Protocol::Pcep => 4189,
        Protocol::Babel => 6696,
        Protocol::Capwap => 5246,
        Protocol::Openvpn => 1194,
        Protocol::Dns => 53,
        Protocol::Mdns => 5353,
        Protocol::Dhcp => 67,
        Protocol::Ntp => 123,
        Protocol::Ptp => 319,
        Protocol::Radius => 1812,
        Protocol::Tacacs => 49,
        Protocol::Syslog => 514,
        Protocol::Netflow => 2055,
        Protocol::Ipfix => 4739,
        Protocol::Sflow => 6343,
        Protocol::Tftp => 69,
        Protocol::Ftp => 21,
        Protocol::Ssh => 22,
        Protocol::Telnet => 23,
        Protocol::Http | Protocol::Websocket | Protocol::Ntlm | Protocol::Doh | Protocol::Ocsp => {
            80
        }
        Protocol::Http2 | Protocol::Tls | Protocol::Quic => 443,
        Protocol::Grpc => 50051,
        Protocol::Stun | Protocol::Turn => 3478,
        Protocol::Sip => 5060,
        Protocol::Rtp => 5004,
        Protocol::Rtcp => 5005,
        Protocol::Rtsp => 554,
        Protocol::Smtp => 25,
        Protocol::Imap => 143,
        Protocol::Pop3 => 110,
        Protocol::Kerberos => 88,
        Protocol::Ldap => 389,
        Protocol::Smb => 445,
        Protocol::Nfs => 2049,
        Protocol::Redis => 6379,
        Protocol::Memcached => 11211,
        Protocol::Mysql => 3306,
        Protocol::Postgres => 5432,
        Protocol::Mqtt => 1883,
        Protocol::Coap => 5683,
        Protocol::Amqp => 5672,
        Protocol::Ssdp => 1900,
        Protocol::Whois => 43,
        Protocol::Modbus => 502,
        Protocol::Bacnet => 47808,
        Protocol::Dnp3 => 20000,
        Protocol::S7comm | Protocol::Mms | Protocol::S7commplus => 102,
        Protocol::Ethernetip => 44818,
        Protocol::Opcua => 4840,
        Protocol::Dcerpc => 135,
        Protocol::Rdp => 3389,
        Protocol::Llmnr => 5355,
        Protocol::Nbns => 137,
        Protocol::Socks => 1080,
        Protocol::Vnc => 5900,
        Protocol::Wsdiscovery => 3702,
        Protocol::Irc => 6667,
        Protocol::Iec104 => 2404,
        Protocol::Synchrophasor => 4712,
        Protocol::Hartip => 5094,
        Protocol::Fins => 9600,
        Protocol::Melsec => 5000,
        Protocol::Someip => 30490,
        Protocol::Doip => 13400,
        Protocol::C1222 => 1153,
        Protocol::Gesrtp => 18245,
        Protocol::Rocplus => 4000,
        Protocol::Bsap => 1234,
        Protocol::Knxnetip => 3671,
        Protocol::Rocev2 => 4791,
        Protocol::Ipmi => 623,
        Protocol::Twamp => 862,
        Protocol::Netconf => 830,
        Protocol::Gtpc => 2123,
        Protocol::Pfcp => 8805,
        Protocol::Diameter => 3868,
        Protocol::Ngap => 38412,
        Protocol::S1ap => 36412,
        Protocol::Mssql => 1433,
        Protocol::Kafka => 9092,
        Protocol::Mongodb => 27017,
        Protocol::Tns => 1521,
        Protocol::Iscsi => 3260,
        Protocol::Nvmetcp => 4420,
        Protocol::H323 => 1720,
        Protocol::Sccp => 2000,
        Protocol::Mgcp => 2427,
        Protocol::Portmap => 111,
        Protocol::Bittorrent => 6881,
        Protocol::Zabbix => 10050,
        Protocol::Dtls => 4433,
        Protocol::Icap => 1344,
        Protocol::Lspping => 3503,
        Protocol::Teredo => 3544,
        Protocol::Ams => 48898,
        Protocol::Rtps => 7400,
        Protocol::Dlms => 4059,
        Protocol::Rgoose => 102,
        Protocol::Pcom => 20256,
        Protocol::Lon => 1628,
        Protocol::Asterix => 8600,
        Protocol::Nbss => 139,
        Protocol::Nbdgm => 138,
        Protocol::Smb1 => 445,
        Protocol::Collectd => 25826,
        Protocol::Agentx => 705,
        Protocol::Kpasswd => 464,
        Protocol::M3ua => 2905,
        Protocol::Smpp => 2775,
        Protocol::Xnap => 38422,
        Protocol::F1ap => 38472,
        Protocol::E1ap => 38462,
        Protocol::X2ap => 36422,
        Protocol::Cql => 9042,
        Protocol::Drda => 446,
        Protocol::P9 => 564,
        Protocol::Isns => 3205,
        Protocol::Srt => 4200,
        Protocol::Proxyproto => 10080,
        Protocol::Slp => 427,
        Protocol::Zep => 17754,
        Protocol::Matter => 5540,
        Protocol::Arp
        | Protocol::Vlan
        | Protocol::Qinq
        | Protocol::Lldp
        | Protocol::Stp
        | Protocol::Lacp
        | Protocol::Eapol
        | Protocol::Mpls
        | Protocol::Cdp
        | Protocol::Isis
        | Protocol::Macsec
        | Protocol::Pfc
        | Protocol::Pppoe
        | Protocol::Nsh
        | Protocol::Profinet
        | Protocol::Goose
        | Protocol::Sv
        | Protocol::Ethercat
        | Protocol::Cfm
        | Protocol::Hsr
        | Protocol::Prp
        | Protocol::Mrp
        | Protocol::Epl
        | Protocol::Sercosiii
        | Protocol::Gptp
        | Protocol::Rtag
        | Protocol::Avtp
        | Protocol::Mka
        | Protocol::Efmoam
        | Protocol::Fcoe
        | Protocol::Fip
        | Protocol::Udld
        | Protocol::Vtp
        | Protocol::Dtp
        | Protocol::Icmp
        | Protocol::Ndp
        | Protocol::Igmp
        | Protocol::Mld
        | Protocol::Gre
        | Protocol::Ipsec
        | Protocol::Esp
        | Protocol::Ah
        | Protocol::Ospf
        | Protocol::Eigrp
        | Protocol::Nhrp
        | Protocol::Vrrp
        | Protocol::Pim
        | Protocol::Ipip
        | Protocol::Srv6
        | Protocol::Erspan
        | Protocol::Rsvp => 0,
        other => match other {
            Protocol::Dua | Protocol::Bicc | Protocol::Nbap | Protocol::Q931 | Protocol::Rtcdc => {
                50000
            }
            _ => other.meta().default_port.unwrap_or(0),
        },
    }
}

/// Classifies the transport namespace (`Tcp`, `Udp`, or `Sctp`) isolating port state.
pub(crate) fn classify_port_transport(
    protocol: &Protocol,
    transport_override: Option<TransportProto>,
    uses_tcp: bool,
) -> PortTransportClass {
    match transport_override {
        Some(TransportProto::Tcp) => PortTransportClass::Tcp,
        Some(TransportProto::Udp) => PortTransportClass::Udp,
        Some(TransportProto::Sctp) => PortTransportClass::Sctp,
        Some(TransportProto::Dccp) => PortTransportClass::Dccp,
        Some(TransportProto::Udplite) => PortTransportClass::Udplite,
        None if *protocol == Protocol::Sctp
            || matches!(
                protocol,
                Protocol::Ngap
                    | Protocol::S1ap
                    | Protocol::M3ua
                    | Protocol::Xnap
                    | Protocol::F1ap
                    | Protocol::E1ap
                    | Protocol::X2ap
            ) =>
        {
            PortTransportClass::Sctp
        }
        None if *protocol == Protocol::Dccp => PortTransportClass::Dccp,
        None if *protocol == Protocol::Udplite => PortTransportClass::Udplite,
        None if uses_tcp => PortTransportClass::Tcp,
        None => PortTransportClass::Udp,
    }
}

/// Orders two host declaration indices into `(ep_a_idx, ep_b_idx, src_is_b)`.
pub(crate) const fn canonical_host_pair_idx(
    src_idx: usize,
    dst_idx: usize,
    dir: Direction,
) -> (usize, usize, bool) {
    if src_idx == dst_idx {
        (src_idx, dst_idx, matches!(dir, Direction::RightToLeft))
    } else if src_idx < dst_idx {
        (src_idx, dst_idx, false)
    } else {
        (dst_idx, src_idx, true)
    }
}

/// Determines whether the statement source endpoint acts as the server/responder role.
pub(crate) fn compute_src_is_server(
    query: &PortQuery<'_>,
    pair_ports: Option<&EndpointPairPorts>,
    is_raw_l4: bool,
) -> bool {
    match query.dir {
        Direction::RightToLeft => true,
        Direction::LeftToRight => {
            !query.is_loopback
                && pair_ports.is_some_and(|pair| {
                    pair.server_is_b == Some(query.src_is_b)
                        && (is_raw_l4 || pair.last_protocol.as_ref() == Some(query.protocol))
                })
        }
    }
}

/// Returns `true` when the recorded client port in `pair` may be inherited by `protocol`.
///
/// Protocol-assigned client source ports (such as `dhcp` `68`/`546` or `mdns` `5353`) remain
/// isolated to the same protocol unless the user wrote an explicit client port, raw L4 (`tcp`,
/// `udp`, `sctp`) is used, or the previous statement was raw L4.
pub(crate) fn can_inherit_client_port(
    pair: &EndpointPairPorts,
    protocol: &Protocol,
    is_raw_l4: bool,
) -> bool {
    is_raw_l4
        || pair.client_port_explicit
        || pair.last_protocol.as_ref() == Some(protocol)
        || matches!(
            pair.last_protocol,
            Some(
                Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite
            )
        )
}

/// Returns `true` when the recorded server port in `pair` may be inherited by `protocol`.
pub(crate) fn can_inherit_server_port(
    pair: &EndpointPairPorts,
    protocol: &Protocol,
    is_raw_l4: bool,
) -> bool {
    is_raw_l4
        || (pair.server_port_explicit
            && (pair.last_protocol.as_ref() == Some(protocol)
                || matches!(
                    pair.last_protocol,
                    Some(
                        Protocol::Tcp
                            | Protocol::Udp
                            | Protocol::Sctp
                            | Protocol::Dccp
                            | Protocol::Udplite
                    )
                )))
}

/// Writes `src_port` and `dst_port` into `pair_ports` mapped by `src_is_b`.
pub(crate) fn record_pair_ports(
    pair_ports: &mut EndpointPairPorts,
    src_is_b: bool,
    src_port: u16,
    dst_port: u16,
) {
    if src_is_b {
        pair_ports.port_b = Some(src_port);
        pair_ports.port_a = Some(dst_port);
    } else {
        pair_ports.port_a = Some(src_port);
        pair_ports.port_b = Some(dst_port);
    }
}

/// Writes updated `(src_port, dst_port)` back into `endpoint_ports` for an active `port_slot`.
///
/// Builder-assigned L7/L3 port overrides (`dhcp`, `mdns`, `ptp`, `radius`, `lisp`, `ethernetip`,
/// `h323`, `llmnr`) update stored wire ports through this helper without marking
/// `client_port_explicit` or `server_port_explicit` as user-explicit.
pub(crate) fn writeback_port_slot(
    endpoint_ports: &mut HashMap<PortPairKey, EndpointPairPorts>,
    port_slot: Option<&(PortPairKey, bool, bool)>,
    src_port: u16,
    dst_port: u16,
) {
    if let Some((key, src_is_b, _)) = port_slot
        && let Some(pair_ports) = endpoint_ports.get_mut(key)
    {
        record_pair_ports(pair_ports, *src_is_b, src_port, dst_port);
    }
}

/// Previews default `(src_port, dst_port, src_is_server)` without mutating `pair_ports`.
pub(crate) fn preview_pair_ports(
    pair_ports: Option<&EndpointPairPorts>,
    query: &PortQuery<'_>,
) -> (u16, u16, bool) {
    let is_raw_l4 = matches!(
        query.protocol,
        Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite
    );
    let src_is_server = compute_src_is_server(query, pair_ports, is_raw_l4);
    let active_server_is_b = if src_is_server {
        query.src_is_b
    } else {
        !query.src_is_b
    };
    let effective_pair = pair_ports
        .filter(|pair| pair.server_is_b.is_none() || pair.server_is_b == Some(active_server_is_b));

    let (stored_client, stored_server) = match effective_pair {
        Some(pair) if active_server_is_b => (pair.port_a, pair.port_b),
        Some(pair) => (pair.port_b, pair.port_a),
        None => (None, None),
    };

    let can_inherit_server =
        effective_pair.is_some_and(|pair| can_inherit_server_port(pair, query.protocol, is_raw_l4));
    let can_inherit_client =
        effective_pair.is_some_and(|pair| can_inherit_client_port(pair, query.protocol, is_raw_l4));
    let inherited_server = if can_inherit_server {
        stored_server
    } else {
        None
    };
    let inherited_client = if can_inherit_client {
        stored_client
    } else {
        None
    };

    let (src_port, dst_port) = if src_is_server {
        (
            inherited_server.unwrap_or(query.default_srv_port),
            inherited_client.unwrap_or(DEFAULT_SRC_PORT),
        )
    } else {
        (
            inherited_client.unwrap_or(DEFAULT_SRC_PORT),
            inherited_server.unwrap_or(query.default_srv_port),
        )
    };
    (src_port, dst_port, src_is_server)
}

/// Resolves `(src_port, dst_port, src_is_server)` and records updated state in `pair_ports`.
pub(crate) fn resolve_and_update_pair_ports(
    pair_ports: &mut EndpointPairPorts,
    query: &PortQuery<'_>,
    explicit_src_port: Option<u16>,
    explicit_dst_port: Option<u16>,
) -> (u16, u16, bool) {
    let is_raw_l4 = matches!(
        query.protocol,
        Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite
    );
    // On loopback `h1 -> h1`, explicit reversed `(server_port, client_port)` preserves active
    // client/server roles without swapping `port_a`/`port_b` or wiping pair state.
    if query.is_loopback
        && query.dir == Direction::LeftToRight
        && is_raw_l4
        && let (Some(exp_src), Some(exp_dst)) = (explicit_src_port, explicit_dst_port)
        && let Some(server_is_b) = pair_ports.server_is_b
    {
        let (stored_client, stored_server) = if server_is_b {
            (pair_ports.port_a, pair_ports.port_b)
        } else {
            (pair_ports.port_b, pair_ports.port_a)
        };
        if stored_server == Some(exp_src) && stored_client == Some(exp_dst) {
            pair_ports.last_protocol = Some(*query.protocol);
            return (exp_src, exp_dst, true);
        }
    }
    let src_is_server = compute_src_is_server(query, Some(pair_ports), is_raw_l4);
    let active_server_is_b = if src_is_server {
        query.src_is_b
    } else {
        !query.src_is_b
    };
    if pair_ports.server_is_b.is_some() && pair_ports.server_is_b != Some(active_server_is_b) {
        *pair_ports = EndpointPairPorts::default();
    }
    pair_ports.server_is_b = Some(active_server_is_b);

    let (stored_client, stored_server) = if active_server_is_b {
        (pair_ports.port_a, pair_ports.port_b)
    } else {
        (pair_ports.port_b, pair_ports.port_a)
    };

    let can_inherit_server = can_inherit_server_port(pair_ports, query.protocol, is_raw_l4);
    let can_inherit_client = can_inherit_client_port(pair_ports, query.protocol, is_raw_l4);
    let inherited_server = if can_inherit_server {
        stored_server
    } else {
        None
    };
    let inherited_client = if can_inherit_client {
        stored_client
    } else {
        None
    };

    let (resolved_src_port, resolved_dst_port) = if src_is_server {
        let src_port = explicit_src_port
            .or(inherited_server)
            .unwrap_or(query.default_srv_port);
        let dst_port = explicit_dst_port
            .or(inherited_client)
            .unwrap_or(DEFAULT_SRC_PORT);
        if explicit_src_port.is_some() {
            pair_ports.server_port_explicit = true;
        } else if !can_inherit_server {
            pair_ports.server_port_explicit = false;
        }
        if explicit_dst_port.is_some() {
            pair_ports.client_port_explicit = true;
        } else if !can_inherit_client {
            pair_ports.client_port_explicit = false;
        }
        (src_port, dst_port)
    } else {
        let src_port = explicit_src_port
            .or(inherited_client)
            .unwrap_or(DEFAULT_SRC_PORT);
        let dst_port = explicit_dst_port
            .or(inherited_server)
            .unwrap_or(query.default_srv_port);
        if explicit_dst_port.is_some() {
            pair_ports.server_port_explicit = true;
        } else if !can_inherit_server {
            pair_ports.server_port_explicit = false;
        }
        if explicit_src_port.is_some() {
            pair_ports.client_port_explicit = true;
        } else if !can_inherit_client {
            pair_ports.client_port_explicit = false;
        }
        (src_port, dst_port)
    };

    record_pair_ports(
        pair_ports,
        query.src_is_b,
        resolved_src_port,
        resolved_dst_port,
    );
    pair_ports.last_protocol = Some(*query.protocol);

    (resolved_src_port, resolved_dst_port, src_is_server)
}

/// Applies builder-computed port overrides while respecting explicit `srcport`/`dstport` modifiers.
///
/// Server-role-only protocols (`radius`, `ethernetip`, `h323`, `llmnr`, `lisp`, `bfd`, `capwap`, `zabbix`) only override the
/// active server-side port so client-side ports are never overwritten on reversed replies.
pub(crate) fn apply_builder_port_overrides(
    protocol: &Protocol,
    src_is_server: bool,
    explicit_flags: (bool, bool),
    overrides: (Option<u16>, Option<u16>),
    src_port: &mut u16,
    dst_port: &mut u16,
) {
    let (has_explicit_src, has_explicit_dst) = explicit_flags;
    let (override_src, override_dst) = overrides;
    if matches!(
        protocol,
        Protocol::Radius
            | Protocol::Ethernetip
            | Protocol::H323
            | Protocol::Llmnr
            | Protocol::Lisp
            | Protocol::Bfd
            | Protocol::Capwap
            | Protocol::Zabbix
    ) {
        if let Some(srv_port) = override_src.or(override_dst) {
            if src_is_server {
                if !has_explicit_src {
                    *src_port = srv_port;
                }
            } else if !has_explicit_dst {
                *dst_port = srv_port;
            }
        }
    } else {
        if let Some(override_src_port) = override_src
            && !has_explicit_src
        {
            *src_port = override_src_port;
        }
        if let Some(override_dst_port) = override_dst
            && !has_explicit_dst
        {
            *dst_port = override_dst_port;
        }
    }
}
