//! Abstract Syntax Tree (AST) Definitions for the FrameAssembly Compiler.
//!
//! This module hierarchy defines the complete intermediate representation for parsed `.frasm`
//! protocol specification programs, including [`HostDef`] endpoint declarations, parameterized
//! [`FlowDef`] templates, [`FrameStatement`] protocol specifications, [`Protocol`] discriminators,
//! and [`Program`] execution blocks. Layer-specific specifications and header modifiers are
//! organized into dedicated submodules across OSI Layer 2 ([`l2`]), Layer 3 ([`l3`]), Layer 4
//! ([`l4`]), and Layer 7 ([`l7`]), and re-exported with `#[doc(inline)]` at the crate AST root.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

pub mod field_bag;
pub mod l2;
pub mod l3;
pub mod l4;
pub mod l7;
pub mod registry;

/// SNMP protocol specifications and variable bindings (backwards-compatible alias for [`l7::snmp`]).
pub mod snmp {
    #[doc(inline)]
    pub use super::l7::snmp::*;
}

#[doc(inline)]
pub use l2::*;
#[doc(inline)]
pub use l3::*;
#[doc(inline)]
pub use l4::*;
#[doc(inline)]
pub use l7::*;

/// Type alias for standard IP address representation.
pub type IpAddress = core::net::IpAddr;

/// An AST node paired with its source byte span `(start, length)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spanned<T> {
    /// The inner node value.
    pub node: T,
    /// Source code span as `(start_offset, length)`.
    pub span: (usize, usize),
}

impl<T> Spanned<T> {
    /// Constructs a new spanned AST node.
    pub fn new(node: T, span: (usize, usize)) -> Self {
        Self { node, span }
    }
}

impl<T> core::ops::Deref for Spanned<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.node
    }
}

/// Granularity at which a `config { default* [<proto>] random <granularity> }` rule draws values.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RandomGranularity {
    /// One value per declared `host` block index (`host_order_index`).
    PerHost,
    /// One value per 5-tuple (for port-bearing L4) or `(protocol, unordered_host_pair)`.
    PerConnection,
    /// Fresh random draw on every emitted packet.
    PerPacket,
}

impl RandomGranularity {
    /// Returns the lowercase `.frasm` keyword for this granularity.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerHost => "perhost",
            Self::PerConnection => "perconnection",
            Self::PerPacket => "perpacket",
        }
    }
}

/// Value specification for a `config { default* ... }` directive.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefaultValueSpec<T> {
    /// Explicit constant default value.
    Fixed(T),
    /// Random default drawn according to the specified [`RandomGranularity`].
    Random(RandomGranularity),
}

/// A general or protocol-scoped `default*` rule declared inside `config { ... }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRule<T> {
    /// Optional target protocol (`None` for a general fallback default).
    pub protocol: Option<Protocol>,
    /// Fixed value or random draw granularity.
    pub value: DefaultValueSpec<T>,
    /// Source byte span `(start, len)` of the rule.
    pub span: (usize, usize),
}

/// Parsed IPv4 or IPv6 CIDR prefix block with host bits verified zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CidrBlock {
    /// Network address with all host bits zeroed.
    pub addr: IpAddr,
    /// Prefix length (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
}

/// Built-in standard-library module name loadable via `config { use <module> }`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StdModule {
    /// TCP handshake, send, and close flows (`tcp`).
    Tcp,
    /// SCTP handshake and close flows (`sctp`).
    Sctp,
    /// IPv4 ARP resolution flow (`arp`).
    Arp,
    /// IPv6 NDP resolution flow (`ndp`).
    Ndp,
    /// IPv4/IPv6 ICMP ping flows (`icmp`).
    Icmp,
    /// TLS 1.3 handshake flow (`tls`).
    Tls,
    /// DNS IPv4/IPv6 lookup flows (`dns`).
    Dns,
    /// DHCPv4 DORA and DHCPv6 SARR flows (`dhcp`).
    Dhcp,
    /// SSH handshake flow (`ssh`).
    Ssh,
    /// QUIC handshake flow (`quic`).
    Quic,
    /// Meta-module loading all 10 standard-library modules (`std`).
    Std,
}

impl StdModule {
    /// Returns the lowercase `.frasm` module keyword.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Sctp => "sctp",
            Self::Arp => "arp",
            Self::Ndp => "ndp",
            Self::Icmp => "icmp",
            Self::Tls => "tls",
            Self::Dns => "dns",
            Self::Dhcp => "dhcp",
            Self::Ssh => "ssh",
            Self::Quic => "quic",
            Self::Std => "std",
        }
    }
}

/// Top-level `config { ... }` directives controlling stdlib imports, PRNG, defaults, and typing.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigBlock<'a> {
    /// Standard-library modules loaded via `use <module>`.
    pub uses: Vec<(StdModule, (usize, usize))>,
    /// Flat `.frasm` imports declared via `import "<path.frasm>"`.
    pub imports: Vec<(String, (usize, usize))>,
    /// Optional reproducible PRNG seed (`randomseed <u64>`).
    pub random_seed: Option<u64>,
    /// Optional IPv4 CIDR pool for `random` IP allocation (`randomip <ipv4/len>`).
    pub random_ipv4: Option<CidrBlock>,
    /// Optional IPv6 CIDR pool for `random` IP allocation (`randomip <ipv6/len>`).
    pub random_ipv6: Option<CidrBlock>,
    /// Optional upper bound in nanoseconds for `wait random` (`randomwait <time>`).
    pub random_wait_ns: Option<u64>,
    /// Optional exact byte length for `payload random` (`randompayloadlength <bytes>`).
    pub random_payload_length: Option<usize>,
    /// Default inter-packet wait rules (`defaultwait [<proto>] ...`).
    pub default_wait: Vec<DefaultRule<u64>>,
    /// Default IPv4 TTL / IPv6 hop-limit rules (`defaultttl [<proto>] ...`).
    pub default_ttl: Vec<DefaultRule<u8>>,
    /// Default ephemeral client source-port rules (`defaultsrcport [<proto>] ...`).
    pub default_srcport: Vec<DefaultRule<u16>>,
    /// Default TCP window-size rules (`defaultwindow [<proto>] ...`).
    pub default_window: Vec<DefaultRule<u16>>,
    /// Default IPv4 Identification rules (`defaultipid [<proto>] ...`).
    pub default_ipid: Vec<DefaultRule<u16>>,
    /// Optional capture start timestamp in bare Unix seconds (`capturestart <u64>`).
    pub capture_start_sec: Option<u64>,
    /// Optional maximum L2 payload MTU in bytes (`maxmtu <u32>`).
    pub max_mtu: Option<u32>,
    /// Whether `typing static` requires explicit types on all flows declared in this file.
    pub typing_static: bool,
    /// Whether `implicitsweep` permits `a..b` ranges outside explicit `sweep { ... }` blocks.
    pub implicit_sweep: bool,
    /// Source byte span `(start, len)` of the `config { ... }` block (`(0, 0)` when omitted).
    pub span: (usize, usize),
    /// Phantom marker tying lifetime `'a` for future zero-copy config fields.
    pub _marker: core::marker::PhantomData<&'a str>,
}

/// IP address specification inside a `host` block (`ip`, `ipv4`, or `ipv6`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostIpSpec {
    /// Explicit IPv4 or IPv6 literal address.
    Literal(IpAddr),
    /// Randomly assigned unique IPv4 address drawn from `randomip`.
    RandomV4,
    /// Randomly assigned unique IPv6 address drawn from `randomip`.
    RandomV6,
}

/// MAC address specification inside a `host` block (`mac <literal | random | other_host>`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostMacSpec<'a> {
    /// Explicit 6-byte IEEE 802.3 MAC address literal.
    Literal([u8; 6]),
    /// Randomly generated locally-administered unicast MAC (`02:xx:xx:xx:xx:xx`).
    Random,
    /// Reference to another declared host's resolved MAC address (supports forward refs and imports).
    Alias(&'a str, (usize, usize)),
}

/// Optional static parameter type annotation for `flow` signatures (14 datatypes).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParamType {
    /// Declared host endpoint reference (`host`).
    Host,
    /// IPv4 or IPv6 address (`ip`).
    Ip,
    /// IPv4-only address (`ipv4`).
    Ipv4,
    /// IPv6-only address (`ipv6`).
    Ipv6,
    /// Network prefix in CIDR notation (`cidr`).
    Cidr,
    /// Contiguous IPv4 subnet mask (`netmask`).
    Netmask,
    /// IEEE 802.3 6-byte MAC address (`mac`).
    Mac,
    /// Layer 4 port number `0..=65535` (`port`).
    Port,
    /// IEEE 802.1Q VLAN ID `0..=4095` (`vlan`).
    Vlan,
    /// Duration literal in nanoseconds (`time`).
    Time,
    /// Signed integer value (`int`).
    Int,
    /// Quoted or bare text string (`text`).
    Text,
    /// Raw hexadecimal byte sequence (`hex`).
    Hex,
    /// Dotted ASN.1 Object Identifier (`oid`).
    Oid,
}

impl ParamType {
    /// Returns the lowercase `.frasm` keyword for this parameter type.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Ip => "ip",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Cidr => "cidr",
            Self::Netmask => "netmask",
            Self::Mac => "mac",
            Self::Port => "port",
            Self::Vlan => "vlan",
            Self::Time => "time",
            Self::Int => "int",
            Self::Text => "text",
            Self::Hex => "hex",
            Self::Oid => "oid",
        }
    }
}

/// Declared parameter inside a `flow` signature with an optional [`ParamType`] annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowParam<'a> {
    /// Optional explicit type prefix (`None` when untyped).
    pub ty: Option<ParamType>,
    /// Parameter name identifier.
    pub name: &'a str,
    /// Source byte span `(start, len)` of the parameter declaration.
    pub span: (usize, usize),
}

/// Dynamic value binding attached to a frame statement modifier slot (`param`, `random`, or `a..b`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldBindingValue<'a> {
    /// Reference to an enclosing `flow` parameter name.
    Param(&'a str),
    /// Per-packet bounded `random` value draw.
    Random,
    /// Inclusive `start..end` sweep range (ascending or descending).
    Range {
        /// Inclusive starting bound literal or parameter reference.
        start: alloc::boxed::Box<Argument<'a>>,
        /// Inclusive ending bound literal or parameter reference.
        end: alloc::boxed::Box<Argument<'a>>,
    },
}

/// Binding connecting a canonical modifier slot name on a [`FrameStatement`] to a dynamic value.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldBinding<'a> {
    /// Canonical lowercase modifier slot name (e.g. `"dstport"`, `"ttl"`, `"srcip"`, `"rdata"`).
    pub slot: &'static str,
    /// Bound parameter reference, `random` draw, or inclusive range.
    pub value: FieldBindingValue<'a>,
    /// Source byte span `(start, len)` of the modifier binding.
    pub span: (usize, usize),
}

/// A host definition with an optional IP and optional MAC address.
///
/// Syntax mapping: `host <name> { [ip|ipv4|ipv6 <addr|random>] [mac <addr|random|other_host>] }`
///
/// # Examples
/// ```frameassembly
/// host client { ip 10.0.0.1 mac 00:11:22:33:44:55 }
/// host server { ip 10.0.0.2 mac 00:aa:bb:cc:dd:ee }
/// flow ping(a, b) {
///     a -> b icmp echorequest
/// }
/// compile {
///     ping(client, server)
/// }
/// ```
#[doc(alias = "host")]
#[doc(alias = "ip")]
#[doc(alias = "ipv4")]
#[doc(alias = "ipv6")]
#[doc(alias = "mac")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDef<'a> {
    /// The name of the host.
    pub name: &'a str,
    /// The optional literal IP address of the host (`None` for pure L2 or `random` IP hosts).
    pub ip: Option<IpAddr>,
    /// The optional literal MAC address of the host (`None` for auto-MAC, `random`, or alias).
    pub mac: Option<[u8; 6]>,
    /// Full IP address specification (`Literal`, `RandomV4`, or `RandomV6`).
    pub ip_spec: Option<HostIpSpec>,
    /// Full MAC address specification (`Literal`, `Random`, or `Alias`).
    pub mac_spec: Option<HostMacSpec<'a>>,
    /// Deterministic 1-based declaration order index (main-file hosts numbered before imports).
    pub host_order_index: Option<usize>,
    /// Source span of the host definition.
    pub span: (usize, usize),
}

/// The direction of the packet in a template statement.
///
/// # Examples
/// ```rust
/// use frameassembly::ast::Direction;
/// let dir = Direction::LeftToRight;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Left-to-right packet direction (`->` operator).
    LeftToRight, // ->
    /// Right-to-left packet direction (`<-` operator).
    RightToLeft, // <-
}

/// Type alias for Direction.
pub type ArrowDirection = Direction;

/// Represents the supported network protocols.
///
/// # Examples
/// ```rust
/// use frameassembly::ast::Protocol;
/// let proto = Protocol::Tcp;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Transmission Control Protocol (RFC 9293)
    Tcp,
    /// User Datagram Protocol (RFC 768)
    Udp,
    /// Stream Control Transmission Protocol (RFC 9260)
    Sctp,
    /// Datagram Congestion Control Protocol (RFC 4340)
    Dccp,
    /// Lightweight User Datagram Protocol (RFC 3828)
    Udplite,
    /// Simple Network Management Protocol v1 (RFC 1157)
    Snmp1,
    /// Simple Network Management Protocol v2c (RFC 3416)
    Snmp2,
    /// Simple Network Management Protocol v3 (RFC 3411)
    Snmp3,
    /// Address Resolution Protocol (RFC 826)
    Arp,
    /// IEEE 802.1Q Virtual Local Area Network
    Vlan,
    /// IEEE 802.1ad Provider Bridging (QinQ)
    Qinq,
    /// IEEE 802.1AB Link Layer Discovery Protocol
    Lldp,
    /// IEEE 802.1D / IEEE 802.1w Spanning Tree Protocol
    Stp,
    /// IEEE 802.3ad / IEEE 802.1AX Link Aggregation Control Protocol
    Lacp,
    /// IEEE 802.1X Port-Based Network Access Control
    Eapol,
    /// RFC 3032 Multi-Protocol Label Switching
    Mpls,
    /// Cisco Discovery Protocol v2 (802.3 LLC/SNAP)
    Cdp,
    /// ISO/IEC 10589 Intermediate System to Intermediate System
    Isis,
    /// IEEE 802.1AE Media Access Control Security
    Macsec,
    /// IEEE 802.1Qbb Priority-based Flow Control
    Pfc,
    /// RFC 2516 Point-to-Point Protocol over Ethernet
    Pppoe,
    /// RFC 8300 Network Service Header
    Nsh,
    /// IEC 61158-6-10 PROFINET IO Real-Time and Context Manager
    Profinet,
    /// IEC 61850-8-1 Generic Object Oriented Substation Event
    Goose,
    /// IEC 61850-9-2LE Sampled Values
    Sv,
    /// IEC 61158-4-12 EtherCAT Industrial Real-Time Protocol
    Ethercat,
    /// IEEE 802.1ag Connectivity Fault Management / ITU-T Y.1731 / G.8032 Ethernet OAM
    Cfm,
    /// RFC 792 / RFC 4443 Internet Control Message Protocol (v4/v6)
    Icmp,
    /// RFC 4861 IPv6 Neighbor Discovery Protocol
    Ndp,
    /// RFC 2236 / RFC 3376 Internet Group Management Protocol
    Igmp,
    /// RFC 2710 / RFC 3810 Multicast Listener Discovery
    Mld,
    /// RFC 2784 / RFC 2890 Generic Routing Encapsulation
    Gre,
    /// RFC 7348 Virtual eXtensible Local Area Network
    Vxlan,
    /// RFC 8926 Generic Network Virtualization Encapsulation
    Geneve,
    /// RFC 4301 / RFC 4303 IP Security Architecture (ESP encapsulation)
    Ipsec,
    /// RFC 4303 IP Encapsulating Security Payload
    Esp,
    /// RFC 4302 IP Authentication Header
    Ah,
    /// RFC 7296 Internet Key Exchange Protocol Version 2
    Ikev2,
    /// WireGuard Secure Network Tunnel Protocol
    Wireguard,
    /// RFC 2328 / RFC 5340 Open Shortest Path First
    Ospf,
    /// RFC 4271 Border Gateway Protocol 4
    Bgp,
    /// RFC 2453 / RFC 2080 Routing Information Protocol
    Rip,
    /// RFC 5798 Virtual Router Redundancy Protocol
    Vrrp,
    /// RFC 2281 Cisco Hot Standby Router Protocol
    Hsrp,
    /// RFC 7761 Protocol Independent Multicast - Sparse Mode
    Pim,
    /// RFC 5880 Bidirectional Forwarding Detection
    Bfd,
    /// OpenFlow Switch Specification
    Openflow,
    /// RFC 2003 / RFC 2473 / RFC 4213 IP-in-IP Encapsulation
    Ipip,
    /// RFC 8754 Segment Routing over IPv6
    Srv6,
    /// Encapsulated Remote Switch Port Analyzer (Type II & III)
    Erspan,
    /// RFC 2205 / RFC 3209 Resource Reservation Protocol
    Rsvp,
    /// RFC 5036 Label Distribution Protocol
    Ldp,
    /// RFC 7854 BGP Monitoring Protocol
    Bmp,
    /// RFC 6810 / RFC 8210 RPKI to Router Protocol
    Rpkirtr,
    /// RFC 2661 / RFC 3931 Layer 2 Tunneling Protocol
    L2tp,
    /// RFC 9300 / RFC 9301 Locator/ID Separation Protocol
    Lisp,
    /// Cisco Gateway Load Balancing Protocol
    Glbp,
    /// 3GPP TS 29.281 GPRS Tunneling Protocol User Plane
    Gtpu,
    /// Enhanced Interior Gateway Routing Protocol (RFC 7868)
    Eigrp,
    /// Path Computation Element Communication Protocol (RFC 5440)
    Pcep,
    /// Next Hop Resolution Protocol (RFC 2332)
    Nhrp,
    /// Babel Routing Protocol (RFC 8966)
    Babel,
    /// Control And Provisioning of Wireless Access Points (RFC 5415)
    Capwap,
    /// OpenVPN Wire Protocol
    Openvpn,
    /// RFC 1035 Domain Name System
    Dns,
    /// RFC 6762 Multicast DNS
    Mdns,
    /// RFC 2131 / RFC 8415 Dynamic Host Configuration Protocol
    Dhcp,
    /// RFC 5905 Network Time Protocol
    Ntp,
    /// IEEE 1588v2 Precision Time Protocol
    Ptp,
    /// RFC 2865 Remote Authentication Dial-In User Service
    Radius,
    /// RFC 8907 Terminal Access Controller Access-Control System Plus
    Tacacs,
    /// RFC 5424 The Syslog Protocol
    Syslog,
    /// Cisco NetFlow v5/v9 Flow Export
    Netflow,
    /// RFC 7011 IP Flow Information Export
    Ipfix,
    /// sFlow v5 Network Sampling Datagram
    Sflow,
    /// RFC 1350 Trivial File Transfer Protocol
    Tftp,
    /// RFC 959 File Transfer Protocol
    Ftp,
    /// RFC 4253 Secure Shell Protocol
    Ssh,
    /// RFC 854 Telnet Protocol
    Telnet,
    /// RFC 9110 Hypertext Transfer Protocol
    Http,
    /// RFC 9113 HTTP/2 Framing
    Http2,
    /// gRPC Remote Procedure Calls
    Grpc,
    /// RFC 6455 The WebSocket Protocol
    Websocket,
    /// RFC 8446 Transport Layer Security
    Tls,
    /// RFC 9000 QUIC Transport Protocol
    Quic,
    /// RFC 8489 Session Traversal Utilities for NAT
    Stun,
    /// RFC 3261 Session Initiation Protocol
    Sip,
    /// RFC 3550 Real-time Transport Protocol
    Rtp,
    /// RFC 7826 Real-Time Streaming Protocol
    Rtsp,
    /// RFC 5321 Simple Mail Transfer Protocol
    Smtp,
    /// RFC 9051 Internet Message Access Protocol
    Imap,
    /// RFC 1939 Post Office Protocol version 3
    Pop3,
    /// RFC 4120 Kerberos Network Authentication Service
    Kerberos,
    /// RFC 4511 Lightweight Directory Access Protocol
    Ldap,
    /// Server Message Block Protocol
    Smb,
    /// RFC 7530 / RFC 8881 Network File System
    Nfs,
    /// Redis Serialization Protocol
    Redis,
    /// Memcached Memory Caching Protocol
    Memcached,
    /// MySQL Client/Server Protocol
    Mysql,
    /// PostgreSQL Frontend/Backend Protocol
    Postgres,
    /// MQ Telemetry Transport
    Mqtt,
    /// RFC 7252 Constrained Application Protocol
    Coap,
    /// Advanced Message Queuing Protocol 0-9-1
    Amqp,
    /// Simple Service Discovery Protocol
    Ssdp,
    /// RFC 3912 WHOIS Protocol
    Whois,
    /// Modbus Application Protocol
    Modbus,
    /// ANSI/ASHRAE 135 BACnet Building Automation Protocol
    Bacnet,
    /// IEEE 1815-2012 Distributed Network Protocol
    Dnp3,
    /// Siemens S7 Communication on ISO-on-TCP
    S7comm,
    /// ODVA EtherNet/IP & CIP Protocol
    Ethernetip,
    /// OPC Unified Architecture Binary Protocol
    Opcua,
    /// Distributed Computing Environment / Remote Procedure Call
    Dcerpc,
    /// NT LAN Manager Authentication over HTTP
    Ntlm,
    /// Remote Desktop Protocol (MS-RDPBCGR over TPKT/X.224)
    Rdp,
    /// RFC 4795 Link-Local Multicast Name Resolution
    Llmnr,
    /// RFC 1001 / RFC 1002 NetBIOS Name Service
    Nbns,
    /// RFC 1928 / RFC 1929 SOCKS Version 5 Proxy Protocol
    Socks,
    /// Virtual Network Computing Remote Framebuffer Protocol
    Vnc,
    /// RFC 8484 DNS over HTTPS
    Doh,
    /// OASIS Web Services Dynamic Discovery
    Wsdiscovery,
    /// RFC 1459 / RFC 2812 Internet Relay Chat Protocol
    Irc,
    /// IEC 60870-5-104 Telecontrol Protocol
    Iec104,
    /// ISO 9506 / IEC 61850 Manufacturing Message Specification
    Mms,
    /// Siemens S7 Communication Plus
    S7commplus,
    /// IEEE C37.118 Synchrophasor Telemetry Protocol
    Synchrophasor,
    /// HCF Spec 085 HART-IP Protocol
    Hartip,
    /// Omron Factory Interface Network Service
    Fins,
    /// Mitsubishi MELSEC MC Protocol / SLMP
    Melsec,
    /// AUTOSAR SOME/IP and Service Discovery
    Someip,
    /// ISO 13400-2 Diagnostics over Internet Protocol
    Doip,
    /// ANSI C12.22 / IEEE 1703 Smart Grid Metering Protocol
    C1222,
    /// GE Fanuc Service Request Transport Protocol
    Gesrtp,
    /// Emerson ROC Plus SCADA Protocol
    Rocplus,
    /// Bristol Standard Asynchronous Protocol over IP
    Bsap,
    /// ISO/IEC 14543-3 KNXnet/IP Building Automation Protocol
    Knxnetip,
    /// RDMA over Converged Ethernet v2
    Rocev2,
    /// Intelligent Platform Management Interface (RMCP / IPMI)
    Ipmi,
    /// RFC 5357 / RFC 6038 Two-Way Active Measurement Protocol
    Twamp,
    /// RFC 6241 / RFC 6242 Network Configuration Protocol
    Netconf,
    /// 3GPP TS 29.274 GPRS Tunneling Protocol Control Plane v2
    Gtpc,
    /// 3GPP TS 29.244 Packet Forwarding Control Protocol
    Pfcp,
    /// RFC 6733 Diameter Base Protocol
    Diameter,
    /// 3GPP TS 38.413 5G NG Application Protocol
    Ngap,
    /// 3GPP TS 36.413 4G LTE S1 Application Protocol
    S1ap,
    /// Microsoft SQL Server Tabular Data Stream
    Mssql,
    /// Apache Kafka Binary Wire Protocol
    Kafka,
    /// MongoDB Wire Protocol
    Mongodb,
    /// Oracle Transparent Network Substrate
    Tns,
    /// RFC 7143 Internet Small Computer Systems Interface
    Iscsi,
    /// NVM Express over Fabrics TCP Transport
    Nvmetcp,
    /// RFC 3550 Real-time Transport Control Protocol
    Rtcp,
    /// RFC 8656 / RFC 5766 Traversal Using Relays around NAT
    Turn,
    /// ITU-T H.323 / H.225.0 Call Signaling and RAS
    H323,
    /// Cisco Skinny Client Control Protocol
    Sccp,
    /// RFC 3435 Media Gateway Control Protocol
    Mgcp,
    /// RFC 6960 Online Certificate Status Protocol (`ocsp`)
    Ocsp,
    /// RFC 1833 ONC-RPC Portmapper v2 (`portmap`)
    Portmap,
    /// BEP 3 BitTorrent Peer Wire Protocol (`bittorrent`)
    Bittorrent,
    /// Zabbix Agent / Trapper monitoring protocol (`zabbix`, L7)
    Zabbix,
    /// Datagram Transport Layer Security (`dtls`, RFC 6347 / RFC 9147, L7)
    Dtls,
    /// Internet Content Adaptation Protocol (`icap`, RFC 3507, L7)
    Icap,
    /// High-availability Seamless Redundancy (`hsr`, IEC 62439-3 Clause 5, L2)
    Hsr,
    /// Parallel Redundancy Protocol (`prp`, IEC 62439-3 Clause 4, L2)
    Prp,
    /// Media Redundancy Protocol (`mrp`, IEC 62439-2, L2)
    Mrp,
    /// Ethernet POWERLINK (`epl`, EPSG DS 301, L2)
    Epl,
    /// Sercos III real-time industrial Ethernet (`sercosiii`, IEC 61784-2, L2)
    Sercosiii,
    /// Generalized Precision Time Protocol (`gptp`, IEEE 802.1AS, L2)
    Gptp,
    /// IEEE 802.1CB Frame Replication and Elimination for Reliability (`rtag`, L2)
    Rtag,
    /// Audio Video Transport Protocol (`avtp`, IEEE 1722, L2)
    Avtp,
    /// MACsec Key Agreement (`mka`, IEEE 802.1X-2010, L2)
    Mka,
    /// Ethernet in the First Mile OAM (`efmoam`, IEEE 802.3ah Clause 57, L2)
    Efmoam,
    /// Fibre Channel over Ethernet (`fcoe`, FC-BB-5, L2)
    Fcoe,
    /// FCoE Initialization Protocol (`fip`, FC-BB-5, L2)
    Fip,
    /// Unidirectional Link Detection (`udld`, RFC 5171, L2)
    Udld,
    /// VLAN Trunking Protocol (`vtp`, Cisco L2)
    Vtp,
    /// Dynamic Trunking Protocol (`dtp`, Cisco L2)
    Dtp,
    /// MPLS LSP Ping (`lspping`, RFC 8029, L3)
    Lspping,
    /// Teredo IPv6-over-IPv4/UDP tunneling (`teredo`, RFC 4380, L3)
    Teredo,
    /// Beckhoff TwinCAT ADS/AMS (`ams`, L7)
    Ams,
    /// DDS Real-Time Publish-Subscribe (`rtps`, OMG DDS-RTPS, L7)
    Rtps,
    /// DLMS/COSEM smart metering (`dlms`, IEC 62056, L7)
    Dlms,
    /// Routable GOOSE (`rgoose`, IEC 61850-90-5, L7)
    Rgoose,
    /// Unitronics PCOM industrial PLC (`pcom`, L7)
    Pcom,
    /// LonWorks / LonTalk over IP (`lon`, ISO/IEC 14908-4, L7)
    Lon,
    /// EUROCONTROL ASTERIX radar/ATM surveillance (`asterix`, L7)
    Asterix,
    /// NetBIOS Session Service (`nbss`, RFC 1001/1002, L7)
    Nbss,
    /// NetBIOS Datagram Service (`nbdgm`, RFC 1001/1002, L7)
    Nbdgm,
    /// Server Message Block v1 (`smb1`, CIFS, L7)
    Smb1,
    /// collectd binary network metrics (`collectd`, L7)
    Collectd,
    /// Agent Extensibility Protocol (`agentx`, RFC 2741, L7)
    Agentx,
    /// Kerberos Password Change (`kpasswd`, RFC 3244, L7)
    Kpasswd,
    /// SS7 MTP3 User Adaptation (`m3ua`, RFC 4666, L7)
    M3ua,
    /// Short Message Peer-to-Peer (`smpp`, SMPP v3.4/v5.0, L7)
    Smpp,
    /// 5G NG-RAN Xn Application Protocol (`xnap`, 3GPP TS 38.423, L7)
    Xnap,
    /// 5G NG-RAN F1 Application Protocol (`f1ap`, 3GPP TS 38.473, L7)
    F1ap,
    /// 5G NG-RAN E1 Application Protocol (`e1ap`, 3GPP TS 37.483, L7)
    E1ap,
    /// LTE E-UTRAN X2 Application Protocol (`x2ap`, 3GPP TS 36.423, L7)
    X2ap,
    /// Apache Cassandra Query Language (`cql`, L7)
    Cql,
    /// Distributed Relational Database Architecture (`drda`, DB2, L7)
    Drda,
    /// Plan 9 9P2000 distributed filesystem (`p9`, L7)
    P9,
    /// Internet Storage Name Service (`isns`, RFC 4171, L7)
    Isns,
    /// Secure Reliable Transport (`srt`, Haivision UDT/SRT, L7)
    Srt,
    /// HAProxy PROXY Protocol v1/v2 (`proxyproto`, L7)
    Proxyproto,
    /// Service Location Protocol (`slp`, RFC 2608, L7)
    Slp,
    /// ZigBee Encapsulation Protocol (`zep`, L7)
    Zep,
    /// Matter smart-home secure UDP/TCP protocol (`matter`, CSA, L7)
    Matter,
    /// IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG) (`pbb`, L2)
    Pbb,
    /// IEEE 802.1BR Bridge Port Extension (E-TAG) (`etag`, L2)
    Etag,
    /// IETF TRILL (Transparent Interconnection of Lots of Links) (`trill`, L2)
    Trill,
    /// IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol (`mvrp`, L2)
    Mvrp,
    /// IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol (`mmrp`, L2)
    Mmrp,
    /// IEEE 802.1Qat Multiple Stream Reservation Protocol (`mrpmsrp`, L2)
    Mrpmsrp,
    /// IEEE 802.1D/802.1Q GARP VLAN Registration Protocol (`gvrp`, L2)
    Gvrp,
    /// IEEE 802.1D GARP Multicast Registration Protocol (`gmrp`, L2)
    Gmrp,
    /// ATA over Ethernet (AoE) (`aoe`, L2)
    Aoe,
    /// HomePlug AV / IEEE 1901 Powerline MME (`homeplugav`, L2)
    Homeplugav,
    /// HomePlug 1.0 Powerline MAC Management (`homeplug`, L2)
    Homeplug,
    /// Link Layer Topology Discovery (LLTD) (`lltd`, L2)
    Lltd,
    /// B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV) (`batadv`, L2)
    Batadv,
    /// AppleTalk Address Resolution Protocol (AARP) (`aarp`, L2)
    Aarp,
    /// AppleTalk Datagram Delivery Protocol (DDP) (`ddp`, L2)
    Ddp,
    /// Novell Internetwork Packet Exchange (IPX) (`ipx`, L2)
    Ipx,
    /// DECnet Phase IV DNA Routing (`decdna`, L2)
    Decdna,
    /// DEC Local Area Transport (LAT) (`declat`, L2)
    Declat,
    /// DEC Spanning Tree Protocol (DEC STP) (`decstp`, L2)
    Decstp,
    /// Banyan VINES IP (`vinesip`, L2)
    Vinesip,
    /// Xerox Network Systems IDP (XNS) (`xnsidp`, L2)
    Xnsidp,
    /// DMTF NC-SI (Network Controller Sideband Interface) (`ncsi`, L2)
    Ncsi,
    /// Realtek Remote Control Protocol (RRCP) (`rrcp`, L2)
    Rrcp,
    /// Realtek Loop Detection Protocol (RLDP) (`rldp`, L2)
    Rldp,
    /// Wake-on-LAN Magic Packet (WoL) (`wol`, L2)
    Wol,
    /// Ethernet Configuration Testing Protocol (LOOP/ECTP) (`ectp`, L2)
    Ectp,
    /// Cisco FabricPath (CFP) (`cfp`, L2)
    Cfp,
    /// Cisco MetaData (TrustSec CMD / SGT) (`ciscometadata`, L2)
    Ciscometadata,
    /// Cisco VN-Tag (IEEE 802.1Qbh) (`vntag`, L2)
    Vntag,
    /// IEEE 802.1Qbg Edge Control Protocol (ECP) (`ecp`, L2)
    Ecp,
    /// ETSI GeoNetworking (ITS-G5 / V2X) (`gnw`, L2)
    Gnw,
    /// Veritas Low Latency Transport (LLT) (`llt`, L2)
    Llt,
    /// IEEE 1905.1a Hybrid Home Networking (`ieee1905`, L2)
    Ieee1905,
    /// WAVE Short Message Protocol (IEEE 1609.3 WSMP) (`wsmp`, L2)
    Wsmp,
    /// MEF 8 Circuit Emulation Service over Ethernet (CESoETH) (`cesoeth`, L2)
    Cesoeth,
    /// Cisco Group Management Protocol (CGMP) (`cgmp`, L2)
    Cgmp,
    /// Cisco Port Aggregation Protocol (PAgP) (`pagp`, L2)
    Pagp,
    /// Extreme Discovery Protocol (EDP) (`edp`, L2)
    Edp,
    /// Foundry / Brocade Discovery Protocol (FDP) (`fdp`, L2)
    Fdp,
    /// Nortel / Avaya Discovery Protocol (SONMP) (`sonmp`, L2)
    Sonmp,
    /// ISO 8473 Connectionless Network Protocol (CLNP) (`clnp`, L2)
    Clnp,
    /// ISO 9542 End System to Intermediate System (ES-IS) (`esis`, L2)
    Esis,
    /// RObust Header Compression (ROHC over Ethernet) (`rohc`, L2)
    Rohc,
    /// Cisco Boardwalk Fibre Channel Encapsulation (`brdwlk`, L2)
    Brdwlk,
    /// Cisco MDS Switch Header (MDSHDR) (`mdshdr`, L2)
    Mdshdr,
    /// MEF 16 Ethernet Local Management Interface (E-LMI) (`elmi`, L2)
    Elmi,
    /// IEEE 802.21 Media Independent Handover (MIH) (`mih`, L2)
    Mih,
    /// Cabletron / Enterasys InterSwitch Message Protocol (ISMP) (`ismp`, L2)
    Ismp,
    /// IBM Remote Program Load (RPL) (`ibmrpl`, L2)
    Ibmrpl,
    /// IEEE 802a OUI Extended EtherType (`ieee802a`, L2)
    Ieee802a,
    /// Broadcom Switch Tag Protocol (BRCM-Tag) (`brcmtag`, L2)
    Brcmtag,
    /// HyperSCSI (SCSI over Ethernet) (`hyperscsi`, L2)
    Hyperscsi,
    /// EtherIP (Ethernet-within-IP Encapsulation) (`etherip`, L3)
    Etherip,
    /// MPLS-in-IP Encapsulation (`mplsinip`, L3)
    Mplsinip,
    /// MPLS-in-UDP Encapsulation (`mplsinudp`, L3)
    Mplsinudp,
    /// Ethernet-over-IP (RFC 8986 IP Proto 143) (`ethoverip`, L3)
    Ethoverip,
    /// Pragmatic General Multicast (PGM) (`pgm`, L3)
    Pgm,
    /// Host Identity Protocol v2 (HIP) (`hip`, L3)
    Hip,
    /// Shim6 Level 3 Multihoming Shim Protocol (`shim6`, L3)
    Shim6,
    /// Mobile IPv6 Mobility Header (MIPv6) (`mipv6`, L3)
    Mipv6,
    /// Cisco Interior Gateway Routing Protocol (IGRP) (`igrp`, L3)
    Igrp,
    /// Xpress Transport Protocol 4.0 (XTP) (`xtp`, L3)
    Xtp,
    /// Dynamic Source Routing (DSR) (`dsr`, L3)
    Dsr,
    /// Amateur Radio AX.25 over IP (`ax25`, L3)
    Ax25,
    /// IP Payload Compression Protocol (IPComp) (`ipcomp`, L3)
    Ipcomp,
    /// Distance Vector Multicast Routing Protocol (DVMRP) (`dvmrp`, L3)
    Dvmrp,
    /// Router-port Group Management Protocol (RGMP) (`rgmp`, L3)
    Rgmp,
    /// Banyan VINES Fragmentation Protocol (FRP) (`vinesfrp`, L3)
    Vinesfrp,
    /// Automatic Multicast Tunneling (AMT) (`amt`, L3)
    Amt,
    /// Mobile IPv4 Registration (RFC 5944) (`mip`, L3)
    Mip,
    /// Multicast Source Discovery Protocol (MSDP) (`msdp`, L3)
    Msdp,
    /// Cisco PIM Auto-RP (`autorp`, L3)
    Autorp,
    /// Ad hoc On-Demand Distance Vector Routing (AODV) (`aodv`, L3)
    Aodv,
    /// Optimized Link State Routing Protocol (OLSR) (`olsr`, L3)
    Olsr,
    /// Dynamic Link Exchange Protocol (DLEP) (`dlep`, L3)
    Dlep,
    /// AYIYA (Anything in Anything IPv6 Tunneling) (`ayiya`, L3)
    Ayiya,
    /// B.A.T.M.A.N. Layer 3 Mesh Routing (`batman`, L3)
    Batman,
    /// Access Node Control Protocol (ANCP) (`ancp`, L3)
    Ancp,
    /// Check Point High Availability Protocol (CPHA) (`cpha`, L3)
    Cpha,
    /// Aggregate Server Access Protocol (RSerPool ASAP) (`asap`, L3)
    Asap,
    /// Cisco Web Cache Communication Protocol v2 (WCCP) (`wccp`, L3)
    Wccp,
    /// Cisco Wireless LAN Context Control Protocol (WLCCP) (`wlccp`, L3)
    Wlccp,
    /// Juniper Packet Mirror (JMIRROR) (`jmirror`, L3)
    Jmirror,
    /// MikroTik MAC-Telnet (`mactelnet`, L3)
    Mactelnet,
    /// MikroTik Neighbor Discovery Protocol (MNDP) (`mndp`, L3)
    Mndp,
    /// Aruba Discovery Protocol (ADP) (`arubaadp`, L3)
    Arubaadp,
    /// Aruba Process Application Programming Interface (PAPI) (`papi`, L3)
    Papi,
    /// DHCP Failover Protocol (`dhcpfo`, L3)
    Dhcpfo,
    /// Port Control Protocol & NAT-PMP (PCP / NAT-PMP) (`portcontrol`, L3)
    Portcontrol,
    /// Application Configuration Access Protocol (ACAP) (`acap`, L7)
    Acap,
    /// AllJoyn Reliable Datagram Protocol (ARDP) (`ardp`, L7)
    Ardp,
    /// Blocks Extensible Exchange Protocol (BEEP) (`beep`, L7)
    Beep,
    /// Canon BJNP Printing/Scanning Protocol (`bjnp`, L7)
    Bjnp,
    /// Connectionless LDAP (CLDAP) (`cldap`, L7)
    Cldap,
    /// China Mobile Point-to-Point SMS Protocol (CMPP) (`cmpp`, L7)
    Cmpp,
    /// CVS Password Server Protocol (cvspserver) (`cvspserver`, L7)
    Cvspserver,
    /// Apache ActiveMQ Artemis Core Protocol (`artemis`, L7)
    Artemis,
    /// ATM over TCP (ATMTCP) (`atmtcp`, L7)
    Atmtcp,
    /// FOUNDATION Fieldbus HSE (`ff`, L7)
    Ff,
    /// GE Fanuc Ethernet Global Data (`egd`, L7)
    Egd,
    /// SAIA Ether-S-I/O (`esio`, L7)
    Esio,
    /// SAIA Ether-S-Bus (`sbus`, L7)
    Sbus,
    /// ELCOM-90 Communication Protocol (`elcom`, L7)
    Elcom,
    /// Train Realtime Data Protocol (`trdp`, L7)
    Trdp,
    /// Device Level Ring (`dlr`, L2)
    Dlr,
    /// RTnet Real-Time MAC / TDMA (`rtmac`, L2)
    Rtmac,
    /// openSAFETY over UDP (`opensafetyudp`, L7)
    Opensafetyudp,
    /// Emerson Control Techniques ECMP (`ecmp`, L7)
    Ecmp,
    /// OpenDOF Protocol Stack (`dof`, L7)
    Dof,
    /// Dearborn Group Gryphon Protocol (`gryphon`, L7)
    Gryphon,
    /// Siemens SINEC H1 Protocol (`h1`, L7)
    H1,
    /// Data Link SWitching (`dlsw`, L7)
    Dlsw,
    /// Endpoint Handlespace Redundancy Protocol (`enrp`, L7)
    Enrp,
    /// Linux Distributed Lock Manager v3 (`dlm3`, L7)
    Dlm3,
    /// Firebird SQL Database Remote Protocol (`gdsdb`, L7)
    Gdsdb,
    /// Elasticsearch Binary Transport (`elasticsearch`, L7)
    Elasticsearch,
    /// Erlang Port Mapper Daemon (`epmd`, L7)
    Epmd,
    /// Wi-Fi Device Provisioning Protocol (`dpp`, L7)
    Dpp,
    /// Gadu-Gadu IM Protocol (`gadugadu`, L7)
    Gadugadu,
    /// Gnutella P2P Protocol (`gnutella`, L7)
    Gnutella,
    /// MTP2 Peer-to-Peer Adaptation Layer (`m2pa`, L7)
    M2pa,
    /// MTP2 User Adaptation Layer (`m2ua`, L7)
    M2ua,
    /// SCCP User Adaptation Layer (`sua`, L7)
    Sua,
    /// ISDN Q.921-User Adaptation Layer (`iua`, L7)
    Iua,
    /// V5.2-User Adaptation Layer (`v5ua`, L7)
    V5ua,
    /// DPNSS/DASS2-User Adaptation Layer (`dua`, L7)
    Dua,
    /// Bearer Independent Call Control (`bicc`, L7)
    Bicc,
    /// Home Node B Application Part (`hnbap`, L7)
    Hnbap,
    /// RANAP User Adaptation (`rua`, L7)
    Rua,
    /// SBc Application Part (`sbcap`, L7)
    Sbcap,
    /// Service Area Broadcast Protocol (`sabp`, L7)
    Sabp,
    /// LTE eMBMS M2 Application Protocol (`m2ap`, L7)
    M2ap,
    /// LTE eMBMS M3 Application Protocol (`m3ap`, L7)
    M3ap,
    /// LCS Application Protocol (`lcsap`, L7)
    Lcsap,
    /// UMTS Node B Application Part (`nbap`, L7)
    Nbap,
    /// O-RAN E2 Application Protocol (`e2ap`, L7)
    E2ap,
    /// SGs Application Part (`sgsap`, L7)
    Sgsap,
    /// evolved Common Public Radio Interface (`ecpri`, L2)
    Ecpri,
    /// GPRS Tunneling Protocol Prime (`gtpprime`, L7)
    Gtpprime,
    /// GPRS Network Service (`gprsns`, L7)
    Gprsns,
    /// Osmocom ip.access A-bis Multiplex (`gsmipa`, L7)
    Gsmipa,
    /// GSM Radiotap UDP Encapsulation (`gsmtap`, L7)
    Gsmtap,
    /// Cell Broadcast Service Protocol (`cbsp`, L7)
    Cbsp,
    /// Unlicensed Mobile Access (GAN) (`uma`, L7)
    Uma,
    /// 3GPP2 A11 Signaling (`a11`, L7)
    A11,
    /// 3GPP2 A21 Signaling (`a21`, L7)
    A21,
    /// WiMAX ASN Control Plane (`wimaxasncp`, L7)
    Wimaxasncp,
    /// Mitel DECT RFP/OMM Control (`dectmitelrfp`, L7)
    Dectmitelrfp,
    /// OMA UserPlane Location Protocol (SUPL) (`ulp`, L7)
    Ulp,
    /// OMA Internal Location Protocol (`ilp`, L7)
    Ilp,
    /// Signaling Compression (RFC 3320) (`sigcomp`, L7)
    Sigcomp,
    /// EMI/UCP SMSC Protocol (`ucp`, L7)
    Ucp,
    /// Nokia CIMD SMSC Protocol (`cimd`, L7)
    Cimd,
    /// AudioCodes Debug Recording Trace (`acdr`, L7)
    Acdr,
    /// WAP Wireless Session Protocol (`wsp`, L7)
    Wsp,
    /// WAP Wireless Transaction Protocol (`wtp`, L7)
    Wtp,
    /// MEGACO / H.248 Text Encoding (`megaco`, L7)
    Megaco,
    /// H.248 / MEGACO Binary BER Encoding (`h248`, L7)
    H248,
    /// Inter-Asterisk eXchange v2 (`iax2`, L7)
    Iax2,
    /// Common Open Policy Service (`cops`, L7)
    Cops,
    /// Message Session Relay Protocol (`msrp`, L7)
    Msrp,
    /// Media Resource Control Protocol v2 (`mrcpv2`, L7)
    Mrcpv2,
    /// Sippy RTPproxy Control Protocol (`rtpproxy`, L7)
    Rtpproxy,
    /// IP Device Control (SS7 over IP) (`ipdc`, L7)
    Ipdc,
    /// Internet Protocol Detail Record (IPDR/SP) (`ipdr`, L7)
    Ipdr,
    /// Link Management Protocol (GMPLS) (`lmp`, L7)
    Lmp,
    /// IEEE 802.11F Inter-Access-Point Protocol (`iapp`, L7)
    Iapp,
    /// Lightweight Access Point Protocol (`lwapp`, L7)
    Lwapp,
    /// PacketCable Key Management (`pktc`, L7)
    Pktc,
    /// PacketCable MTA FQDN Exchange (`pktcmtafqdn`, L7)
    Pktcmtafqdn,
    /// ITU-T Q.931 over SCTP (`q931`, L7)
    Q931,
    /// WebRTC DataChannel Establishment Protocol (`rtcdc`, L7)
    Rtcdc,
    /// Realm Specific IP Protocol (`realmrsip`, L7)
    Realmrsip,
    /// Harman HiQnet Pro-Audio Control (`hiqnet`, L7)
    Hiqnet,
    /// Internet Cache Protocol (`icp`, L7)
    Icp,
    /// iPerf3 Speed Test Control (`iperf3`, L7)
    Iperf3,
    /// Linux IPVS Sync Daemon (`ipvs`, L7)
    Ipvs,
    /// Java Debug Wire Protocol (`jdwp`, L7)
    Jdwp,
    /// Kontiki Delivery Protocol (`kdp`, L7)
    Kdp,
    /// Kerberized Internet Negotiation of Key (`kink`, L7)
    Kink,
    /// Kismet Client/Server Protocol (`kismet`, L7)
    Kismet,
    /// kNet Binary Networking Protocol (`knet`, L7)
    Knet,
    /// Kerberos Version 4 (`krb4`, L7)
    Krb4,
    /// Kyoto Tycoon Binary Protocol (`kt`, L7)
    Kt,
    /// EPCglobal Low Level Reader Protocol (`llrp`, L7)
    Llrp,
    /// ATSC 3.0 Low Level Signalling (`lls`, L7)
    Lls,
    /// BIND9 Lightweight Resolver (`lwres`, L7)
    Lwres,
    /// Art-Net (DMX512 over UDP) (`artnet`, L7)
    Artnet,
    /// ASAM Capture Module Protocol (CMP) (`asamcmp`, L2)
    Asamcmp,
    /// Technica Engineering Capture Module Protocol (TECMP) (`tecmp`, L2)
    Tecmp,
    /// SICK CoLA A (ASCII Sensor Command Language) (`sickcolaa`, L7)
    Sickcolaa,
    /// SICK CoLA B (Binary Sensor Command Language) (`sickcolab`, L7)
    Sickcolab,
    /// DJI UAV Drone Control Protocol (`djiuav`, L7)
    Djiuav,
    /// Distributed Interactive Simulation (DIS) (`dis`, L7)
    Dis,
    /// GigE Vision Control Protocol (GVCP) (`gvcp`, L7)
    Gvcp,
    /// High-Speed LAN Instrument Protocol (HiSLIP) (`hislip`, L7)
    Hislip,
    /// S101 (Ember+ Broadcast Control Framing) (`s101`, L7)
    S101,
    /// STANAG 5066 SIS Layer (`s5066sis`, L7)
    S5066sis,
    /// DTN Bundle Protocol v6 (`bpv6`, L7)
    Bpv6,
    /// DTN Bundle Protocol v7 (`bpv7`, L7)
    Bpv7,
    /// Licklider Transmission Protocol (LTP) (`ltp`, L7)
    Ltp,
    /// Session Announcement Protocol (SAP/SDP) (`sap`, L7)
    Sap,
    /// TTEthernet (SAE AS6802 Protocol Control Frame) (`tte`, L2)
    Tte,
    /// Direct Message Profile (STANAG 4406 Annex E) (`dmp`, L7)
    Dmp,
    /// Flight Message Transfer Protocol (FMTP) (`fmtp`, L7)
    Fmtp,
    /// Real-Time Messaging Protocol (RTMP) (`rtmp`, L7)
    Rtmp,
    /// ENTTEC DMX-over-Ethernet (ESP) (`enttec`, L7)
    Enttec,
    /// Open Control Protocol (OCP.1 / AES70) (`ocp1`, L7)
    Ocp1,
    /// Apple Network-MIDI Session Protocol (RTP-MIDI) (`applemidi`, L7)
    Applemidi,
    /// ETSI DVB-IPDC ESG Bootstrap (`dvbipdc`, L7)
    Dvbipdc,
    /// Lenbrook Service Discovery Protocol (LSDP) (`lsdp`, L7)
    Lsdp,
    /// MPEG-2 Transport Stream (ISO/IEC 13818-1) (`mp2t`, L7)
    Mp2t,
    /// MPEG DSM-CC (Digital Storage Media Command & Control) (`dsmcc`, L7)
    Dsmcc,
    /// Picture Transfer Protocol over IP (PTP/IP) (`ptpip`, L7)
    Ptpip,
    /// IEEE 802.3ad Link Aggregation Marker Protocol (`lacpmarker`, L2)
    Lacpmarker,
    /// IEEE 802.3 Organization Specific Slow Protocol (OSSP) (`ossp`, L2)
    Ossp,
    /// IEEE 802.3 MAC Control (PAUSE) (`macc`, L2)
    Macc,
    /// Microsoft Network Load Balancing (NLB) Heartbeat (`msnlb`, L2)
    Msnlb,
    /// Multimedia Internet KEYing (MIKEY) (`mikey`, L7)
    Mikey,
    /// Media Independent Network Transport (MINT) (`mint`, L7)
    Mint,
    /// Microsoft Media Server Protocol (MMS) (`msmms`, L7)
    Msmms,
    /// MSN Messenger Service (MSNP) (`msnms`, L7)
    Msnms,
    /// Nano Cryptocurrency P2P Protocol (`nano`, L7)
    Nano,
    /// .NET Message Framing Protocol (NMF / MC-NMF) (`nmf`, L7)
    Nmf,
    /// 3Com Network Jack (NJ200) (`njack`, L7)
    Njack,
    /// ISC OMAPI (Object Management API) (`omapi`, L7)
    Omapi,
    /// RFC 5444 PacketBB (MANET Generalized Packet/Message Format) (`packetbb`, L7)
    Packetbb,
    /// PANA (Protocol for Carrying Authentication for Network Access) (`pana`, L7)
    Pana,
    /// Performance Co-Pilot Daemon (PCP pmcd) (`pmcd`, L7)
    Pmcd,
    /// Performance Co-Pilot Proxy (pmproxy) (`pmproxy`, L7)
    Pmproxy,
    /// Point-to-Point Tunneling Protocol (PPTP) (`pptp`, L7)
    Pptp,
    /// Financial Information eXchange (FIX) (`fix`, L7)
    Fix,
    /// Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI) (`xti`, L7)
    Xti,
    /// SAP Network Interface (SAP NI) (`sapni`, L7)
    Sapni,
    /// SAP Diag Protocol (SAP GUI) (`sapdiag`, L7)
    Sapdiag,
    /// SAP Internet Graphic Server (SAP IGS) (`sapigs`, L7)
    Sapigs,
    /// SAP RFC / Gateway Protocol (`saprfc`, L7)
    Saprfc,
    /// SAP HANA SQL Command Network Protocol (`saphdb`, L7)
    Saphdb,
    /// Network Data Management Protocol (NDMP) (`ndmp`, L7)
    Ndmp,
    /// Network Block Device (NBD) (`nbd`, L7)
    Nbd,
    /// Apple Data Stream Interface (DSI) (`dsi`, L7)
    Dsi,
    /// Apple Filing Protocol (AFP over DSI) (`afp`, L7)
    Afp,
    /// NetWare Core Protocol (NCP over TCP) (`ncp`, L7)
    Ncp,
    /// RSYNC File Synchroniser Protocol (`rsync`, L7)
    Rsync,
    /// Git Smart Protocol (git://) (`git`, L7)
    Git,
    /// distcc Distributed Compiler Protocol (`distcc`, L7)
    Distcc,
    /// Bazaar Smart Protocol (`bzr`, L7)
    Bzr,
    /// AFS/Rx RPC Protocol (`rx`, L7)
    Rx,
    /// Andrew File System (AFS over Rx) (`afs`, L7)
    Afs,
    /// UFTP v4 Multicast File Transfer (`uftp4`, L7)
    Uftp4,
    /// UFTP v5 Multicast File Transfer (`uftp5`, L7)
    Uftp5,
    /// Dropbox LAN Sync Protocol (`dblsp`, L7)
    Dblsp,
    /// Intel Omni-Path Fabric Executive Header (`opafe`, L7)
    Opafe,
    /// DICOM Upper Layer Protocol (`dicom`, L7)
    Dicom,
    /// Health Level Seven v2.x (HL7 over MLLP) (`hl7`, L7)
    Hl7,
    /// Internet Printing Protocol (IPP v2.0) (`ipp`, L7)
    Ipp,
    /// CUPS Browsing Protocol (`cups`, L7)
    Cups,
    /// Line Printer Daemon Protocol (LPD/LPR) (`lpd`, L7)
    Lpd,
    /// Novell Distributed Print System (NDPS) (`ndps`, L7)
    Ndps,
    /// Scanner Access Now Easy (SANE Network) (`sane`, L7)
    Sane,
    /// UDP Remote Desktop Protocol (RDP-UDP) (`rdpudp`, L7)
    Rdpudp,
    /// Real Data Transport (RDT) (`rdt`, L7)
    Rdt,
    /// RELOAD Framing Protocol (RFC 6940) (`reloadframing`, L7)
    Reloadframing,
    /// SNMP Multiplex Protocol (SMUX) (`smux`, L7)
    Smux,
    /// SPDY Framing Protocol (v3) (`spdy`, L7)
    Spdy,
    /// Trapeze Access Point Access Protocol (TAPA) (`tapa`, L7)
    Tapa,
    /// Transparent Inter Process Communication (TIPC) (`tipc`, L7)
    Tipc,
    /// TiVoConnect Discovery Protocol (`tivoconnect`, L7)
    Tivoconnect,
    /// Alteon Transparent Proxy Cache Protocol (TPCP) (`tpcp`, L7)
    Tpcp,
    /// TPM 2.0 Command/Response Protocol (`tpm`, L7)
    Tpm,
    /// Tazmen Sniffer Protocol (TZSP) (`tzsp`, L7)
    Tzsp,
    /// Gearman Job Server Protocol (`gearman`, L7)
    Gearman,
    /// Couchbase Binary Protocol (Memcached Extended) (`couchbase`, L7)
    Couchbase,
    /// Java Remote Method Invocation (JRMI) (`rmi`, L7)
    Rmi,
    /// eXtensible Messaging Client Protocol (XMCP) (`xmcp`, L7)
    Xmcp,
    /// Quagga / FRRouting Zebra Protocol (ZAPI) (`zebra`, L7)
    Zebra,
    /// Apache Thrift Binary Protocol (`thrift`, L7)
    Thrift,
    /// Apache Tribes Heartbeat Protocol (`ath`, L7)
    Ath,
    /// Certificate Management Protocol (PKIX-CMP) (`cmp`, L7)
    Cmp,
    /// PKIX Time-Stamp Protocol (TSP) (`pkixtsp`, L7)
    Pkixtsp,
    /// Extensible Messaging and Presence Protocol (XMPP) (`xmpp`, L7)
    Xmpp,
    /// Network News Transfer Protocol (NNTP) (`nntp`, L7)
    Nntp,
    /// Roughtime Cryptographic Time Synchronization (`roughtime`, L7)
    Roughtime,
    /// Sebek Kernel Data Capture Protocol v3 (`sebek`, L7)
    Sebek,
    /// X.519 Internet Directly Mapped Protocol (IDMP) (`idmp`, L7)
    Idmp,
    /// WINS Replication Protocol (`winsrepl`, L7)
    Winsrepl,
    /// Distributed Checksum Clearinghouse Protocol (DCC) (`dcc`, L7)
    Dcc,
    /// ICQ Classic UDP Protocol (`icq`, L7)
    Icq,
    /// Lotus / HCL Sametime Protocol (`sametime`, L7)
    Sametime,
    /// Yahoo! Messenger Protocol (YMSG) (`ymsg`, L7)
    Ymsg,
    /// TP-Link Kasa Smart Home Protocol (`tplinksmarthome`, L7)
    Tplinksmarthome,
    /// Tinkerforge Low-Level Protocol (TFP) (`tfp`, L7)
    Tfp,
    /// SliMP3 / Squeezebox Streaming Protocol (`slimp3`, L7)
    Slimp3,
    /// Roco Z21 LAN Digital Command Control Protocol (`z21`, L7)
    Z21,
    /// X Display Manager Control Protocol (XDMCP) (`xdmcp`, L7)
    Xdmcp,
    /// X Window System Protocol v11 (X11) (`x11`, L7)
    X11,
    /// BSD Remote Login Protocol (rlogin) (`rlogin`, L7)
    Rlogin,
    /// BSD Remote Shell Protocol (rsh) (`rsh`, L7)
    Rsh,
    /// BSD Remote Who Protocol (rwho) (`who`, L7)
    Who,
    /// ANSI/NISO Z39.50 Information Retrieval Protocol (`z3950`, L7)
    Z3950,
    /// X.25 over TCP (XOT) (`xot`, L7)
    Xot,
    /// RakNet / Minecraft Bedrock UDP Protocol (`raknet`, L7)
    Raknet,
    /// Quake 1 Network Protocol (`quake`, L7)
    Quake,
    /// Quake II Network Protocol (`quake2`, L7)
    Quake2,
    /// Quake III Arena Network Protocol (`quake3`, L7)
    Quake3,
    /// QuakeWorld Network Protocol (`quakeworld`, L7)
    Quakeworld,
    /// Steam In-Home Streaming Discovery Protocol (`steamihsdiscovery`, L7)
    Steamihsdiscovery,
    /// Tibia MMORPG Protocol (`tibia`, L7)
    Tibia,
    /// TeamSpeak 2 Voice Protocol (`ts2`, L7)
    Ts2,
    /// Synergy / Barrier KVM Sharing Protocol (`synergy`, L7)
    Synergy,
    /// TETRA Digital Radio Protocol (UDP) (`tetra`, L7)
    Tetra,
    /// eDonkey2000 / eMule P2P Protocol (`edonkey`, L7)
    Edonkey,
    /// SoulSeek P2P Protocol (`slsk`, L7)
    Slsk,
    /// IEEE 1722 ACF CAN (`acfcan`, L2)
    Acfcan,
    /// IEEE 1722 ACF CAN Brief (`acfcanbrief`, L2)
    Acfcanbrief,
    /// IEEE 1722 ACF FlexRay (`acfflexray`, L2)
    Acfflexray,
    /// IEEE 1722 ACF LIN (`acflin`, L2)
    Acflin,
    /// IEEE 1722 ACF MOST (`acfmost`, L2)
    Acfmost,
    /// IEEE 1722 ACF Parallel (`acfparallel`, L2)
    Acfparallel,
    /// IEEE 1722 ACF Sensor (`acfsensor`, L2)
    Acfsensor,
    /// IEEE 1722 ACF Sensor Brief (`acfsensorbrief`, L2)
    Acfsensorbrief,
    /// IEEE 1722 ACF Serial (`acfserial`, L2)
    Acfserial,
    /// PPP AppleTalk Control Protocol (`atcp`, L2)
    Atcp,
    /// IEEE 1722.1 AVDECC Control Management (ACMP) (`avdeccacmp`, L2)
    Avdeccacmp,
    /// IEEE 1722.1 AVDECC Discovery (ADP) (`avdeccadp`, L2)
    Avdeccadp,
    /// IEEE 1722.1 AVDECC Control (AECP) (`avdeccaecp`, L2)
    Avdeccaecp,
    /// Arista Vendor Specific Protocol (`avsp`, L2)
    Avsp,
    /// PPP Bandwidth Allocation Control Protocol (`bacp`, L2)
    Bacp,
    /// PPP Bandwidth Allocation Protocol (`bap`, L2)
    Bap,
    /// PPP Bridging Control Protocol Bridged PDU (`bcpbpdu`, L2)
    Bcpbpdu,
    /// PPP Bridging Control Protocol NCP (`bcpncp`, L2)
    Bcpncp,
    /// Bit Index Explicit Replication (BIER, RFC 8296) (`bier`, L2)
    Bier,
    /// Bachmann bluecom Real-Time Ethernet (`bluecom`, L2)
    Bluecom,
    /// PPP Stream Protocol Control Protocol (`bncp`, L2)
    Bncp,
    /// Wellfleet / Nortel Breath of Life (0x8102) (`bofl`, L2)
    Bofl,
    /// Amateur Radio BPQ AX.25 over Ethernet (0x08FF) (`bpq`, L2)
    Bpq,
    /// PPP Callback Control Protocol (`cbcp`, L2)
    Cbcp,
    /// PPP Compression Control Protocol (`ccp`, L2)
    Ccp,
    /// PPP CDP Control Protocol (`cdpcp`, L2)
    Cdpcp,
    /// PPP Challenge Handshake Authentication Protocol (`chap`, L2)
    Chap,
    /// CableLabs Layer-3 Protocol (CL3, 0xB4E3) (`cl3`, L2)
    Cl3,
    /// IEEE 1722 Clock Reference Format (`crf`, L2)
    Crf,
    /// Mindspeed CSM Encapsulation Protocol (`csmencaps`, L2)
    Csmencaps,
    /// Aastra/Mitel DECT-over-Ethernet (0xA000) (`dectmitel`, L2)
    Dectmitel,
    /// PPP DECnet Phase IV Control Protocol (`dncp`, L2)
    Dncp,
    /// PPP Encryption Control Protocol (`ecpppp`, L2)
    Ecpppp,
    /// eero Mesh Ethernet Protocol (0x9104) (`eero`, L2)
    Eero,
    /// Ethernet over EtherCAT (EoE) (`eoe`, L2)
    Eoe,
    /// Raw Ethernet II Frame Fallback (`eth`, L2)
    Eth,
    /// Fortinet FGCP Cluster HeartBeat (`fgcphb`, L2)
    Fgcphb,
    /// Fortinet FGCP Cluster Session Sync (`fgcpsess`, L2)
    Fgcpsess,
    /// File Access over EtherCAT (FoE) (`foe`, L2)
    Foe,
    /// HP Encapsulated Remote Mirroring (`hperm`, L2)
    Hperm,
    /// HP Extended LLC (SAP 0xF8) (`hpextllc`, L2)
    Hpextllc,
    /// Intel ANS NIC Teaming Probe (`intelans`, L2)
    Intelans,
    /// PPP IPv6 Control Protocol (`ipv6cp`, L2)
    Ipv6cp,
    /// PPP Novell IPX Control Protocol (`ipxcp`, L2)
    Ipxcp,
    /// Novell IPX over IEEE 802.2 LLC (SAP 0xE0) (`ipxllc`, L2)
    Ipxllc,
    /// IS-IS over Ethernet II (EtherType 0x22F4) (`l2isis`, L2)
    L2isis,
    /// LAPB over Ethernet (0x6000) (`lapbether`, L2)
    Lapbether,
    /// PPP Link Control Protocol (`lcp`, L2)
    Lcp,
    /// ENEA LINX Inter-Process Communication (0x8911) (`linx`, L2)
    Linx,
    /// AppleTalk LLAP / EtherTalk Wrapper (0x809B) (`llap`, L2)
    Llap,
    /// IEEE 802.2 LLC / SNAP Raw Fallback (`llc`, L2)
    Llc,
    /// Cisco LLC-over-UDP Encapsulation (UDP 12000-12004) (`llcudp`, L2)
    Llcudp,
    /// PPP Link Quality Report (`lqr`, L2)
    Lqr,
    /// DEC MOP Dump/Load Service (0x6001) (`mopdl`, L2)
    Mopdl,
    /// DEC MOP Remote Console Service (0x6002) (`moprc`, L2)
    Moprc,
    /// PPP MPLS Control Protocol (`mplscp`, L2)
    Mplscp,
    /// MPLS Static PW MAC Withdraw (RFC 7392) (`mplsmac`, L2)
    Mplsmac,
    /// MPLS-TP Management Communication Channel (G-ACh 0x0001) (`mplsmcc`, L2)
    Mplsmcc,
    /// MPLS Direct Loss Measurement (RFC 6374 DLM) (`mplspmdlm`, L2)
    Mplspmdlm,
    /// MPLS Direct Loss + Delay Measurement (RFC 6374 DLM+DM) (`mplspmdlmdm`, L2)
    Mplspmdlmdm,
    /// MPLS Delay Measurement (RFC 6374 DM) (`mplspmdm`, L2)
    Mplspmdm,
    /// MPLS Inferred Loss Measurement (RFC 6374 ILM) (`mplspmilm`, L2)
    Mplspmilm,
    /// MPLS Inferred Loss + Delay Measurement (RFC 6374 ILM+DM) (`mplspmilmdm`, L2)
    Mplspmilmdm,
    /// MPLS-TP Protection State Coordination (RFC 6378 PSC) (`mplspsc`, L2)
    Mplspsc,
    /// MPLS-TP Fault Management (RFC 6427 FM) (`mplstpfm`, L2)
    Mplstpfm,
    /// MPLS-TP Lock Instruct (RFC 6435 LI) (`mplstplock`, L2)
    Mplstplock,
    /// MPLS ITU-T Y.1711 OAM (`mplsy1711`, L2)
    Mplsy1711,
    /// ATM MPOA over Ethernet (0x884C) (`mpoa`, L2)
    Mpoa,
    /// PPP NetBIOS Framing Control Protocol (`nbfcp`, L2)
    Nbfcp,
    /// NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0) (`netbiosllc`, L2)
    Netbiosllc,
    /// Juniper NetScreen Redundancy Protocol (0x8133) (`nsrp`, L2)
    Nsrp,
    /// IEEE 1722 Non-Time-Synchronous Control Format (`ntscf`, L2)
    Ntscf,
    /// Neighborhood Watch Protocol (`nwp`, L2)
    Nwp,
    /// IEEE 802.3ah Ethernet OAM PDU (`oampdu`, L2)
    Oampdu,
    /// O-RAN Fronthaul CUS-Plane (eCPRI) (`oranfhcus`, L2)
    Oranfhcus,
    /// PPP OSI Network Layer Control Protocol (`osinlcp`, L2)
    Osinlcp,
    /// PPP Password Authentication Protocol (`pap`, L2)
    Pap,
    /// PROFINET Media Redundancy Real-Time (`pnmrrt`, L2)
    Pnmrrt,
    /// PROFINET Precision Transparent Clock Protocol (`pnptcp`, L2)
    Pnptcp,
    /// PPP Compressed Datagram (`pppcomp`, L2)
    Pppcomp,
    /// EAP over PPP (`pppeap`, L2)
    Pppeap,
    /// Raw PPP over Ethernet Type (0x880B) (`pppeth`, L2)
    Pppeth,
    /// PPP IP Control Protocol (`pppipcp`, L2)
    Pppipcp,
    /// PPP Multilink Protocol (`pppmp`, L2)
    Pppmp,
    /// PPP Multiplexing (`pppmux`, L2)
    Pppmux,
    /// PPP Multiplexing Control Protocol (`pppmuxcp`, L2)
    Pppmuxcp,
    /// MPLS CESoPSN Pseudowire over UDP (RFC 5086) (`pwcesopsn`, L2)
    Pwcesopsn,
    /// MPLS PW Ethernet Control Word (RFC 4448/4385) (`pwethcw`, L2)
    Pwethcw,
    /// MPLS PW Ethernet No Control Word (RFC 4448) (`pwethnocw`, L2)
    Pwethnocw,
    /// MPLS Pseudowire OAM (RFC 6478) (`pwoam`, L2)
    Pwoam,
    /// MPLS SAToP Pseudowire over UDP (RFC 4553) (`pwsatopcw`, L2)
    Pwsatopcw,
    /// QNX6 QNET LWL4 Protocol (0x8204) (`qnet`, L2)
    Qnet,
    /// Reverse Address Resolution Protocol (RARP) (`rarp`, L2)
    Rarp,
    /// Raw Frame Relay over Ethernet (0x6559) (`rawfr`, L2)
    Rawfr,
    /// Realtek Layer 2 Protocol (`realtek`, L2)
    Realtek,
    /// Realtek Echo Protocol (REP) (`realtekrep`, L2)
    Realtekrep,
    /// RoCEv1 / InfiniBand over Ethernet (0x8915) (`roce`, L2)
    Roce,
    /// MIT Roofnet Mesh Protocol (0x0641..0x0645) (`roofnet`, L2)
    Roofnet,
    /// IBM Remote Program Load over LLC (SAP 0xFC) (`rplllc`, L2)
    Rplllc,
    /// RTnet Real-Time Configuration Protocol (0x9022) (`rtcfg`, L2)
    Rtcfg,
    /// SERCOS III Industrial Ethernet (`siii`, L2)
    Siii,
    /// PPP Single-Link CCP in Multilink (`slccp`, L2)
    Slccp,
    /// Mitsubishi Seamless Message Protocol (SLMP) (`slmp`, L2)
    Slmp,
    /// IBM SNA over Ethernet (0x80D5) (`snaeth`, L2)
    Snaeth,
    /// IBM SNA over IEEE 802.2 LLC (SAP 0x04) (`snallc`, L2)
    Snallc,
    /// IEEE 802.2 SNAP Frame (RFC 1042) (`snap`, L2)
    Snap,
    /// PPP Shiva Password Authentication Protocol (`spap`, L2)
    Spap,
    /// Digium TDMoE Protocol (0xD00D) (`tdmoe`, L2)
    Tdmoe,
    /// Transparent Ethernet Bridging Frame (0x6558) (`teb`, L2)
    Teb,
    /// Telkonet Powerline Protocol (0x88A1) (`telkonet`, L2)
    Telkonet,
    /// Banyan VINES Echo (0x0BAF) (`vinesecho`, L2)
    Vinesecho,
    /// Banyan VINES over IEEE 802.2 LLC (SAP 0xBC) (`vinesllc`, L2)
    Vinesllc,
    /// PPP Van Jacobson Compressed TCP/IP (`vjc`, L2)
    Vjc,
    /// PPP Van Jacobson Uncompressed TCP/IP (`vjuc`, L2)
    Vjuc,
    /// Avaya/Nortel Virtual LACP (0x8103) (`vlacp`, L2)
    Vlacp,
    /// PPP Vendor-Specific Network Control Protocol (`vsncp`, L2)
    Vsncp,
    /// PPP Vendor-Specific Network Protocol (`vsnp`, L2)
    Vsnp,
    /// WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0) (`wimaxm2m`, L2)
    Wimaxm2m,
    /// IEEE 802.15.4 over Ethernet (0x809A) (`wpaneth`, L2)
    Wpaneth,
    /// X.25 over IEEE 802.2 LLC (SAP 0x7E) (`x25llc`, L2)
    X25llc,
    /// AGGFRAG / IP-TFS Payload Header (RFC 9347) (`aggfrag`, L3)
    Aggfrag,
    /// AX/4000 Test Block (`ax4000ip`, L3)
    Ax4000ip,
    /// B.A.T.M.A.N. Layer 3 Gateway Tunnel (`batgw`, L3)
    Batgw,
    /// B.A.T.M.A.N. Layer 3 Visualization (`batvis`, L3)
    Batvis,
    /// Core-Based Trees (CBTv2) Multicast Routing (`cbt`, L3)
    Cbt,
    /// Chaosnet (CHAOS) (`chaos`, L3)
    Chaos,
    /// Exterior Gateway Protocol (EGP) (`egp`, L3)
    Egp,
    /// Fibre Channel over IP (IANA 133) (`fcipproto`, L3)
    Fcipproto,
    /// Gateway-to-Gateway Protocol (`ggp`, L3)
    Ggp,
    /// Generic UDP Encapsulation (GUE) (`gue`, L3)
    Gue,
    /// Host Monitoring Protocol (HMP) (`hmp`, L3)
    Hmp,
    /// Homa Low-Latency Datacenter Transport (`homa`, L3)
    Homa,
    /// IPv6 Hop-by-Hop Options Header (`hopopt`, L3)
    Hopopt,
    /// Inter-Domain Policy Routing Protocol (IDPR) (`idpr`, L3)
    Idpr,
    /// IDPR Control Message Transport Protocol (`idprcmtp`, L3)
    Idprcmtp,
    /// Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP) (`idrp`, L3)
    Idrp,
    /// Ipsilon Flow Management Protocol (IFMP) (`ifmp`, L3)
    Ifmp,
    /// Internet Group Membership Authentication Protocol (`igap`, L3)
    Igap,
    /// Plan 9 IL Transport Protocol (`il`, L3)
    Il,
    /// Identifier-Locator Network Protocol (IPv6 Nonce) (`ilnp`, L3)
    Ilnp,
    /// IPv6 Fragment Header (`ipv6frag`, L3)
    Ipv6frag,
    /// IPv6 No Next Header (`ipv6nonxt`, L3)
    Ipv6nonxt,
    /// IPv6 Destination Options Header (`ipv6opts`, L3)
    Ipv6opts,
    /// IPv6 Routing Header (Non-SRv6 Types 0/2/3) (`ipv6route`, L3)
    Ipv6route,
    /// IPX-in-IP Encapsulation (`ipxinip`, L3)
    Ipxinip,
    /// Internet Reliable Transaction Protocol (IRTP) (`irtp`, L3)
    Irtp,
    /// ISAKMP / IKEv1 (`isakmp`, L3)
    Isakmp,
    /// IS-IS over IPv4 (`isisipv4`, L3)
    Isisipv4,
    /// ISO Transport Protocol Class 4 (ISO-TP4) (`isotp4`, L3)
    Isotp4,
    /// LISP Reliable Transport (TCP) (`lisptcp`, L3)
    Lisptcp,
    /// MANET Generalized Packet Format (RFC 5498/5444) (`manet`, L3)
    Manet,
    /// IP Mobility Minimal Encapsulation (RFC 2004) (`mobile`, L3)
    Mobile,
    /// Multicast Source Notification of Interest Protocol (`msnip`, L3)
    Msnip,
    /// Multicast Transport Protocol (MTP) (`mtp`, L3)
    Mtp,
    /// Multiplexing Protocol (IEN 90 MUX) (`mux`, L3)
    Mux,
    /// Novell Cluster Services (`ncs`, L3)
    Ncs,
    /// Bulk Data Transfer Protocol (NETBLT) (`netblt`, L3)
    Netblt,
    /// NACK-Oriented Reliable Multicast (NORM) (`norm`, L3)
    Norm,
    /// Network Virtualization Using GRE (NVGRE) (`nvgre`, L3)
    Nvgre,
    /// Network Voice Protocol II (NVP-II) (`nvp2`, L3)
    Nvp2,
    /// Private Line Emulation / BIT-EMU (`ple`, L3)
    Ple,
    /// Xerox PARC Universal Packet (PUP) (`pup`, L3)
    Pup,
    /// Raw IPv4/IPv6 Experimental Payload Fallback (`rawip`, L3)
    Rawip,
    /// IP Encapsulation Header (RFC 1241) (`rfc1241encap`, L3)
    Rfc1241encap,
    /// Reliable Data Protocol (RFC 908/1151 RDP) (`rfc908rdp`, L3)
    Rfc908rdp,
    /// ROHC over IP/IPsec (RFC 5856/5858) (`rohcinip`, L3)
    Rohcinip,
    /// RSVP-E2E-IGNORE Aggregation Header (`rsvpe2ei`, L3)
    Rsvpe2ei,
    /// Space Communications Protocol Standards NP (SCPS-NP) (`scps`, L3)
    Scps,
    /// Source Demand Routing Protocol (SDRP) (`sdrp`, L3)
    Sdrp,
    /// 6LoWPAN over Ethernet (0xA0ED) (`sixlowpaneth`, L3)
    Sixlowpaneth,
    /// Simple Key-Management for IP (SKIP) (`skipproto`, L3)
    Skipproto,
    /// SSCOPMCE (ITU-T Q.2111) (`sscopmce`, L3)
    Sscopmce,
    /// Internet Stream Protocol Version 2 (ST2) (`st2`, L3)
    St2,
    /// Stateless Transport Tunneling (STT) (`stt`, L3)
    Stt,
    /// swIPe IP Security Protocol (`swipe`, L3)
    Swipe,
    /// TCP Encapsulation of IPsec Packets (`tcpencap`, L3)
    Tcpencap,
    /// UDP Encapsulation of IPsec Packets (NAT-T) (`udpencap`, L3)
    Udpencap,
    /// Versatile Message Transaction Protocol (VMTP) (`vmtp`, L3)
    Vmtp,
    /// VXLAN Generic Protocol Extension (VXLAN-GPE) (`vxlangpe`, L3)
    Vxlangpe,
    /// Wrapped Encapsulating Security Payload (WESP) (`wesp`, L3)
    Wesp,
    /// eXpressive Internet Protocol (XIP, 0xC0DE) (`xip`, L3)
    Xip,
    /// Cross Net Debugger (XNET) (`xnet`, L3)
    Xnet,
    /// ISO 8602 Connectionless Transport Protocol (CLTP) (`cltp`, L4)
    Cltp,
    /// Novell Sequenced Packet Exchange (SPX) (`ipxspx`, L4)
    Ipxspx,
    /// Xerox XNS Sequenced Packet Protocol (SPP) (`xnsspp`, L4)
    Xnsspp,
    /// Valve Source Engine Query (A2S) (`a2s`, L7)
    A2s,
    /// ACME Certificate Automation (`acme`, L7)
    Acme,
    /// Architecture for Control Networks (sACN/SDT) (`acn`, L7)
    Acn,
    /// ISO 8650-1 / X.227 ACSE (`acse`, L7)
    Acse,
    /// Android Debug Bridge Transport Protocol (`adb`, L7)
    Adb,
    /// Android Debug Bridge Client-Server (`adbcs`, L7)
    Adbcs,
    /// ADwin Communication Protocol (`adwin`, L7)
    Adwin,
    /// Aeron Reliable UDP Messaging Transport (`aeron`, L7)
    Aeron,
    /// Aerospike Wire Protocol (`aerospike`, L7)
    Aerospike,
    /// AOL Instant Messenger (OSCAR/FLAP) (`aim`, L7)
    Aim,
    /// AllJoyn Name Service Protocol (`ajns`, L7)
    Ajns,
    /// Apache JServ Protocol v1.3 (`ajp13`, L7)
    Ajp13,
    /// Asynchronous Layered Coding (LCT/ALC) (`alc`, L7)
    Alc,
    /// DTN Asynchronous Management Protocol (`amp`, L7)
    Amp,
    /// Parrot AR.Drone AT Control Protocol (`ardrone`, L7)
    Ardrone,
    /// Armagetron Advanced Game Protocol (`armagetronad`, L7)
    Armagetronad,
    /// Aruba Encapsulated Remote Mirroring (`arubaerm`, L7)
    Arubaerm,
    /// AppleTalk Name Binding Protocol (over UDP) (`atnbp`, L7)
    Atnbp,
    /// MS-TSCH Legacy AT Task Scheduler (`atsvc`, L7)
    Atsvc,
    /// AUTOSAR UDP Network Management (`autosarnm`, L7)
    Autosarnm,
    /// Spirent AX/4000 Test Block (`ax4000`, L7)
    Ax4000,
    /// Twisted Banana Binary Serialization (`banana`, L7)
    Banana,
    /// Beanstalkd Work Queue Protocol (`beanstalkd`, L7)
    Beanstalkd,
    /// BeeGFS NetMessage Protocol (`beegfs`, L7)
    Beegfs,
    /// Binary Floor Control Protocol (`bfcp`, L7)
    Bfcp,
    /// Bitcoin P2P Network Protocol (`bitcoin`, L7)
    Bitcoin,
    /// Neo4j Bolt Graph Database Protocol (`bolt`, L7)
    Bolt,
    /// ONC-RPC Boot Parameters (bootparamd) (`bootparams`, L7)
    Bootparams,
    /// Broadcom/Bosch BRP Protocol (`brp`, L7)
    Brp,
    /// BitTorrent Mainline DHT Protocol (`btdht`, L7)
    Btdht,
    /// BitTorrent UDP Tracker Protocol (`bttracker`, L7)
    Bttracker,
    /// uTorrent Transport Protocol (uTP) (`btutp`, L7)
    Btutp,
    /// AUTOSAR Bus Mirroring Protocol (`busmirroring`, L7)
    Busmirroring,
    /// CalDAV Calendaring Extensions (`caldav`, L7)
    Caldav,
    /// Controller Area Network over Ethernet (`caneth`, L7)
    Caneth,
    /// Cannelloni CAN-over-UDP (`cannelloni`, L7)
    Cannelloni,
    /// Cap'n Proto Stream Framing (`capnp`, L7)
    Capnp,
    /// CardDAV vCard Extensions (`carddav`, L7)
    Carddav,
    /// CAST Client Control Protocol (`cast`, L7)
    Cast,
    /// ETSI Card Application Toolkit Transport (`cattp`, L7)
    Cattp,
    /// Cboe Binary Order Entry (BOE v2) (`cboeboe`, L7)
    Cboeboe,
    /// CCSDS Space Packet Protocol (`ccsds`, L7)
    Ccsds,
    /// DCE CDS Clerk Server Calls (`cdsclerk`, L7)
    Cdsclerk,
    /// DCE CDS Solicitation Protocol (`cdssolicit`, L7)
    Cdssolicit,
    /// Ceph Messenger v1 Protocol (`ceph`, L7)
    Ceph,
    /// CCSDS File Delivery Protocol (`cfdp`, L7)
    Cfdp,
    /// Character Generator Protocol (`chargen`, L7)
    Chargen,
    /// CiA 309-3 CANopen ASCII Gateway (`cia3093`, L7)
    Cia3093,
    /// Common Image Generator Interface v3 (`cigi`, L7)
    Cigi,
    /// ClickHouse Native TCP Protocol (`clickhouse`, L7)
    Clickhouse,
    /// MS-CMRP Failover Cluster API (`clusapi`, L7)
    Clusapi,
    /// ITU-T X.711 CMIP (`cmip`, L7)
    Cmip,
    /// RSerPool Component Status Protocol (`compstatus`, L7)
    Compstatus,
    /// BSD Comsat / Biff Notification (`comsat`, L7)
    Comsat,
    /// DCE/RPC Conversation Manager (conv) (`conv`, L7)
    Conv,
    /// Corosync Totemnet Cluster Transport (`corosync`, L7)
    Corosync,
    /// ISO 8073 / X.224 COTP (`cotp`, L7)
    Cotp,
    /// CP2179 SCADA Protocol (`cp2179`, L7)
    Cp2179,
    /// X.509 Certificate Revocation List (HTTP CRL) (`crl`, L7)
    Crl,
    /// ECMA-269/323/354 CSTA XML over TCP (`csta`, L7)
    Csta,
    /// Samba Cluster TDB Protocol (`ctdb`, L7)
    Ctdb,
    /// Cisco Wireless IDS Capture Protocol (`cwids`, L7)
    Cwids,
    /// ITU-T X.511 / X.519 DAP (`dap`, L7)
    Dap,
    /// Daytime Protocol (`daytime`, L7)
    Daytime,
    /// Dropbox LAN Sync Discovery Protocol (`dblspdisc`, L7)
    Dblspdisc,
    /// D-Bus Wire Protocol (`dbus`, L7)
    Dbus,
    /// MS-DCOM OXID Resolver (IOXIDResolver) (`dcomoxid`, L7)
    Dcomoxid,
    /// Dynamic DNS Tools Protocol (`ddtp`, L7)
    Ddtp,
    /// DECT-2020 New Radio (NR+) (`dectnr`, L7)
    Dectnr,
    /// Ethereum devp2p RLPx (`devp2p`, L7)
    Devp2p,
    /// DHCPv6 Bulk Leasequery Protocol (`dhcpv6bulk`, L7)
    Dhcpv6bulk,
    /// Dictionary Server Protocol (DICT) (`dictp`, L7)
    Dictp,
    /// Discard Protocol (`discard`, L7)
    Discard,
    /// ITU-T X.525 / X.519 DISP (`disp`, L7)
    Disp,
    /// AUTOSAR Diagnostic Log and Trace (`dlt`, L7)
    Dlt,
    /// DL/T 645-2007 Smart Electricity Meter (`dlt645`, L7)
    Dlt645,
    /// MMDVM Homebrew DMR Protocol (`dmrd`, L7)
    Dmrd,
    /// DNP3 Secure Authentication v5 (IEEE 1815-2012 §7) (`dnp3sa`, L7)
    Dnp3sa,
    /// DNSCrypt v2 Protocol (`dnscrypt`, L7)
    Dnscrypt,
    /// MS-DNSP DNS Server Management RPC (`dnsserverrpc`, L7)
    Dnsserverrpc,
    /// Digital Object Identifier Resolution Protocol (`doirp`, L7)
    Doirp,
    /// ITU-T X.501 / X.519 DOP (`dop`, L7)
    Dop,
    /// DNS over QUIC (DoQ) (`doq`, L7)
    Doq,
    /// DNS over TLS (DoT) (`dot`, L7)
    Dot,
    /// Microsoft DirectPlay 8 Protocol (`dpnet`, L7)
    Dpnet,
    /// Distributed Ruby (DRb) Protocol (`drb`, L7)
    Drb,
    /// MS-DRSR Active Directory Replication (`drsuapi`, L7)
    Drsuapi,
    /// ITU-T X.518 / X.519 DSP (`dsp`, L7)
    Dsp,
    /// MS-DSSP Directory Services Setup (`dssetup`, L7)
    Dssetup,
    /// D-STAR DSVT Voice/Data Stream (`dstar`, L7)
    Dstar,
    /// DTCP-IP Content Protection Protocol (`dtcpip`, L7)
    Dtcpip,
    /// DOF Tunnel Protocol Stack (`dtps`, L7)
    Dtps,
    /// Microsoft DeskTop PassThrough Protocol (`dtpt`, L7)
    Dtpt,
    /// Apache Dubbo Binary RPC (`dubbo`, L7)
    Dubbo,
    /// Data Validation & Certification Server (DVCS) (`dvcs`, L7)
    Dvcs,
    /// ECHONET Lite Smart Home/Energy (`echonetlite`, L7)
    Echonetlite,
    /// Echo Protocol (`echoproto`, L7)
    Echoproto,
    /// MS-EFSR Encrypting File System RPC (`efsrpc`, L7)
    Efsrpc,
    /// ESA Enhanced Header Space (EHS) (`ehs`, L7)
    Ehs,
    /// MS-OXCRPC Exchange Store (EMSMDB/MAPI) (`emsmdb`, L7)
    Emsmdb,
    /// EPICS Channel Access (CA) (`epicsca`, L7)
    Epicsca,
    /// DCE/RPC Endpoint Mapper v3 (`epm`, L7)
    Epm,
    /// DCE/RPC Endpoint Mapper v4 (`epm4`, L7)
    Epm4,
    /// Erlang Distribution Protocol (`erldp`, L7)
    Erldp,
    /// Cisco ERSPAN Type III Marker Packet (`erspanmarker`, L7)
    Erspanmarker,
    /// Epson ESC/POS Thermal Receipt Printer (`escpos`, L7)
    Escpos,
    /// Enrollment over Secure Transport (EST) (`est`, L7)
    Est,
    /// Apache Etch Binary RPC Protocol (`etch`, L7)
    Etch,
    /// Ethereum Node Discovery v4 (discv4) (`ethdiscv4`, L7)
    Ethdiscv4,
    /// Ethereum Node Discovery v5 (discv5) (`ethdiscv5`, L7)
    Ethdiscv5,
    /// MS-EVEN Windows Event Log (`eventlog`, L7)
    Eventlog,
    /// MS-EVEN6 Windows Event Log v6 (`eventlog6`, L7)
    Eventlog6,
    /// cjdns CryptoAuth (fc00) Handshake (`fc00`, L7)
    Fc00,
    /// FastCGI Web Server Protocol (`fcgi`, L7)
    Fcgi,
    /// HL7 FHIR R4 REST API (`fhir`, L7)
    Fhir,
    /// Find Identification of Network Devices (`findnd`, L7)
    Findnd,
    /// Finger User Information Protocol (`finger`, L7)
    Finger,
    /// FiveCo Legacy Register Access Protocol (`fivecolegacy`, L7)
    Fivecolegacy,
    /// FIX Simple Binary Encoding (SBE) w/ SOFH (`fixsbe`, L7)
    Fixsbe,
    /// Fluentd Forward Protocol v1 (`fluentd`, L7)
    Fluentd,
    /// ONC-RPC File Mapping Protocol (FMP) (`fmp`, L7)
    Fmp,
    /// IETF ForCES Protocol (`forces`, L7)
    Forces,
    /// Fortinet Single Sign-On (FSSO) (`fortinetsso`, L7)
    Fortinetsso,
    /// Huawei FP Multiplexing Header (`fpmux`, L7)
    Fpmux,
    /// MS-FRS1 File Replication API (`frsapi`, L7)
    Frsapi,
    /// MS-FRS1 File Replication Service (`frsrpc`, L7)
    Frsrpc,
    /// MS-FRS2 DFS Replication Transport (`frstrans`, L7)
    Frstrans,
    /// MS-FSRVP File Server Remote VSS (`fsrvp`, L7)
    Fsrvp,
    /// ISO 8571 FTAM (`ftam`, L7)
    Ftam,
    /// GDB Remote Serial Protocol (`gdb`, L7)
    Gdb,
    /// Cisco GED-125 Protocol (`ged125`, L7)
    Ged125,
    /// Gemini Protocol (TLS 1.3 ALPN) (`gemini`, L7)
    Gemini,
    /// giFT Internet File Transfer (`gift`, L7)
    Gift,
    /// CORBA GIOP (`giop`, L7)
    Giop,
    /// GlusterFS Callback RPC (`glustercbk`, L7)
    Glustercbk,
    /// GlusterFS Dump RPC (`glusterdump`, L7)
    Glusterdump,
    /// GlusterFS RPC Protocol (`glusterfs`, L7)
    Glusterfs,
    /// GlusterFS Handshake RPC (`glusterhnd`, L7)
    Glusterhnd,
    /// GlusterD Management RPC (`glustermgmt`, L7)
    Glustermgmt,
    /// GlusterFS Portmap RPC (`glusterpmap`, L7)
    Glusterpmap,
    /// GMR-1 Satellite BCCH (via GSMTAP) (`gmr1bcch`, L7)
    Gmr1bcch,
    /// gNMI (gRPC Network Management Interface) (`gnmi`, L7)
    Gnmi,
    /// Gopher (`gopher`, L7)
    Gopher,
    /// Gopher+ Extension Protocol (`gopherplus`, L7)
    Gopherplus,
    /// GPRS Gb LLC (via GSMTAP) (`gprsllc`, L7)
    Gprsllc,
    /// GPRS Gb SNDCP (via GSMTAP) (`gprssndcp`, L7)
    Gprssndcp,
    /// Google QUIC (gQUIC) (`gquic`, L7)
    Gquic,
    /// Graphite Carbon Plaintext Protocol (`graphite`, L7)
    Graphite,
    /// GraphQL over HTTP (`graphql`, L7)
    Graphql,
    /// GSM Radio Link Protocol (via GSMTAP) (`gsmrlp`, L7)
    Gsmrlp,
    /// GSM SIM APDU ISO 7816-4 (via GSMTAP) (`gsmsim`, L7)
    Gsmsim,
    /// E1/T1 LAPD (via GSMTAP) (`gsmtaplapd`, L7)
    Gsmtaplapd,
    /// Osmocom GSMTAP Log (`gsmtaplog`, L7)
    Gsmtaplog,
    /// Osmocom GSUP (`gsup`, L7)
    Gsup,
    /// GigE Vision Streaming Protocol (`gvsp`, L7)
    Gvsp,
    /// ITU-T H.223 Multiplex (`h223`, L7)
    H223,
    /// ITU-T H.245 Multimedia Control (`h245`, L7)
    H245,
    /// ITU-T H.501 Mobility (`h501`, L7)
    H501,
    /// Project Haystack 4 HTTP API (`haystack`, L7)
    Haystack,
    /// Hotline Command-Response Transaction (`hcrt`, L7)
    Hcrt,
    /// Apache Hadoop HDFS RPC (`hdfs`, L7)
    Hdfs,
    /// Apache Hadoop HDFS Data Transfer (`hdfsdata`, L7)
    Hdfsdata,
    /// Hessian 2.0 Binary RPC (`hessian`, L7)
    Hessian,
    /// OpenPGP HTTP Keyserver Protocol (HKP) (`hkp`, L7)
    Hkp,
    /// HPFEEDS Honeypot Feeds Protocol (`hpfeeds`, L7)
    Hpfeeds,
    /// HP Printer Job Language (PJL) (`hpjpl`, L7)
    Hpjpl,
    /// BMW High-Speed Fahrzeugzugang (HSFZ) (`hsfz`, L7)
    Hsfz,
    /// SEMI E37 HSMS (`hsms`, L7)
    Hsms,
    /// Hazelcast Wire Protocol (`hzlcst`, L7)
    Hzlcst,
    /// ZeroC IceP (`icep`, L7)
    Icep,
    /// MS-ICPR Certificate Enrollment RPC (`icpr`, L7)
    Icpr,
    /// MS-OAUT DCOM IDispatch (`idispatch`, L7)
    Idispatch,
    /// ILDA Digital Network (`idn`, L7)
    Idn,
    /// IEC 60870-5-101 (`iec101`, L7)
    Iec101,
    /// IEC 60870-5-103 (`iec103`, L7)
    Iec103,
    /// IEC 61162-450 Maritime Lightweight Ethernet (LWE) (`iec61162450`, L7)
    Iec61162450,
    /// IEEE 2030.5 (Smart Energy Profile 2.0) (`ieee20305`, L7)
    Ieee20305,
    /// IEEE 802.15.4 MAC over ZEPv2 (`ieee802154`, L7)
    Ieee802154,
    /// IEX-TP Market Data Transport Protocol (`iexdeep`, L7)
    Iexdeep,
    /// Internet Fibre Channel Protocol (iFCP) (`ifcp`, L7)
    Ifcp,
    /// Apache Ignite Thin Client Protocol (`ignite`, L7)
    Ignite,
    /// InfluxDB Line Protocol (HTTP/UDP) (`influxline`, L7)
    Influxline,
    /// MS-RSP InitShutdown Interface (`initshutdown`, L7)
    Initshutdown,
    /// Interlink Protocol (`interlink`, L7)
    Interlink,
    /// iPerf2 Packet Data (`iperf2`, L7)
    Iperf2,
    /// MS-DCOM IProvideClassInfo (`iprovclass`, L7)
    Iprovclass,
    /// MS-PAR IRemoteWinspool Print Spooler (`iremotewinspool`, L7)
    Iremotewinspool,
    /// MS-DCOM IRemUnknown (`iremunknown`, L7)
    Iremunknown,
    /// MS-DCOM IRemUnknown2 (`iremunknown2`, L7)
    Iremunknown2,
    /// ISO 15118 V2GTP & SDP (`iso15118`, L7)
    Iso15118,
    /// ISO 8583-1 Financial Card Message (`iso8583`, L7)
    Iso8583,
    /// DCOM ISystemActivator Resolver (`isystemactivator`, L7)
    Isystemactivator,
    /// MS-OAUT DCOM ITypeInfo (`itypeinfo`, L7)
    Itypeinfo,
    /// iWARP MPA (`iwarpmpa`, L7)
    Iwarpmpa,
    /// MS-WMI IWbemLevel1Login (`iwbem`, L7)
    Iwbem,
    /// MS-WMI IWbemLoginClientID (`iwbemcid`, L7)
    Iwbemcid,
    /// MS-WMI IWbemLoginClientIDEx (`iwbemcidx`, L7)
    Iwbemcidx,
    /// MS-WMI IWbemServices (`iwbemservices`, L7)
    Iwbemservices,
    /// JGroups Cluster Messaging Protocol (`jgroups`, L7)
    Jgroups,
    /// JSON Meta Application Protocol (JMAP) (`jmap`, L7)
    Jmap,
    /// JSON-RPC 2.0 over HTTP (`jsonrpc`, L7)
    Jsonrpc,
    /// JXTA P2P (`jxta`, L7)
    Jxta,
    /// Kismet Drone/Server Protocol (`kdsp`, L7)
    Kdsp,
    /// Kermit File Transfer Protocol (`kermit`, L7)
    Kermit,
    /// ONC-RPC Kernel Lock Manager (KLM) (`klm`, L7)
    Klm,
    /// ITU-T Q.921 LAPD over UDP (`lapd`, L7)
    Lapd,
    /// GSM LAPDm Air Interface (via GSMTAP) (`lapdm`, L7)
    Lapdm,
    /// Laplink (`laplink`, L7)
    Laplink,
    /// 29West LBM Topic Resolution (`lbmr`, L7)
    Lbmr,
    /// 29West LBM Stateful Resolution Service (`lbmsrs`, L7)
    Lbmsrs,
    /// 29West LBT Reliable Multicast (`lbtrm`, L7)
    Lbtrm,
    /// 29West LBT Reliable Unicast (`lbtru`, L7)
    Lbtru,
    /// ITU-T H.283 Logical Channel Transport (`lct`, L7)
    Lct,
    /// Landis & Gyr Telegyr 8979 (`lg8979`, L7)
    Lg8979,
    /// ETSI 5G Lawful Interception (X2/X3) (`li5g`, L7)
    Li5g,
    /// libp2p multistream-select 1.0 (`libp2p`, L7)
    Libp2p,
    /// LIFX LAN Protocol (`lifx`, L7)
    Lifx,
    /// ENEA LINX over TCP (`linxtcp`, L7)
    Linxtcp,
    /// Local Mail Transfer Protocol (LMTP) (`lmtp`, L7)
    Lmtp,
    /// Grafana Loki HTTP Push/Query API (`loki`, L7)
    Loki,
    /// Semtech LoRaWAN UDP Packet Forwarder (GWMP v2) (`lorapktfwd`, L7)
    Lorapktfwd,
    /// MS-LSAD Local Security Authority (`lsarpc`, L7)
    Lsarpc,
    /// Pegasus Lightweight Stream Control (`lsc`, L7)
    Lsc,
    /// BitTorrent Local Service Discovery (`lsd`, L7)
    Lsd,
    /// LTE NAS-EPS (via GSMTAP) (`ltenas`, L7)
    Ltenas,
    /// LTE RRC DL-CCCH (via GSMTAP) (`lterrc`, L7)
    Lterrc,
    /// 3GPP LTE RRC over UDP (`lterrcudp`, L7)
    Lterrcudp,
    /// M17 Amateur Radio Digital Voice (`m17`, L7)
    M17,
    /// Blubster/Piolet MANOLITO (`manolito`, L7)
    Manolito,
    /// Microsoft Exchange MAPI (MS-OXCRPC) (`mapi`, L7)
    Mapi,
    /// Media Agnostic USB (MA-USB) (`mausb`, L7)
    Mausb,
    /// 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`, L7)
    Mbmssync,
    /// Modbus RTU over TCP/UDP (`mbrtu`, L7)
    Mbrtu,
    /// Wired M-Bus (EN 13757-2/-3) over TCP (`mbus`, L7)
    Mbus,
    /// MS-WSP Spotlight Metadata Search RPC (`mdssvc`, L7)
    Mdssvc,
    /// MS-MSRP Messenger Service RPC (`messenger`, L7)
    Messenger,
    /// DCE/RPC Remote Management (mgmt) (`mgmt`, L7)
    Mgmt,
    /// CORBA Unreliable Multicast GIOP (MIOP) (`miop`, L7)
    Miop,
    /// Mesh Link Establishment (Thread / OpenThread) (`mle`, L7)
    Mle,
    /// Nasdaq MoldUDP (`moldudp`, L7)
    Moldudp,
    /// Nasdaq MoldUDP64 (`moldudp64`, L7)
    Moldudp64,
    /// Monero Levin P2P Protocol (`monero`, L7)
    Monero,
    /// IBM WebSphere MQ (`mq`, L7)
    Mq,
    /// MQTT for Sensor Networks (MQTT-SN) (`mqttsn`, L7)
    Mqttsn,
    /// Message Send Protocol 2 (MSP) (`msp`, L7)
    Msp,
    /// Microsoft Proxy Protocol (`msproxy`, L7)
    Msproxy,
    /// MTConnect Manufacturing Telemetry (`mtconnect`, L7)
    Mtconnect,
    /// IEN 116 Host Name Server (`nameserver`, L7)
    Nameserver,
    /// Nasdaq SoupTCP v2.0 (`nasdaqsoup`, L7)
    Nasdaqsoup,
    /// NATS Client Protocol (`nats`, L7)
    Nats,
    /// 3GPP Nb Interface RTP Multiplex (`nbrtpmux`, L7)
    Nbrtpmux,
    /// Slack Nebula Overlay Protocol (`nebula`, L7)
    Nebula,
    /// MS-DFSNM DFS Namespace Management (`netdfs`, L7)
    Netdfs,
    /// Linux Netdump Protocol (`netdump`, L7)
    Netdump,
    /// MS-NRPC Netlogon Remote Protocol (`netlogon`, L7)
    Netlogon,
    /// Network Status (NETSTAT) (`netstat`, L7)
    Netstat,
    /// Monotone Netsync (`netsync`, L7)
    Netsync,
    /// Nex Protocol (`nex`, L7)
    Nex,
    /// ONC-RPC NFS POSIX ACL (NFSACL) (`nfsacl`, L7)
    Nfsacl,
    /// ONC-RPC NFS Authentication (NFSAUTH) (`nfsauth`, L7)
    Nfsauth,
    /// ONC-RPC NFS Mount Service (mountd) (`nfsmount`, L7)
    Nfsmount,
    /// ONC-RPC NIS+ Directory Service (`nisplus`, L7)
    Nisplus,
    /// ONC-RPC NIS+ Callback (`nispluscb`, L7)
    Nispluscb,
    /// ONC-RPC Network Lock Manager (NLMv4) (`nlm`, L7)
    Nlm,
    /// NMEA 0183 Marine GPS/Navigation (`nmea0183`, L7)
    Nmea0183,
    /// NNG / nanomsg Scalability Protocols (SP) (`nng`, L7)
    Nng,
    /// Nostr Relay Protocol (NIP-01) (`nostr`, L7)
    Nostr,
    /// ONC-RPC Network Status Monitor (statd) (`nsm`, L7)
    Nsm,
    /// MS-OXNSPI Exchange Address Book (NSPI) (`nspi`, L7)
    Nspi,
    /// BSD New Talk (ntalk) Control Protocol (`ntalk`, L7)
    Ntalk,
    /// NTRIP v1/v2 GNSS Corrections (`ntrip`, L7)
    Ntrip,
    /// NXP 802.15.4 Sniffer Protocol (`nxp802154sniffer`, L7)
    Nxp802154sniffer,
    /// OBEX (Object Exchange) over TCP/IP (`obex`, L7)
    Obex,
    /// Oracle Cluster File System 2 (O2NET) (`ocfs2`, L7)
    Ocfs2,
    /// Open Charge Point Interface (OCPI 2.2.1) (`ocpi`, L7)
    Ocpi,
    /// Open Charge Point Protocol (OCPP 1.6J/2.0.1) (`ocpp`, L7)
    Ocpp,
    /// On-Demand Mail Relay (ODMR) (`odmr`, L7)
    Odmr,
    /// Oblivious DNS over HTTPS (ODoH) (`odoh`, L7)
    Odoh,
    /// Tencent OICQ / QQ Instant Messaging (`oicq`, L7)
    Oicq,
    /// OpenADR 2.0b / 3.0 (`openadr`, L7)
    Openadr,
    /// OpenTSDB Telnet Put Protocol (`opentsdb`, L7)
    Opentsdb,
    /// Apache ActiveMQ OpenWire (`openwire`, L7)
    Openwire,
    /// Open Policy Service Interface (OPSI) (`opsi`, L7)
    Opsi,
    /// Opto 22 OptoMMP Memory Map Protocol (`optommp`, L7)
    Optommp,
    /// Open Sound Control (OSC 1.0/1.1) (`osc`, L7)
    Osc,
    /// Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`, L7)
    Osdp,
    /// ISO 8823 / X.226 OSI Presentation (`osipres`, L7)
    Osipres,
    /// ISO 8327-1 / X.225 OSI Session (`osises`, L7)
    Osises,
    /// Osmocom Osmux AMR Multiplexing (`osmux`, L7)
    Osmux,
    /// OpenTelemetry Protocol (OTLP/HTTP) (`otlp`, L7)
    Otlp,
    /// Nasdaq OUCH Order Entry (`ouch`, L7)
    Ouch,
    /// Open vSwitch Database Management (OVSDB) (`ovsdb`, L7)
    Ovsdb,
    /// STANAG 4406 Military Messaging (P772) (`p772`, L7)
    P772,
    /// Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`, L7)
    Pathport,
    /// PacketCable Lawful Intercept (PCLI) (`pcli`, L7)
    Pcli,
    /// ONC-RPC PC-NFS Daemon (pcnfsd) (`pcnfsd`, L7)
    Pcnfsd,
    /// PDC (Private Data Channel / IEEE C37.118 Predecessor) (`pdc`, L7)
    Pdc,
    /// AUTOSAR PDU Transport (`pdutransport`, L7)
    Pdutransport,
    /// OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`, L7)
    Peekremote,
    /// PacketCable Call Content Connection (pkt_ccc) (`pktccc`, L7)
    Pktccc,
    /// NATO ACP 142 P_Mul Reliable Multicast (`pmul`, L7)
    Pmul,
    /// MS-PNPR Plug and Play RPC (`pnp`, L7)
    Pnp,
    /// Eudora POP Password Change Protocol (`poppassd`, L7)
    Poppassd,
    /// Prometheus / OpenMetrics Text Exposition (`prometheus`, L7)
    Prometheus,
    /// HAProxy PROXY Protocol (v1/v2) (`proxy`, L7)
    Proxy,
    /// Apache Pulsar Binary Protocol (`pulsar`, L7)
    Pulsar,
    /// Quote of the Day (QOTD) (`qotd`, L7)
    Qotd,
    /// RADIUS over TLS (RadSec) (`radsec`, L7)
    Radsec,
    /// DCE Directory ACL Interface (`rdaclif`, L7)
    Rdaclif,
    /// Redback Lawful Intercept (`redbackli`, L7)
    Redbackli,
    /// MS-DCOM IRemoteActivation (`remact`, L7)
    Remact,
    /// RESTCONF (YANG over HTTP) (`restconf`, L7)
    Restconf,
    /// RethinkDB V1_0 Wire Protocol (`rethinkdb`, L7)
    Rethinkdb,
    /// ONC-RPC Remote Execution (rexd) (`rexd`, L7)
    Rexd,
    /// BSD Remote Process Execution Protocol (`rexec`, L7)
    Rexec,
    /// Identification Protocol (IDENT/AUTH) (`rfc1413`, L7)
    Rfc1413,
    /// MS-OXCRPC Exchange Referral (RFR) (`rfr`, L7)
    Rfr,
    /// RFtap Radio Metadata Encapsulation (`rftap`, L7)
    Rftap,
    /// Riemann Event Stream Protocol (`riemann`, L7)
    Riemann,
    /// Remote Job Entry (RJE) (`rje`, L7)
    Rje,
    /// ITU-T X.880 / X.229 ROSE (`ros`, L7)
    Ros,
    /// Remote Packet Capture (RPCAP) (`rpcap`, L7)
    Rpcap,
    /// Samba RPC Echo Test Interface (`rpcecho`, L7)
    Rpcecho,
    /// ONC-RPC Remote Disk Quota (rquotad) (`rquota`, L7)
    Rquota,
    /// MS-RRASM Routing & Remote Access RPC (`rras`, L7)
    Rras,
    /// DCE Registry Server Account (RS_ACCT) (`rsacct`, L7)
    Rsacct,
    /// DCE Registry Server Misc (rs_misc) (`rsmisc`, L7)
    Rsmisc,
    /// RMCP Security-Extensions Protocol (RSP) (`rsp`, L7)
    Rsp,
    /// DCE Registry Server PGO (RS_PGO) (`rspgo`, L7)
    Rspgo,
    /// DCE Registry Server Policy (RS_PLCY) (`rsplcy`, L7)
    Rsplcy,
    /// ONC-RPC Remote Statistics (rstatd) (`rstat`, L7)
    Rstat,
    /// IEC 61850-90-5 Routable Sampled Values (R-SV) (`rsv`, L7)
    Rsv,
    /// Aruba Real-Time Location System (RTLS) (`rtls`, L7)
    Rtls,
    /// ITU-T X.228 RTSE Reliable Transfer (`rtse`, L7)
    Rtse,
    /// Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) (`rudp`, L7)
    Rudp,
    /// ONC-RPC Remote Users (rusersd) (`rusers`, L7)
    Rusers,
    /// ONC-RPC Remote Wall (rwalld) (`rwall`, L7)
    Rwall,
    /// Referral Whois (RWhois v1.5) (`rwhois`, L7)
    Rwhois,
    /// ONC-RPC Solstice Admin Daemon (sadmind) (`sadmind`, L7)
    Sadmind,
    /// MS-SAMR Security Account Manager (`samr`, L7)
    Samr,
    /// Simple Certificate Enrollment Protocol (SCEP) (`scep`, L7)
    Scep,
    /// SCIM 2.0 Identity Provisioning (`scim`, L7)
    Scim,
    /// ZigBee Smart Energy / SCoP Transport (`scop`, L7)
    Scop,
    /// Server-Based Certificate Validation Protocol (SCVP) (`scvp`, L7)
    Scvp,
    /// ScyllaDB Internal Seastar RPC (`scylla`, L7)
    Scylla,
    /// SeedLink Seismology Waveform Streaming (`seedlink`, L7)
    Seedlink,
    /// SEL Fast Meter Protocol (`selfm`, L7)
    Selfm,
    /// HashiCorp Serf / Consul SWIM Gossip (`serf`, L7)
    Serf,
    /// ONC-RPC SGI Mount Service (`sgimount`, L7)
    Sgimount,
    /// ManageSieve Mail Filter Management (`sieve`, L7)
    Sieve,
    /// NATO STANAG 5602 SIMPLE (`simple`, L7)
    Simple,
    /// DVB SimulCrypt (ETSI TS 103 197) (`simulcrypt`, L7)
    Simulcrypt,
    /// 6LoWPAN over ZEPv2 / IEEE 802.15.4 (`sixlowpan`, L7)
    Sixlowpan,
    /// Legacy Skype Protocol (`skype`, L7)
    Skype,
    /// Slurm Workload Manager RPC Header (`slurm`, L7)
    Slurm,
    /// Smart Message Language (SML) (`sml`, L7)
    Sml,
    /// Simple Network Paging Protocol v3 (SNPP) (`snpp`, L7)
    Snpp,
    /// SOAP 1.2 Envelope over HTTP (`soap`, L7)
    Soap,
    /// Linux-CAN socketcand TCP Daemon (`socketcand`, L7)
    Socketcand,
    /// Apache Solr HTTP Query/Update API (`solr`, L7)
    Solr,
    /// Nasdaq SoupBinTCP 4.0 (`soupbintcp`, L7)
    Soupbintcp,
    /// Spartan Protocol (`spartan`, L7)
    Spartan,
    /// SPICE Remote Desktop Protocol (`spice`, L7)
    Spice,
    /// MS-RPRN Print Spooler Service (`spoolss`, L7)
    Spoolss,
    /// ONC-RPC Spray Benchmark (sprayd) (`spray`, L7)
    Spray,
    /// ITU-T V.150.1 Simple Packet Relay Transport (SPRT) (`sprt`, L7)
    Sprt,
    /// Secure RTCP (RFC 3711 SRTCP) (`srtcp`, L7)
    Srtcp,
    /// MS-SRVS Server Service (`srvsvc`, L7)
    Srvsvc,
    /// ITU-T Q.2110 SSCOP over UDP (`sscop`, L7)
    Sscop,
    /// ONC-RPC NSM Callback (statnotify) (`statnotify`, L7)
    Statnotify,
    /// StatsD Metrics Protocol (`statsd`, L7)
    Statsd,
    /// STOMP 1.2 Messaging Protocol (`stomp`, L7)
    Stomp,
    /// Stratum v1 Mining JSON-RPC (`stratumv1`, L7)
    Stratumv1,
    /// MS-SCMR Service Control Manager (`svcctl`, L7)
    Svcctl,
    /// Syncthing Block Exchange Protocol (BEP v1) (`syncthing`, L7)
    Syncthing,
    /// Syslog over TLS (`syslogtls`, L7)
    Syslogtls,
    /// Active Users (SYSTAT) (`systat`, L7)
    Systat,
    /// ITU-T T.124 Generic Conference Control (GCC) (`t124`, L7)
    T124,
    /// ITU-T T.125 Multipoint Communication Service (MCS) (`t125`, L7)
    T125,
    /// Classic TACACS (RFC 1492, UDP 49) (`tacacsudp`, L7)
    Tacacsudp,
    /// Transport Adapter Layer Interface (RFC 3094) (`tali`, L7)
    Tali,
    /// BSD Talk v1 Control Protocol (`talk`, L7)
    Talk,
    /// MS-TRP Telephony API RPC (`tapi`, L7)
    Tapi,
    /// Tarantool IPROTO Binary Protocol (`tarantool`, L7)
    Tarantool,
    /// DTN TCP Convergence Layer (TCPCL v3/v4) (`tcpcl`, L7)
    Tcpcl,
    /// ROS 1 TCPROS Transport Protocol (`tcpros`, L7)
    Tcpros,
    /// Time Protocol (RFC 868) (`timeproto`, L7)
    Timeproto,
    /// Tor Link/OR Cell Protocol (v4+) (`tor`, L7)
    Tor,
    /// RFC 1006 TPKT ISO-on-TCP Header (`tpkt`, L7)
    Tpkt,
    /// Thread Radio Encapsulation Link (TREL) (`trel`, L7)
    Trel,
    /// MS-DLTM Distributed Link Tracking Server (`trksvr`, L7)
    Trksvr,
    /// MS-TSCH Task Scheduler Service (`tsch`, L7)
    Tsch,
    /// Tailscale Magicsock Disco Protocol (`tsdisco`, L7)
    Tsdisco,
    /// TeamSpeak 3 DNS (TSDNS) (`tsdns`, L7)
    Tsdns,
    /// BSD Time Synchronization Protocol (timed) (`tsp`, L7)
    Tsp,
    /// TURN ChannelData Framing (RFC 8656) (`turnchannel`, L7)
    Turnchannel,
    /// Oracle / BEA Tuxedo ATMI (`tuxedo`, L7)
    Tuxedo,
    /// Alcatel-Lucent Universal Alcatel over UDP (`uaudp`, L7)
    Uaudp,
    /// Ubiquiti Discovery Protocol (UBDP) (`ubdp`, L7)
    Ubdp,
    /// UDP-based Data Transfer (UDT v4) (`udt`, L7)
    Udt,
    /// Ettus USRP Hardware Driver (UHD Control) (`uhd`, L7)
    Uhd,
    /// UMTS RRC (via GSMTAP) (`umtsrrc`, L7)
    Umtsrrc,
    /// Nortel/Avaya UNISTIM IP Phone Protocol (`unistim`, L7)
    Unistim,
    /// Linux USB/IP Protocol (`usbip`, L7)
    Usbip,
    /// H3C/Huawei UserLog Telemetry (`userlog`, L7)
    Userlog,
    /// UUCP Network Daemon (uucpd) (`uucp`, L7)
    Uucp,
    /// VB-Audio VBAN Audio-over-IP (`vban`, L7)
    Vban,
    /// Teledyne LeCroy VICP (`vicp`, L7)
    Vicp,
    /// VMware ESXi Heartbeat (`vmwarehb`, L7)
    Vmwarehb,
    /// VITA 49 VITA Radio Transport (VRT) (`vrt`, L7)
    Vrt,
    /// Video Services over IP (VSIP) (`vsip`, L7)
    Vsip,
    /// COVESA vSomeIP Internal Routing IPC (`vsomeip`, L7)
    Vsomeip,
    /// VXI-11 Asynchronous Abort Channel (`vxi11async`, L7)
    Vxi11async,
    /// VXI-11 Core Instrument Channel (`vxi11core`, L7)
    Vxi11core,
    /// VXI-11 Interrupt Channel (`vxi11intr`, L7)
    Vxi11intr,
    /// 3GPP W1AP (NG-RAN ng-eNB CU-DU) (`w1ap`, L7)
    W1ap,
    /// Extreme/Enterasys WASSP (`wassp`, L7)
    Wassp,
    /// WebDAV HTTP Extensions (`webdav`, L7)
    Webdav,
    /// WiMAX MAC-PHY over Ethernet (NWGI) (`wimaxmacphy`, L7)
    Wimaxmacphy,
    /// MS-RRP Windows Remote Registry (`winreg`, L7)
    Winreg,
    /// MS-SWN SMB Witness Service (`witness`, L7)
    Witness,
    /// MS-WKST Workstation Service (`wkssvc`, L7)
    Wkssvc,
    /// IEEE 802.11 Wireless LAN (via TZSP) (`wlan`, L7)
    Wlan,
    /// World of Warcraft Auth Protocol (`wow`, L7)
    Wow,
    /// WAP Wireless Transport Layer Security (WTLS) (`wtls`, L7)
    Wtls,
    /// ITU-T X.411 X.400 P1 MTS Transfer (`x400p1`, L7)
    X400p1,
    /// ITU-T X.420 X.400 P22 IPM Object (`x400p22`, L7)
    X400p22,
    /// ITU-T X.411 X.400 P3 MTS Access (`x400p3`, L7)
    X400p3,
    /// ITU-T X.413 X.400 P7 MS Access (`x400p7`, L7)
    X400p7,
    /// XML-RPC over HTTP (`xmlrpc`, L7)
    Xmlrpc,
    /// Xyplex Terminal Server Protocol (`xyplex`, L7)
    Xyplex,
    /// YAMI4 Messaging Protocol (`yami`, L7)
    Yami,
    /// ONC-RPC NIS/YP Binder (ypbind) (`ypbind`, L7)
    Ypbind,
    /// ONC-RPC NIS Password Daemon (yppasswdd) (`yppasswd`, L7)
    Yppasswd,
    /// ONC-RPC NIS/YP Server (ypserv) (`ypserv`, L7)
    Ypserv,
    /// ONC-RPC NIS Map Transfer (ypxfrd) (`ypxfr`, L7)
    Ypxfr,
    /// ZigBee Application Support Layer (APS) (`zbeeaps`, L7)
    Zbeeaps,
    /// ZigBee Beacon Frame (`zbeebeacon`, L7)
    Zbeebeacon,
    /// ZigBee Green Power (ZGP) (`zbeegp`, L7)
    Zbeegp,
    /// ZigBee Network Layer (NWK) over ZEPv2 (`zbeenwk`, L7)
    Zbeenwk,
    /// ZigBee Cluster Library (ZCL) (`zbeezcl`, L7)
    Zbeezcl,
    /// ZigBee Device Profile (ZDP) (`zbeezdp`, L7)
    Zbeezdp,
    /// ZigBee IP Beacon (`zbipbeacon`, L7)
    Zbipbeacon,
    /// Eclipse Zenoh v1 Wire Protocol (`zenoh`, L7)
    Zenoh,
    /// CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`, L7)
    Ziop,
    /// Zipkin HTTP v2 JSON Spans (`zipkin`, L7)
    Zipkin,
    /// ZeroMQ Message Transport Protocol (ZMTP 3.x) (`zmtp`, L7)
    Zmtp,
    /// Apache ZooKeeper Jute Protocol (`zookeeper`, L7)
    Zookeeper,
    /// Zebra Programming Language (ZPL II) (`zpl`, L7)
    Zpl,
    /// ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`, L7)
    Zrtp,
    /// ZVT Kassenschnittstelle (German POS EFT) (`zvt`, L7)
    Zvt,
    /// DMTF DSP0236 MCTP base transport (`mctp`, L2)
    Mctp,
    /// DMTF DSP0236 Section 12 MCTP Control (`mctpc`, L2)
    Mctpc,
    /// DMTF DSP0240 PLDM over MCTP (`pldm`, L2)
    Pldm,
    /// DMTF DSP0274 SPDM over MCTP (`spdm`, L2)
    Spdm,
    /// NVMe Management Interface over MCTP (`nvmemi`, L2)
    Nvmemi,
    /// RFC 8915 NTS-KE (`ntske`, L7)
    Ntske,
    /// RFC 9292 Binary HTTP (`bhttp`, L7)
    Bhttp,
    /// RFC 9458 Oblivious HTTP (`ohttp`, L7)
    Ohttp,
    /// RFC 9298 / RFC 9484 / RFC 9297 MASQUE (`masque`, L7)
    Masque,
    /// RFC 9528 EDHOC over CoAP (`edhoc`, L7)
    Edhoc,
    /// RFC 8613 OSCORE over CoAP (`oscore`, L7)
    Oscore,
    /// RFC 9052 COSE (`cose`, L7)
    Cose,
    /// RFC 5040 / RFC 5041 / RFC 5044 iWARP RDMAP (`rdmap`, L7)
    Rdmap,
    /// AUTOSAR SOME/IP-SD (`someipsd`, L7)
    Someipsd,
    /// ISO 14229-1 UDS over DoIP (`uds`, L7)
    Uds,
    /// ASAM MCD-1 XCP on Ethernet v1.4 (`xcp`, L7)
    Xcp,
    /// GSMA SGP.22 v2.x (`sgp22`, L7)
    Sgp22,
    /// GSMA SGP.32 v3.x (`sgp32`, L7)
    Sgp32,
    /// MAVLink v2 (`mavlink`, L7)
    Mavlink,
    /// Tailscale DERP (`derp`, L7)
    Derp,
}

impl Protocol {
    /// Complete ordered list of all 1,175 built-in FrameAssembly [`Protocol`] variants.
    pub const ALL: &'static [Self] = &[
        Self::Tcp,
        Self::Udp,
        Self::Sctp,
        Self::Dccp,
        Self::Udplite,
        Self::Snmp1,
        Self::Snmp2,
        Self::Snmp3,
        Self::Arp,
        Self::Vlan,
        Self::Qinq,
        Self::Lldp,
        Self::Stp,
        Self::Lacp,
        Self::Eapol,
        Self::Mpls,
        Self::Cdp,
        Self::Isis,
        Self::Macsec,
        Self::Pfc,
        Self::Pppoe,
        Self::Nsh,
        Self::Profinet,
        Self::Goose,
        Self::Sv,
        Self::Ethercat,
        Self::Cfm,
        Self::Icmp,
        Self::Ndp,
        Self::Igmp,
        Self::Mld,
        Self::Gre,
        Self::Vxlan,
        Self::Geneve,
        Self::Ipsec,
        Self::Esp,
        Self::Ah,
        Self::Ikev2,
        Self::Wireguard,
        Self::Ospf,
        Self::Bgp,
        Self::Rip,
        Self::Vrrp,
        Self::Hsrp,
        Self::Pim,
        Self::Bfd,
        Self::Openflow,
        Self::Ipip,
        Self::Srv6,
        Self::Erspan,
        Self::Rsvp,
        Self::Ldp,
        Self::Bmp,
        Self::Rpkirtr,
        Self::L2tp,
        Self::Lisp,
        Self::Glbp,
        Self::Gtpu,
        Self::Eigrp,
        Self::Pcep,
        Self::Nhrp,
        Self::Babel,
        Self::Capwap,
        Self::Openvpn,
        Self::Dns,
        Self::Mdns,
        Self::Dhcp,
        Self::Ntp,
        Self::Ptp,
        Self::Radius,
        Self::Tacacs,
        Self::Syslog,
        Self::Netflow,
        Self::Ipfix,
        Self::Sflow,
        Self::Tftp,
        Self::Ftp,
        Self::Ssh,
        Self::Telnet,
        Self::Http,
        Self::Http2,
        Self::Grpc,
        Self::Websocket,
        Self::Tls,
        Self::Quic,
        Self::Stun,
        Self::Sip,
        Self::Rtp,
        Self::Rtsp,
        Self::Smtp,
        Self::Imap,
        Self::Pop3,
        Self::Kerberos,
        Self::Ldap,
        Self::Smb,
        Self::Nfs,
        Self::Redis,
        Self::Memcached,
        Self::Mysql,
        Self::Postgres,
        Self::Mqtt,
        Self::Coap,
        Self::Amqp,
        Self::Ssdp,
        Self::Whois,
        Self::Modbus,
        Self::Bacnet,
        Self::Dnp3,
        Self::S7comm,
        Self::Ethernetip,
        Self::Opcua,
        Self::Dcerpc,
        Self::Ntlm,
        Self::Rdp,
        Self::Llmnr,
        Self::Nbns,
        Self::Socks,
        Self::Vnc,
        Self::Doh,
        Self::Wsdiscovery,
        Self::Irc,
        Self::Iec104,
        Self::Mms,
        Self::S7commplus,
        Self::Synchrophasor,
        Self::Hartip,
        Self::Fins,
        Self::Melsec,
        Self::Someip,
        Self::Doip,
        Self::C1222,
        Self::Gesrtp,
        Self::Rocplus,
        Self::Bsap,
        Self::Knxnetip,
        Self::Rocev2,
        Self::Ipmi,
        Self::Twamp,
        Self::Netconf,
        Self::Gtpc,
        Self::Pfcp,
        Self::Diameter,
        Self::Ngap,
        Self::S1ap,
        Self::Mssql,
        Self::Kafka,
        Self::Mongodb,
        Self::Tns,
        Self::Iscsi,
        Self::Nvmetcp,
        Self::Rtcp,
        Self::Turn,
        Self::H323,
        Self::Sccp,
        Self::Mgcp,
        Self::Ocsp,
        Self::Portmap,
        Self::Bittorrent,
        Self::Zabbix,
        Self::Dtls,
        Self::Icap,
        Self::Hsr,
        Self::Prp,
        Self::Mrp,
        Self::Epl,
        Self::Sercosiii,
        Self::Gptp,
        Self::Rtag,
        Self::Avtp,
        Self::Mka,
        Self::Efmoam,
        Self::Fcoe,
        Self::Fip,
        Self::Udld,
        Self::Vtp,
        Self::Dtp,
        Self::Lspping,
        Self::Teredo,
        Self::Ams,
        Self::Rtps,
        Self::Dlms,
        Self::Rgoose,
        Self::Pcom,
        Self::Lon,
        Self::Asterix,
        Self::Nbss,
        Self::Nbdgm,
        Self::Smb1,
        Self::Collectd,
        Self::Agentx,
        Self::Kpasswd,
        Self::M3ua,
        Self::Smpp,
        Self::Xnap,
        Self::F1ap,
        Self::E1ap,
        Self::X2ap,
        Self::Cql,
        Self::Drda,
        Self::P9,
        Self::Isns,
        Self::Srt,
        Self::Proxyproto,
        Self::Slp,
        Self::Zep,
        Self::Matter,
        Self::Pbb,
        Self::Etag,
        Self::Trill,
        Self::Mvrp,
        Self::Mmrp,
        Self::Mrpmsrp,
        Self::Gvrp,
        Self::Gmrp,
        Self::Aoe,
        Self::Homeplugav,
        Self::Homeplug,
        Self::Lltd,
        Self::Batadv,
        Self::Aarp,
        Self::Ddp,
        Self::Ipx,
        Self::Decdna,
        Self::Declat,
        Self::Decstp,
        Self::Vinesip,
        Self::Xnsidp,
        Self::Ncsi,
        Self::Rrcp,
        Self::Rldp,
        Self::Wol,
        Self::Ectp,
        Self::Cfp,
        Self::Ciscometadata,
        Self::Vntag,
        Self::Ecp,
        Self::Gnw,
        Self::Llt,
        Self::Ieee1905,
        Self::Wsmp,
        Self::Cesoeth,
        Self::Cgmp,
        Self::Pagp,
        Self::Edp,
        Self::Fdp,
        Self::Sonmp,
        Self::Clnp,
        Self::Esis,
        Self::Rohc,
        Self::Brdwlk,
        Self::Mdshdr,
        Self::Elmi,
        Self::Mih,
        Self::Ismp,
        Self::Ibmrpl,
        Self::Ieee802a,
        Self::Brcmtag,
        Self::Hyperscsi,
        Self::Etherip,
        Self::Mplsinip,
        Self::Mplsinudp,
        Self::Ethoverip,
        Self::Pgm,
        Self::Hip,
        Self::Shim6,
        Self::Mipv6,
        Self::Igrp,
        Self::Xtp,
        Self::Dsr,
        Self::Ax25,
        Self::Ipcomp,
        Self::Dvmrp,
        Self::Rgmp,
        Self::Vinesfrp,
        Self::Amt,
        Self::Mip,
        Self::Msdp,
        Self::Autorp,
        Self::Aodv,
        Self::Olsr,
        Self::Dlep,
        Self::Ayiya,
        Self::Batman,
        Self::Ancp,
        Self::Cpha,
        Self::Asap,
        Self::Wccp,
        Self::Wlccp,
        Self::Jmirror,
        Self::Mactelnet,
        Self::Mndp,
        Self::Arubaadp,
        Self::Papi,
        Self::Dhcpfo,
        Self::Portcontrol,
        Self::Acap,
        Self::Ardp,
        Self::Beep,
        Self::Bjnp,
        Self::Cldap,
        Self::Cmpp,
        Self::Cvspserver,
        Self::Artemis,
        Self::Atmtcp,
        Self::Ff,
        Self::Egd,
        Self::Esio,
        Self::Sbus,
        Self::Elcom,
        Self::Trdp,
        Self::Dlr,
        Self::Rtmac,
        Self::Opensafetyudp,
        Self::Ecmp,
        Self::Dof,
        Self::Gryphon,
        Self::H1,
        Self::Dlsw,
        Self::Enrp,
        Self::Dlm3,
        Self::Gdsdb,
        Self::Elasticsearch,
        Self::Epmd,
        Self::Dpp,
        Self::Gadugadu,
        Self::Gnutella,
        Self::M2pa,
        Self::M2ua,
        Self::Sua,
        Self::Iua,
        Self::V5ua,
        Self::Dua,
        Self::Bicc,
        Self::Hnbap,
        Self::Rua,
        Self::Sbcap,
        Self::Sabp,
        Self::M2ap,
        Self::M3ap,
        Self::Lcsap,
        Self::Nbap,
        Self::E2ap,
        Self::Sgsap,
        Self::Ecpri,
        Self::Gtpprime,
        Self::Gprsns,
        Self::Gsmipa,
        Self::Gsmtap,
        Self::Cbsp,
        Self::Uma,
        Self::A11,
        Self::A21,
        Self::Wimaxasncp,
        Self::Dectmitelrfp,
        Self::Ulp,
        Self::Ilp,
        Self::Sigcomp,
        Self::Ucp,
        Self::Cimd,
        Self::Acdr,
        Self::Wsp,
        Self::Wtp,
        Self::Megaco,
        Self::H248,
        Self::Iax2,
        Self::Cops,
        Self::Msrp,
        Self::Mrcpv2,
        Self::Rtpproxy,
        Self::Ipdc,
        Self::Ipdr,
        Self::Lmp,
        Self::Iapp,
        Self::Lwapp,
        Self::Pktc,
        Self::Pktcmtafqdn,
        Self::Q931,
        Self::Rtcdc,
        Self::Realmrsip,
        Self::Hiqnet,
        Self::Icp,
        Self::Iperf3,
        Self::Ipvs,
        Self::Jdwp,
        Self::Kdp,
        Self::Kink,
        Self::Kismet,
        Self::Knet,
        Self::Krb4,
        Self::Kt,
        Self::Llrp,
        Self::Lls,
        Self::Lwres,
        Self::Artnet,
        Self::Asamcmp,
        Self::Tecmp,
        Self::Sickcolaa,
        Self::Sickcolab,
        Self::Djiuav,
        Self::Dis,
        Self::Gvcp,
        Self::Hislip,
        Self::S101,
        Self::S5066sis,
        Self::Bpv6,
        Self::Bpv7,
        Self::Ltp,
        Self::Sap,
        Self::Tte,
        Self::Dmp,
        Self::Fmtp,
        Self::Rtmp,
        Self::Enttec,
        Self::Ocp1,
        Self::Applemidi,
        Self::Dvbipdc,
        Self::Lsdp,
        Self::Mp2t,
        Self::Dsmcc,
        Self::Ptpip,
        Self::Lacpmarker,
        Self::Ossp,
        Self::Macc,
        Self::Msnlb,
        Self::Mikey,
        Self::Mint,
        Self::Msmms,
        Self::Msnms,
        Self::Nano,
        Self::Nmf,
        Self::Njack,
        Self::Omapi,
        Self::Packetbb,
        Self::Pana,
        Self::Pmcd,
        Self::Pmproxy,
        Self::Pptp,
        Self::Fix,
        Self::Xti,
        Self::Sapni,
        Self::Sapdiag,
        Self::Sapigs,
        Self::Saprfc,
        Self::Saphdb,
        Self::Ndmp,
        Self::Nbd,
        Self::Dsi,
        Self::Afp,
        Self::Ncp,
        Self::Rsync,
        Self::Git,
        Self::Distcc,
        Self::Bzr,
        Self::Rx,
        Self::Afs,
        Self::Uftp4,
        Self::Uftp5,
        Self::Dblsp,
        Self::Opafe,
        Self::Dicom,
        Self::Hl7,
        Self::Ipp,
        Self::Cups,
        Self::Lpd,
        Self::Ndps,
        Self::Sane,
        Self::Rdpudp,
        Self::Rdt,
        Self::Reloadframing,
        Self::Smux,
        Self::Spdy,
        Self::Tapa,
        Self::Tipc,
        Self::Tivoconnect,
        Self::Tpcp,
        Self::Tpm,
        Self::Tzsp,
        Self::Gearman,
        Self::Couchbase,
        Self::Rmi,
        Self::Xmcp,
        Self::Zebra,
        Self::Thrift,
        Self::Ath,
        Self::Cmp,
        Self::Pkixtsp,
        Self::Xmpp,
        Self::Nntp,
        Self::Roughtime,
        Self::Sebek,
        Self::Idmp,
        Self::Winsrepl,
        Self::Dcc,
        Self::Icq,
        Self::Sametime,
        Self::Ymsg,
        Self::Tplinksmarthome,
        Self::Tfp,
        Self::Slimp3,
        Self::Z21,
        Self::Xdmcp,
        Self::X11,
        Self::Rlogin,
        Self::Rsh,
        Self::Who,
        Self::Z3950,
        Self::Xot,
        Self::Raknet,
        Self::Quake,
        Self::Quake2,
        Self::Quake3,
        Self::Quakeworld,
        Self::Steamihsdiscovery,
        Self::Tibia,
        Self::Ts2,
        Self::Synergy,
        Self::Tetra,
        Self::Edonkey,
        Self::Slsk,
        Self::Acfcan,
        Self::Acfcanbrief,
        Self::Acfflexray,
        Self::Acflin,
        Self::Acfmost,
        Self::Acfparallel,
        Self::Acfsensor,
        Self::Acfsensorbrief,
        Self::Acfserial,
        Self::Atcp,
        Self::Avdeccacmp,
        Self::Avdeccadp,
        Self::Avdeccaecp,
        Self::Avsp,
        Self::Bacp,
        Self::Bap,
        Self::Bcpbpdu,
        Self::Bcpncp,
        Self::Bier,
        Self::Bluecom,
        Self::Bncp,
        Self::Bofl,
        Self::Bpq,
        Self::Cbcp,
        Self::Ccp,
        Self::Cdpcp,
        Self::Chap,
        Self::Cl3,
        Self::Crf,
        Self::Csmencaps,
        Self::Dectmitel,
        Self::Dncp,
        Self::Ecpppp,
        Self::Eero,
        Self::Eoe,
        Self::Eth,
        Self::Fgcphb,
        Self::Fgcpsess,
        Self::Foe,
        Self::Hperm,
        Self::Hpextllc,
        Self::Intelans,
        Self::Ipv6cp,
        Self::Ipxcp,
        Self::Ipxllc,
        Self::L2isis,
        Self::Lapbether,
        Self::Lcp,
        Self::Linx,
        Self::Llap,
        Self::Llc,
        Self::Llcudp,
        Self::Lqr,
        Self::Mopdl,
        Self::Moprc,
        Self::Mplscp,
        Self::Mplsmac,
        Self::Mplsmcc,
        Self::Mplspmdlm,
        Self::Mplspmdlmdm,
        Self::Mplspmdm,
        Self::Mplspmilm,
        Self::Mplspmilmdm,
        Self::Mplspsc,
        Self::Mplstpfm,
        Self::Mplstplock,
        Self::Mplsy1711,
        Self::Mpoa,
        Self::Nbfcp,
        Self::Netbiosllc,
        Self::Nsrp,
        Self::Ntscf,
        Self::Nwp,
        Self::Oampdu,
        Self::Oranfhcus,
        Self::Osinlcp,
        Self::Pap,
        Self::Pnmrrt,
        Self::Pnptcp,
        Self::Pppcomp,
        Self::Pppeap,
        Self::Pppeth,
        Self::Pppipcp,
        Self::Pppmp,
        Self::Pppmux,
        Self::Pppmuxcp,
        Self::Pwcesopsn,
        Self::Pwethcw,
        Self::Pwethnocw,
        Self::Pwoam,
        Self::Pwsatopcw,
        Self::Qnet,
        Self::Rarp,
        Self::Rawfr,
        Self::Realtek,
        Self::Realtekrep,
        Self::Roce,
        Self::Roofnet,
        Self::Rplllc,
        Self::Rtcfg,
        Self::Siii,
        Self::Slccp,
        Self::Slmp,
        Self::Snaeth,
        Self::Snallc,
        Self::Snap,
        Self::Spap,
        Self::Tdmoe,
        Self::Teb,
        Self::Telkonet,
        Self::Vinesecho,
        Self::Vinesllc,
        Self::Vjc,
        Self::Vjuc,
        Self::Vlacp,
        Self::Vsncp,
        Self::Vsnp,
        Self::Wimaxm2m,
        Self::Wpaneth,
        Self::X25llc,
        Self::Aggfrag,
        Self::Ax4000ip,
        Self::Batgw,
        Self::Batvis,
        Self::Cbt,
        Self::Chaos,
        Self::Egp,
        Self::Fcipproto,
        Self::Ggp,
        Self::Gue,
        Self::Hmp,
        Self::Homa,
        Self::Hopopt,
        Self::Idpr,
        Self::Idprcmtp,
        Self::Idrp,
        Self::Ifmp,
        Self::Igap,
        Self::Il,
        Self::Ilnp,
        Self::Ipv6frag,
        Self::Ipv6nonxt,
        Self::Ipv6opts,
        Self::Ipv6route,
        Self::Ipxinip,
        Self::Irtp,
        Self::Isakmp,
        Self::Isisipv4,
        Self::Isotp4,
        Self::Lisptcp,
        Self::Manet,
        Self::Mobile,
        Self::Msnip,
        Self::Mtp,
        Self::Mux,
        Self::Ncs,
        Self::Netblt,
        Self::Norm,
        Self::Nvgre,
        Self::Nvp2,
        Self::Ple,
        Self::Pup,
        Self::Rawip,
        Self::Rfc1241encap,
        Self::Rfc908rdp,
        Self::Rohcinip,
        Self::Rsvpe2ei,
        Self::Scps,
        Self::Sdrp,
        Self::Sixlowpaneth,
        Self::Skipproto,
        Self::Sscopmce,
        Self::St2,
        Self::Stt,
        Self::Swipe,
        Self::Tcpencap,
        Self::Udpencap,
        Self::Vmtp,
        Self::Vxlangpe,
        Self::Wesp,
        Self::Xip,
        Self::Xnet,
        Self::Cltp,
        Self::Ipxspx,
        Self::Xnsspp,
        Self::A2s,
        Self::Acme,
        Self::Acn,
        Self::Acse,
        Self::Adb,
        Self::Adbcs,
        Self::Adwin,
        Self::Aeron,
        Self::Aerospike,
        Self::Aim,
        Self::Ajns,
        Self::Ajp13,
        Self::Alc,
        Self::Amp,
        Self::Ardrone,
        Self::Armagetronad,
        Self::Arubaerm,
        Self::Atnbp,
        Self::Atsvc,
        Self::Autosarnm,
        Self::Ax4000,
        Self::Banana,
        Self::Beanstalkd,
        Self::Beegfs,
        Self::Bfcp,
        Self::Bitcoin,
        Self::Bolt,
        Self::Bootparams,
        Self::Brp,
        Self::Btdht,
        Self::Bttracker,
        Self::Btutp,
        Self::Busmirroring,
        Self::Caldav,
        Self::Caneth,
        Self::Cannelloni,
        Self::Capnp,
        Self::Carddav,
        Self::Cast,
        Self::Cattp,
        Self::Cboeboe,
        Self::Ccsds,
        Self::Cdsclerk,
        Self::Cdssolicit,
        Self::Ceph,
        Self::Cfdp,
        Self::Chargen,
        Self::Cia3093,
        Self::Cigi,
        Self::Clickhouse,
        Self::Clusapi,
        Self::Cmip,
        Self::Compstatus,
        Self::Comsat,
        Self::Conv,
        Self::Corosync,
        Self::Cotp,
        Self::Cp2179,
        Self::Crl,
        Self::Csta,
        Self::Ctdb,
        Self::Cwids,
        Self::Dap,
        Self::Daytime,
        Self::Dblspdisc,
        Self::Dbus,
        Self::Dcomoxid,
        Self::Ddtp,
        Self::Dectnr,
        Self::Devp2p,
        Self::Dhcpv6bulk,
        Self::Dictp,
        Self::Discard,
        Self::Disp,
        Self::Dlt,
        Self::Dlt645,
        Self::Dmrd,
        Self::Dnp3sa,
        Self::Dnscrypt,
        Self::Dnsserverrpc,
        Self::Doirp,
        Self::Dop,
        Self::Doq,
        Self::Dot,
        Self::Dpnet,
        Self::Drb,
        Self::Drsuapi,
        Self::Dsp,
        Self::Dssetup,
        Self::Dstar,
        Self::Dtcpip,
        Self::Dtps,
        Self::Dtpt,
        Self::Dubbo,
        Self::Dvcs,
        Self::Echonetlite,
        Self::Echoproto,
        Self::Efsrpc,
        Self::Ehs,
        Self::Emsmdb,
        Self::Epicsca,
        Self::Epm,
        Self::Epm4,
        Self::Erldp,
        Self::Erspanmarker,
        Self::Escpos,
        Self::Est,
        Self::Etch,
        Self::Ethdiscv4,
        Self::Ethdiscv5,
        Self::Eventlog,
        Self::Eventlog6,
        Self::Fc00,
        Self::Fcgi,
        Self::Fhir,
        Self::Findnd,
        Self::Finger,
        Self::Fivecolegacy,
        Self::Fixsbe,
        Self::Fluentd,
        Self::Fmp,
        Self::Forces,
        Self::Fortinetsso,
        Self::Fpmux,
        Self::Frsapi,
        Self::Frsrpc,
        Self::Frstrans,
        Self::Fsrvp,
        Self::Ftam,
        Self::Gdb,
        Self::Ged125,
        Self::Gemini,
        Self::Gift,
        Self::Giop,
        Self::Glustercbk,
        Self::Glusterdump,
        Self::Glusterfs,
        Self::Glusterhnd,
        Self::Glustermgmt,
        Self::Glusterpmap,
        Self::Gmr1bcch,
        Self::Gnmi,
        Self::Gopher,
        Self::Gopherplus,
        Self::Gprsllc,
        Self::Gprssndcp,
        Self::Gquic,
        Self::Graphite,
        Self::Graphql,
        Self::Gsmrlp,
        Self::Gsmsim,
        Self::Gsmtaplapd,
        Self::Gsmtaplog,
        Self::Gsup,
        Self::Gvsp,
        Self::H223,
        Self::H245,
        Self::H501,
        Self::Haystack,
        Self::Hcrt,
        Self::Hdfs,
        Self::Hdfsdata,
        Self::Hessian,
        Self::Hkp,
        Self::Hpfeeds,
        Self::Hpjpl,
        Self::Hsfz,
        Self::Hsms,
        Self::Hzlcst,
        Self::Icep,
        Self::Icpr,
        Self::Idispatch,
        Self::Idn,
        Self::Iec101,
        Self::Iec103,
        Self::Iec61162450,
        Self::Ieee20305,
        Self::Ieee802154,
        Self::Iexdeep,
        Self::Ifcp,
        Self::Ignite,
        Self::Influxline,
        Self::Initshutdown,
        Self::Interlink,
        Self::Iperf2,
        Self::Iprovclass,
        Self::Iremotewinspool,
        Self::Iremunknown,
        Self::Iremunknown2,
        Self::Iso15118,
        Self::Iso8583,
        Self::Isystemactivator,
        Self::Itypeinfo,
        Self::Iwarpmpa,
        Self::Iwbem,
        Self::Iwbemcid,
        Self::Iwbemcidx,
        Self::Iwbemservices,
        Self::Jgroups,
        Self::Jmap,
        Self::Jsonrpc,
        Self::Jxta,
        Self::Kdsp,
        Self::Kermit,
        Self::Klm,
        Self::Lapd,
        Self::Lapdm,
        Self::Laplink,
        Self::Lbmr,
        Self::Lbmsrs,
        Self::Lbtrm,
        Self::Lbtru,
        Self::Lct,
        Self::Lg8979,
        Self::Li5g,
        Self::Libp2p,
        Self::Lifx,
        Self::Linxtcp,
        Self::Lmtp,
        Self::Loki,
        Self::Lorapktfwd,
        Self::Lsarpc,
        Self::Lsc,
        Self::Lsd,
        Self::Ltenas,
        Self::Lterrc,
        Self::Lterrcudp,
        Self::M17,
        Self::Manolito,
        Self::Mapi,
        Self::Mausb,
        Self::Mbmssync,
        Self::Mbrtu,
        Self::Mbus,
        Self::Mdssvc,
        Self::Messenger,
        Self::Mgmt,
        Self::Miop,
        Self::Mle,
        Self::Moldudp,
        Self::Moldudp64,
        Self::Monero,
        Self::Mq,
        Self::Mqttsn,
        Self::Msp,
        Self::Msproxy,
        Self::Mtconnect,
        Self::Nameserver,
        Self::Nasdaqsoup,
        Self::Nats,
        Self::Nbrtpmux,
        Self::Nebula,
        Self::Netdfs,
        Self::Netdump,
        Self::Netlogon,
        Self::Netstat,
        Self::Netsync,
        Self::Nex,
        Self::Nfsacl,
        Self::Nfsauth,
        Self::Nfsmount,
        Self::Nisplus,
        Self::Nispluscb,
        Self::Nlm,
        Self::Nmea0183,
        Self::Nng,
        Self::Nostr,
        Self::Nsm,
        Self::Nspi,
        Self::Ntalk,
        Self::Ntrip,
        Self::Nxp802154sniffer,
        Self::Obex,
        Self::Ocfs2,
        Self::Ocpi,
        Self::Ocpp,
        Self::Odmr,
        Self::Odoh,
        Self::Oicq,
        Self::Openadr,
        Self::Opentsdb,
        Self::Openwire,
        Self::Opsi,
        Self::Optommp,
        Self::Osc,
        Self::Osdp,
        Self::Osipres,
        Self::Osises,
        Self::Osmux,
        Self::Otlp,
        Self::Ouch,
        Self::Ovsdb,
        Self::P772,
        Self::Pathport,
        Self::Pcli,
        Self::Pcnfsd,
        Self::Pdc,
        Self::Pdutransport,
        Self::Peekremote,
        Self::Pktccc,
        Self::Pmul,
        Self::Pnp,
        Self::Poppassd,
        Self::Prometheus,
        Self::Proxy,
        Self::Pulsar,
        Self::Qotd,
        Self::Radsec,
        Self::Rdaclif,
        Self::Redbackli,
        Self::Remact,
        Self::Restconf,
        Self::Rethinkdb,
        Self::Rexd,
        Self::Rexec,
        Self::Rfc1413,
        Self::Rfr,
        Self::Rftap,
        Self::Riemann,
        Self::Rje,
        Self::Ros,
        Self::Rpcap,
        Self::Rpcecho,
        Self::Rquota,
        Self::Rras,
        Self::Rsacct,
        Self::Rsmisc,
        Self::Rsp,
        Self::Rspgo,
        Self::Rsplcy,
        Self::Rstat,
        Self::Rsv,
        Self::Rtls,
        Self::Rtse,
        Self::Rudp,
        Self::Rusers,
        Self::Rwall,
        Self::Rwhois,
        Self::Sadmind,
        Self::Samr,
        Self::Scep,
        Self::Scim,
        Self::Scop,
        Self::Scvp,
        Self::Scylla,
        Self::Seedlink,
        Self::Selfm,
        Self::Serf,
        Self::Sgimount,
        Self::Sieve,
        Self::Simple,
        Self::Simulcrypt,
        Self::Sixlowpan,
        Self::Skype,
        Self::Slurm,
        Self::Sml,
        Self::Snpp,
        Self::Soap,
        Self::Socketcand,
        Self::Solr,
        Self::Soupbintcp,
        Self::Spartan,
        Self::Spice,
        Self::Spoolss,
        Self::Spray,
        Self::Sprt,
        Self::Srtcp,
        Self::Srvsvc,
        Self::Sscop,
        Self::Statnotify,
        Self::Statsd,
        Self::Stomp,
        Self::Stratumv1,
        Self::Svcctl,
        Self::Syncthing,
        Self::Syslogtls,
        Self::Systat,
        Self::T124,
        Self::T125,
        Self::Tacacsudp,
        Self::Tali,
        Self::Talk,
        Self::Tapi,
        Self::Tarantool,
        Self::Tcpcl,
        Self::Tcpros,
        Self::Timeproto,
        Self::Tor,
        Self::Tpkt,
        Self::Trel,
        Self::Trksvr,
        Self::Tsch,
        Self::Tsdisco,
        Self::Tsdns,
        Self::Tsp,
        Self::Turnchannel,
        Self::Tuxedo,
        Self::Uaudp,
        Self::Ubdp,
        Self::Udt,
        Self::Uhd,
        Self::Umtsrrc,
        Self::Unistim,
        Self::Usbip,
        Self::Userlog,
        Self::Uucp,
        Self::Vban,
        Self::Vicp,
        Self::Vmwarehb,
        Self::Vrt,
        Self::Vsip,
        Self::Vsomeip,
        Self::Vxi11async,
        Self::Vxi11core,
        Self::Vxi11intr,
        Self::W1ap,
        Self::Wassp,
        Self::Webdav,
        Self::Wimaxmacphy,
        Self::Winreg,
        Self::Witness,
        Self::Wkssvc,
        Self::Wlan,
        Self::Wow,
        Self::Wtls,
        Self::X400p1,
        Self::X400p22,
        Self::X400p3,
        Self::X400p7,
        Self::Xmlrpc,
        Self::Xyplex,
        Self::Yami,
        Self::Ypbind,
        Self::Yppasswd,
        Self::Ypserv,
        Self::Ypxfr,
        Self::Zbeeaps,
        Self::Zbeebeacon,
        Self::Zbeegp,
        Self::Zbeenwk,
        Self::Zbeezcl,
        Self::Zbeezdp,
        Self::Zbipbeacon,
        Self::Zenoh,
        Self::Ziop,
        Self::Zipkin,
        Self::Zmtp,
        Self::Zookeeper,
        Self::Zpl,
        Self::Zrtp,
        Self::Zvt,
        Self::Mctp,
        Self::Mctpc,
        Self::Pldm,
        Self::Spdm,
        Self::Nvmemi,
        Self::Ntske,
        Self::Bhttp,
        Self::Ohttp,
        Self::Masque,
        Self::Edhoc,
        Self::Oscore,
        Self::Cose,
        Self::Rdmap,
        Self::Someipsd,
        Self::Uds,
        Self::Xcp,
        Self::Sgp22,
        Self::Sgp32,
        Self::Mavlink,
        Self::Derp,
    ];

    /// Returns the canonical lowercase `.frasm` keyword for this protocol in O(1) time.
    #[must_use]
    pub const fn keyword(&self) -> &'static str {
        registry::protocol_meta(*self).keyword
    }

    /// Returns the canonical [`registry::ProtocolMeta`] record for this protocol in O(1) time.
    #[must_use]
    pub const fn meta(&self) -> &'static registry::ProtocolMeta {
        registry::protocol_meta(*self)
    }

    /// Returns the canonical uppercase display label for packet ladders and IDE inspectors.
    pub const fn display_label(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Sctp => "SCTP",
            Self::Dccp => "DCCP",
            Self::Udplite => "UDPLITE",
            Self::Snmp1 => "SNMP1",
            Self::Snmp2 => "SNMP2",
            Self::Snmp3 => "SNMP3",
            Self::Arp => "ARP",
            Self::Vlan => "VLAN",
            Self::Qinq => "QINQ",
            Self::Lldp => "LLDP",
            Self::Stp => "STP",
            Self::Lacp => "LACP",
            Self::Eapol => "EAPOL",
            Self::Mpls => "MPLS",
            Self::Cdp => "CDP",
            Self::Isis => "ISIS",
            Self::Macsec => "MACSEC",
            Self::Pfc => "PFC",
            Self::Pppoe => "PPPOE",
            Self::Nsh => "NSH",
            Self::Profinet => "PROFINET",
            Self::Goose => "GOOSE",
            Self::Sv => "SV",
            Self::Ethercat => "ETHERCAT",
            Self::Cfm => "CFM",
            Self::Icmp => "ICMP",
            Self::Ndp => "NDP",
            Self::Igmp => "IGMP",
            Self::Mld => "MLD",
            Self::Gre => "GRE",
            Self::Vxlan => "VXLAN",
            Self::Geneve => "GENEVE",
            Self::Ipsec => "IPSEC",
            Self::Esp => "ESP",
            Self::Ah => "AH",
            Self::Ikev2 => "IKEV2",
            Self::Wireguard => "WIREGUARD",
            Self::Ospf => "OSPF",
            Self::Bgp => "BGP",
            Self::Rip => "RIP",
            Self::Vrrp => "VRRP",
            Self::Hsrp => "HSRP",
            Self::Pim => "PIM",
            Self::Bfd => "BFD",
            Self::Openflow => "OPENFLOW",
            Self::Ipip => "IPIP",
            Self::Srv6 => "SRV6",
            Self::Erspan => "ERSPAN",
            Self::Rsvp => "RSVP",
            Self::Ldp => "LDP",
            Self::Bmp => "BMP",
            Self::Rpkirtr => "RPKIRTR",
            Self::L2tp => "L2TP",
            Self::Lisp => "LISP",
            Self::Glbp => "GLBP",
            Self::Gtpu => "GTPU",
            Self::Eigrp => "EIGRP",
            Self::Pcep => "PCEP",
            Self::Nhrp => "NHRP",
            Self::Babel => "BABEL",
            Self::Capwap => "CAPWAP",
            Self::Openvpn => "OPENVPN",
            Self::Dns => "DNS",
            Self::Mdns => "MDNS",
            Self::Dhcp => "DHCP",
            Self::Ntp => "NTP",
            Self::Ptp => "PTP",
            Self::Radius => "RADIUS",
            Self::Tacacs => "TACACS",
            Self::Syslog => "SYSLOG",
            Self::Netflow => "NETFLOW",
            Self::Ipfix => "IPFIX",
            Self::Sflow => "SFLOW",
            Self::Tftp => "TFTP",
            Self::Ftp => "FTP",
            Self::Ssh => "SSH",
            Self::Telnet => "TELNET",
            Self::Http => "HTTP",
            Self::Http2 => "HTTP2",
            Self::Grpc => "GRPC",
            Self::Websocket => "WEBSOCKET",
            Self::Tls => "TLS",
            Self::Quic => "QUIC",
            Self::Stun => "STUN",
            Self::Sip => "SIP",
            Self::Rtp => "RTP",
            Self::Rtsp => "RTSP",
            Self::Smtp => "SMTP",
            Self::Imap => "IMAP",
            Self::Pop3 => "POP3",
            Self::Kerberos => "KERBEROS",
            Self::Ldap => "LDAP",
            Self::Smb => "SMB",
            Self::Nfs => "NFS",
            Self::Redis => "REDIS",
            Self::Memcached => "MEMCACHED",
            Self::Mysql => "MYSQL",
            Self::Postgres => "POSTGRES",
            Self::Mqtt => "MQTT",
            Self::Coap => "COAP",
            Self::Amqp => "AMQP",
            Self::Ssdp => "SSDP",
            Self::Whois => "WHOIS",
            Self::Modbus => "MODBUS",
            Self::Bacnet => "BACNET",
            Self::Dnp3 => "DNP3",
            Self::S7comm => "S7COMM",
            Self::Ethernetip => "ETHERNETIP",
            Self::Opcua => "OPCUA",
            Self::Dcerpc => "DCERPC",
            Self::Ntlm => "NTLM",
            Self::Rdp => "RDP",
            Self::Llmnr => "LLMNR",
            Self::Nbns => "NBNS",
            Self::Socks => "SOCKS",
            Self::Vnc => "VNC",
            Self::Doh => "DOH",
            Self::Wsdiscovery => "WSDISCOVERY",
            Self::Irc => "IRC",
            Self::Iec104 => "IEC104",
            Self::Mms => "MMS",
            Self::S7commplus => "S7COMMPLUS",
            Self::Synchrophasor => "SYNCHROPHASOR",
            Self::Hartip => "HARTIP",
            Self::Fins => "FINS",
            Self::Melsec => "MELSEC",
            Self::Someip => "SOMEIP",
            Self::Doip => "DOIP",
            Self::C1222 => "C1222",
            Self::Gesrtp => "GESRTP",
            Self::Rocplus => "ROCPLUS",
            Self::Bsap => "BSAP",
            Self::Knxnetip => "KNXNETIP",
            Self::Rocev2 => "ROCEV2",
            Self::Ipmi => "IPMI",
            Self::Twamp => "TWAMP",
            Self::Netconf => "NETCONF",
            Self::Gtpc => "GTPC",
            Self::Pfcp => "PFCP",
            Self::Diameter => "DIAMETER",
            Self::Ngap => "NGAP",
            Self::S1ap => "S1AP",
            Self::Mssql => "MSSQL",
            Self::Kafka => "KAFKA",
            Self::Mongodb => "MONGODB",
            Self::Tns => "TNS",
            Self::Iscsi => "ISCSI",
            Self::Nvmetcp => "NVMETCP",
            Self::Rtcp => "RTCP",
            Self::Turn => "TURN",
            Self::H323 => "H323",
            Self::Sccp => "SCCP",
            Self::Mgcp => "MGCP",
            Self::Ocsp => "OCSP",
            Self::Portmap => "PORTMAP",
            Self::Bittorrent => "BITTORRENT",
            Self::Zabbix => "ZABBIX",
            Self::Dtls => "DTLS",
            Self::Icap => "ICAP",
            Self::Hsr => "HSR",
            Self::Prp => "PRP",
            Self::Mrp => "MRP",
            Self::Epl => "EPL",
            Self::Sercosiii => "SERCOSIII",
            Self::Gptp => "GPTP",
            Self::Rtag => "RTAG",
            Self::Avtp => "AVTP",
            Self::Mka => "MKA",
            Self::Efmoam => "EFMOAM",
            Self::Fcoe => "FCOE",
            Self::Fip => "FIP",
            Self::Udld => "UDLD",
            Self::Vtp => "VTP",
            Self::Dtp => "DTP",
            Self::Lspping => "LSPPING",
            Self::Teredo => "TEREDO",
            Self::Ams => "AMS",
            Self::Rtps => "RTPS",
            Self::Dlms => "DLMS",
            Self::Rgoose => "RGOOSE",
            Self::Pcom => "PCOM",
            Self::Lon => "LON",
            Self::Asterix => "ASTERIX",
            Self::Nbss => "NBSS",
            Self::Nbdgm => "NBDGM",
            Self::Smb1 => "SMB1",
            Self::Collectd => "COLLECTD",
            Self::Agentx => "AGENTX",
            Self::Kpasswd => "KPASSWD",
            Self::M3ua => "M3UA",
            Self::Smpp => "SMPP",
            Self::Xnap => "XNAP",
            Self::F1ap => "F1AP",
            Self::E1ap => "E1AP",
            Self::X2ap => "X2AP",
            Self::Cql => "CQL",
            Self::Drda => "DRDA",
            Self::P9 => "P9",
            Self::Isns => "ISNS",
            Self::Srt => "SRT",
            Self::Proxyproto => "PROXYPROTO",
            Self::Slp => "SLP",
            Self::Zep => "ZEP",
            Self::Matter => "MATTER",
            Self::Pbb => "PBB",
            Self::Etag => "ETAG",
            Self::Trill => "TRILL",
            Self::Mvrp => "MVRP",
            Self::Mmrp => "MMRP",
            Self::Mrpmsrp => "MRPMSRP",
            Self::Gvrp => "GVRP",
            Self::Gmrp => "GMRP",
            Self::Aoe => "AOE",
            Self::Homeplugav => "HOMEPLUGAV",
            Self::Homeplug => "HOMEPLUG",
            Self::Lltd => "LLTD",
            Self::Batadv => "BATADV",
            Self::Aarp => "AARP",
            Self::Ddp => "DDP",
            Self::Ipx => "IPX",
            Self::Decdna => "DECDNA",
            Self::Declat => "DECLAT",
            Self::Decstp => "DECSTP",
            Self::Vinesip => "VINESIP",
            Self::Xnsidp => "XNSIDP",
            Self::Ncsi => "NCSI",
            Self::Rrcp => "RRCP",
            Self::Rldp => "RLDP",
            Self::Wol => "WOL",
            Self::Ectp => "ECTP",
            Self::Cfp => "CFP",
            Self::Ciscometadata => "CISCOMETADATA",
            Self::Vntag => "VNTAG",
            Self::Ecp => "ECP",
            Self::Gnw => "GNW",
            Self::Llt => "LLT",
            Self::Ieee1905 => "IEEE1905",
            Self::Wsmp => "WSMP",
            Self::Cesoeth => "CESOETH",
            Self::Cgmp => "CGMP",
            Self::Pagp => "PAGP",
            Self::Edp => "EDP",
            Self::Fdp => "FDP",
            Self::Sonmp => "SONMP",
            Self::Clnp => "CLNP",
            Self::Esis => "ESIS",
            Self::Rohc => "ROHC",
            Self::Brdwlk => "BRDWLK",
            Self::Mdshdr => "MDSHDR",
            Self::Elmi => "ELMI",
            Self::Mih => "MIH",
            Self::Ismp => "ISMP",
            Self::Ibmrpl => "IBMRPL",
            Self::Ieee802a => "IEEE802A",
            Self::Brcmtag => "BRCMTAG",
            Self::Hyperscsi => "HYPERSCSI",
            Self::Etherip => "ETHERIP",
            Self::Mplsinip => "MPLSINIP",
            Self::Mplsinudp => "MPLSINUDP",
            Self::Ethoverip => "ETHOVERIP",
            Self::Pgm => "PGM",
            Self::Hip => "HIP",
            Self::Shim6 => "SHIM6",
            Self::Mipv6 => "MIPV6",
            Self::Igrp => "IGRP",
            Self::Xtp => "XTP",
            Self::Dsr => "DSR",
            Self::Ax25 => "AX25",
            Self::Ipcomp => "IPCOMP",
            Self::Dvmrp => "DVMRP",
            Self::Rgmp => "RGMP",
            Self::Vinesfrp => "VINESFRP",
            Self::Amt => "AMT",
            Self::Mip => "MIP",
            Self::Msdp => "MSDP",
            Self::Autorp => "AUTORP",
            Self::Aodv => "AODV",
            Self::Olsr => "OLSR",
            Self::Dlep => "DLEP",
            Self::Ayiya => "AYIYA",
            Self::Batman => "BATMAN",
            Self::Ancp => "ANCP",
            Self::Cpha => "CPHA",
            Self::Asap => "ASAP",
            Self::Wccp => "WCCP",
            Self::Wlccp => "WLCCP",
            Self::Jmirror => "JMIRROR",
            Self::Mactelnet => "MACTELNET",
            Self::Mndp => "MNDP",
            Self::Arubaadp => "ARUBAADP",
            Self::Papi => "PAPI",
            Self::Dhcpfo => "DHCPFO",
            Self::Portcontrol => "PORTCONTROL",
            Self::Acap => "ACAP",
            Self::Ardp => "ARDP",
            Self::Beep => "BEEP",
            Self::Bjnp => "BJNP",
            Self::Cldap => "CLDAP",
            Self::Cmpp => "CMPP",
            Self::Cvspserver => "CVSPSERVER",
            Self::Artemis => "ARTEMIS",
            Self::Atmtcp => "ATMTCP",
            Self::Ff => "FF",
            Self::Egd => "EGD",
            Self::Esio => "ESIO",
            Self::Sbus => "SBUS",
            Self::Elcom => "ELCOM",
            Self::Trdp => "TRDP",
            Self::Dlr => "DLR",
            Self::Rtmac => "RTMAC",
            Self::Opensafetyudp => "OPENSAFETYUDP",
            Self::Ecmp => "ECMP",
            Self::Dof => "DOF",
            Self::Gryphon => "GRYPHON",
            Self::H1 => "H1",
            Self::Dlsw => "DLSW",
            Self::Enrp => "ENRP",
            Self::Dlm3 => "DLM3",
            Self::Gdsdb => "GDSDB",
            Self::Elasticsearch => "ELASTICSEARCH",
            Self::Epmd => "EPMD",
            Self::Dpp => "DPP",
            Self::Gadugadu => "GADUGADU",
            Self::Gnutella => "GNUTELLA",
            Self::M2pa => "M2PA",
            Self::M2ua => "M2UA",
            Self::Sua => "SUA",
            Self::Iua => "IUA",
            Self::V5ua => "V5UA",
            Self::Dua => "DUA",
            Self::Bicc => "BICC",
            Self::Hnbap => "HNBAP",
            Self::Rua => "RUA",
            Self::Sbcap => "SBCAP",
            Self::Sabp => "SABP",
            Self::M2ap => "M2AP",
            Self::M3ap => "M3AP",
            Self::Lcsap => "LCSAP",
            Self::Nbap => "NBAP",
            Self::E2ap => "E2AP",
            Self::Sgsap => "SGSAP",
            Self::Ecpri => "ECPRI",
            Self::Gtpprime => "GTPPRIME",
            Self::Gprsns => "GPRSNS",
            Self::Gsmipa => "GSMIPA",
            Self::Gsmtap => "GSMTAP",
            Self::Cbsp => "CBSP",
            Self::Uma => "UMA",
            Self::A11 => "A11",
            Self::A21 => "A21",
            Self::Wimaxasncp => "WIMAXASNCP",
            Self::Dectmitelrfp => "DECTMITELRFP",
            Self::Ulp => "ULP",
            Self::Ilp => "ILP",
            Self::Sigcomp => "SIGCOMP",
            Self::Ucp => "UCP",
            Self::Cimd => "CIMD",
            Self::Acdr => "ACDR",
            Self::Wsp => "WSP",
            Self::Wtp => "WTP",
            Self::Megaco => "MEGACO",
            Self::H248 => "H248",
            Self::Iax2 => "IAX2",
            Self::Cops => "COPS",
            Self::Msrp => "MSRP",
            Self::Mrcpv2 => "MRCPV2",
            Self::Rtpproxy => "RTPPROXY",
            Self::Ipdc => "IPDC",
            Self::Ipdr => "IPDR",
            Self::Lmp => "LMP",
            Self::Iapp => "IAPP",
            Self::Lwapp => "LWAPP",
            Self::Pktc => "PKTC",
            Self::Pktcmtafqdn => "PKTCMTAFQDN",
            Self::Q931 => "Q931",
            Self::Rtcdc => "RTCDC",
            Self::Realmrsip => "REALMRSIP",
            Self::Hiqnet => "HIQNET",
            Self::Icp => "ICP",
            Self::Iperf3 => "IPERF3",
            Self::Ipvs => "IPVS",
            Self::Jdwp => "JDWP",
            Self::Kdp => "KDP",
            Self::Kink => "KINK",
            Self::Kismet => "KISMET",
            Self::Knet => "KNET",
            Self::Krb4 => "KRB4",
            Self::Kt => "KT",
            Self::Llrp => "LLRP",
            Self::Lls => "LLS",
            Self::Lwres => "LWRES",
            Self::Artnet => "ARTNET",
            Self::Asamcmp => "ASAMCMP",
            Self::Tecmp => "TECMP",
            Self::Sickcolaa => "SICKCOLAA",
            Self::Sickcolab => "SICKCOLAB",
            Self::Djiuav => "DJIUAV",
            Self::Dis => "DIS",
            Self::Gvcp => "GVCP",
            Self::Hislip => "HISLIP",
            Self::S101 => "S101",
            Self::S5066sis => "S5066SIS",
            Self::Bpv6 => "BPV6",
            Self::Bpv7 => "BPV7",
            Self::Ltp => "LTP",
            Self::Sap => "SAP",
            Self::Tte => "TTE",
            Self::Dmp => "DMP",
            Self::Fmtp => "FMTP",
            Self::Rtmp => "RTMP",
            Self::Enttec => "ENTTEC",
            Self::Ocp1 => "OCP1",
            Self::Applemidi => "APPLEMIDI",
            Self::Dvbipdc => "DVBIPDC",
            Self::Lsdp => "LSDP",
            Self::Mp2t => "MP2T",
            Self::Dsmcc => "DSMCC",
            Self::Ptpip => "PTPIP",
            Self::Lacpmarker => "LACPMARKER",
            Self::Ossp => "OSSP",
            Self::Macc => "MACC",
            Self::Msnlb => "MSNLB",
            Self::Mikey => "MIKEY",
            Self::Mint => "MINT",
            Self::Msmms => "MSMMS",
            Self::Msnms => "MSNMS",
            Self::Nano => "NANO",
            Self::Nmf => "NMF",
            Self::Njack => "NJACK",
            Self::Omapi => "OMAPI",
            Self::Packetbb => "PACKETBB",
            Self::Pana => "PANA",
            Self::Pmcd => "PMCD",
            Self::Pmproxy => "PMPROXY",
            Self::Pptp => "PPTP",
            Self::Fix => "FIX",
            Self::Xti => "XTI",
            Self::Sapni => "SAPNI",
            Self::Sapdiag => "SAPDIAG",
            Self::Sapigs => "SAPIGS",
            Self::Saprfc => "SAPRFC",
            Self::Saphdb => "SAPHDB",
            Self::Ndmp => "NDMP",
            Self::Nbd => "NBD",
            Self::Dsi => "DSI",
            Self::Afp => "AFP",
            Self::Ncp => "NCP",
            Self::Rsync => "RSYNC",
            Self::Git => "GIT",
            Self::Distcc => "DISTCC",
            Self::Bzr => "BZR",
            Self::Rx => "RX",
            Self::Afs => "AFS",
            Self::Uftp4 => "UFTP4",
            Self::Uftp5 => "UFTP5",
            Self::Dblsp => "DBLSP",
            Self::Opafe => "OPAFE",
            Self::Dicom => "DICOM",
            Self::Hl7 => "HL7",
            Self::Ipp => "IPP",
            Self::Cups => "CUPS",
            Self::Lpd => "LPD",
            Self::Ndps => "NDPS",
            Self::Sane => "SANE",
            Self::Rdpudp => "RDPUDP",
            Self::Rdt => "RDT",
            Self::Reloadframing => "RELOADFRAMING",
            Self::Smux => "SMUX",
            Self::Spdy => "SPDY",
            Self::Tapa => "TAPA",
            Self::Tipc => "TIPC",
            Self::Tivoconnect => "TIVOCONNECT",
            Self::Tpcp => "TPCP",
            Self::Tpm => "TPM",
            Self::Tzsp => "TZSP",
            Self::Gearman => "GEARMAN",
            Self::Couchbase => "COUCHBASE",
            Self::Rmi => "RMI",
            Self::Xmcp => "XMCP",
            Self::Zebra => "ZEBRA",
            Self::Thrift => "THRIFT",
            Self::Ath => "ATH",
            Self::Cmp => "CMP",
            Self::Pkixtsp => "PKIXTSP",
            Self::Xmpp => "XMPP",
            Self::Nntp => "NNTP",
            Self::Roughtime => "ROUGHTIME",
            Self::Sebek => "SEBEK",
            Self::Idmp => "IDMP",
            Self::Winsrepl => "WINSREPL",
            Self::Dcc => "DCC",
            Self::Icq => "ICQ",
            Self::Sametime => "SAMETIME",
            Self::Ymsg => "YMSG",
            Self::Tplinksmarthome => "TPLINKSMARTHOME",
            Self::Tfp => "TFP",
            Self::Slimp3 => "SLIMP3",
            Self::Z21 => "Z21",
            Self::Xdmcp => "XDMCP",
            Self::X11 => "X11",
            Self::Rlogin => "RLOGIN",
            Self::Rsh => "RSH",
            Self::Who => "WHO",
            Self::Z3950 => "Z3950",
            Self::Xot => "XOT",
            Self::Raknet => "RAKNET",
            Self::Quake => "QUAKE",
            Self::Quake2 => "QUAKE2",
            Self::Quake3 => "QUAKE3",
            Self::Quakeworld => "QUAKEWORLD",
            Self::Steamihsdiscovery => "STEAMIHSDISCOVERY",
            Self::Tibia => "TIBIA",
            Self::Ts2 => "TS2",
            Self::Synergy => "SYNERGY",
            Self::Tetra => "TETRA",
            Self::Edonkey => "EDONKEY",
            Self::Slsk => "SLSK",
            Self::Acfcan => "ACFCAN",
            Self::Acfcanbrief => "ACFCANBRIEF",
            Self::Acfflexray => "ACFFLEXRAY",
            Self::Acflin => "ACFLIN",
            Self::Acfmost => "ACFMOST",
            Self::Acfparallel => "ACFPARALLEL",
            Self::Acfsensor => "ACFSENSOR",
            Self::Acfsensorbrief => "ACFSENSORBRIEF",
            Self::Acfserial => "ACFSERIAL",
            Self::Atcp => "ATCP",
            Self::Avdeccacmp => "AVDECCACMP",
            Self::Avdeccadp => "AVDECCADP",
            Self::Avdeccaecp => "AVDECCAECP",
            Self::Avsp => "AVSP",
            Self::Bacp => "BACP",
            Self::Bap => "BAP",
            Self::Bcpbpdu => "BCPBPDU",
            Self::Bcpncp => "BCPNCP",
            Self::Bier => "BIER",
            Self::Bluecom => "BLUECOM",
            Self::Bncp => "BNCP",
            Self::Bofl => "BOFL",
            Self::Bpq => "BPQ",
            Self::Cbcp => "CBCP",
            Self::Ccp => "CCP",
            Self::Cdpcp => "CDPCP",
            Self::Chap => "CHAP",
            Self::Cl3 => "CL3",
            Self::Crf => "CRF",
            Self::Csmencaps => "CSMENCAPS",
            Self::Dectmitel => "DECTMITEL",
            Self::Dncp => "DNCP",
            Self::Ecpppp => "ECPPPP",
            Self::Eero => "EERO",
            Self::Eoe => "EOE",
            Self::Eth => "ETH",
            Self::Fgcphb => "FGCPHB",
            Self::Fgcpsess => "FGCPSESS",
            Self::Foe => "FOE",
            Self::Hperm => "HPERM",
            Self::Hpextllc => "HPEXTLLC",
            Self::Intelans => "INTELANS",
            Self::Ipv6cp => "IPV6CP",
            Self::Ipxcp => "IPXCP",
            Self::Ipxllc => "IPXLLC",
            Self::L2isis => "L2ISIS",
            Self::Lapbether => "LAPBETHER",
            Self::Lcp => "LCP",
            Self::Linx => "LINX",
            Self::Llap => "LLAP",
            Self::Llc => "LLC",
            Self::Llcudp => "LLCUDP",
            Self::Lqr => "LQR",
            Self::Mopdl => "MOPDL",
            Self::Moprc => "MOPRC",
            Self::Mplscp => "MPLSCP",
            Self::Mplsmac => "MPLSMAC",
            Self::Mplsmcc => "MPLSMCC",
            Self::Mplspmdlm => "MPLSPMDLM",
            Self::Mplspmdlmdm => "MPLSPMDLMDM",
            Self::Mplspmdm => "MPLSPMDM",
            Self::Mplspmilm => "MPLSPMILM",
            Self::Mplspmilmdm => "MPLSPMILMDM",
            Self::Mplspsc => "MPLSPSC",
            Self::Mplstpfm => "MPLSTPFM",
            Self::Mplstplock => "MPLSTPLOCK",
            Self::Mplsy1711 => "MPLSY1711",
            Self::Mpoa => "MPOA",
            Self::Nbfcp => "NBFCP",
            Self::Netbiosllc => "NETBIOSLLC",
            Self::Nsrp => "NSRP",
            Self::Ntscf => "NTSCF",
            Self::Nwp => "NWP",
            Self::Oampdu => "OAMPDU",
            Self::Oranfhcus => "ORANFHCUS",
            Self::Osinlcp => "OSINLCP",
            Self::Pap => "PAP",
            Self::Pnmrrt => "PNMRRT",
            Self::Pnptcp => "PNPTCP",
            Self::Pppcomp => "PPPCOMP",
            Self::Pppeap => "PPPEAP",
            Self::Pppeth => "PPPETH",
            Self::Pppipcp => "PPPIPCP",
            Self::Pppmp => "PPPMP",
            Self::Pppmux => "PPPMUX",
            Self::Pppmuxcp => "PPPMUXCP",
            Self::Pwcesopsn => "PWCESOPSN",
            Self::Pwethcw => "PWETHCW",
            Self::Pwethnocw => "PWETHNOCW",
            Self::Pwoam => "PWOAM",
            Self::Pwsatopcw => "PWSATOPCW",
            Self::Qnet => "QNET",
            Self::Rarp => "RARP",
            Self::Rawfr => "RAWFR",
            Self::Realtek => "REALTEK",
            Self::Realtekrep => "REALTEKREP",
            Self::Roce => "ROCE",
            Self::Roofnet => "ROOFNET",
            Self::Rplllc => "RPLLLC",
            Self::Rtcfg => "RTCFG",
            Self::Siii => "SIII",
            Self::Slccp => "SLCCP",
            Self::Slmp => "SLMP",
            Self::Snaeth => "SNAETH",
            Self::Snallc => "SNALLC",
            Self::Snap => "SNAP",
            Self::Spap => "SPAP",
            Self::Tdmoe => "TDMOE",
            Self::Teb => "TEB",
            Self::Telkonet => "TELKONET",
            Self::Vinesecho => "VINESECHO",
            Self::Vinesllc => "VINESLLC",
            Self::Vjc => "VJC",
            Self::Vjuc => "VJUC",
            Self::Vlacp => "VLACP",
            Self::Vsncp => "VSNCP",
            Self::Vsnp => "VSNP",
            Self::Wimaxm2m => "WIMAXM2M",
            Self::Wpaneth => "WPANETH",
            Self::X25llc => "X25LLC",
            Self::Aggfrag => "AGGFRAG",
            Self::Ax4000ip => "AX4000IP",
            Self::Batgw => "BATGW",
            Self::Batvis => "BATVIS",
            Self::Cbt => "CBT",
            Self::Chaos => "CHAOS",
            Self::Egp => "EGP",
            Self::Fcipproto => "FCIPPROTO",
            Self::Ggp => "GGP",
            Self::Gue => "GUE",
            Self::Hmp => "HMP",
            Self::Homa => "HOMA",
            Self::Hopopt => "HOPOPT",
            Self::Idpr => "IDPR",
            Self::Idprcmtp => "IDPRCMTP",
            Self::Idrp => "IDRP",
            Self::Ifmp => "IFMP",
            Self::Igap => "IGAP",
            Self::Il => "IL",
            Self::Ilnp => "ILNP",
            Self::Ipv6frag => "IPV6FRAG",
            Self::Ipv6nonxt => "IPV6NONXT",
            Self::Ipv6opts => "IPV6OPTS",
            Self::Ipv6route => "IPV6ROUTE",
            Self::Ipxinip => "IPXINIP",
            Self::Irtp => "IRTP",
            Self::Isakmp => "ISAKMP",
            Self::Isisipv4 => "ISISIPV4",
            Self::Isotp4 => "ISOTP4",
            Self::Lisptcp => "LISPTCP",
            Self::Manet => "MANET",
            Self::Mobile => "MOBILE",
            Self::Msnip => "MSNIP",
            Self::Mtp => "MTP",
            Self::Mux => "MUX",
            Self::Ncs => "NCS",
            Self::Netblt => "NETBLT",
            Self::Norm => "NORM",
            Self::Nvgre => "NVGRE",
            Self::Nvp2 => "NVP2",
            Self::Ple => "PLE",
            Self::Pup => "PUP",
            Self::Rawip => "RAWIP",
            Self::Rfc1241encap => "RFC1241ENCAP",
            Self::Rfc908rdp => "RFC908RDP",
            Self::Rohcinip => "ROHCINIP",
            Self::Rsvpe2ei => "RSVPE2EI",
            Self::Scps => "SCPS",
            Self::Sdrp => "SDRP",
            Self::Sixlowpaneth => "SIXLOWPANETH",
            Self::Skipproto => "SKIPPROTO",
            Self::Sscopmce => "SSCOPMCE",
            Self::St2 => "ST2",
            Self::Stt => "STT",
            Self::Swipe => "SWIPE",
            Self::Tcpencap => "TCPENCAP",
            Self::Udpencap => "UDPENCAP",
            Self::Vmtp => "VMTP",
            Self::Vxlangpe => "VXLANGPE",
            Self::Wesp => "WESP",
            Self::Xip => "XIP",
            Self::Xnet => "XNET",
            Self::Cltp => "CLTP",
            Self::Ipxspx => "IPXSPX",
            Self::Xnsspp => "XNSSPP",
            Self::A2s => "A2S",
            Self::Acme => "ACME",
            Self::Acn => "ACN",
            Self::Acse => "ACSE",
            Self::Adb => "ADB",
            Self::Adbcs => "ADBCS",
            Self::Adwin => "ADWIN",
            Self::Aeron => "AERON",
            Self::Aerospike => "AEROSPIKE",
            Self::Aim => "AIM",
            Self::Ajns => "AJNS",
            Self::Ajp13 => "AJP13",
            Self::Alc => "ALC",
            Self::Amp => "AMP",
            Self::Ardrone => "ARDRONE",
            Self::Armagetronad => "ARMAGETRONAD",
            Self::Arubaerm => "ARUBAERM",
            Self::Atnbp => "ATNBP",
            Self::Atsvc => "ATSVC",
            Self::Autosarnm => "AUTOSARNM",
            Self::Ax4000 => "AX4000",
            Self::Banana => "BANANA",
            Self::Beanstalkd => "BEANSTALKD",
            Self::Beegfs => "BEEGFS",
            Self::Bfcp => "BFCP",
            Self::Bitcoin => "BITCOIN",
            Self::Bolt => "BOLT",
            Self::Bootparams => "BOOTPARAMS",
            Self::Brp => "BRP",
            Self::Btdht => "BTDHT",
            Self::Bttracker => "BTTRACKER",
            Self::Btutp => "BTUTP",
            Self::Busmirroring => "BUSMIRRORING",
            Self::Caldav => "CALDAV",
            Self::Caneth => "CANETH",
            Self::Cannelloni => "CANNELLONI",
            Self::Capnp => "CAPNP",
            Self::Carddav => "CARDDAV",
            Self::Cast => "CAST",
            Self::Cattp => "CATTP",
            Self::Cboeboe => "CBOEBOE",
            Self::Ccsds => "CCSDS",
            Self::Cdsclerk => "CDSCLERK",
            Self::Cdssolicit => "CDSSOLICIT",
            Self::Ceph => "CEPH",
            Self::Cfdp => "CFDP",
            Self::Chargen => "CHARGEN",
            Self::Cia3093 => "CIA3093",
            Self::Cigi => "CIGI",
            Self::Clickhouse => "CLICKHOUSE",
            Self::Clusapi => "CLUSAPI",
            Self::Cmip => "CMIP",
            Self::Compstatus => "COMPSTATUS",
            Self::Comsat => "COMSAT",
            Self::Conv => "CONV",
            Self::Corosync => "COROSYNC",
            Self::Cotp => "COTP",
            Self::Cp2179 => "CP2179",
            Self::Crl => "CRL",
            Self::Csta => "CSTA",
            Self::Ctdb => "CTDB",
            Self::Cwids => "CWIDS",
            Self::Dap => "DAP",
            Self::Daytime => "DAYTIME",
            Self::Dblspdisc => "DBLSPDISC",
            Self::Dbus => "DBUS",
            Self::Dcomoxid => "DCOMOXID",
            Self::Ddtp => "DDTP",
            Self::Dectnr => "DECTNR",
            Self::Devp2p => "DEVP2P",
            Self::Dhcpv6bulk => "DHCPV6BULK",
            Self::Dictp => "DICTP",
            Self::Discard => "DISCARD",
            Self::Disp => "DISP",
            Self::Dlt => "DLT",
            Self::Dlt645 => "DLT645",
            Self::Dmrd => "DMRD",
            Self::Dnp3sa => "DNP3SA",
            Self::Dnscrypt => "DNSCRYPT",
            Self::Dnsserverrpc => "DNSSERVERRPC",
            Self::Doirp => "DOIRP",
            Self::Dop => "DOP",
            Self::Doq => "DOQ",
            Self::Dot => "DOT",
            Self::Dpnet => "DPNET",
            Self::Drb => "DRB",
            Self::Drsuapi => "DRSUAPI",
            Self::Dsp => "DSP",
            Self::Dssetup => "DSSETUP",
            Self::Dstar => "DSTAR",
            Self::Dtcpip => "DTCPIP",
            Self::Dtps => "DTPS",
            Self::Dtpt => "DTPT",
            Self::Dubbo => "DUBBO",
            Self::Dvcs => "DVCS",
            Self::Echonetlite => "ECHONETLITE",
            Self::Echoproto => "ECHOPROTO",
            Self::Efsrpc => "EFSRPC",
            Self::Ehs => "EHS",
            Self::Emsmdb => "EMSMDB",
            Self::Epicsca => "EPICSCA",
            Self::Epm => "EPM",
            Self::Epm4 => "EPM4",
            Self::Erldp => "ERLDP",
            Self::Erspanmarker => "ERSPANMARKER",
            Self::Escpos => "ESCPOS",
            Self::Est => "EST",
            Self::Etch => "ETCH",
            Self::Ethdiscv4 => "ETHDISCV4",
            Self::Ethdiscv5 => "ETHDISCV5",
            Self::Eventlog => "EVENTLOG",
            Self::Eventlog6 => "EVENTLOG6",
            Self::Fc00 => "FC00",
            Self::Fcgi => "FCGI",
            Self::Fhir => "FHIR",
            Self::Findnd => "FINDND",
            Self::Finger => "FINGER",
            Self::Fivecolegacy => "FIVECOLEGACY",
            Self::Fixsbe => "FIXSBE",
            Self::Fluentd => "FLUENTD",
            Self::Fmp => "FMP",
            Self::Forces => "FORCES",
            Self::Fortinetsso => "FORTINETSSO",
            Self::Fpmux => "FPMUX",
            Self::Frsapi => "FRSAPI",
            Self::Frsrpc => "FRSRPC",
            Self::Frstrans => "FRSTRANS",
            Self::Fsrvp => "FSRVP",
            Self::Ftam => "FTAM",
            Self::Gdb => "GDB",
            Self::Ged125 => "GED125",
            Self::Gemini => "GEMINI",
            Self::Gift => "GIFT",
            Self::Giop => "GIOP",
            Self::Glustercbk => "GLUSTERCBK",
            Self::Glusterdump => "GLUSTERDUMP",
            Self::Glusterfs => "GLUSTERFS",
            Self::Glusterhnd => "GLUSTERHND",
            Self::Glustermgmt => "GLUSTERMGMT",
            Self::Glusterpmap => "GLUSTERPMAP",
            Self::Gmr1bcch => "GMR1BCCH",
            Self::Gnmi => "GNMI",
            Self::Gopher => "GOPHER",
            Self::Gopherplus => "GOPHERPLUS",
            Self::Gprsllc => "GPRSLLC",
            Self::Gprssndcp => "GPRSSNDCP",
            Self::Gquic => "GQUIC",
            Self::Graphite => "GRAPHITE",
            Self::Graphql => "GRAPHQL",
            Self::Gsmrlp => "GSMRLP",
            Self::Gsmsim => "GSMSIM",
            Self::Gsmtaplapd => "GSMTAPLAPD",
            Self::Gsmtaplog => "GSMTAPLOG",
            Self::Gsup => "GSUP",
            Self::Gvsp => "GVSP",
            Self::H223 => "H223",
            Self::H245 => "H245",
            Self::H501 => "H501",
            Self::Haystack => "HAYSTACK",
            Self::Hcrt => "HCRT",
            Self::Hdfs => "HDFS",
            Self::Hdfsdata => "HDFSDATA",
            Self::Hessian => "HESSIAN",
            Self::Hkp => "HKP",
            Self::Hpfeeds => "HPFEEDS",
            Self::Hpjpl => "HPJPL",
            Self::Hsfz => "HSFZ",
            Self::Hsms => "HSMS",
            Self::Hzlcst => "HZLCST",
            Self::Icep => "ICEP",
            Self::Icpr => "ICPR",
            Self::Idispatch => "IDISPATCH",
            Self::Idn => "IDN",
            Self::Iec101 => "IEC101",
            Self::Iec103 => "IEC103",
            Self::Iec61162450 => "IEC61162450",
            Self::Ieee20305 => "IEEE20305",
            Self::Ieee802154 => "IEEE802154",
            Self::Iexdeep => "IEXDEEP",
            Self::Ifcp => "IFCP",
            Self::Ignite => "IGNITE",
            Self::Influxline => "INFLUXLINE",
            Self::Initshutdown => "INITSHUTDOWN",
            Self::Interlink => "INTERLINK",
            Self::Iperf2 => "IPERF2",
            Self::Iprovclass => "IPROVCLASS",
            Self::Iremotewinspool => "IREMOTEWINSPOOL",
            Self::Iremunknown => "IREMUNKNOWN",
            Self::Iremunknown2 => "IREMUNKNOWN2",
            Self::Iso15118 => "ISO15118",
            Self::Iso8583 => "ISO8583",
            Self::Isystemactivator => "ISYSTEMACTIVATOR",
            Self::Itypeinfo => "ITYPEINFO",
            Self::Iwarpmpa => "IWARPMPA",
            Self::Iwbem => "IWBEM",
            Self::Iwbemcid => "IWBEMCID",
            Self::Iwbemcidx => "IWBEMCIDX",
            Self::Iwbemservices => "IWBEMSERVICES",
            Self::Jgroups => "JGROUPS",
            Self::Jmap => "JMAP",
            Self::Jsonrpc => "JSONRPC",
            Self::Jxta => "JXTA",
            Self::Kdsp => "KDSP",
            Self::Kermit => "KERMIT",
            Self::Klm => "KLM",
            Self::Lapd => "LAPD",
            Self::Lapdm => "LAPDM",
            Self::Laplink => "LAPLINK",
            Self::Lbmr => "LBMR",
            Self::Lbmsrs => "LBMSRS",
            Self::Lbtrm => "LBTRM",
            Self::Lbtru => "LBTRU",
            Self::Lct => "LCT",
            Self::Lg8979 => "LG8979",
            Self::Li5g => "LI5G",
            Self::Libp2p => "LIBP2P",
            Self::Lifx => "LIFX",
            Self::Linxtcp => "LINXTCP",
            Self::Lmtp => "LMTP",
            Self::Loki => "LOKI",
            Self::Lorapktfwd => "LORAPKTFWD",
            Self::Lsarpc => "LSARPC",
            Self::Lsc => "LSC",
            Self::Lsd => "LSD",
            Self::Ltenas => "LTENAS",
            Self::Lterrc => "LTERRC",
            Self::Lterrcudp => "LTERRCUDP",
            Self::M17 => "M17",
            Self::Manolito => "MANOLITO",
            Self::Mapi => "MAPI",
            Self::Mausb => "MAUSB",
            Self::Mbmssync => "MBMSSYNC",
            Self::Mbrtu => "MBRTU",
            Self::Mbus => "MBUS",
            Self::Mdssvc => "MDSSVC",
            Self::Messenger => "MESSENGER",
            Self::Mgmt => "MGMT",
            Self::Miop => "MIOP",
            Self::Mle => "MLE",
            Self::Moldudp => "MOLDUDP",
            Self::Moldudp64 => "MOLDUDP64",
            Self::Monero => "MONERO",
            Self::Mq => "MQ",
            Self::Mqttsn => "MQTTSN",
            Self::Msp => "MSP",
            Self::Msproxy => "MSPROXY",
            Self::Mtconnect => "MTCONNECT",
            Self::Nameserver => "NAMESERVER",
            Self::Nasdaqsoup => "NASDAQSOUP",
            Self::Nats => "NATS",
            Self::Nbrtpmux => "NBRTPMUX",
            Self::Nebula => "NEBULA",
            Self::Netdfs => "NETDFS",
            Self::Netdump => "NETDUMP",
            Self::Netlogon => "NETLOGON",
            Self::Netstat => "NETSTAT",
            Self::Netsync => "NETSYNC",
            Self::Nex => "NEX",
            Self::Nfsacl => "NFSACL",
            Self::Nfsauth => "NFSAUTH",
            Self::Nfsmount => "NFSMOUNT",
            Self::Nisplus => "NISPLUS",
            Self::Nispluscb => "NISPLUSCB",
            Self::Nlm => "NLM",
            Self::Nmea0183 => "NMEA0183",
            Self::Nng => "NNG",
            Self::Nostr => "NOSTR",
            Self::Nsm => "NSM",
            Self::Nspi => "NSPI",
            Self::Ntalk => "NTALK",
            Self::Ntrip => "NTRIP",
            Self::Nxp802154sniffer => "NXP802154SNIFFER",
            Self::Obex => "OBEX",
            Self::Ocfs2 => "OCFS2",
            Self::Ocpi => "OCPI",
            Self::Ocpp => "OCPP",
            Self::Odmr => "ODMR",
            Self::Odoh => "ODOH",
            Self::Oicq => "OICQ",
            Self::Openadr => "OPENADR",
            Self::Opentsdb => "OPENTSDB",
            Self::Openwire => "OPENWIRE",
            Self::Opsi => "OPSI",
            Self::Optommp => "OPTOMMP",
            Self::Osc => "OSC",
            Self::Osdp => "OSDP",
            Self::Osipres => "OSIPRES",
            Self::Osises => "OSISES",
            Self::Osmux => "OSMUX",
            Self::Otlp => "OTLP",
            Self::Ouch => "OUCH",
            Self::Ovsdb => "OVSDB",
            Self::P772 => "P772",
            Self::Pathport => "PATHPORT",
            Self::Pcli => "PCLI",
            Self::Pcnfsd => "PCNFSD",
            Self::Pdc => "PDC",
            Self::Pdutransport => "PDUTRANSPORT",
            Self::Peekremote => "PEEKREMOTE",
            Self::Pktccc => "PKTCCC",
            Self::Pmul => "PMUL",
            Self::Pnp => "PNP",
            Self::Poppassd => "POPPASSD",
            Self::Prometheus => "PROMETHEUS",
            Self::Proxy => "PROXY",
            Self::Pulsar => "PULSAR",
            Self::Qotd => "QOTD",
            Self::Radsec => "RADSEC",
            Self::Rdaclif => "RDACLIF",
            Self::Redbackli => "REDBACKLI",
            Self::Remact => "REMACT",
            Self::Restconf => "RESTCONF",
            Self::Rethinkdb => "RETHINKDB",
            Self::Rexd => "REXD",
            Self::Rexec => "REXEC",
            Self::Rfc1413 => "RFC1413",
            Self::Rfr => "RFR",
            Self::Rftap => "RFTAP",
            Self::Riemann => "RIEMANN",
            Self::Rje => "RJE",
            Self::Ros => "ROS",
            Self::Rpcap => "RPCAP",
            Self::Rpcecho => "RPCECHO",
            Self::Rquota => "RQUOTA",
            Self::Rras => "RRAS",
            Self::Rsacct => "RSACCT",
            Self::Rsmisc => "RSMISC",
            Self::Rsp => "RSP",
            Self::Rspgo => "RSPGO",
            Self::Rsplcy => "RSPLCY",
            Self::Rstat => "RSTAT",
            Self::Rsv => "RSV",
            Self::Rtls => "RTLS",
            Self::Rtse => "RTSE",
            Self::Rudp => "RUDP",
            Self::Rusers => "RUSERS",
            Self::Rwall => "RWALL",
            Self::Rwhois => "RWHOIS",
            Self::Sadmind => "SADMIND",
            Self::Samr => "SAMR",
            Self::Scep => "SCEP",
            Self::Scim => "SCIM",
            Self::Scop => "SCOP",
            Self::Scvp => "SCVP",
            Self::Scylla => "SCYLLA",
            Self::Seedlink => "SEEDLINK",
            Self::Selfm => "SELFM",
            Self::Serf => "SERF",
            Self::Sgimount => "SGIMOUNT",
            Self::Sieve => "SIEVE",
            Self::Simple => "SIMPLE",
            Self::Simulcrypt => "SIMULCRYPT",
            Self::Sixlowpan => "SIXLOWPAN",
            Self::Skype => "SKYPE",
            Self::Slurm => "SLURM",
            Self::Sml => "SML",
            Self::Snpp => "SNPP",
            Self::Soap => "SOAP",
            Self::Socketcand => "SOCKETCAND",
            Self::Solr => "SOLR",
            Self::Soupbintcp => "SOUPBINTCP",
            Self::Spartan => "SPARTAN",
            Self::Spice => "SPICE",
            Self::Spoolss => "SPOOLSS",
            Self::Spray => "SPRAY",
            Self::Sprt => "SPRT",
            Self::Srtcp => "SRTCP",
            Self::Srvsvc => "SRVSVC",
            Self::Sscop => "SSCOP",
            Self::Statnotify => "STATNOTIFY",
            Self::Statsd => "STATSD",
            Self::Stomp => "STOMP",
            Self::Stratumv1 => "STRATUMV1",
            Self::Svcctl => "SVCCTL",
            Self::Syncthing => "SYNCTHING",
            Self::Syslogtls => "SYSLOGTLS",
            Self::Systat => "SYSTAT",
            Self::T124 => "T124",
            Self::T125 => "T125",
            Self::Tacacsudp => "TACACSUDP",
            Self::Tali => "TALI",
            Self::Talk => "TALK",
            Self::Tapi => "TAPI",
            Self::Tarantool => "TARANTOOL",
            Self::Tcpcl => "TCPCL",
            Self::Tcpros => "TCPROS",
            Self::Timeproto => "TIMEPROTO",
            Self::Tor => "TOR",
            Self::Tpkt => "TPKT",
            Self::Trel => "TREL",
            Self::Trksvr => "TRKSVR",
            Self::Tsch => "TSCH",
            Self::Tsdisco => "TSDISCO",
            Self::Tsdns => "TSDNS",
            Self::Tsp => "TSP",
            Self::Turnchannel => "TURNCHANNEL",
            Self::Tuxedo => "TUXEDO",
            Self::Uaudp => "UAUDP",
            Self::Ubdp => "UBDP",
            Self::Udt => "UDT",
            Self::Uhd => "UHD",
            Self::Umtsrrc => "UMTSRRC",
            Self::Unistim => "UNISTIM",
            Self::Usbip => "USBIP",
            Self::Userlog => "USERLOG",
            Self::Uucp => "UUCP",
            Self::Vban => "VBAN",
            Self::Vicp => "VICP",
            Self::Vmwarehb => "VMWAREHB",
            Self::Vrt => "VRT",
            Self::Vsip => "VSIP",
            Self::Vsomeip => "VSOMEIP",
            Self::Vxi11async => "VXI11ASYNC",
            Self::Vxi11core => "VXI11CORE",
            Self::Vxi11intr => "VXI11INTR",
            Self::W1ap => "W1AP",
            Self::Wassp => "WASSP",
            Self::Webdav => "WEBDAV",
            Self::Wimaxmacphy => "WIMAXMACPHY",
            Self::Winreg => "WINREG",
            Self::Witness => "WITNESS",
            Self::Wkssvc => "WKSSVC",
            Self::Wlan => "WLAN",
            Self::Wow => "WOW",
            Self::Wtls => "WTLS",
            Self::X400p1 => "X400P1",
            Self::X400p22 => "X400P22",
            Self::X400p3 => "X400P3",
            Self::X400p7 => "X400P7",
            Self::Xmlrpc => "XMLRPC",
            Self::Xyplex => "XYPLEX",
            Self::Yami => "YAMI",
            Self::Ypbind => "YPBIND",
            Self::Yppasswd => "YPPASSWD",
            Self::Ypserv => "YPSERV",
            Self::Ypxfr => "YPXFR",
            Self::Zbeeaps => "ZBEEAPS",
            Self::Zbeebeacon => "ZBEEBEACON",
            Self::Zbeegp => "ZBEEGP",
            Self::Zbeenwk => "ZBEENWK",
            Self::Zbeezcl => "ZBEEZCL",
            Self::Zbeezdp => "ZBEEZDP",
            Self::Zbipbeacon => "ZBIPBEACON",
            Self::Zenoh => "ZENOH",
            Self::Ziop => "ZIOP",
            Self::Zipkin => "ZIPKIN",
            Self::Zmtp => "ZMTP",
            Self::Zookeeper => "ZOOKEEPER",
            Self::Zpl => "ZPL",
            Self::Zrtp => "ZRTP",
            Self::Zvt => "ZVT",
            Self::Mctp => "MCTP",
            Self::Mctpc => "MCTPC",
            Self::Pldm => "PLDM",
            Self::Spdm => "SPDM",
            Self::Nvmemi => "NVME-MI",
            Self::Ntske => "NTS-KE",
            Self::Bhttp => "BHTTP",
            Self::Ohttp => "OHTTP",
            Self::Masque => "MASQUE",
            Self::Edhoc => "EDHOC",
            Self::Oscore => "OSCORE",
            Self::Cose => "COSE",
            Self::Rdmap => "RDMAP",
            Self::Someipsd => "SOME/IP-SD",
            Self::Uds => "UDS",
            Self::Xcp => "XCP",
            Self::Sgp22 => "SGP.22",
            Self::Sgp32 => "SGP.32",
            Self::Mavlink => "MAVLINK",
            Self::Derp => "DERP",
        }
    }
}

/// Protocol specification holding protocol-specific fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolSpec<'a> {
    /// TCP protocol.
    Tcp,
    /// UDP protocol.
    Udp,
    /// SCTP transport parameters.
    Sctp(SctpParams),
    /// DCCP transport parameters.
    Dccp(DccpSpec),
    /// UDP-Lite transport parameters.
    Udplite(UdpliteSpec),
    /// SNMPv1 protocol.
    Snmp1(Snmp1Spec<'a>),
    /// SNMPv2c protocol.
    Snmp2(Snmp2Spec<'a>),
    /// SNMPv3 protocol.
    Snmp3(Snmp3Spec<'a>),
    /// Address Resolution Protocol.
    Arp(ArpSpec<'a>),
    /// IEEE 802.1Q VLAN specification.
    Vlan(VlanSpec),
    /// IEEE 802.1ad QinQ specification.
    Qinq(QinqSpec),
    /// IEEE 802.1AB Link Layer Discovery Protocol.
    Lldp(LldpSpec<'a>),
    /// IEEE 802.1D Spanning Tree Protocol BPDU.
    Stp(StpSpec<'a>),
    /// IEEE 802.3ad Link Aggregation Control Protocol.
    Lacp(LacpSpec<'a>),
    /// IEEE 802.1X EAPOL protocol.
    Eapol(EapolSpec<'a>),
    /// RFC 3032 MPLS label stack.
    Mpls(MplsSpec),
    /// Cisco Discovery Protocol v2.
    Cdp(CdpSpec<'a>),
    /// ISO/IEC 10589 IS-IS protocol.
    Isis(IsisSpec<'a>),
    /// IEEE 802.1AE MACsec protocol.
    Macsec(MacsecSpec),
    /// IEEE 802.1Qbb Priority Flow Control.
    Pfc(PfcSpec),
    /// RFC 2516 PPPoE protocol.
    Pppoe(PppoeSpec<'a>),
    /// RFC 8300 Network Service Header.
    Nsh(NshSpec),
    /// IEC 61158-6-10 PROFINET protocol.
    Profinet(ProfinetSpec<'a>),
    /// IEC 61850-8-1 GOOSE protocol.
    Goose(GooseSpec<'a>),
    /// IEC 61850-9-2LE Sampled Values protocol.
    Sv(SvSpec<'a>),
    /// IEC 61158-4-12 EtherCAT protocol.
    Ethercat(EthercatSpec<'a>),
    /// IEEE 802.1ag Connectivity Fault Management (CFM) protocol.
    Cfm(CfmSpec<'a>),
    /// RFC 792 / RFC 4443 ICMP protocol.
    Icmp(IcmpSpec<'a>),
    /// RFC 4861 NDP protocol.
    Ndp(NdpSpec<'a>),
    /// RFC 2236 / RFC 3376 IGMP protocol.
    Igmp(IgmpSpec<'a>),
    /// RFC 2710 / RFC 3810 MLD protocol.
    Mld(MldSpec<'a>),
    /// RFC 2784 GRE protocol.
    Gre(GreSpec<'a>),
    /// RFC 7348 VXLAN protocol.
    Vxlan(VxlanSpec<'a>),
    /// RFC 8926 GENEVE protocol.
    Geneve(GeneveSpec<'a>),
    /// RFC 4303 IPsec ESP protocol.
    Ipsec(IpsecSpec<'a>),
    /// RFC 4303 ESP protocol alias.
    Esp(IpsecSpec<'a>),
    /// RFC 4302 IPsec AH protocol.
    Ah(AhSpec<'a>),
    /// RFC 7296 IKEv2 protocol.
    Ikev2(Ikev2Spec<'a>),
    /// WireGuard VPN protocol.
    Wireguard(WireguardSpec<'a>),
    /// RFC 2328 / RFC 5340 OSPF protocol.
    Ospf(OspfSpec<'a>),
    /// RFC 4271 BGP protocol.
    Bgp(BgpSpec<'a>),
    /// RFC 2453 / RFC 2080 RIP protocol.
    Rip(RipSpec<'a>),
    /// RFC 5798 VRRP protocol.
    Vrrp(VrrpSpec<'a>),
    /// RFC 2281 HSRP protocol.
    Hsrp(HsrpSpec<'a>),
    /// RFC 7761 PIM protocol.
    Pim(PimSpec<'a>),
    /// RFC 5880 BFD protocol.
    Bfd(BfdSpec<'a>),
    /// OpenFlow protocol.
    Openflow(OpenflowSpec<'a>),
    /// RFC 2003 / RFC 2473 / RFC 4213 IP-in-IP protocol.
    Ipip(IpipSpec<'a>),
    /// RFC 8754 SRv6 Segment Routing Header.
    Srv6(Srv6Spec<'a>),
    /// ERSPAN Type II & III protocol.
    Erspan(ErspanSpec<'a>),
    /// RFC 2205 / RFC 3209 RSVP protocol.
    Rsvp(RsvpSpec<'a>),
    /// RFC 5036 LDP protocol.
    Ldp(LdpSpec<'a>),
    /// RFC 7854 BMP protocol.
    Bmp(BmpSpec<'a>),
    /// RFC 6810 / RFC 8210 RPKI-RTR protocol.
    Rpkirtr(RpkirtrSpec<'a>),
    /// RFC 2661 / RFC 3931 L2TP protocol.
    L2tp(L2tpSpec<'a>),
    /// RFC 9300 / RFC 9301 LISP protocol.
    Lisp(LispSpec<'a>),
    /// Cisco GLBP protocol.
    Glbp(GlbpSpec<'a>),
    /// 3GPP TS 29.281 GTPv1-U protocol.
    Gtpu(GtpuSpec<'a>),
    /// Enhanced Interior Gateway Routing Protocol (RFC 7868).
    Eigrp(EigrpSpec<'a>),
    /// Path Computation Element Communication Protocol (RFC 5440).
    Pcep(PcepSpec<'a>),
    /// Next Hop Resolution Protocol (RFC 2332).
    Nhrp(NhrpSpec<'a>),
    /// Babel Routing Protocol (RFC 8966).
    Babel(BabelSpec<'a>),
    /// CAPWAP (RFC 5415) wireless control and data tunnel protocol.
    Capwap(CapwapSpec<'a>),
    /// OpenVPN wire protocol.
    Openvpn(OpenvpnSpec<'a>),
    /// RFC 1035 DNS protocol.
    Dns(DnsSpec<'a>),
    /// RFC 6762 mDNS protocol.
    Mdns(DnsSpec<'a>),
    /// DHCP protocol.
    Dhcp(DhcpSpec<'a>),
    /// RFC 5905 NTP protocol.
    Ntp(NtpSpec<'a>),
    /// IEEE 1588 PTP protocol.
    Ptp(PtpSpec<'a>),
    /// RFC 2865 RADIUS protocol.
    Radius(RadiusSpec<'a>),
    /// RFC 8907 TACACS+ protocol.
    Tacacs(TacacsSpec<'a>),
    /// RFC 5424 Syslog protocol.
    Syslog(SyslogSpec<'a>),
    /// NetFlow v5/v9 protocol.
    Netflow(NetflowSpec<'a>),
    /// RFC 7011 IPFIX protocol.
    Ipfix(IpfixSpec<'a>),
    /// sFlow v5 protocol.
    Sflow(SflowSpec<'a>),
    /// RFC 1350 TFTP protocol.
    Tftp(TftpSpec<'a>),
    /// RFC 959 FTP protocol.
    Ftp(FtpSpec<'a>),
    /// RFC 4253 SSH protocol.
    Ssh(SshSpec<'a>),
    /// RFC 854 Telnet protocol.
    Telnet(TelnetSpec<'a>),
    /// RFC 9110 HTTP protocol.
    Http(HttpSpec<'a>),
    /// RFC 9113 HTTP/2 protocol.
    Http2(Http2Spec<'a>),
    /// gRPC protocol.
    Grpc(GrpcSpec<'a>),
    /// RFC 6455 WebSocket protocol.
    Websocket(WebsocketSpec<'a>),
    /// RFC 8446 TLS protocol.
    Tls(TlsSpec<'a>),
    /// RFC 9000 QUIC protocol.
    Quic(QuicSpec<'a>),
    /// RFC 8489 STUN protocol.
    Stun(StunSpec<'a>),
    /// RFC 3261 SIP protocol.
    Sip(SipSpec<'a>),
    /// RFC 3550 RTP protocol.
    Rtp(RtpSpec<'a>),
    /// RFC 7826 RTSP protocol.
    Rtsp(RtspSpec<'a>),
    /// RFC 5321 SMTP protocol.
    Smtp(SmtpSpec<'a>),
    /// RFC 9051 IMAP protocol.
    Imap(ImapSpec<'a>),
    /// RFC 1939 POP3 protocol.
    Pop3(Pop3Spec<'a>),
    /// RFC 4120 Kerberos protocol.
    Kerberos(KerberosSpec<'a>),
    /// RFC 4511 LDAP protocol.
    Ldap(LdapSpec<'a>),
    /// SMB2/3 protocol.
    Smb(SmbSpec<'a>),
    /// RFC 7530 NFS protocol.
    Nfs(NfsSpec<'a>),
    /// Redis RESP protocol.
    Redis(RedisSpec<'a>),
    /// Memcached protocol.
    Memcached(MemcachedSpec<'a>),
    /// MySQL protocol.
    Mysql(MysqlSpec<'a>),
    /// PostgreSQL protocol.
    Postgres(PostgresSpec<'a>),
    /// MQTT protocol.
    Mqtt(MqttSpec<'a>),
    /// RFC 7252 CoAP protocol.
    Coap(CoapSpec<'a>),
    /// AMQP 0-9-1 protocol.
    Amqp(AmqpSpec<'a>),
    /// SSDP protocol.
    Ssdp(SsdpSpec<'a>),
    /// RFC 3912 WHOIS protocol.
    Whois(WhoisSpec<'a>),
    /// Modbus protocol.
    Modbus(ModbusSpec<'a>),
    /// BACnet/IP protocol.
    Bacnet(BacnetSpec<'a>),
    /// IEEE 1815 DNP3 protocol.
    Dnp3(Dnp3Spec<'a>),
    /// Siemens S7comm protocol.
    S7comm(S7commSpec<'a>),
    /// ODVA EtherNet/IP protocol.
    Ethernetip(EthernetipSpec<'a>),
    /// OPC UA protocol.
    Opcua(OpcuaSpec<'a>),
    /// DCE/RPC protocol.
    Dcerpc(DcerpcSpec<'a>),
    /// NTLM over HTTP protocol.
    Ntlm(NtlmSpec<'a>),
    /// Remote Desktop Protocol.
    Rdp(RdpSpec<'a>),
    /// RFC 4795 LLMNR protocol.
    Llmnr(LlmnrSpec<'a>),
    /// RFC 1001 / RFC 1002 NetBIOS Name Service.
    Nbns(NbnsSpec<'a>),
    /// RFC 1928 / RFC 1929 SOCKS v5 protocol.
    Socks(SocksSpec<'a>),
    /// VNC / RFB protocol.
    Vnc(VncSpec<'a>),
    /// RFC 8484 DNS over HTTPS protocol.
    Doh(DohSpec<'a>),
    /// OASIS WS-Discovery protocol.
    Wsdiscovery(WsdiscoverySpec<'a>),
    /// RFC 1459 / RFC 2812 IRC protocol.
    Irc(IrcSpec<'a>),
    /// IEC 60870-5-104 protocol.
    Iec104(Iec104Spec<'a>),
    /// ISO 9506 / IEC 61850 MMS protocol.
    Mms(MmsSpec<'a>),
    /// Siemens S7commPlus protocol.
    S7commplus(S7commplusSpec<'a>),
    /// IEEE C37.118 Synchrophasor protocol.
    Synchrophasor(SynchrophasorSpec<'a>),
    /// HART-IP protocol.
    Hartip(HartipSpec<'a>),
    /// Omron FINS protocol.
    Fins(FinsSpec<'a>),
    /// Mitsubishi MELSEC MC / SLMP protocol.
    Melsec(MelsecSpec<'a>),
    /// AUTOSAR SOME/IP and SOME/IP-SD protocol.
    Someip(SomeipSpec<'a>),
    /// ISO 13400-2 DoIP protocol.
    Doip(DoipSpec<'a>),
    /// ANSI C12.22 / IEEE 1703 protocol.
    C1222(C1222Spec<'a>),
    /// GE-SRTP protocol.
    Gesrtp(GesrtpSpec<'a>),
    /// Emerson ROC Plus protocol.
    Rocplus(RocplusSpec<'a>),
    /// BSAP-IP protocol.
    Bsap(BsapSpec<'a>),
    /// KNXnet/IP protocol.
    Knxnetip(KnxnetipSpec<'a>),
    /// RoCEv2 protocol.
    Rocev2(Rocev2Spec<'a>),
    /// RMCP / IPMI protocol.
    Ipmi(IpmiSpec<'a>),
    /// RFC 5357 / RFC 6038 TWAMP protocol.
    Twamp(TwampSpec<'a>),
    /// RFC 6241 / RFC 6242 NETCONF protocol.
    Netconf(NetconfSpec<'a>),
    /// 3GPP TS 29.274 GTPv2-C protocol.
    Gtpc(GtpcSpec<'a>),
    /// 3GPP TS 29.244 PFCP protocol.
    Pfcp(PfcpSpec<'a>),
    /// RFC 6733 Diameter protocol.
    Diameter(DiameterSpec<'a>),
    /// 3GPP TS 38.413 NGAP protocol.
    Ngap(NgapSpec<'a>),
    /// 3GPP TS 36.413 S1AP protocol.
    S1ap(S1apSpec<'a>),
    /// Microsoft SQL Server MS-TDS protocol.
    Mssql(MssqlSpec<'a>),
    /// Apache Kafka binary protocol.
    Kafka(KafkaSpec<'a>),
    /// MongoDB wire protocol.
    Mongodb(MongodbSpec<'a>),
    /// Oracle TNS protocol.
    Tns(TnsSpec<'a>),
    /// RFC 7143 iSCSI protocol.
    Iscsi(IscsiSpec<'a>),
    /// NVMe/TCP protocol.
    Nvmetcp(NvmetcpSpec<'a>),
    /// RFC 3550 RTCP protocol.
    Rtcp(RtcpSpec<'a>),
    /// RFC 8656 / RFC 5766 TURN protocol.
    Turn(TurnSpec<'a>),
    /// ITU-T H.323 / H.225.0 protocol.
    H323(H323Spec<'a>),
    /// Cisco SCCP protocol.
    Sccp(SccpSpec<'a>),
    /// RFC 3435 MGCP protocol.
    Mgcp(MgcpSpec<'a>),
    /// RFC 6960 OCSP over HTTP protocol.
    Ocsp(OcspSpec<'a>),
    /// RFC 1833 ONC-RPC Portmapper v2 protocol.
    Portmap(PortmapSpec<'a>),
    /// BEP 3 BitTorrent Peer Wire protocol.
    Bittorrent(BittorrentSpec<'a>),
    /// Zabbix protocol specification.
    Zabbix(ZabbixSpec<'a>),
    /// DTLS protocol specification.
    Dtls(DtlsSpec<'a>),
    /// ICAP protocol specification.
    Icap(IcapSpec<'a>),
    /// HSR protocol specification.
    Hsr(HsrSpec),
    /// PRP protocol specification.
    Prp(PrpSpec),
    /// MRP protocol specification.
    Mrp(MrpSpec<'a>),
    /// EPL protocol specification.
    Epl(EplSpec<'a>),
    /// SERCOS III protocol specification.
    Sercosiii(SercosiiiSpec<'a>),
    /// gPTP protocol specification.
    Gptp(GptpSpec<'a>),
    /// R-TAG protocol specification.
    Rtag(RtagSpec),
    /// AVTP protocol specification.
    Avtp(AvtpSpec<'a>),
    /// MKA protocol specification.
    Mka(MkaSpec),
    /// EFM OAM protocol specification.
    Efmoam(EfmoamSpec<'a>),
    /// FCoE protocol specification.
    Fcoe(FcoeSpec),
    /// FIP protocol specification.
    Fip(FipSpec<'a>),
    /// UDLD protocol specification.
    Udld(UdldSpec<'a>),
    /// VTP protocol specification.
    Vtp(VtpSpec<'a>),
    /// DTP protocol specification.
    Dtp(DtpSpec<'a>),
    /// LSP Ping protocol specification.
    Lspping(LsppingSpec<'a>),
    /// Teredo protocol specification.
    Teredo(TeredoSpec),
    /// AMS/ADS protocol specification.
    Ams(AmsSpec<'a>),
    /// RTPS protocol specification.
    Rtps(RtpsSpec<'a>),
    /// DLMS/COSEM protocol specification.
    Dlms(DlmsSpec<'a>),
    /// R-GOOSE protocol specification.
    Rgoose(RgooseSpec<'a>),
    /// PCOM protocol specification.
    Pcom(PcomSpec<'a>),
    /// LonWorks/IP protocol specification.
    Lon(LonSpec<'a>),
    /// ASTERIX protocol specification.
    Asterix(AsterixSpec),
    /// NetBIOS Session Service specification.
    Nbss(NbssSpec<'a>),
    /// NetBIOS Datagram Service specification.
    Nbdgm(NbdgmSpec<'a>),
    /// SMB1/CIFS protocol specification.
    Smb1(Smb1Spec<'a>),
    /// collectd protocol specification.
    Collectd(CollectdSpec<'a>),
    /// AgentX protocol specification.
    Agentx(AgentxSpec<'a>),
    /// kpasswd protocol specification.
    Kpasswd(KpasswdSpec<'a>),
    /// M3UA protocol specification.
    M3ua(M3uaSpec),
    /// SMPP protocol specification.
    Smpp(SmppSpec<'a>),
    /// XnAP protocol specification.
    Xnap(XnapSpec<'a>),
    /// F1AP protocol specification.
    F1ap(F1apSpec<'a>),
    /// E1AP protocol specification.
    E1ap(E1apSpec<'a>),
    /// X2AP protocol specification.
    X2ap(X2apSpec<'a>),
    /// CQL protocol specification.
    Cql(CqlSpec<'a>),
    /// DRDA protocol specification.
    Drda(DrdaSpec<'a>),
    /// 9P2000 protocol specification.
    P9(P9Spec<'a>),
    /// iSNS protocol specification.
    Isns(IsnsSpec<'a>),
    /// SRT protocol specification.
    Srt(SrtSpec<'a>),
    /// PROXY protocol specification.
    Proxyproto(ProxyprotoSpec),
    /// SLP protocol specification.
    Slp(SlpSpec<'a>),
    /// ZEP protocol specification.
    Zep(ZepSpec),
    /// Matter protocol specification.
    Matter(MatterSpec),
    /// IEEE 802.1ah Provider Backbone Bridges (PBB I-TAG) protocol specification.
    Pbb(alloc::boxed::Box<PbbSpec>),
    /// IEEE 802.1BR Bridge Port Extension (E-TAG) protocol specification.
    Etag(alloc::boxed::Box<EtagSpec>),
    /// IETF TRILL (Transparent Interconnection of Lots of Links) protocol specification.
    Trill(alloc::boxed::Box<TrillSpec>),
    /// IEEE 802.1ak/802.1Q Multiple VLAN Registration Protocol protocol specification.
    Mvrp(alloc::boxed::Box<MvrpSpec>),
    /// IEEE 802.1ak/802.1Q Multiple MAC Registration Protocol protocol specification.
    Mmrp(alloc::boxed::Box<MmrpSpec>),
    /// IEEE 802.1Qat Multiple Stream Reservation Protocol protocol specification.
    Mrpmsrp(alloc::boxed::Box<MrpmsrpSpec>),
    /// IEEE 802.1D/802.1Q GARP VLAN Registration Protocol protocol specification.
    Gvrp(alloc::boxed::Box<GvrpSpec>),
    /// IEEE 802.1D GARP Multicast Registration Protocol protocol specification.
    Gmrp(alloc::boxed::Box<GmrpSpec>),
    /// ATA over Ethernet (AoE) protocol specification.
    Aoe(alloc::boxed::Box<AoeSpec>),
    /// HomePlug AV / IEEE 1901 Powerline MME protocol specification.
    Homeplugav(alloc::boxed::Box<HomeplugavSpec>),
    /// HomePlug 1.0 Powerline MAC Management protocol specification.
    Homeplug(alloc::boxed::Box<HomeplugSpec>),
    /// Link Layer Topology Discovery (LLTD) protocol specification.
    Lltd(alloc::boxed::Box<LltdSpec>),
    /// B.A.T.M.A.N. Advanced Layer 2 Mesh (BATADV) protocol specification.
    Batadv(alloc::boxed::Box<BatadvSpec>),
    /// AppleTalk Address Resolution Protocol (AARP) protocol specification.
    Aarp(alloc::boxed::Box<AarpSpec>),
    /// AppleTalk Datagram Delivery Protocol (DDP) protocol specification.
    Ddp(alloc::boxed::Box<DdpSpec>),
    /// Novell Internetwork Packet Exchange (IPX) protocol specification.
    Ipx(alloc::boxed::Box<IpxSpec>),
    /// DECnet Phase IV DNA Routing protocol specification.
    Decdna(alloc::boxed::Box<DecdnaSpec>),
    /// DEC Local Area Transport (LAT) protocol specification.
    Declat(alloc::boxed::Box<DeclatSpec>),
    /// DEC Spanning Tree Protocol (DEC STP) protocol specification.
    Decstp(alloc::boxed::Box<DecstpSpec>),
    /// Banyan VINES IP protocol specification.
    Vinesip(alloc::boxed::Box<VinesipSpec>),
    /// Xerox Network Systems IDP (XNS) protocol specification.
    Xnsidp(alloc::boxed::Box<XnsidpSpec>),
    /// DMTF NC-SI (Network Controller Sideband Interface) protocol specification.
    Ncsi(alloc::boxed::Box<NcsiSpec>),
    /// Realtek Remote Control Protocol (RRCP) protocol specification.
    Rrcp(alloc::boxed::Box<RrcpSpec>),
    /// Realtek Loop Detection Protocol (RLDP) protocol specification.
    Rldp(alloc::boxed::Box<RldpSpec>),
    /// Wake-on-LAN Magic Packet (WoL) protocol specification.
    Wol(alloc::boxed::Box<WolSpec>),
    /// Ethernet Configuration Testing Protocol (LOOP/ECTP) protocol specification.
    Ectp(alloc::boxed::Box<EctpSpec>),
    /// Cisco FabricPath (CFP) protocol specification.
    Cfp(alloc::boxed::Box<CfpSpec>),
    /// Cisco MetaData (TrustSec CMD / SGT) protocol specification.
    Ciscometadata(alloc::boxed::Box<CiscometadataSpec>),
    /// Cisco VN-Tag (IEEE 802.1Qbh) protocol specification.
    Vntag(alloc::boxed::Box<VntagSpec>),
    /// IEEE 802.1Qbg Edge Control Protocol (ECP) protocol specification.
    Ecp(alloc::boxed::Box<EcpSpec>),
    /// ETSI GeoNetworking (ITS-G5 / V2X) protocol specification.
    Gnw(alloc::boxed::Box<GnwSpec>),
    /// Veritas Low Latency Transport (LLT) protocol specification.
    Llt(alloc::boxed::Box<LltSpec>),
    /// IEEE 1905.1a Hybrid Home Networking protocol specification.
    Ieee1905(alloc::boxed::Box<Ieee1905Spec>),
    /// WAVE Short Message Protocol (IEEE 1609.3 WSMP) protocol specification.
    Wsmp(alloc::boxed::Box<WsmpSpec>),
    /// MEF 8 Circuit Emulation Service over Ethernet (CESoETH) protocol specification.
    Cesoeth(alloc::boxed::Box<CesoethSpec>),
    /// Cisco Group Management Protocol (CGMP) protocol specification.
    Cgmp(alloc::boxed::Box<CgmpSpec>),
    /// Cisco Port Aggregation Protocol (PAgP) protocol specification.
    Pagp(alloc::boxed::Box<PagpSpec>),
    /// Extreme Discovery Protocol (EDP) protocol specification.
    Edp(alloc::boxed::Box<EdpSpec<'a>>),
    /// Foundry / Brocade Discovery Protocol (FDP) protocol specification.
    Fdp(alloc::boxed::Box<FdpSpec<'a>>),
    /// Nortel / Avaya Discovery Protocol (SONMP) protocol specification.
    Sonmp(alloc::boxed::Box<SonmpSpec>),
    /// ISO 8473 Connectionless Network Protocol (CLNP) protocol specification.
    Clnp(alloc::boxed::Box<ClnpSpec>),
    /// ISO 9542 End System to Intermediate System (ES-IS) protocol specification.
    Esis(alloc::boxed::Box<EsisSpec>),
    /// RObust Header Compression (ROHC over Ethernet) protocol specification.
    Rohc(alloc::boxed::Box<RohcSpec>),
    /// Cisco Boardwalk Fibre Channel Encapsulation protocol specification.
    Brdwlk(alloc::boxed::Box<BrdwlkSpec>),
    /// Cisco MDS Switch Header (MDSHDR) protocol specification.
    Mdshdr(alloc::boxed::Box<MdshdrSpec>),
    /// MEF 16 Ethernet Local Management Interface (E-LMI) protocol specification.
    Elmi(alloc::boxed::Box<ElmiSpec<'a>>),
    /// IEEE 802.21 Media Independent Handover (MIH) protocol specification.
    Mih(alloc::boxed::Box<MihSpec>),
    /// Cabletron / Enterasys InterSwitch Message Protocol (ISMP) protocol specification.
    Ismp(alloc::boxed::Box<IsmpSpec>),
    /// IBM Remote Program Load (RPL) protocol specification.
    Ibmrpl(alloc::boxed::Box<IbmrplSpec>),
    /// IEEE 802a OUI Extended EtherType protocol specification.
    Ieee802a(alloc::boxed::Box<Ieee802aSpec>),
    /// Broadcom Switch Tag Protocol (BRCM-Tag) protocol specification.
    Brcmtag(alloc::boxed::Box<BrcmtagSpec>),
    /// HyperSCSI (SCSI over Ethernet) protocol specification.
    Hyperscsi(alloc::boxed::Box<HyperscsiSpec>),
    /// EtherIP (Ethernet-within-IP Encapsulation) protocol specification.
    Etherip(alloc::boxed::Box<EtheripSpec>),
    /// MPLS-in-IP Encapsulation protocol specification.
    Mplsinip(alloc::boxed::Box<MplsinipSpec>),
    /// MPLS-in-UDP Encapsulation protocol specification.
    Mplsinudp(alloc::boxed::Box<MplsinudpSpec>),
    /// Ethernet-over-IP (RFC 8986 IP Proto 143) protocol specification.
    Ethoverip(alloc::boxed::Box<EthoveripSpec>),
    /// Pragmatic General Multicast (PGM) protocol specification.
    Pgm(alloc::boxed::Box<PgmSpec>),
    /// Host Identity Protocol v2 (HIP) protocol specification.
    Hip(alloc::boxed::Box<HipSpec>),
    /// Shim6 Level 3 Multihoming Shim Protocol protocol specification.
    Shim6(alloc::boxed::Box<Shim6Spec>),
    /// Mobile IPv6 Mobility Header (MIPv6) protocol specification.
    Mipv6(alloc::boxed::Box<Mipv6Spec>),
    /// Cisco Interior Gateway Routing Protocol (IGRP) protocol specification.
    Igrp(alloc::boxed::Box<IgrpSpec>),
    /// Xpress Transport Protocol 4.0 (XTP) protocol specification.
    Xtp(alloc::boxed::Box<XtpSpec>),
    /// Dynamic Source Routing (DSR) protocol specification.
    Dsr(alloc::boxed::Box<DsrSpec>),
    /// Amateur Radio AX.25 over IP protocol specification.
    Ax25(alloc::boxed::Box<Ax25Spec<'a>>),
    /// IP Payload Compression Protocol (IPComp) protocol specification.
    Ipcomp(alloc::boxed::Box<IpcompSpec>),
    /// Distance Vector Multicast Routing Protocol (DVMRP) protocol specification.
    Dvmrp(alloc::boxed::Box<DvmrpSpec>),
    /// Router-port Group Management Protocol (RGMP) protocol specification.
    Rgmp(alloc::boxed::Box<RgmpSpec>),
    /// Banyan VINES Fragmentation Protocol (FRP) protocol specification.
    Vinesfrp(alloc::boxed::Box<VinesfrpSpec>),
    /// Automatic Multicast Tunneling (AMT) protocol specification.
    Amt(alloc::boxed::Box<AmtSpec>),
    /// Mobile IPv4 Registration (RFC 5944) protocol specification.
    Mip(alloc::boxed::Box<MipSpec>),
    /// Multicast Source Discovery Protocol (MSDP) protocol specification.
    Msdp(alloc::boxed::Box<MsdpSpec>),
    /// Cisco PIM Auto-RP protocol specification.
    Autorp(alloc::boxed::Box<AutorpSpec>),
    /// Ad hoc On-Demand Distance Vector Routing (AODV) protocol specification.
    Aodv(alloc::boxed::Box<AodvSpec>),
    /// Optimized Link State Routing Protocol (OLSR) protocol specification.
    Olsr(alloc::boxed::Box<OlsrSpec>),
    /// Dynamic Link Exchange Protocol (DLEP) protocol specification.
    Dlep(alloc::boxed::Box<DlepSpec<'a>>),
    /// AYIYA (Anything in Anything IPv6 Tunneling) protocol specification.
    Ayiya(alloc::boxed::Box<AyiyaSpec>),
    /// B.A.T.M.A.N. Layer 3 Mesh Routing protocol specification.
    Batman(alloc::boxed::Box<BatmanSpec>),
    /// Access Node Control Protocol (ANCP) protocol specification.
    Ancp(alloc::boxed::Box<AncpSpec>),
    /// Check Point High Availability Protocol (CPHA) protocol specification.
    Cpha(alloc::boxed::Box<CphaSpec>),
    /// Aggregate Server Access Protocol (RSerPool ASAP) protocol specification.
    Asap(alloc::boxed::Box<AsapSpec<'a>>),
    /// Cisco Web Cache Communication Protocol v2 (WCCP) protocol specification.
    Wccp(alloc::boxed::Box<WccpSpec>),
    /// Cisco Wireless LAN Context Control Protocol (WLCCP) protocol specification.
    Wlccp(alloc::boxed::Box<WlccpSpec>),
    /// Juniper Packet Mirror (JMIRROR) protocol specification.
    Jmirror(alloc::boxed::Box<JmirrorSpec>),
    /// MikroTik MAC-Telnet protocol specification.
    Mactelnet(alloc::boxed::Box<MactelnetSpec>),
    /// MikroTik Neighbor Discovery Protocol (MNDP) protocol specification.
    Mndp(alloc::boxed::Box<MndpSpec<'a>>),
    /// Aruba Discovery Protocol (ADP) protocol specification.
    Arubaadp(alloc::boxed::Box<ArubaadpSpec<'a>>),
    /// Aruba Process Application Programming Interface (PAPI) protocol specification.
    Papi(alloc::boxed::Box<PapiSpec>),
    /// DHCP Failover Protocol protocol specification.
    Dhcpfo(alloc::boxed::Box<DhcpfoSpec>),
    /// Port Control Protocol & NAT-PMP (PCP / NAT-PMP) protocol specification.
    Portcontrol(alloc::boxed::Box<PortcontrolSpec>),
    /// Application Configuration Access Protocol (ACAP) protocol specification.
    Acap(alloc::boxed::Box<AcapSpec<'a>>),
    /// AllJoyn Reliable Datagram Protocol (ARDP) protocol specification.
    Ardp(alloc::boxed::Box<ArdpSpec>),
    /// Blocks Extensible Exchange Protocol (BEEP) protocol specification.
    Beep(alloc::boxed::Box<BeepSpec<'a>>),
    /// Canon BJNP Printing/Scanning Protocol protocol specification.
    Bjnp(alloc::boxed::Box<BjnpSpec<'a>>),
    /// Connectionless LDAP (CLDAP) protocol specification.
    Cldap(alloc::boxed::Box<CldapSpec<'a>>),
    /// China Mobile Point-to-Point SMS Protocol (CMPP) protocol specification.
    Cmpp(alloc::boxed::Box<CmppSpec<'a>>),
    /// CVS Password Server Protocol (cvspserver) protocol specification.
    Cvspserver(alloc::boxed::Box<CvspserverSpec<'a>>),
    /// Apache ActiveMQ Artemis Core Protocol protocol specification.
    Artemis(alloc::boxed::Box<ArtemisSpec<'a>>),
    /// ATM over TCP (ATMTCP) protocol specification.
    Atmtcp(alloc::boxed::Box<AtmtcpSpec>),
    /// FOUNDATION Fieldbus HSE protocol specification.
    Ff(alloc::boxed::Box<FfSpec>),
    /// GE Fanuc Ethernet Global Data protocol specification.
    Egd(alloc::boxed::Box<EgdSpec>),
    /// SAIA Ether-S-I/O protocol specification.
    Esio(alloc::boxed::Box<EsioSpec>),
    /// SAIA Ether-S-Bus protocol specification.
    Sbus(alloc::boxed::Box<SbusSpec>),
    /// ELCOM-90 Communication Protocol protocol specification.
    Elcom(alloc::boxed::Box<ElcomSpec<'a>>),
    /// Train Realtime Data Protocol protocol specification.
    Trdp(alloc::boxed::Box<TrdpSpec<'a>>),
    /// Device Level Ring protocol specification.
    Dlr(alloc::boxed::Box<DlrSpec>),
    /// RTnet Real-Time MAC / TDMA protocol specification.
    Rtmac(alloc::boxed::Box<RtmacSpec>),
    /// openSAFETY over UDP protocol specification.
    Opensafetyudp(alloc::boxed::Box<OpensafetyudpSpec>),
    /// Emerson Control Techniques ECMP protocol specification.
    Ecmp(alloc::boxed::Box<EcmpSpec>),
    /// OpenDOF Protocol Stack protocol specification.
    Dof(alloc::boxed::Box<DofSpec>),
    /// Dearborn Group Gryphon Protocol protocol specification.
    Gryphon(alloc::boxed::Box<GryphonSpec>),
    /// Siemens SINEC H1 Protocol protocol specification.
    H1(alloc::boxed::Box<H1Spec>),
    /// Data Link SWitching protocol specification.
    Dlsw(alloc::boxed::Box<DlswSpec>),
    /// Endpoint Handlespace Redundancy Protocol protocol specification.
    Enrp(alloc::boxed::Box<EnrpSpec>),
    /// Linux Distributed Lock Manager v3 protocol specification.
    Dlm3(alloc::boxed::Box<Dlm3Spec>),
    /// Firebird SQL Database Remote Protocol protocol specification.
    Gdsdb(alloc::boxed::Box<GdsdbSpec<'a>>),
    /// Elasticsearch Binary Transport protocol specification.
    Elasticsearch(alloc::boxed::Box<ElasticsearchSpec<'a>>),
    /// Erlang Port Mapper Daemon protocol specification.
    Epmd(alloc::boxed::Box<EpmdSpec<'a>>),
    /// Wi-Fi Device Provisioning Protocol protocol specification.
    Dpp(alloc::boxed::Box<DppSpec<'a>>),
    /// Gadu-Gadu IM Protocol protocol specification.
    Gadugadu(alloc::boxed::Box<GadugaduSpec<'a>>),
    /// Gnutella P2P Protocol protocol specification.
    Gnutella(alloc::boxed::Box<GnutellaSpec<'a>>),
    /// MTP2 Peer-to-Peer Adaptation Layer protocol specification.
    M2pa(alloc::boxed::Box<M2paSpec>),
    /// MTP2 User Adaptation Layer protocol specification.
    M2ua(alloc::boxed::Box<M2uaSpec<'a>>),
    /// SCCP User Adaptation Layer protocol specification.
    Sua(alloc::boxed::Box<SuaSpec<'a>>),
    /// ISDN Q.921-User Adaptation Layer protocol specification.
    Iua(alloc::boxed::Box<IuaSpec<'a>>),
    /// V5.2-User Adaptation Layer protocol specification.
    V5ua(alloc::boxed::Box<V5uaSpec<'a>>),
    /// DPNSS/DASS2-User Adaptation Layer protocol specification.
    Dua(alloc::boxed::Box<DuaSpec<'a>>),
    /// Bearer Independent Call Control protocol specification.
    Bicc(alloc::boxed::Box<BiccSpec>),
    /// Home Node B Application Part protocol specification.
    Hnbap(alloc::boxed::Box<HnbapSpec<'a>>),
    /// RANAP User Adaptation protocol specification.
    Rua(alloc::boxed::Box<RuaSpec<'a>>),
    /// SBc Application Part protocol specification.
    Sbcap(alloc::boxed::Box<SbcapSpec<'a>>),
    /// Service Area Broadcast Protocol protocol specification.
    Sabp(alloc::boxed::Box<SabpSpec<'a>>),
    /// LTE eMBMS M2 Application Protocol protocol specification.
    M2ap(alloc::boxed::Box<M2apSpec<'a>>),
    /// LTE eMBMS M3 Application Protocol protocol specification.
    M3ap(alloc::boxed::Box<M3apSpec<'a>>),
    /// LCS Application Protocol protocol specification.
    Lcsap(alloc::boxed::Box<LcsapSpec<'a>>),
    /// UMTS Node B Application Part protocol specification.
    Nbap(alloc::boxed::Box<NbapSpec<'a>>),
    /// O-RAN E2 Application Protocol protocol specification.
    E2ap(alloc::boxed::Box<E2apSpec<'a>>),
    /// SGs Application Part protocol specification.
    Sgsap(alloc::boxed::Box<SgsapSpec<'a>>),
    /// evolved Common Public Radio Interface protocol specification.
    Ecpri(alloc::boxed::Box<EcpriSpec>),
    /// GPRS Tunneling Protocol Prime protocol specification.
    Gtpprime(alloc::boxed::Box<GtpprimeSpec>),
    /// GPRS Network Service protocol specification.
    Gprsns(alloc::boxed::Box<GprsnsSpec>),
    /// Osmocom ip.access A-bis Multiplex protocol specification.
    Gsmipa(alloc::boxed::Box<GsmipaSpec<'a>>),
    /// GSM Radiotap UDP Encapsulation protocol specification.
    Gsmtap(alloc::boxed::Box<GsmtapSpec>),
    /// Cell Broadcast Service Protocol protocol specification.
    Cbsp(alloc::boxed::Box<CbspSpec>),
    /// Unlicensed Mobile Access (GAN) protocol specification.
    Uma(alloc::boxed::Box<UmaSpec>),
    /// 3GPP2 A11 Signaling protocol specification.
    A11(alloc::boxed::Box<A11Spec>),
    /// 3GPP2 A21 Signaling protocol specification.
    A21(alloc::boxed::Box<A21Spec>),
    /// WiMAX ASN Control Plane protocol specification.
    Wimaxasncp(alloc::boxed::Box<WimaxasncpSpec>),
    /// Mitel DECT RFP/OMM Control protocol specification.
    Dectmitelrfp(alloc::boxed::Box<DectmitelrfpSpec>),
    /// OMA UserPlane Location Protocol (SUPL) protocol specification.
    Ulp(alloc::boxed::Box<UlpSpec<'a>>),
    /// OMA Internal Location Protocol protocol specification.
    Ilp(alloc::boxed::Box<IlpSpec>),
    /// Signaling Compression (RFC 3320) protocol specification.
    Sigcomp(alloc::boxed::Box<SigcompSpec>),
    /// EMI/UCP SMSC Protocol protocol specification.
    Ucp(alloc::boxed::Box<UcpSpec<'a>>),
    /// Nokia CIMD SMSC Protocol protocol specification.
    Cimd(alloc::boxed::Box<CimdSpec<'a>>),
    /// AudioCodes Debug Recording Trace protocol specification.
    Acdr(alloc::boxed::Box<AcdrSpec>),
    /// WAP Wireless Session Protocol protocol specification.
    Wsp(alloc::boxed::Box<WspSpec<'a>>),
    /// WAP Wireless Transaction Protocol protocol specification.
    Wtp(alloc::boxed::Box<WtpSpec<'a>>),
    /// MEGACO / H.248 Text Encoding protocol specification.
    Megaco(alloc::boxed::Box<MegacoSpec<'a>>),
    /// H.248 / MEGACO Binary BER Encoding protocol specification.
    H248(alloc::boxed::Box<H248Spec<'a>>),
    /// Inter-Asterisk eXchange v2 protocol specification.
    Iax2(alloc::boxed::Box<Iax2Spec>),
    /// Common Open Policy Service protocol specification.
    Cops(alloc::boxed::Box<CopsSpec>),
    /// Message Session Relay Protocol protocol specification.
    Msrp(alloc::boxed::Box<MsrpSpec<'a>>),
    /// Media Resource Control Protocol v2 protocol specification.
    Mrcpv2(alloc::boxed::Box<Mrcpv2Spec<'a>>),
    /// Sippy RTPproxy Control Protocol protocol specification.
    Rtpproxy(alloc::boxed::Box<RtpproxySpec<'a>>),
    /// IP Device Control (SS7 over IP) protocol specification.
    Ipdc(alloc::boxed::Box<IpdcSpec>),
    /// Internet Protocol Detail Record (IPDR/SP) protocol specification.
    Ipdr(alloc::boxed::Box<IpdrSpec>),
    /// Link Management Protocol (GMPLS) protocol specification.
    Lmp(alloc::boxed::Box<LmpSpec>),
    /// IEEE 802.11F Inter-Access-Point Protocol protocol specification.
    Iapp(alloc::boxed::Box<IappSpec>),
    /// Lightweight Access Point Protocol protocol specification.
    Lwapp(alloc::boxed::Box<LwappSpec>),
    /// PacketCable Key Management protocol specification.
    Pktc(alloc::boxed::Box<PktcSpec>),
    /// PacketCable MTA FQDN Exchange protocol specification.
    Pktcmtafqdn(alloc::boxed::Box<PktcmtafqdnSpec<'a>>),
    /// ITU-T Q.931 over SCTP protocol specification.
    Q931(alloc::boxed::Box<Q931Spec>),
    /// WebRTC DataChannel Establishment Protocol protocol specification.
    Rtcdc(alloc::boxed::Box<RtcdcSpec<'a>>),
    /// Realm Specific IP Protocol protocol specification.
    Realmrsip(alloc::boxed::Box<RealmrsipSpec>),
    /// Harman HiQnet Pro-Audio Control protocol specification.
    Hiqnet(alloc::boxed::Box<HiqnetSpec>),
    /// Internet Cache Protocol protocol specification.
    Icp(alloc::boxed::Box<IcpSpec<'a>>),
    /// iPerf3 Speed Test Control protocol specification.
    Iperf3(alloc::boxed::Box<Iperf3Spec<'a>>),
    /// Linux IPVS Sync Daemon protocol specification.
    Ipvs(alloc::boxed::Box<IpvsSpec>),
    /// Java Debug Wire Protocol protocol specification.
    Jdwp(alloc::boxed::Box<JdwpSpec>),
    /// Kontiki Delivery Protocol protocol specification.
    Kdp(alloc::boxed::Box<KdpSpec<'a>>),
    /// Kerberized Internet Negotiation of Key protocol specification.
    Kink(alloc::boxed::Box<KinkSpec>),
    /// Kismet Client/Server Protocol protocol specification.
    Kismet(alloc::boxed::Box<KismetSpec<'a>>),
    /// kNet Binary Networking Protocol protocol specification.
    Knet(alloc::boxed::Box<KnetSpec>),
    /// Kerberos Version 4 protocol specification.
    Krb4(alloc::boxed::Box<Krb4Spec<'a>>),
    /// Kyoto Tycoon Binary Protocol protocol specification.
    Kt(alloc::boxed::Box<KtSpec<'a>>),
    /// EPCglobal Low Level Reader Protocol protocol specification.
    Llrp(alloc::boxed::Box<LlrpSpec>),
    /// ATSC 3.0 Low Level Signalling protocol specification.
    Lls(alloc::boxed::Box<LlsSpec<'a>>),
    /// BIND9 Lightweight Resolver protocol specification.
    Lwres(alloc::boxed::Box<LwresSpec<'a>>),
    /// Art-Net (DMX512 over UDP) protocol specification.
    Artnet(alloc::boxed::Box<ArtnetSpec<'a>>),
    /// ASAM Capture Module Protocol (CMP) protocol specification.
    Asamcmp(alloc::boxed::Box<AsamcmpSpec<'a>>),
    /// Technica Engineering Capture Module Protocol (TECMP) protocol specification.
    Tecmp(alloc::boxed::Box<TecmpSpec<'a>>),
    /// SICK CoLA A (ASCII Sensor Command Language) protocol specification.
    Sickcolaa(alloc::boxed::Box<SickcolaaSpec<'a>>),
    /// SICK CoLA B (Binary Sensor Command Language) protocol specification.
    Sickcolab(alloc::boxed::Box<SickcolabSpec<'a>>),
    /// DJI UAV Drone Control Protocol protocol specification.
    Djiuav(alloc::boxed::Box<DjiuavSpec>),
    /// Distributed Interactive Simulation (DIS) protocol specification.
    Dis(alloc::boxed::Box<DisSpec<'a>>),
    /// GigE Vision Control Protocol (GVCP) protocol specification.
    Gvcp(alloc::boxed::Box<GvcpSpec<'a>>),
    /// High-Speed LAN Instrument Protocol (HiSLIP) protocol specification.
    Hislip(alloc::boxed::Box<HislipSpec<'a>>),
    /// S101 (Ember+ Broadcast Control Framing) protocol specification.
    S101(alloc::boxed::Box<S101Spec<'a>>),
    /// STANAG 5066 SIS Layer protocol specification.
    S5066sis(alloc::boxed::Box<S5066sisSpec<'a>>),
    /// DTN Bundle Protocol v6 protocol specification.
    Bpv6(alloc::boxed::Box<Bpv6Spec<'a>>),
    /// DTN Bundle Protocol v7 protocol specification.
    Bpv7(alloc::boxed::Box<Bpv7Spec<'a>>),
    /// Licklider Transmission Protocol (LTP) protocol specification.
    Ltp(alloc::boxed::Box<LtpSpec<'a>>),
    /// Session Announcement Protocol (SAP/SDP) protocol specification.
    Sap(alloc::boxed::Box<SapSpec<'a>>),
    /// TTEthernet (SAE AS6802 Protocol Control Frame) protocol specification.
    Tte(alloc::boxed::Box<TteSpec<'a>>),
    /// Direct Message Profile (STANAG 4406 Annex E) protocol specification.
    Dmp(alloc::boxed::Box<DmpSpec<'a>>),
    /// Flight Message Transfer Protocol (FMTP) protocol specification.
    Fmtp(alloc::boxed::Box<FmtpSpec<'a>>),
    /// Real-Time Messaging Protocol (RTMP) protocol specification.
    Rtmp(alloc::boxed::Box<RtmpSpec<'a>>),
    /// ENTTEC DMX-over-Ethernet (ESP) protocol specification.
    Enttec(alloc::boxed::Box<EnttecSpec<'a>>),
    /// Open Control Protocol (OCP.1 / AES70) protocol specification.
    Ocp1(alloc::boxed::Box<Ocp1Spec<'a>>),
    /// Apple Network-MIDI Session Protocol (RTP-MIDI) protocol specification.
    Applemidi(alloc::boxed::Box<ApplemidiSpec<'a>>),
    /// ETSI DVB-IPDC ESG Bootstrap protocol specification.
    Dvbipdc(alloc::boxed::Box<DvbipdcSpec>),
    /// Lenbrook Service Discovery Protocol (LSDP) protocol specification.
    Lsdp(alloc::boxed::Box<LsdpSpec<'a>>),
    /// MPEG-2 Transport Stream (ISO/IEC 13818-1) protocol specification.
    Mp2t(alloc::boxed::Box<Mp2tSpec>),
    /// MPEG DSM-CC (Digital Storage Media Command & Control) protocol specification.
    Dsmcc(alloc::boxed::Box<DsmccSpec>),
    /// Picture Transfer Protocol over IP (PTP/IP) protocol specification.
    Ptpip(alloc::boxed::Box<PtpipSpec<'a>>),
    /// IEEE 802.3ad Link Aggregation Marker Protocol protocol specification.
    Lacpmarker(alloc::boxed::Box<LacpmarkerSpec<'a>>),
    /// IEEE 802.3 Organization Specific Slow Protocol (OSSP) protocol specification.
    Ossp(alloc::boxed::Box<OsspSpec>),
    /// IEEE 802.3 MAC Control (PAUSE) protocol specification.
    Macc(alloc::boxed::Box<MaccSpec<'a>>),
    /// Microsoft Network Load Balancing (NLB) Heartbeat protocol specification.
    Msnlb(alloc::boxed::Box<MsnlbSpec<'a>>),
    /// Multimedia Internet KEYing (MIKEY) protocol specification.
    Mikey(alloc::boxed::Box<MikeySpec<'a>>),
    /// Media Independent Network Transport (MINT) protocol specification.
    Mint(alloc::boxed::Box<MintSpec>),
    /// Microsoft Media Server Protocol (MMS) protocol specification.
    Msmms(alloc::boxed::Box<MsmmsSpec>),
    /// MSN Messenger Service (MSNP) protocol specification.
    Msnms(alloc::boxed::Box<MsnmsSpec<'a>>),
    /// Nano Cryptocurrency P2P Protocol protocol specification.
    Nano(alloc::boxed::Box<NanoSpec<'a>>),
    /// .NET Message Framing Protocol (NMF / MC-NMF) protocol specification.
    Nmf(alloc::boxed::Box<NmfSpec<'a>>),
    /// 3Com Network Jack (NJ200) protocol specification.
    Njack(alloc::boxed::Box<NjackSpec<'a>>),
    /// ISC OMAPI (Object Management API) protocol specification.
    Omapi(alloc::boxed::Box<OmapiSpec<'a>>),
    /// RFC 5444 PacketBB (MANET Generalized Packet/Message Format) protocol specification.
    Packetbb(alloc::boxed::Box<PacketbbSpec<'a>>),
    /// PANA (Protocol for Carrying Authentication for Network Access) protocol specification.
    Pana(alloc::boxed::Box<PanaSpec<'a>>),
    /// Performance Co-Pilot Daemon (PCP pmcd) protocol specification.
    Pmcd(alloc::boxed::Box<PmcdSpec<'a>>),
    /// Performance Co-Pilot Proxy (pmproxy) protocol specification.
    Pmproxy(alloc::boxed::Box<PmproxySpec<'a>>),
    /// Point-to-Point Tunneling Protocol (PPTP) protocol specification.
    Pptp(alloc::boxed::Box<PptpSpec<'a>>),
    /// Financial Information eXchange (FIX) protocol specification.
    Fix(alloc::boxed::Box<FixSpec<'a>>),
    /// Deutsche Börse Enhanced Cash Trading Interface 10.0 (XTI) protocol specification.
    Xti(alloc::boxed::Box<XtiSpec>),
    /// SAP Network Interface (SAP NI) protocol specification.
    Sapni(alloc::boxed::Box<SapniSpec<'a>>),
    /// SAP Diag Protocol (SAP GUI) protocol specification.
    Sapdiag(alloc::boxed::Box<SapdiagSpec>),
    /// SAP Internet Graphic Server (SAP IGS) protocol specification.
    Sapigs(alloc::boxed::Box<SapigsSpec<'a>>),
    /// SAP RFC / Gateway Protocol protocol specification.
    Saprfc(alloc::boxed::Box<SaprfcSpec<'a>>),
    /// SAP HANA SQL Command Network Protocol protocol specification.
    Saphdb(alloc::boxed::Box<SaphdbSpec>),
    /// Network Data Management Protocol (NDMP) protocol specification.
    Ndmp(alloc::boxed::Box<NdmpSpec<'a>>),
    /// Network Block Device (NBD) protocol specification.
    Nbd(alloc::boxed::Box<NbdSpec<'a>>),
    /// Apple Data Stream Interface (DSI) protocol specification.
    Dsi(alloc::boxed::Box<DsiSpec>),
    /// Apple Filing Protocol (AFP over DSI) protocol specification.
    Afp(alloc::boxed::Box<AfpSpec>),
    /// NetWare Core Protocol (NCP over TCP) protocol specification.
    Ncp(alloc::boxed::Box<NcpSpec<'a>>),
    /// RSYNC File Synchroniser Protocol protocol specification.
    Rsync(alloc::boxed::Box<RsyncSpec<'a>>),
    /// Git Smart Protocol (git://) protocol specification.
    Git(alloc::boxed::Box<GitSpec<'a>>),
    /// distcc Distributed Compiler Protocol protocol specification.
    Distcc(alloc::boxed::Box<DistccSpec<'a>>),
    /// Bazaar Smart Protocol protocol specification.
    Bzr(alloc::boxed::Box<BzrSpec<'a>>),
    /// AFS/Rx RPC Protocol protocol specification.
    Rx(alloc::boxed::Box<RxSpec>),
    /// Andrew File System (AFS over Rx) protocol specification.
    Afs(alloc::boxed::Box<AfsSpec>),
    /// UFTP v4 Multicast File Transfer protocol specification.
    Uftp4(alloc::boxed::Box<Uftp4Spec>),
    /// UFTP v5 Multicast File Transfer protocol specification.
    Uftp5(alloc::boxed::Box<Uftp5Spec>),
    /// Dropbox LAN Sync Protocol protocol specification.
    Dblsp(alloc::boxed::Box<DblspSpec>),
    /// Intel Omni-Path Fabric Executive Header protocol specification.
    Opafe(alloc::boxed::Box<OpafeSpec>),
    /// DICOM Upper Layer Protocol protocol specification.
    Dicom(alloc::boxed::Box<DicomSpec<'a>>),
    /// Health Level Seven v2.x (HL7 over MLLP) protocol specification.
    Hl7(alloc::boxed::Box<Hl7Spec<'a>>),
    /// Internet Printing Protocol (IPP v2.0) protocol specification.
    Ipp(alloc::boxed::Box<IppSpec<'a>>),
    /// CUPS Browsing Protocol protocol specification.
    Cups(alloc::boxed::Box<CupsSpec<'a>>),
    /// Line Printer Daemon Protocol (LPD/LPR) protocol specification.
    Lpd(alloc::boxed::Box<LpdSpec<'a>>),
    /// Novell Distributed Print System (NDPS) protocol specification.
    Ndps(alloc::boxed::Box<NdpsSpec>),
    /// Scanner Access Now Easy (SANE Network) protocol specification.
    Sane(alloc::boxed::Box<SaneSpec<'a>>),
    /// UDP Remote Desktop Protocol (RDP-UDP) protocol specification.
    Rdpudp(alloc::boxed::Box<RdpudpSpec>),
    /// Real Data Transport (RDT) protocol specification.
    Rdt(alloc::boxed::Box<RdtSpec>),
    /// RELOAD Framing Protocol (RFC 6940) protocol specification.
    Reloadframing(alloc::boxed::Box<ReloadframingSpec>),
    /// SNMP Multiplex Protocol (SMUX) protocol specification.
    Smux(alloc::boxed::Box<SmuxSpec<'a>>),
    /// SPDY Framing Protocol (v3) protocol specification.
    Spdy(alloc::boxed::Box<SpdySpec>),
    /// Trapeze Access Point Access Protocol (TAPA) protocol specification.
    Tapa(alloc::boxed::Box<TapaSpec>),
    /// Transparent Inter Process Communication (TIPC) protocol specification.
    Tipc(alloc::boxed::Box<TipcSpec>),
    /// TiVoConnect Discovery Protocol protocol specification.
    Tivoconnect(alloc::boxed::Box<TivoconnectSpec<'a>>),
    /// Alteon Transparent Proxy Cache Protocol (TPCP) protocol specification.
    Tpcp(alloc::boxed::Box<TpcpSpec>),
    /// TPM 2.0 Command/Response Protocol protocol specification.
    Tpm(alloc::boxed::Box<TpmSpec>),
    /// Tazmen Sniffer Protocol (TZSP) protocol specification.
    Tzsp(alloc::boxed::Box<TzspSpec>),
    /// Gearman Job Server Protocol protocol specification.
    Gearman(alloc::boxed::Box<GearmanSpec<'a>>),
    /// Couchbase Binary Protocol (Memcached Extended) protocol specification.
    Couchbase(alloc::boxed::Box<CouchbaseSpec<'a>>),
    /// Java Remote Method Invocation (JRMI) protocol specification.
    Rmi(alloc::boxed::Box<RmiSpec<'a>>),
    /// eXtensible Messaging Client Protocol (XMCP) protocol specification.
    Xmcp(alloc::boxed::Box<XmcpSpec<'a>>),
    /// Quagga / FRRouting Zebra Protocol (ZAPI) protocol specification.
    Zebra(alloc::boxed::Box<ZebraSpec<'a>>),
    /// Apache Thrift Binary Protocol protocol specification.
    Thrift(alloc::boxed::Box<ThriftSpec<'a>>),
    /// Apache Tribes Heartbeat Protocol protocol specification.
    Ath(alloc::boxed::Box<AthSpec<'a>>),
    /// Certificate Management Protocol (PKIX-CMP) protocol specification.
    Cmp(alloc::boxed::Box<CmpSpec<'a>>),
    /// PKIX Time-Stamp Protocol (TSP) protocol specification.
    Pkixtsp(alloc::boxed::Box<PkixtspSpec<'a>>),
    /// Extensible Messaging and Presence Protocol (XMPP) protocol specification.
    Xmpp(alloc::boxed::Box<XmppSpec<'a>>),
    /// Network News Transfer Protocol (NNTP) protocol specification.
    Nntp(alloc::boxed::Box<NntpSpec<'a>>),
    /// Roughtime Cryptographic Time Synchronization protocol specification.
    Roughtime(alloc::boxed::Box<RoughtimeSpec<'a>>),
    /// Sebek Kernel Data Capture Protocol v3 protocol specification.
    Sebek(alloc::boxed::Box<SebekSpec<'a>>),
    /// X.519 Internet Directly Mapped Protocol (IDMP) protocol specification.
    Idmp(alloc::boxed::Box<IdmpSpec<'a>>),
    /// WINS Replication Protocol protocol specification.
    Winsrepl(alloc::boxed::Box<WinsreplSpec<'a>>),
    /// Distributed Checksum Clearinghouse Protocol (DCC) protocol specification.
    Dcc(alloc::boxed::Box<DccSpec<'a>>),
    /// ICQ Classic UDP Protocol protocol specification.
    Icq(alloc::boxed::Box<IcqSpec<'a>>),
    /// Lotus / HCL Sametime Protocol protocol specification.
    Sametime(alloc::boxed::Box<SametimeSpec<'a>>),
    /// Yahoo! Messenger Protocol (YMSG) protocol specification.
    Ymsg(alloc::boxed::Box<YmsgSpec<'a>>),
    /// TP-Link Kasa Smart Home Protocol protocol specification.
    Tplinksmarthome(alloc::boxed::Box<TplinksmarthomeSpec<'a>>),
    /// Tinkerforge Low-Level Protocol (TFP) protocol specification.
    Tfp(alloc::boxed::Box<TfpSpec>),
    /// SliMP3 / Squeezebox Streaming Protocol protocol specification.
    Slimp3(alloc::boxed::Box<Slimp3Spec<'a>>),
    /// Roco Z21 LAN Digital Command Control Protocol protocol specification.
    Z21(alloc::boxed::Box<Z21Spec>),
    /// X Display Manager Control Protocol (XDMCP) protocol specification.
    Xdmcp(alloc::boxed::Box<XdmcpSpec<'a>>),
    /// X Window System Protocol v11 (X11) protocol specification.
    X11(alloc::boxed::Box<X11Spec<'a>>),
    /// BSD Remote Login Protocol (rlogin) protocol specification.
    Rlogin(alloc::boxed::Box<RloginSpec<'a>>),
    /// BSD Remote Shell Protocol (rsh) protocol specification.
    Rsh(alloc::boxed::Box<RshSpec<'a>>),
    /// BSD Remote Who Protocol (rwho) protocol specification.
    Who(alloc::boxed::Box<WhoSpec<'a>>),
    /// ANSI/NISO Z39.50 Information Retrieval Protocol protocol specification.
    Z3950(alloc::boxed::Box<Z3950Spec<'a>>),
    /// X.25 over TCP (XOT) protocol specification.
    Xot(alloc::boxed::Box<XotSpec>),
    /// RakNet / Minecraft Bedrock UDP Protocol protocol specification.
    Raknet(alloc::boxed::Box<RaknetSpec<'a>>),
    /// Quake 1 Network Protocol protocol specification.
    Quake(alloc::boxed::Box<QuakeSpec<'a>>),
    /// Quake II Network Protocol protocol specification.
    Quake2(alloc::boxed::Box<Quake2Spec<'a>>),
    /// Quake III Arena Network Protocol protocol specification.
    Quake3(alloc::boxed::Box<Quake3Spec<'a>>),
    /// QuakeWorld Network Protocol protocol specification.
    Quakeworld(alloc::boxed::Box<QuakeworldSpec<'a>>),
    /// Steam In-Home Streaming Discovery Protocol protocol specification.
    Steamihsdiscovery(alloc::boxed::Box<SteamihsdiscoverySpec<'a>>),
    /// Tibia MMORPG Protocol protocol specification.
    Tibia(alloc::boxed::Box<TibiaSpec<'a>>),
    /// TeamSpeak 2 Voice Protocol protocol specification.
    Ts2(alloc::boxed::Box<Ts2Spec<'a>>),
    /// Synergy / Barrier KVM Sharing Protocol protocol specification.
    Synergy(alloc::boxed::Box<SynergySpec<'a>>),
    /// TETRA Digital Radio Protocol (UDP) protocol specification.
    Tetra(alloc::boxed::Box<TetraSpec>),
    /// eDonkey2000 / eMule P2P Protocol protocol specification.
    Edonkey(alloc::boxed::Box<EdonkeySpec<'a>>),
    /// SoulSeek P2P Protocol protocol specification.
    Slsk(alloc::boxed::Box<SlskSpec<'a>>),
    /// IEEE 1722 ACF CAN protocol specification.
    Acfcan(alloc::boxed::Box<AcfcanSpec>),
    /// IEEE 1722 ACF CAN Brief protocol specification.
    Acfcanbrief(alloc::boxed::Box<AcfcanbriefSpec>),
    /// IEEE 1722 ACF FlexRay protocol specification.
    Acfflexray(alloc::boxed::Box<AcfflexraySpec>),
    /// IEEE 1722 ACF LIN protocol specification.
    Acflin(alloc::boxed::Box<AcflinSpec>),
    /// IEEE 1722 ACF MOST protocol specification.
    Acfmost(alloc::boxed::Box<AcfmostSpec>),
    /// IEEE 1722 ACF Parallel protocol specification.
    Acfparallel(alloc::boxed::Box<AcfparallelSpec>),
    /// IEEE 1722 ACF Sensor protocol specification.
    Acfsensor(alloc::boxed::Box<AcfsensorSpec>),
    /// IEEE 1722 ACF Sensor Brief protocol specification.
    Acfsensorbrief(alloc::boxed::Box<AcfsensorbriefSpec>),
    /// IEEE 1722 ACF Serial protocol specification.
    Acfserial(alloc::boxed::Box<AcfserialSpec>),
    /// PPP AppleTalk Control Protocol protocol specification.
    Atcp(alloc::boxed::Box<AtcpSpec>),
    /// IEEE 1722.1 AVDECC Control Management (ACMP) protocol specification.
    Avdeccacmp(alloc::boxed::Box<AvdeccacmpSpec>),
    /// IEEE 1722.1 AVDECC Discovery (ADP) protocol specification.
    Avdeccadp(alloc::boxed::Box<AvdeccadpSpec>),
    /// IEEE 1722.1 AVDECC Control (AECP) protocol specification.
    Avdeccaecp(alloc::boxed::Box<AvdeccaecpSpec>),
    /// Arista Vendor Specific Protocol protocol specification.
    Avsp(alloc::boxed::Box<AvspSpec>),
    /// PPP Bandwidth Allocation Control Protocol protocol specification.
    Bacp(alloc::boxed::Box<BacpSpec>),
    /// PPP Bandwidth Allocation Protocol protocol specification.
    Bap(alloc::boxed::Box<BapSpec>),
    /// PPP Bridging Control Protocol Bridged PDU protocol specification.
    Bcpbpdu(alloc::boxed::Box<BcpbpduSpec>),
    /// PPP Bridging Control Protocol NCP protocol specification.
    Bcpncp(alloc::boxed::Box<BcpncpSpec>),
    /// Bit Index Explicit Replication (BIER, RFC 8296) protocol specification.
    Bier(alloc::boxed::Box<BierSpec>),
    /// Bachmann bluecom Real-Time Ethernet protocol specification.
    Bluecom(alloc::boxed::Box<BluecomSpec>),
    /// PPP Stream Protocol Control Protocol protocol specification.
    Bncp(alloc::boxed::Box<BncpSpec>),
    /// Wellfleet / Nortel Breath of Life (0x8102) protocol specification.
    Bofl(alloc::boxed::Box<BoflSpec>),
    /// Amateur Radio BPQ AX.25 over Ethernet (0x08FF) protocol specification.
    Bpq(alloc::boxed::Box<BpqSpec<'a>>),
    /// PPP Callback Control Protocol protocol specification.
    Cbcp(alloc::boxed::Box<CbcpSpec>),
    /// PPP Compression Control Protocol protocol specification.
    Ccp(alloc::boxed::Box<CcpSpec>),
    /// PPP CDP Control Protocol protocol specification.
    Cdpcp(alloc::boxed::Box<CdpcpSpec>),
    /// PPP Challenge Handshake Authentication Protocol protocol specification.
    Chap(alloc::boxed::Box<ChapSpec<'a>>),
    /// CableLabs Layer-3 Protocol (CL3, 0xB4E3) protocol specification.
    Cl3(alloc::boxed::Box<Cl3Spec>),
    /// IEEE 1722 Clock Reference Format protocol specification.
    Crf(alloc::boxed::Box<CrfSpec>),
    /// Mindspeed CSM Encapsulation Protocol protocol specification.
    Csmencaps(alloc::boxed::Box<CsmencapsSpec>),
    /// Aastra/Mitel DECT-over-Ethernet (0xA000) protocol specification.
    Dectmitel(alloc::boxed::Box<DectmitelSpec>),
    /// PPP DECnet Phase IV Control Protocol protocol specification.
    Dncp(alloc::boxed::Box<DncpSpec>),
    /// PPP Encryption Control Protocol protocol specification.
    Ecpppp(alloc::boxed::Box<EcppppSpec>),
    /// eero Mesh Ethernet Protocol (0x9104) protocol specification.
    Eero(alloc::boxed::Box<EeroSpec>),
    /// Ethernet over EtherCAT (EoE) protocol specification.
    Eoe(alloc::boxed::Box<EoeSpec>),
    /// Raw Ethernet II Frame Fallback protocol specification.
    Eth(alloc::boxed::Box<EthSpec>),
    /// Fortinet FGCP Cluster HeartBeat protocol specification.
    Fgcphb(alloc::boxed::Box<FgcphbSpec<'a>>),
    /// Fortinet FGCP Cluster Session Sync protocol specification.
    Fgcpsess(alloc::boxed::Box<FgcpsessSpec>),
    /// File Access over EtherCAT (FoE) protocol specification.
    Foe(alloc::boxed::Box<FoeSpec>),
    /// HP Encapsulated Remote Mirroring protocol specification.
    Hperm(alloc::boxed::Box<HpermSpec>),
    /// HP Extended LLC (SAP 0xF8) protocol specification.
    Hpextllc(alloc::boxed::Box<HpextllcSpec>),
    /// Intel ANS NIC Teaming Probe protocol specification.
    Intelans(alloc::boxed::Box<IntelansSpec>),
    /// PPP IPv6 Control Protocol protocol specification.
    Ipv6cp(alloc::boxed::Box<Ipv6cpSpec>),
    /// PPP Novell IPX Control Protocol protocol specification.
    Ipxcp(alloc::boxed::Box<IpxcpSpec>),
    /// Novell IPX over IEEE 802.2 LLC (SAP 0xE0) protocol specification.
    Ipxllc(alloc::boxed::Box<IpxllcSpec>),
    /// IS-IS over Ethernet II (EtherType 0x22F4) protocol specification.
    L2isis(alloc::boxed::Box<L2isisSpec>),
    /// LAPB over Ethernet (0x6000) protocol specification.
    Lapbether(alloc::boxed::Box<LapbetherSpec>),
    /// PPP Link Control Protocol protocol specification.
    Lcp(alloc::boxed::Box<LcpSpec>),
    /// ENEA LINX Inter-Process Communication (0x8911) protocol specification.
    Linx(alloc::boxed::Box<LinxSpec>),
    /// AppleTalk LLAP / EtherTalk Wrapper (0x809B) protocol specification.
    Llap(alloc::boxed::Box<LlapSpec>),
    /// IEEE 802.2 LLC / SNAP Raw Fallback protocol specification.
    Llc(alloc::boxed::Box<LlcSpec>),
    /// Cisco LLC-over-UDP Encapsulation (UDP 12000-12004) protocol specification.
    Llcudp(alloc::boxed::Box<LlcudpSpec>),
    /// PPP Link Quality Report protocol specification.
    Lqr(alloc::boxed::Box<LqrSpec>),
    /// DEC MOP Dump/Load Service (0x6001) protocol specification.
    Mopdl(alloc::boxed::Box<MopdlSpec>),
    /// DEC MOP Remote Console Service (0x6002) protocol specification.
    Moprc(alloc::boxed::Box<MoprcSpec>),
    /// PPP MPLS Control Protocol protocol specification.
    Mplscp(alloc::boxed::Box<MplscpSpec>),
    /// MPLS Static PW MAC Withdraw (RFC 7392) protocol specification.
    Mplsmac(alloc::boxed::Box<MplsmacSpec>),
    /// MPLS-TP Management Communication Channel (G-ACh 0x0001) protocol specification.
    Mplsmcc(alloc::boxed::Box<MplsmccSpec>),
    /// MPLS Direct Loss Measurement (RFC 6374 DLM) protocol specification.
    Mplspmdlm(alloc::boxed::Box<MplspmdlmSpec>),
    /// MPLS Direct Loss + Delay Measurement (RFC 6374 DLM+DM) protocol specification.
    Mplspmdlmdm(alloc::boxed::Box<MplspmdlmdmSpec>),
    /// MPLS Delay Measurement (RFC 6374 DM) protocol specification.
    Mplspmdm(alloc::boxed::Box<MplspmdmSpec>),
    /// MPLS Inferred Loss Measurement (RFC 6374 ILM) protocol specification.
    Mplspmilm(alloc::boxed::Box<MplspmilmSpec>),
    /// MPLS Inferred Loss + Delay Measurement (RFC 6374 ILM+DM) protocol specification.
    Mplspmilmdm(alloc::boxed::Box<MplspmilmdmSpec>),
    /// MPLS-TP Protection State Coordination (RFC 6378 PSC) protocol specification.
    Mplspsc(alloc::boxed::Box<MplspscSpec>),
    /// MPLS-TP Fault Management (RFC 6427 FM) protocol specification.
    Mplstpfm(alloc::boxed::Box<MplstpfmSpec>),
    /// MPLS-TP Lock Instruct (RFC 6435 LI) protocol specification.
    Mplstplock(alloc::boxed::Box<MplstplockSpec>),
    /// MPLS ITU-T Y.1711 OAM protocol specification.
    Mplsy1711(alloc::boxed::Box<Mplsy1711Spec>),
    /// ATM MPOA over Ethernet (0x884C) protocol specification.
    Mpoa(alloc::boxed::Box<MpoaSpec>),
    /// PPP NetBIOS Framing Control Protocol protocol specification.
    Nbfcp(alloc::boxed::Box<NbfcpSpec>),
    /// NetBIOS Frames Protocol (NBF) over LLC (SAP 0xF0) protocol specification.
    Netbiosllc(alloc::boxed::Box<NetbiosllcSpec<'a>>),
    /// Juniper NetScreen Redundancy Protocol (0x8133) protocol specification.
    Nsrp(alloc::boxed::Box<NsrpSpec>),
    /// IEEE 1722 Non-Time-Synchronous Control Format protocol specification.
    Ntscf(alloc::boxed::Box<NtscfSpec>),
    /// Neighborhood Watch Protocol protocol specification.
    Nwp(alloc::boxed::Box<NwpSpec<'a>>),
    /// IEEE 802.3ah Ethernet OAM PDU protocol specification.
    Oampdu(alloc::boxed::Box<OampduSpec>),
    /// O-RAN Fronthaul CUS-Plane (eCPRI) protocol specification.
    Oranfhcus(alloc::boxed::Box<OranfhcusSpec>),
    /// PPP OSI Network Layer Control Protocol protocol specification.
    Osinlcp(alloc::boxed::Box<OsinlcpSpec>),
    /// PPP Password Authentication Protocol protocol specification.
    Pap(alloc::boxed::Box<PapSpec<'a>>),
    /// PROFINET Media Redundancy Real-Time protocol specification.
    Pnmrrt(alloc::boxed::Box<PnmrrtSpec>),
    /// PROFINET Precision Transparent Clock Protocol protocol specification.
    Pnptcp(alloc::boxed::Box<PnptcpSpec>),
    /// PPP Compressed Datagram protocol specification.
    Pppcomp(alloc::boxed::Box<PppcompSpec>),
    /// EAP over PPP protocol specification.
    Pppeap(alloc::boxed::Box<PppeapSpec>),
    /// Raw PPP over Ethernet Type (0x880B) protocol specification.
    Pppeth(alloc::boxed::Box<PppethSpec>),
    /// PPP IP Control Protocol protocol specification.
    Pppipcp(alloc::boxed::Box<PppipcpSpec>),
    /// PPP Multilink Protocol protocol specification.
    Pppmp(alloc::boxed::Box<PppmpSpec>),
    /// PPP Multiplexing protocol specification.
    Pppmux(alloc::boxed::Box<PppmuxSpec>),
    /// PPP Multiplexing Control Protocol protocol specification.
    Pppmuxcp(alloc::boxed::Box<PppmuxcpSpec>),
    /// MPLS CESoPSN Pseudowire over UDP (RFC 5086) protocol specification.
    Pwcesopsn(alloc::boxed::Box<PwcesopsnSpec>),
    /// MPLS PW Ethernet Control Word (RFC 4448/4385) protocol specification.
    Pwethcw(alloc::boxed::Box<PwethcwSpec>),
    /// MPLS PW Ethernet No Control Word (RFC 4448) protocol specification.
    Pwethnocw(alloc::boxed::Box<PwethnocwSpec>),
    /// MPLS Pseudowire OAM (RFC 6478) protocol specification.
    Pwoam(alloc::boxed::Box<PwoamSpec>),
    /// MPLS SAToP Pseudowire over UDP (RFC 4553) protocol specification.
    Pwsatopcw(alloc::boxed::Box<PwsatopcwSpec>),
    /// QNX6 QNET LWL4 Protocol (0x8204) protocol specification.
    Qnet(alloc::boxed::Box<QnetSpec>),
    /// Reverse Address Resolution Protocol (RARP) protocol specification.
    Rarp(alloc::boxed::Box<RarpSpec>),
    /// Raw Frame Relay over Ethernet (0x6559) protocol specification.
    Rawfr(alloc::boxed::Box<RawfrSpec>),
    /// Realtek Layer 2 Protocol protocol specification.
    Realtek(alloc::boxed::Box<RealtekSpec>),
    /// Realtek Echo Protocol (REP) protocol specification.
    Realtekrep(alloc::boxed::Box<RealtekrepSpec>),
    /// RoCEv1 / InfiniBand over Ethernet (0x8915) protocol specification.
    Roce(alloc::boxed::Box<RoceSpec>),
    /// MIT Roofnet Mesh Protocol (0x0641..0x0645) protocol specification.
    Roofnet(alloc::boxed::Box<RoofnetSpec>),
    /// IBM Remote Program Load over LLC (SAP 0xFC) protocol specification.
    Rplllc(alloc::boxed::Box<RplllcSpec>),
    /// RTnet Real-Time Configuration Protocol (0x9022) protocol specification.
    Rtcfg(alloc::boxed::Box<RtcfgSpec>),
    /// SERCOS III Industrial Ethernet protocol specification.
    Siii(alloc::boxed::Box<SiiiSpec>),
    /// PPP Single-Link CCP in Multilink protocol specification.
    Slccp(alloc::boxed::Box<SlccpSpec>),
    /// Mitsubishi Seamless Message Protocol (SLMP) protocol specification.
    Slmp(alloc::boxed::Box<SlmpSpec>),
    /// IBM SNA over Ethernet (0x80D5) protocol specification.
    Snaeth(alloc::boxed::Box<SnaethSpec>),
    /// IBM SNA over IEEE 802.2 LLC (SAP 0x04) protocol specification.
    Snallc(alloc::boxed::Box<SnallcSpec>),
    /// IEEE 802.2 SNAP Frame (RFC 1042) protocol specification.
    Snap(alloc::boxed::Box<SnapSpec>),
    /// PPP Shiva Password Authentication Protocol protocol specification.
    Spap(alloc::boxed::Box<SpapSpec>),
    /// Digium TDMoE Protocol (0xD00D) protocol specification.
    Tdmoe(alloc::boxed::Box<TdmoeSpec>),
    /// Transparent Ethernet Bridging Frame (0x6558) protocol specification.
    Teb(alloc::boxed::Box<TebSpec>),
    /// Telkonet Powerline Protocol (0x88A1) protocol specification.
    Telkonet(alloc::boxed::Box<TelkonetSpec>),
    /// Banyan VINES Echo (0x0BAF) protocol specification.
    Vinesecho(alloc::boxed::Box<VinesechoSpec>),
    /// Banyan VINES over IEEE 802.2 LLC (SAP 0xBC) protocol specification.
    Vinesllc(alloc::boxed::Box<VinesllcSpec>),
    /// PPP Van Jacobson Compressed TCP/IP protocol specification.
    Vjc(alloc::boxed::Box<VjcSpec>),
    /// PPP Van Jacobson Uncompressed TCP/IP protocol specification.
    Vjuc(alloc::boxed::Box<VjucSpec>),
    /// Avaya/Nortel Virtual LACP (0x8103) protocol specification.
    Vlacp(alloc::boxed::Box<VlacpSpec>),
    /// PPP Vendor-Specific Network Control Protocol protocol specification.
    Vsncp(alloc::boxed::Box<VsncpSpec>),
    /// PPP Vendor-Specific Network Protocol protocol specification.
    Vsnp(alloc::boxed::Box<VsnpSpec>),
    /// WiMAX MAC-to-MAC (M2M) Ethernet (0x08F0) protocol specification.
    Wimaxm2m(alloc::boxed::Box<Wimaxm2mSpec>),
    /// IEEE 802.15.4 over Ethernet (0x809A) protocol specification.
    Wpaneth(alloc::boxed::Box<WpanethSpec>),
    /// X.25 over IEEE 802.2 LLC (SAP 0x7E) protocol specification.
    X25llc(alloc::boxed::Box<X25llcSpec>),
    /// AGGFRAG / IP-TFS Payload Header (RFC 9347) protocol specification.
    Aggfrag(alloc::boxed::Box<AggfragSpec>),
    /// AX/4000 Test Block protocol specification.
    Ax4000ip(alloc::boxed::Box<Ax4000ipSpec>),
    /// B.A.T.M.A.N. Layer 3 Gateway Tunnel protocol specification.
    Batgw(alloc::boxed::Box<BatgwSpec>),
    /// B.A.T.M.A.N. Layer 3 Visualization protocol specification.
    Batvis(alloc::boxed::Box<BatvisSpec>),
    /// Core-Based Trees (CBTv2) Multicast Routing protocol specification.
    Cbt(alloc::boxed::Box<CbtSpec>),
    /// Chaosnet (CHAOS) protocol specification.
    Chaos(alloc::boxed::Box<ChaosSpec>),
    /// Exterior Gateway Protocol (EGP) protocol specification.
    Egp(alloc::boxed::Box<EgpSpec>),
    /// Fibre Channel over IP (IANA 133) protocol specification.
    Fcipproto(alloc::boxed::Box<FcipprotoSpec>),
    /// Gateway-to-Gateway Protocol protocol specification.
    Ggp(alloc::boxed::Box<GgpSpec>),
    /// Generic UDP Encapsulation (GUE) protocol specification.
    Gue(alloc::boxed::Box<GueSpec>),
    /// Host Monitoring Protocol (HMP) protocol specification.
    Hmp(alloc::boxed::Box<HmpSpec>),
    /// Homa Low-Latency Datacenter Transport protocol specification.
    Homa(alloc::boxed::Box<HomaSpec>),
    /// IPv6 Hop-by-Hop Options Header protocol specification.
    Hopopt(alloc::boxed::Box<HopoptSpec>),
    /// Inter-Domain Policy Routing Protocol (IDPR) protocol specification.
    Idpr(alloc::boxed::Box<IdprSpec>),
    /// IDPR Control Message Transport Protocol protocol specification.
    Idprcmtp(alloc::boxed::Box<IdprcmtpSpec>),
    /// Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP) protocol specification.
    Idrp(alloc::boxed::Box<IdrpSpec>),
    /// Ipsilon Flow Management Protocol (IFMP) protocol specification.
    Ifmp(alloc::boxed::Box<IfmpSpec>),
    /// Internet Group Membership Authentication Protocol protocol specification.
    Igap(alloc::boxed::Box<IgapSpec>),
    /// Plan 9 IL Transport Protocol protocol specification.
    Il(alloc::boxed::Box<IlSpec>),
    /// Identifier-Locator Network Protocol (IPv6 Nonce) protocol specification.
    Ilnp(alloc::boxed::Box<IlnpSpec>),
    /// IPv6 Fragment Header protocol specification.
    Ipv6frag(alloc::boxed::Box<Ipv6fragSpec>),
    /// IPv6 No Next Header protocol specification.
    Ipv6nonxt(alloc::boxed::Box<Ipv6nonxtSpec>),
    /// IPv6 Destination Options Header protocol specification.
    Ipv6opts(alloc::boxed::Box<Ipv6optsSpec>),
    /// IPv6 Routing Header (Non-SRv6 Types 0/2/3) protocol specification.
    Ipv6route(alloc::boxed::Box<Ipv6routeSpec>),
    /// IPX-in-IP Encapsulation protocol specification.
    Ipxinip(alloc::boxed::Box<IpxinipSpec>),
    /// Internet Reliable Transaction Protocol (IRTP) protocol specification.
    Irtp(alloc::boxed::Box<IrtpSpec>),
    /// ISAKMP / IKEv1 protocol specification.
    Isakmp(alloc::boxed::Box<IsakmpSpec>),
    /// IS-IS over IPv4 protocol specification.
    Isisipv4(alloc::boxed::Box<Isisipv4Spec>),
    /// ISO Transport Protocol Class 4 (ISO-TP4) protocol specification.
    Isotp4(alloc::boxed::Box<Isotp4Spec>),
    /// LISP Reliable Transport (TCP) protocol specification.
    Lisptcp(alloc::boxed::Box<LisptcpSpec<'a>>),
    /// MANET Generalized Packet Format (RFC 5498/5444) protocol specification.
    Manet(alloc::boxed::Box<ManetSpec>),
    /// IP Mobility Minimal Encapsulation (RFC 2004) protocol specification.
    Mobile(alloc::boxed::Box<MobileSpec>),
    /// Multicast Source Notification of Interest Protocol protocol specification.
    Msnip(alloc::boxed::Box<MsnipSpec>),
    /// Multicast Transport Protocol (MTP) protocol specification.
    Mtp(alloc::boxed::Box<MtpSpec>),
    /// Multiplexing Protocol (IEN 90 MUX) protocol specification.
    Mux(alloc::boxed::Box<MuxSpec>),
    /// Novell Cluster Services protocol specification.
    Ncs(alloc::boxed::Box<NcsSpec>),
    /// Bulk Data Transfer Protocol (NETBLT) protocol specification.
    Netblt(alloc::boxed::Box<NetbltSpec>),
    /// NACK-Oriented Reliable Multicast (NORM) protocol specification.
    Norm(alloc::boxed::Box<NormSpec<'a>>),
    /// Network Virtualization Using GRE (NVGRE) protocol specification.
    Nvgre(alloc::boxed::Box<NvgreSpec>),
    /// Network Voice Protocol II (NVP-II) protocol specification.
    Nvp2(alloc::boxed::Box<Nvp2Spec>),
    /// Private Line Emulation / BIT-EMU protocol specification.
    Ple(alloc::boxed::Box<PleSpec>),
    /// Xerox PARC Universal Packet (PUP) protocol specification.
    Pup(alloc::boxed::Box<PupSpec>),
    /// Raw IPv4/IPv6 Experimental Payload Fallback protocol specification.
    Rawip(alloc::boxed::Box<RawipSpec>),
    /// IP Encapsulation Header (RFC 1241) protocol specification.
    Rfc1241encap(alloc::boxed::Box<Rfc1241encapSpec>),
    /// Reliable Data Protocol (RFC 908/1151 RDP) protocol specification.
    Rfc908rdp(alloc::boxed::Box<Rfc908rdpSpec>),
    /// ROHC over IP/IPsec (RFC 5856/5858) protocol specification.
    Rohcinip(alloc::boxed::Box<RohcinipSpec>),
    /// RSVP-E2E-IGNORE Aggregation Header protocol specification.
    Rsvpe2ei(alloc::boxed::Box<Rsvpe2eiSpec>),
    /// Space Communications Protocol Standards NP (SCPS-NP) protocol specification.
    Scps(alloc::boxed::Box<ScpsSpec>),
    /// Source Demand Routing Protocol (SDRP) protocol specification.
    Sdrp(alloc::boxed::Box<SdrpSpec>),
    /// 6LoWPAN over Ethernet (0xA0ED) protocol specification.
    Sixlowpaneth(alloc::boxed::Box<SixlowpanethSpec>),
    /// Simple Key-Management for IP (SKIP) protocol specification.
    Skipproto(alloc::boxed::Box<SkipprotoSpec>),
    /// SSCOPMCE (ITU-T Q.2111) protocol specification.
    Sscopmce(alloc::boxed::Box<SscopmceSpec>),
    /// Internet Stream Protocol Version 2 (ST2) protocol specification.
    St2(alloc::boxed::Box<St2Spec>),
    /// Stateless Transport Tunneling (STT) protocol specification.
    Stt(alloc::boxed::Box<SttSpec>),
    /// swIPe IP Security Protocol protocol specification.
    Swipe(alloc::boxed::Box<SwipeSpec>),
    /// TCP Encapsulation of IPsec Packets protocol specification.
    Tcpencap(alloc::boxed::Box<TcpencapSpec>),
    /// UDP Encapsulation of IPsec Packets (NAT-T) protocol specification.
    Udpencap(alloc::boxed::Box<UdpencapSpec>),
    /// Versatile Message Transaction Protocol (VMTP) protocol specification.
    Vmtp(alloc::boxed::Box<VmtpSpec>),
    /// VXLAN Generic Protocol Extension (VXLAN-GPE) protocol specification.
    Vxlangpe(alloc::boxed::Box<VxlangpeSpec>),
    /// Wrapped Encapsulating Security Payload (WESP) protocol specification.
    Wesp(alloc::boxed::Box<WespSpec>),
    /// eXpressive Internet Protocol (XIP, 0xC0DE) protocol specification.
    Xip(alloc::boxed::Box<XipSpec>),
    /// Cross Net Debugger (XNET) protocol specification.
    Xnet(alloc::boxed::Box<XnetSpec>),
    /// ISO 8602 Connectionless Transport Protocol (CLTP) protocol specification.
    Cltp(alloc::boxed::Box<CltpSpec>),
    /// Novell Sequenced Packet Exchange (SPX) protocol specification.
    Ipxspx(alloc::boxed::Box<IpxspxSpec>),
    /// Xerox XNS Sequenced Packet Protocol (SPP) protocol specification.
    Xnsspp(alloc::boxed::Box<XnssppSpec>),
    /// Valve Source Engine Query (A2S) protocol specification.
    A2s(alloc::boxed::Box<A2sSpec<'a>>),
    /// ACME Certificate Automation protocol specification.
    Acme(alloc::boxed::Box<AcmeSpec<'a>>),
    /// Architecture for Control Networks (sACN/SDT) protocol specification.
    Acn(alloc::boxed::Box<AcnSpec<'a>>),
    /// ISO 8650-1 / X.227 ACSE protocol specification.
    Acse(alloc::boxed::Box<AcseSpec<'a>>),
    /// Android Debug Bridge Transport Protocol protocol specification.
    Adb(alloc::boxed::Box<AdbSpec<'a>>),
    /// Android Debug Bridge Client-Server protocol specification.
    Adbcs(alloc::boxed::Box<AdbcsSpec<'a>>),
    /// ADwin Communication Protocol protocol specification.
    Adwin(alloc::boxed::Box<AdwinSpec>),
    /// Aeron Reliable UDP Messaging Transport protocol specification.
    Aeron(alloc::boxed::Box<AeronSpec>),
    /// Aerospike Wire Protocol protocol specification.
    Aerospike(alloc::boxed::Box<AerospikeSpec<'a>>),
    /// AOL Instant Messenger (OSCAR/FLAP) protocol specification.
    Aim(alloc::boxed::Box<AimSpec>),
    /// AllJoyn Name Service Protocol protocol specification.
    Ajns(alloc::boxed::Box<AjnsSpec<'a>>),
    /// Apache JServ Protocol v1.3 protocol specification.
    Ajp13(alloc::boxed::Box<Ajp13Spec<'a>>),
    /// Asynchronous Layered Coding (LCT/ALC) protocol specification.
    Alc(alloc::boxed::Box<AlcSpec>),
    /// DTN Asynchronous Management Protocol protocol specification.
    Amp(alloc::boxed::Box<AmpSpec>),
    /// Parrot AR.Drone AT Control Protocol protocol specification.
    Ardrone(alloc::boxed::Box<ArdroneSpec<'a>>),
    /// Armagetron Advanced Game Protocol protocol specification.
    Armagetronad(alloc::boxed::Box<ArmagetronadSpec>),
    /// Aruba Encapsulated Remote Mirroring protocol specification.
    Arubaerm(alloc::boxed::Box<ArubaermSpec>),
    /// AppleTalk Name Binding Protocol (over UDP) protocol specification.
    Atnbp(alloc::boxed::Box<AtnbpSpec<'a>>),
    /// MS-TSCH Legacy AT Task Scheduler protocol specification.
    Atsvc(alloc::boxed::Box<AtsvcSpec<'a>>),
    /// AUTOSAR UDP Network Management protocol specification.
    Autosarnm(alloc::boxed::Box<AutosarnmSpec>),
    /// Spirent AX/4000 Test Block protocol specification.
    Ax4000(alloc::boxed::Box<Ax4000Spec>),
    /// Twisted Banana Binary Serialization protocol specification.
    Banana(alloc::boxed::Box<BananaSpec>),
    /// Beanstalkd Work Queue Protocol protocol specification.
    Beanstalkd(alloc::boxed::Box<BeanstalkdSpec<'a>>),
    /// BeeGFS NetMessage Protocol protocol specification.
    Beegfs(alloc::boxed::Box<BeegfsSpec>),
    /// Binary Floor Control Protocol protocol specification.
    Bfcp(alloc::boxed::Box<BfcpSpec>),
    /// Bitcoin P2P Network Protocol protocol specification.
    Bitcoin(alloc::boxed::Box<BitcoinSpec<'a>>),
    /// Neo4j Bolt Graph Database Protocol protocol specification.
    Bolt(alloc::boxed::Box<BoltSpec<'a>>),
    /// ONC-RPC Boot Parameters (bootparamd) protocol specification.
    Bootparams(alloc::boxed::Box<BootparamsSpec>),
    /// Broadcom/Bosch BRP Protocol protocol specification.
    Brp(alloc::boxed::Box<BrpSpec>),
    /// BitTorrent Mainline DHT Protocol protocol specification.
    Btdht(alloc::boxed::Box<BtdhtSpec<'a>>),
    /// BitTorrent UDP Tracker Protocol protocol specification.
    Bttracker(alloc::boxed::Box<BttrackerSpec>),
    /// uTorrent Transport Protocol (uTP) protocol specification.
    Btutp(alloc::boxed::Box<BtutpSpec>),
    /// AUTOSAR Bus Mirroring Protocol protocol specification.
    Busmirroring(alloc::boxed::Box<BusmirroringSpec>),
    /// CalDAV Calendaring Extensions protocol specification.
    Caldav(alloc::boxed::Box<CaldavSpec<'a>>),
    /// Controller Area Network over Ethernet protocol specification.
    Caneth(alloc::boxed::Box<CanethSpec<'a>>),
    /// Cannelloni CAN-over-UDP protocol specification.
    Cannelloni(alloc::boxed::Box<CannelloniSpec>),
    /// Cap'n Proto Stream Framing protocol specification.
    Capnp(alloc::boxed::Box<CapnpSpec>),
    /// CardDAV vCard Extensions protocol specification.
    Carddav(alloc::boxed::Box<CarddavSpec<'a>>),
    /// CAST Client Control Protocol protocol specification.
    Cast(alloc::boxed::Box<CastSpec>),
    /// ETSI Card Application Toolkit Transport protocol specification.
    Cattp(alloc::boxed::Box<CattpSpec>),
    /// Cboe Binary Order Entry (BOE v2) protocol specification.
    Cboeboe(alloc::boxed::Box<CboeboeSpec>),
    /// CCSDS Space Packet Protocol protocol specification.
    Ccsds(alloc::boxed::Box<CcsdsSpec>),
    /// DCE CDS Clerk Server Calls protocol specification.
    Cdsclerk(alloc::boxed::Box<CdsclerkSpec<'a>>),
    /// DCE CDS Solicitation Protocol protocol specification.
    Cdssolicit(alloc::boxed::Box<CdssolicitSpec<'a>>),
    /// Ceph Messenger v1 Protocol protocol specification.
    Ceph(alloc::boxed::Box<CephSpec<'a>>),
    /// CCSDS File Delivery Protocol protocol specification.
    Cfdp(alloc::boxed::Box<CfdpSpec>),
    /// Character Generator Protocol protocol specification.
    Chargen(alloc::boxed::Box<ChargenSpec<'a>>),
    /// CiA 309-3 CANopen ASCII Gateway protocol specification.
    Cia3093(alloc::boxed::Box<Cia3093Spec<'a>>),
    /// Common Image Generator Interface v3 protocol specification.
    Cigi(alloc::boxed::Box<CigiSpec>),
    /// ClickHouse Native TCP Protocol protocol specification.
    Clickhouse(alloc::boxed::Box<ClickhouseSpec<'a>>),
    /// MS-CMRP Failover Cluster API protocol specification.
    Clusapi(alloc::boxed::Box<ClusapiSpec<'a>>),
    /// ITU-T X.711 CMIP protocol specification.
    Cmip(alloc::boxed::Box<CmipSpec<'a>>),
    /// RSerPool Component Status Protocol protocol specification.
    Compstatus(alloc::boxed::Box<CompstatusSpec<'a>>),
    /// BSD Comsat / Biff Notification protocol specification.
    Comsat(alloc::boxed::Box<ComsatSpec<'a>>),
    /// DCE/RPC Conversation Manager (conv) protocol specification.
    Conv(alloc::boxed::Box<ConvSpec<'a>>),
    /// Corosync Totemnet Cluster Transport protocol specification.
    Corosync(alloc::boxed::Box<CorosyncSpec>),
    /// ISO 8073 / X.224 COTP protocol specification.
    Cotp(alloc::boxed::Box<CotpSpec<'a>>),
    /// CP2179 SCADA Protocol protocol specification.
    Cp2179(alloc::boxed::Box<Cp2179Spec>),
    /// X.509 Certificate Revocation List (HTTP CRL) protocol specification.
    Crl(alloc::boxed::Box<CrlSpec<'a>>),
    /// ECMA-269/323/354 CSTA XML over TCP protocol specification.
    Csta(alloc::boxed::Box<CstaSpec<'a>>),
    /// Samba Cluster TDB Protocol protocol specification.
    Ctdb(alloc::boxed::Box<CtdbSpec>),
    /// Cisco Wireless IDS Capture Protocol protocol specification.
    Cwids(alloc::boxed::Box<CwidsSpec>),
    /// ITU-T X.511 / X.519 DAP protocol specification.
    Dap(alloc::boxed::Box<DapSpec<'a>>),
    /// Daytime Protocol protocol specification.
    Daytime(alloc::boxed::Box<DaytimeSpec<'a>>),
    /// Dropbox LAN Sync Discovery Protocol protocol specification.
    Dblspdisc(alloc::boxed::Box<DblspdiscSpec<'a>>),
    /// D-Bus Wire Protocol protocol specification.
    Dbus(alloc::boxed::Box<DbusSpec<'a>>),
    /// MS-DCOM OXID Resolver (IOXIDResolver) protocol specification.
    Dcomoxid(alloc::boxed::Box<DcomoxidSpec<'a>>),
    /// Dynamic DNS Tools Protocol protocol specification.
    Ddtp(alloc::boxed::Box<DdtpSpec>),
    /// DECT-2020 New Radio (NR+) protocol specification.
    Dectnr(alloc::boxed::Box<DectnrSpec>),
    /// Ethereum devp2p RLPx protocol specification.
    Devp2p(alloc::boxed::Box<Devp2pSpec<'a>>),
    /// DHCPv6 Bulk Leasequery Protocol protocol specification.
    Dhcpv6bulk(alloc::boxed::Box<Dhcpv6bulkSpec>),
    /// Dictionary Server Protocol (DICT) protocol specification.
    Dictp(alloc::boxed::Box<DictpSpec<'a>>),
    /// Discard Protocol protocol specification.
    Discard(alloc::boxed::Box<DiscardSpec<'a>>),
    /// ITU-T X.525 / X.519 DISP protocol specification.
    Disp(alloc::boxed::Box<DispSpec<'a>>),
    /// AUTOSAR Diagnostic Log and Trace protocol specification.
    Dlt(alloc::boxed::Box<DltSpec<'a>>),
    /// DL/T 645-2007 Smart Electricity Meter protocol specification.
    Dlt645(alloc::boxed::Box<Dlt645Spec>),
    /// MMDVM Homebrew DMR Protocol protocol specification.
    Dmrd(alloc::boxed::Box<DmrdSpec<'a>>),
    /// DNP3 Secure Authentication v5 (IEEE 1815-2012 §7) protocol specification.
    Dnp3sa(alloc::boxed::Box<Dnp3saSpec>),
    /// DNSCrypt v2 Protocol protocol specification.
    Dnscrypt(alloc::boxed::Box<DnscryptSpec>),
    /// MS-DNSP DNS Server Management RPC protocol specification.
    Dnsserverrpc(alloc::boxed::Box<DnsserverrpcSpec<'a>>),
    /// Digital Object Identifier Resolution Protocol protocol specification.
    Doirp(alloc::boxed::Box<DoirpSpec>),
    /// ITU-T X.501 / X.519 DOP protocol specification.
    Dop(alloc::boxed::Box<DopSpec<'a>>),
    /// DNS over QUIC (DoQ) protocol specification.
    Doq(alloc::boxed::Box<DoqSpec<'a>>),
    /// DNS over TLS (DoT) protocol specification.
    Dot(alloc::boxed::Box<DotSpec<'a>>),
    /// Microsoft DirectPlay 8 Protocol protocol specification.
    Dpnet(alloc::boxed::Box<DpnetSpec>),
    /// Distributed Ruby (DRb) Protocol protocol specification.
    Drb(alloc::boxed::Box<DrbSpec>),
    /// MS-DRSR Active Directory Replication protocol specification.
    Drsuapi(alloc::boxed::Box<DrsuapiSpec<'a>>),
    /// ITU-T X.518 / X.519 DSP protocol specification.
    Dsp(alloc::boxed::Box<DspSpec<'a>>),
    /// MS-DSSP Directory Services Setup protocol specification.
    Dssetup(alloc::boxed::Box<DssetupSpec<'a>>),
    /// D-STAR DSVT Voice/Data Stream protocol specification.
    Dstar(alloc::boxed::Box<DstarSpec<'a>>),
    /// DTCP-IP Content Protection Protocol protocol specification.
    Dtcpip(alloc::boxed::Box<DtcpipSpec>),
    /// DOF Tunnel Protocol Stack protocol specification.
    Dtps(alloc::boxed::Box<DtpsSpec>),
    /// Microsoft DeskTop PassThrough Protocol protocol specification.
    Dtpt(alloc::boxed::Box<DtptSpec>),
    /// Apache Dubbo Binary RPC protocol specification.
    Dubbo(alloc::boxed::Box<DubboSpec>),
    /// Data Validation & Certification Server (DVCS) protocol specification.
    Dvcs(alloc::boxed::Box<DvcsSpec<'a>>),
    /// ECHONET Lite Smart Home/Energy protocol specification.
    Echonetlite(alloc::boxed::Box<EchonetliteSpec>),
    /// Echo Protocol protocol specification.
    Echoproto(alloc::boxed::Box<EchoprotoSpec<'a>>),
    /// MS-EFSR Encrypting File System RPC protocol specification.
    Efsrpc(alloc::boxed::Box<EfsrpcSpec<'a>>),
    /// ESA Enhanced Header Space (EHS) protocol specification.
    Ehs(alloc::boxed::Box<EhsSpec>),
    /// MS-OXCRPC Exchange Store (EMSMDB/MAPI) protocol specification.
    Emsmdb(alloc::boxed::Box<EmsmdbSpec<'a>>),
    /// EPICS Channel Access (CA) protocol specification.
    Epicsca(alloc::boxed::Box<EpicscaSpec>),
    /// DCE/RPC Endpoint Mapper v3 protocol specification.
    Epm(alloc::boxed::Box<EpmSpec<'a>>),
    /// DCE/RPC Endpoint Mapper v4 protocol specification.
    Epm4(alloc::boxed::Box<Epm4Spec<'a>>),
    /// Erlang Distribution Protocol protocol specification.
    Erldp(alloc::boxed::Box<ErldpSpec<'a>>),
    /// Cisco ERSPAN Type III Marker Packet protocol specification.
    Erspanmarker(alloc::boxed::Box<ErspanmarkerSpec>),
    /// Epson ESC/POS Thermal Receipt Printer protocol specification.
    Escpos(alloc::boxed::Box<EscposSpec<'a>>),
    /// Enrollment over Secure Transport (EST) protocol specification.
    Est(alloc::boxed::Box<EstSpec<'a>>),
    /// Apache Etch Binary RPC Protocol protocol specification.
    Etch(alloc::boxed::Box<EtchSpec>),
    /// Ethereum Node Discovery v4 (discv4) protocol specification.
    Ethdiscv4(alloc::boxed::Box<Ethdiscv4Spec>),
    /// Ethereum Node Discovery v5 (discv5) protocol specification.
    Ethdiscv5(alloc::boxed::Box<Ethdiscv5Spec<'a>>),
    /// MS-EVEN Windows Event Log protocol specification.
    Eventlog(alloc::boxed::Box<EventlogSpec<'a>>),
    /// MS-EVEN6 Windows Event Log v6 protocol specification.
    Eventlog6(alloc::boxed::Box<Eventlog6Spec<'a>>),
    /// cjdns CryptoAuth (fc00) Handshake protocol specification.
    Fc00(alloc::boxed::Box<Fc00Spec>),
    /// FastCGI Web Server Protocol protocol specification.
    Fcgi(alloc::boxed::Box<FcgiSpec>),
    /// HL7 FHIR R4 REST API protocol specification.
    Fhir(alloc::boxed::Box<FhirSpec<'a>>),
    /// Find Identification of Network Devices protocol specification.
    Findnd(alloc::boxed::Box<FindndSpec<'a>>),
    /// Finger User Information Protocol protocol specification.
    Finger(alloc::boxed::Box<FingerSpec<'a>>),
    /// FiveCo Legacy Register Access Protocol protocol specification.
    Fivecolegacy(alloc::boxed::Box<FivecolegacySpec>),
    /// FIX Simple Binary Encoding (SBE) w/ SOFH protocol specification.
    Fixsbe(alloc::boxed::Box<FixsbeSpec>),
    /// Fluentd Forward Protocol v1 protocol specification.
    Fluentd(alloc::boxed::Box<FluentdSpec<'a>>),
    /// ONC-RPC File Mapping Protocol (FMP) protocol specification.
    Fmp(alloc::boxed::Box<FmpSpec>),
    /// IETF ForCES Protocol protocol specification.
    Forces(alloc::boxed::Box<ForcesSpec>),
    /// Fortinet Single Sign-On (FSSO) protocol specification.
    Fortinetsso(alloc::boxed::Box<FortinetssoSpec<'a>>),
    /// Huawei FP Multiplexing Header protocol specification.
    Fpmux(alloc::boxed::Box<FpmuxSpec>),
    /// MS-FRS1 File Replication API protocol specification.
    Frsapi(alloc::boxed::Box<FrsapiSpec<'a>>),
    /// MS-FRS1 File Replication Service protocol specification.
    Frsrpc(alloc::boxed::Box<FrsrpcSpec<'a>>),
    /// MS-FRS2 DFS Replication Transport protocol specification.
    Frstrans(alloc::boxed::Box<FrstransSpec<'a>>),
    /// MS-FSRVP File Server Remote VSS protocol specification.
    Fsrvp(alloc::boxed::Box<FsrvpSpec<'a>>),
    /// ISO 8571 FTAM protocol specification.
    Ftam(alloc::boxed::Box<FtamSpec<'a>>),
    /// GDB Remote Serial Protocol protocol specification.
    Gdb(alloc::boxed::Box<GdbSpec<'a>>),
    /// Cisco GED-125 Protocol protocol specification.
    Ged125(alloc::boxed::Box<Ged125Spec>),
    /// Gemini Protocol (TLS 1.3 ALPN) protocol specification.
    Gemini(alloc::boxed::Box<GeminiSpec<'a>>),
    /// giFT Internet File Transfer protocol specification.
    Gift(alloc::boxed::Box<GiftSpec<'a>>),
    /// CORBA GIOP protocol specification.
    Giop(alloc::boxed::Box<GiopSpec<'a>>),
    /// GlusterFS Callback RPC protocol specification.
    Glustercbk(alloc::boxed::Box<GlustercbkSpec>),
    /// GlusterFS Dump RPC protocol specification.
    Glusterdump(alloc::boxed::Box<GlusterdumpSpec>),
    /// GlusterFS RPC Protocol protocol specification.
    Glusterfs(alloc::boxed::Box<GlusterfsSpec>),
    /// GlusterFS Handshake RPC protocol specification.
    Glusterhnd(alloc::boxed::Box<GlusterhndSpec>),
    /// GlusterD Management RPC protocol specification.
    Glustermgmt(alloc::boxed::Box<GlustermgmtSpec>),
    /// GlusterFS Portmap RPC protocol specification.
    Glusterpmap(alloc::boxed::Box<GlusterpmapSpec>),
    /// GMR-1 Satellite BCCH (via GSMTAP) protocol specification.
    Gmr1bcch(alloc::boxed::Box<Gmr1bcchSpec>),
    /// gNMI (gRPC Network Management Interface) protocol specification.
    Gnmi(alloc::boxed::Box<GnmiSpec<'a>>),
    /// Gopher protocol specification.
    Gopher(alloc::boxed::Box<GopherSpec<'a>>),
    /// Gopher+ Extension Protocol protocol specification.
    Gopherplus(alloc::boxed::Box<GopherplusSpec<'a>>),
    /// GPRS Gb LLC (via GSMTAP) protocol specification.
    Gprsllc(alloc::boxed::Box<GprsllcSpec>),
    /// GPRS Gb SNDCP (via GSMTAP) protocol specification.
    Gprssndcp(alloc::boxed::Box<GprssndcpSpec>),
    /// Google QUIC (gQUIC) protocol specification.
    Gquic(alloc::boxed::Box<GquicSpec<'a>>),
    /// Graphite Carbon Plaintext Protocol protocol specification.
    Graphite(alloc::boxed::Box<GraphiteSpec<'a>>),
    /// GraphQL over HTTP protocol specification.
    Graphql(alloc::boxed::Box<GraphqlSpec<'a>>),
    /// GSM Radio Link Protocol (via GSMTAP) protocol specification.
    Gsmrlp(alloc::boxed::Box<GsmrlpSpec>),
    /// GSM SIM APDU ISO 7816-4 (via GSMTAP) protocol specification.
    Gsmsim(alloc::boxed::Box<GsmsimSpec>),
    /// E1/T1 LAPD (via GSMTAP) protocol specification.
    Gsmtaplapd(alloc::boxed::Box<GsmtaplapdSpec>),
    /// Osmocom GSMTAP Log protocol specification.
    Gsmtaplog(alloc::boxed::Box<GsmtaplogSpec>),
    /// Osmocom GSUP protocol specification.
    Gsup(alloc::boxed::Box<GsupSpec<'a>>),
    /// GigE Vision Streaming Protocol protocol specification.
    Gvsp(alloc::boxed::Box<GvspSpec>),
    /// ITU-T H.223 Multiplex protocol specification.
    H223(alloc::boxed::Box<H223Spec>),
    /// ITU-T H.245 Multimedia Control protocol specification.
    H245(alloc::boxed::Box<H245Spec>),
    /// ITU-T H.501 Mobility protocol specification.
    H501(alloc::boxed::Box<H501Spec<'a>>),
    /// Project Haystack 4 HTTP API protocol specification.
    Haystack(alloc::boxed::Box<HaystackSpec<'a>>),
    /// Hotline Command-Response Transaction protocol specification.
    Hcrt(alloc::boxed::Box<HcrtSpec>),
    /// Apache Hadoop HDFS RPC protocol specification.
    Hdfs(alloc::boxed::Box<HdfsSpec<'a>>),
    /// Apache Hadoop HDFS Data Transfer protocol specification.
    Hdfsdata(alloc::boxed::Box<HdfsdataSpec<'a>>),
    /// Hessian 2.0 Binary RPC protocol specification.
    Hessian(alloc::boxed::Box<HessianSpec<'a>>),
    /// OpenPGP HTTP Keyserver Protocol (HKP) protocol specification.
    Hkp(alloc::boxed::Box<HkpSpec<'a>>),
    /// HPFEEDS Honeypot Feeds Protocol protocol specification.
    Hpfeeds(alloc::boxed::Box<HpfeedsSpec<'a>>),
    /// HP Printer Job Language (PJL) protocol specification.
    Hpjpl(alloc::boxed::Box<HpjplSpec<'a>>),
    /// BMW High-Speed Fahrzeugzugang (HSFZ) protocol specification.
    Hsfz(alloc::boxed::Box<HsfzSpec<'a>>),
    /// SEMI E37 HSMS protocol specification.
    Hsms(alloc::boxed::Box<HsmsSpec>),
    /// Hazelcast Wire Protocol protocol specification.
    Hzlcst(alloc::boxed::Box<HzlcstSpec<'a>>),
    /// ZeroC IceP protocol specification.
    Icep(alloc::boxed::Box<IcepSpec<'a>>),
    /// MS-ICPR Certificate Enrollment RPC protocol specification.
    Icpr(alloc::boxed::Box<IcprSpec<'a>>),
    /// MS-OAUT DCOM IDispatch protocol specification.
    Idispatch(alloc::boxed::Box<IdispatchSpec<'a>>),
    /// ILDA Digital Network protocol specification.
    Idn(alloc::boxed::Box<IdnSpec<'a>>),
    /// IEC 60870-5-101 protocol specification.
    Iec101(alloc::boxed::Box<Iec101Spec>),
    /// IEC 60870-5-103 protocol specification.
    Iec103(alloc::boxed::Box<Iec103Spec>),
    /// IEC 61162-450 Maritime Lightweight Ethernet (LWE) protocol specification.
    Iec61162450(alloc::boxed::Box<Iec61162450Spec<'a>>),
    /// IEEE 2030.5 (Smart Energy Profile 2.0) protocol specification.
    Ieee20305(alloc::boxed::Box<Ieee20305Spec<'a>>),
    /// IEEE 802.15.4 MAC over ZEPv2 protocol specification.
    Ieee802154(alloc::boxed::Box<Ieee802154Spec>),
    /// IEX-TP Market Data Transport Protocol protocol specification.
    Iexdeep(alloc::boxed::Box<IexdeepSpec>),
    /// Internet Fibre Channel Protocol (iFCP) protocol specification.
    Ifcp(alloc::boxed::Box<IfcpSpec>),
    /// Apache Ignite Thin Client Protocol protocol specification.
    Ignite(alloc::boxed::Box<IgniteSpec<'a>>),
    /// InfluxDB Line Protocol (HTTP/UDP) protocol specification.
    Influxline(alloc::boxed::Box<InfluxlineSpec<'a>>),
    /// MS-RSP InitShutdown Interface protocol specification.
    Initshutdown(alloc::boxed::Box<InitshutdownSpec<'a>>),
    /// Interlink Protocol protocol specification.
    Interlink(alloc::boxed::Box<InterlinkSpec>),
    /// iPerf2 Packet Data protocol specification.
    Iperf2(alloc::boxed::Box<Iperf2Spec>),
    /// MS-DCOM IProvideClassInfo protocol specification.
    Iprovclass(alloc::boxed::Box<IprovclassSpec<'a>>),
    /// MS-PAR IRemoteWinspool Print Spooler protocol specification.
    Iremotewinspool(alloc::boxed::Box<IremotewinspoolSpec<'a>>),
    /// MS-DCOM IRemUnknown protocol specification.
    Iremunknown(alloc::boxed::Box<IremunknownSpec<'a>>),
    /// MS-DCOM IRemUnknown2 protocol specification.
    Iremunknown2(alloc::boxed::Box<Iremunknown2Spec<'a>>),
    /// ISO 15118 V2GTP & SDP protocol specification.
    Iso15118(alloc::boxed::Box<Iso15118Spec>),
    /// ISO 8583-1 Financial Card Message protocol specification.
    Iso8583(alloc::boxed::Box<Iso8583Spec<'a>>),
    /// DCOM ISystemActivator Resolver protocol specification.
    Isystemactivator(alloc::boxed::Box<IsystemactivatorSpec<'a>>),
    /// MS-OAUT DCOM ITypeInfo protocol specification.
    Itypeinfo(alloc::boxed::Box<ItypeinfoSpec<'a>>),
    /// iWARP MPA protocol specification.
    Iwarpmpa(alloc::boxed::Box<IwarpmpaSpec>),
    /// MS-WMI IWbemLevel1Login protocol specification.
    Iwbem(alloc::boxed::Box<IwbemSpec<'a>>),
    /// MS-WMI IWbemLoginClientID protocol specification.
    Iwbemcid(alloc::boxed::Box<IwbemcidSpec<'a>>),
    /// MS-WMI IWbemLoginClientIDEx protocol specification.
    Iwbemcidx(alloc::boxed::Box<IwbemcidxSpec<'a>>),
    /// MS-WMI IWbemServices protocol specification.
    Iwbemservices(alloc::boxed::Box<IwbemservicesSpec<'a>>),
    /// JGroups Cluster Messaging Protocol protocol specification.
    Jgroups(alloc::boxed::Box<JgroupsSpec<'a>>),
    /// JSON Meta Application Protocol (JMAP) protocol specification.
    Jmap(alloc::boxed::Box<JmapSpec<'a>>),
    /// JSON-RPC 2.0 over HTTP protocol specification.
    Jsonrpc(alloc::boxed::Box<JsonrpcSpec<'a>>),
    /// JXTA P2P protocol specification.
    Jxta(alloc::boxed::Box<JxtaSpec<'a>>),
    /// Kismet Drone/Server Protocol protocol specification.
    Kdsp(alloc::boxed::Box<KdspSpec<'a>>),
    /// Kermit File Transfer Protocol protocol specification.
    Kermit(alloc::boxed::Box<KermitSpec<'a>>),
    /// ONC-RPC Kernel Lock Manager (KLM) protocol specification.
    Klm(alloc::boxed::Box<KlmSpec>),
    /// ITU-T Q.921 LAPD over UDP protocol specification.
    Lapd(alloc::boxed::Box<LapdSpec>),
    /// GSM LAPDm Air Interface (via GSMTAP) protocol specification.
    Lapdm(alloc::boxed::Box<LapdmSpec>),
    /// Laplink protocol specification.
    Laplink(alloc::boxed::Box<LaplinkSpec<'a>>),
    /// 29West LBM Topic Resolution protocol specification.
    Lbmr(alloc::boxed::Box<LbmrSpec<'a>>),
    /// 29West LBM Stateful Resolution Service protocol specification.
    Lbmsrs(alloc::boxed::Box<LbmsrsSpec<'a>>),
    /// 29West LBT Reliable Multicast protocol specification.
    Lbtrm(alloc::boxed::Box<LbtrmSpec>),
    /// 29West LBT Reliable Unicast protocol specification.
    Lbtru(alloc::boxed::Box<LbtruSpec>),
    /// ITU-T H.283 Logical Channel Transport protocol specification.
    Lct(alloc::boxed::Box<LctSpec>),
    /// Landis & Gyr Telegyr 8979 protocol specification.
    Lg8979(alloc::boxed::Box<Lg8979Spec>),
    /// ETSI 5G Lawful Interception (X2/X3) protocol specification.
    Li5g(alloc::boxed::Box<Li5gSpec>),
    /// libp2p multistream-select 1.0 protocol specification.
    Libp2p(alloc::boxed::Box<Libp2pSpec<'a>>),
    /// LIFX LAN Protocol protocol specification.
    Lifx(alloc::boxed::Box<LifxSpec>),
    /// ENEA LINX over TCP protocol specification.
    Linxtcp(alloc::boxed::Box<LinxtcpSpec<'a>>),
    /// Local Mail Transfer Protocol (LMTP) protocol specification.
    Lmtp(alloc::boxed::Box<LmtpSpec<'a>>),
    /// Grafana Loki HTTP Push/Query API protocol specification.
    Loki(alloc::boxed::Box<LokiSpec<'a>>),
    /// Semtech LoRaWAN UDP Packet Forwarder (GWMP v2) protocol specification.
    Lorapktfwd(alloc::boxed::Box<LorapktfwdSpec<'a>>),
    /// MS-LSAD Local Security Authority protocol specification.
    Lsarpc(alloc::boxed::Box<LsarpcSpec<'a>>),
    /// Pegasus Lightweight Stream Control protocol specification.
    Lsc(alloc::boxed::Box<LscSpec>),
    /// BitTorrent Local Service Discovery protocol specification.
    Lsd(alloc::boxed::Box<LsdSpec<'a>>),
    /// LTE NAS-EPS (via GSMTAP) protocol specification.
    Ltenas(alloc::boxed::Box<LtenasSpec>),
    /// LTE RRC DL-CCCH (via GSMTAP) protocol specification.
    Lterrc(alloc::boxed::Box<LterrcSpec>),
    /// 3GPP LTE RRC over UDP protocol specification.
    Lterrcudp(alloc::boxed::Box<LterrcudpSpec>),
    /// M17 Amateur Radio Digital Voice protocol specification.
    M17(alloc::boxed::Box<M17Spec<'a>>),
    /// Blubster/Piolet MANOLITO protocol specification.
    Manolito(alloc::boxed::Box<ManolitoSpec<'a>>),
    /// Microsoft Exchange MAPI (MS-OXCRPC) protocol specification.
    Mapi(alloc::boxed::Box<MapiSpec<'a>>),
    /// Media Agnostic USB (MA-USB) protocol specification.
    Mausb(alloc::boxed::Box<MausbSpec>),
    /// 3GPP MBMS Synchronisation Protocol (SYNC) protocol specification.
    Mbmssync(alloc::boxed::Box<MbmssyncSpec>),
    /// Modbus RTU over TCP/UDP protocol specification.
    Mbrtu(alloc::boxed::Box<MbrtuSpec>),
    /// Wired M-Bus (EN 13757-2/-3) over TCP protocol specification.
    Mbus(alloc::boxed::Box<MbusSpec<'a>>),
    /// MS-WSP Spotlight Metadata Search RPC protocol specification.
    Mdssvc(alloc::boxed::Box<MdssvcSpec<'a>>),
    /// MS-MSRP Messenger Service RPC protocol specification.
    Messenger(alloc::boxed::Box<MessengerSpec<'a>>),
    /// DCE/RPC Remote Management (mgmt) protocol specification.
    Mgmt(alloc::boxed::Box<MgmtSpec<'a>>),
    /// CORBA Unreliable Multicast GIOP (MIOP) protocol specification.
    Miop(alloc::boxed::Box<MiopSpec<'a>>),
    /// Mesh Link Establishment (Thread / OpenThread) protocol specification.
    Mle(alloc::boxed::Box<MleSpec>),
    /// Nasdaq MoldUDP protocol specification.
    Moldudp(alloc::boxed::Box<MoldudpSpec<'a>>),
    /// Nasdaq MoldUDP64 protocol specification.
    Moldudp64(alloc::boxed::Box<Moldudp64Spec<'a>>),
    /// Monero Levin P2P Protocol protocol specification.
    Monero(alloc::boxed::Box<MoneroSpec>),
    /// IBM WebSphere MQ protocol specification.
    Mq(alloc::boxed::Box<MqSpec<'a>>),
    /// MQTT for Sensor Networks (MQTT-SN) protocol specification.
    Mqttsn(alloc::boxed::Box<MqttsnSpec<'a>>),
    /// Message Send Protocol 2 (MSP) protocol specification.
    Msp(alloc::boxed::Box<MspSpec<'a>>),
    /// Microsoft Proxy Protocol protocol specification.
    Msproxy(alloc::boxed::Box<MsproxySpec<'a>>),
    /// MTConnect Manufacturing Telemetry protocol specification.
    Mtconnect(alloc::boxed::Box<MtconnectSpec<'a>>),
    /// IEN 116 Host Name Server protocol specification.
    Nameserver(alloc::boxed::Box<NameserverSpec<'a>>),
    /// Nasdaq SoupTCP v2.0 protocol specification.
    Nasdaqsoup(alloc::boxed::Box<NasdaqsoupSpec<'a>>),
    /// NATS Client Protocol protocol specification.
    Nats(alloc::boxed::Box<NatsSpec<'a>>),
    /// 3GPP Nb Interface RTP Multiplex protocol specification.
    Nbrtpmux(alloc::boxed::Box<NbrtpmuxSpec>),
    /// Slack Nebula Overlay Protocol protocol specification.
    Nebula(alloc::boxed::Box<NebulaSpec>),
    /// MS-DFSNM DFS Namespace Management protocol specification.
    Netdfs(alloc::boxed::Box<NetdfsSpec<'a>>),
    /// Linux Netdump Protocol protocol specification.
    Netdump(alloc::boxed::Box<NetdumpSpec>),
    /// MS-NRPC Netlogon Remote Protocol protocol specification.
    Netlogon(alloc::boxed::Box<NetlogonSpec<'a>>),
    /// Network Status (NETSTAT) protocol specification.
    Netstat(alloc::boxed::Box<NetstatSpec<'a>>),
    /// Monotone Netsync protocol specification.
    Netsync(alloc::boxed::Box<NetsyncSpec<'a>>),
    /// Nex Protocol protocol specification.
    Nex(alloc::boxed::Box<NexSpec<'a>>),
    /// ONC-RPC NFS POSIX ACL (NFSACL) protocol specification.
    Nfsacl(alloc::boxed::Box<NfsaclSpec>),
    /// ONC-RPC NFS Authentication (NFSAUTH) protocol specification.
    Nfsauth(alloc::boxed::Box<NfsauthSpec>),
    /// ONC-RPC NFS Mount Service (mountd) protocol specification.
    Nfsmount(alloc::boxed::Box<NfsmountSpec>),
    /// ONC-RPC NIS+ Directory Service protocol specification.
    Nisplus(alloc::boxed::Box<NisplusSpec>),
    /// ONC-RPC NIS+ Callback protocol specification.
    Nispluscb(alloc::boxed::Box<NispluscbSpec>),
    /// ONC-RPC Network Lock Manager (NLMv4) protocol specification.
    Nlm(alloc::boxed::Box<NlmSpec>),
    /// NMEA 0183 Marine GPS/Navigation protocol specification.
    Nmea0183(alloc::boxed::Box<Nmea0183Spec<'a>>),
    /// NNG / nanomsg Scalability Protocols (SP) protocol specification.
    Nng(alloc::boxed::Box<NngSpec>),
    /// Nostr Relay Protocol (NIP-01) protocol specification.
    Nostr(alloc::boxed::Box<NostrSpec<'a>>),
    /// ONC-RPC Network Status Monitor (statd) protocol specification.
    Nsm(alloc::boxed::Box<NsmSpec>),
    /// MS-OXNSPI Exchange Address Book (NSPI) protocol specification.
    Nspi(alloc::boxed::Box<NspiSpec<'a>>),
    /// BSD New Talk (ntalk) Control Protocol protocol specification.
    Ntalk(alloc::boxed::Box<NtalkSpec<'a>>),
    /// NTRIP v1/v2 GNSS Corrections protocol specification.
    Ntrip(alloc::boxed::Box<NtripSpec<'a>>),
    /// NXP 802.15.4 Sniffer Protocol protocol specification.
    Nxp802154sniffer(alloc::boxed::Box<Nxp802154snifferSpec<'a>>),
    /// OBEX (Object Exchange) over TCP/IP protocol specification.
    Obex(alloc::boxed::Box<ObexSpec>),
    /// Oracle Cluster File System 2 (O2NET) protocol specification.
    Ocfs2(alloc::boxed::Box<Ocfs2Spec>),
    /// Open Charge Point Interface (OCPI 2.2.1) protocol specification.
    Ocpi(alloc::boxed::Box<OcpiSpec<'a>>),
    /// Open Charge Point Protocol (OCPP 1.6J/2.0.1) protocol specification.
    Ocpp(alloc::boxed::Box<OcppSpec<'a>>),
    /// On-Demand Mail Relay (ODMR) protocol specification.
    Odmr(alloc::boxed::Box<OdmrSpec<'a>>),
    /// Oblivious DNS over HTTPS (ODoH) protocol specification.
    Odoh(alloc::boxed::Box<OdohSpec<'a>>),
    /// Tencent OICQ / QQ Instant Messaging protocol specification.
    Oicq(alloc::boxed::Box<OicqSpec>),
    /// OpenADR 2.0b / 3.0 protocol specification.
    Openadr(alloc::boxed::Box<OpenadrSpec<'a>>),
    /// OpenTSDB Telnet Put Protocol protocol specification.
    Opentsdb(alloc::boxed::Box<OpentsdbSpec<'a>>),
    /// Apache ActiveMQ OpenWire protocol specification.
    Openwire(alloc::boxed::Box<OpenwireSpec<'a>>),
    /// Open Policy Service Interface (OPSI) protocol specification.
    Opsi(alloc::boxed::Box<OpsiSpec<'a>>),
    /// Opto 22 OptoMMP Memory Map Protocol protocol specification.
    Optommp(alloc::boxed::Box<OptommpSpec>),
    /// Open Sound Control (OSC 1.0/1.1) protocol specification.
    Osc(alloc::boxed::Box<OscSpec<'a>>),
    /// Open Supervised Device Protocol (SIA OSDP v2.2) protocol specification.
    Osdp(alloc::boxed::Box<OsdpSpec>),
    /// ISO 8823 / X.226 OSI Presentation protocol specification.
    Osipres(alloc::boxed::Box<OsipresSpec<'a>>),
    /// ISO 8327-1 / X.225 OSI Session protocol specification.
    Osises(alloc::boxed::Box<OsisesSpec<'a>>),
    /// Osmocom Osmux AMR Multiplexing protocol specification.
    Osmux(alloc::boxed::Box<OsmuxSpec>),
    /// OpenTelemetry Protocol (OTLP/HTTP) protocol specification.
    Otlp(alloc::boxed::Box<OtlpSpec<'a>>),
    /// Nasdaq OUCH Order Entry protocol specification.
    Ouch(alloc::boxed::Box<OuchSpec<'a>>),
    /// Open vSwitch Database Management (OVSDB) protocol specification.
    Ovsdb(alloc::boxed::Box<OvsdbSpec<'a>>),
    /// STANAG 4406 Military Messaging (P772) protocol specification.
    P772(alloc::boxed::Box<P772Spec<'a>>),
    /// Pathway Connectivity Pathport DMX-over-Ethernet protocol specification.
    Pathport(alloc::boxed::Box<PathportSpec>),
    /// PacketCable Lawful Intercept (PCLI) protocol specification.
    Pcli(alloc::boxed::Box<PcliSpec>),
    /// ONC-RPC PC-NFS Daemon (pcnfsd) protocol specification.
    Pcnfsd(alloc::boxed::Box<PcnfsdSpec>),
    /// PDC (Private Data Channel / IEEE C37.118 Predecessor) protocol specification.
    Pdc(alloc::boxed::Box<PdcSpec>),
    /// AUTOSAR PDU Transport protocol specification.
    Pdutransport(alloc::boxed::Box<PdutransportSpec>),
    /// OmniPeek / AiroPeek Remote 802.11 Capture protocol specification.
    Peekremote(alloc::boxed::Box<PeekremoteSpec>),
    /// PacketCable Call Content Connection (pkt_ccc) protocol specification.
    Pktccc(alloc::boxed::Box<PktcccSpec>),
    /// NATO ACP 142 P_Mul Reliable Multicast protocol specification.
    Pmul(alloc::boxed::Box<PmulSpec>),
    /// MS-PNPR Plug and Play RPC protocol specification.
    Pnp(alloc::boxed::Box<PnpSpec<'a>>),
    /// Eudora POP Password Change Protocol protocol specification.
    Poppassd(alloc::boxed::Box<PoppassdSpec<'a>>),
    /// Prometheus / OpenMetrics Text Exposition protocol specification.
    Prometheus(alloc::boxed::Box<PrometheusSpec<'a>>),
    /// HAProxy PROXY Protocol (v1/v2) protocol specification.
    Proxy(alloc::boxed::Box<ProxySpec>),
    /// Apache Pulsar Binary Protocol protocol specification.
    Pulsar(alloc::boxed::Box<PulsarSpec<'a>>),
    /// Quote of the Day (QOTD) protocol specification.
    Qotd(alloc::boxed::Box<QotdSpec<'a>>),
    /// RADIUS over TLS (RadSec) protocol specification.
    Radsec(alloc::boxed::Box<RadsecSpec<'a>>),
    /// DCE Directory ACL Interface protocol specification.
    Rdaclif(alloc::boxed::Box<RdaclifSpec<'a>>),
    /// Redback Lawful Intercept protocol specification.
    Redbackli(alloc::boxed::Box<RedbackliSpec>),
    /// MS-DCOM IRemoteActivation protocol specification.
    Remact(alloc::boxed::Box<RemactSpec<'a>>),
    /// RESTCONF (YANG over HTTP) protocol specification.
    Restconf(alloc::boxed::Box<RestconfSpec<'a>>),
    /// RethinkDB V1_0 Wire Protocol protocol specification.
    Rethinkdb(alloc::boxed::Box<RethinkdbSpec<'a>>),
    /// ONC-RPC Remote Execution (rexd) protocol specification.
    Rexd(alloc::boxed::Box<RexdSpec>),
    /// BSD Remote Process Execution Protocol protocol specification.
    Rexec(alloc::boxed::Box<RexecSpec<'a>>),
    /// Identification Protocol (IDENT/AUTH) protocol specification.
    Rfc1413(alloc::boxed::Box<Rfc1413Spec<'a>>),
    /// MS-OXCRPC Exchange Referral (RFR) protocol specification.
    Rfr(alloc::boxed::Box<RfrSpec<'a>>),
    /// RFtap Radio Metadata Encapsulation protocol specification.
    Rftap(alloc::boxed::Box<RftapSpec<'a>>),
    /// Riemann Event Stream Protocol protocol specification.
    Riemann(alloc::boxed::Box<RiemannSpec<'a>>),
    /// Remote Job Entry (RJE) protocol specification.
    Rje(alloc::boxed::Box<RjeSpec<'a>>),
    /// ITU-T X.880 / X.229 ROSE protocol specification.
    Ros(alloc::boxed::Box<RosSpec<'a>>),
    /// Remote Packet Capture (RPCAP) protocol specification.
    Rpcap(alloc::boxed::Box<RpcapSpec>),
    /// Samba RPC Echo Test Interface protocol specification.
    Rpcecho(alloc::boxed::Box<RpcechoSpec<'a>>),
    /// ONC-RPC Remote Disk Quota (rquotad) protocol specification.
    Rquota(alloc::boxed::Box<RquotaSpec>),
    /// MS-RRASM Routing & Remote Access RPC protocol specification.
    Rras(alloc::boxed::Box<RrasSpec<'a>>),
    /// DCE Registry Server Account (RS_ACCT) protocol specification.
    Rsacct(alloc::boxed::Box<RsacctSpec<'a>>),
    /// DCE Registry Server Misc (rs_misc) protocol specification.
    Rsmisc(alloc::boxed::Box<RsmiscSpec<'a>>),
    /// RMCP Security-Extensions Protocol (RSP) protocol specification.
    Rsp(alloc::boxed::Box<RspSpec>),
    /// DCE Registry Server PGO (RS_PGO) protocol specification.
    Rspgo(alloc::boxed::Box<RspgoSpec<'a>>),
    /// DCE Registry Server Policy (RS_PLCY) protocol specification.
    Rsplcy(alloc::boxed::Box<RsplcySpec<'a>>),
    /// ONC-RPC Remote Statistics (rstatd) protocol specification.
    Rstat(alloc::boxed::Box<RstatSpec>),
    /// IEC 61850-90-5 Routable Sampled Values (R-SV) protocol specification.
    Rsv(alloc::boxed::Box<RsvSpec<'a>>),
    /// Aruba Real-Time Location System (RTLS) protocol specification.
    Rtls(alloc::boxed::Box<RtlsSpec>),
    /// ITU-T X.228 RTSE Reliable Transfer protocol specification.
    Rtse(alloc::boxed::Box<RtseSpec<'a>>),
    /// Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) protocol specification.
    Rudp(alloc::boxed::Box<RudpSpec>),
    /// ONC-RPC Remote Users (rusersd) protocol specification.
    Rusers(alloc::boxed::Box<RusersSpec>),
    /// ONC-RPC Remote Wall (rwalld) protocol specification.
    Rwall(alloc::boxed::Box<RwallSpec>),
    /// Referral Whois (RWhois v1.5) protocol specification.
    Rwhois(alloc::boxed::Box<RwhoisSpec<'a>>),
    /// ONC-RPC Solstice Admin Daemon (sadmind) protocol specification.
    Sadmind(alloc::boxed::Box<SadmindSpec>),
    /// MS-SAMR Security Account Manager protocol specification.
    Samr(alloc::boxed::Box<SamrSpec<'a>>),
    /// Simple Certificate Enrollment Protocol (SCEP) protocol specification.
    Scep(alloc::boxed::Box<ScepSpec<'a>>),
    /// SCIM 2.0 Identity Provisioning protocol specification.
    Scim(alloc::boxed::Box<ScimSpec<'a>>),
    /// ZigBee Smart Energy / SCoP Transport protocol specification.
    Scop(alloc::boxed::Box<ScopSpec>),
    /// Server-Based Certificate Validation Protocol (SCVP) protocol specification.
    Scvp(alloc::boxed::Box<ScvpSpec<'a>>),
    /// ScyllaDB Internal Seastar RPC protocol specification.
    Scylla(alloc::boxed::Box<ScyllaSpec>),
    /// SeedLink Seismology Waveform Streaming protocol specification.
    Seedlink(alloc::boxed::Box<SeedlinkSpec<'a>>),
    /// SEL Fast Meter Protocol protocol specification.
    Selfm(alloc::boxed::Box<SelfmSpec>),
    /// HashiCorp Serf / Consul SWIM Gossip protocol specification.
    Serf(alloc::boxed::Box<SerfSpec<'a>>),
    /// ONC-RPC SGI Mount Service protocol specification.
    Sgimount(alloc::boxed::Box<SgimountSpec>),
    /// ManageSieve Mail Filter Management protocol specification.
    Sieve(alloc::boxed::Box<SieveSpec<'a>>),
    /// NATO STANAG 5602 SIMPLE protocol specification.
    Simple(alloc::boxed::Box<SimpleSpec>),
    /// DVB SimulCrypt (ETSI TS 103 197) protocol specification.
    Simulcrypt(alloc::boxed::Box<SimulcryptSpec>),
    /// 6LoWPAN over ZEPv2 / IEEE 802.15.4 protocol specification.
    Sixlowpan(alloc::boxed::Box<SixlowpanSpec>),
    /// Legacy Skype Protocol protocol specification.
    Skype(alloc::boxed::Box<SkypeSpec>),
    /// Slurm Workload Manager RPC Header protocol specification.
    Slurm(alloc::boxed::Box<SlurmSpec>),
    /// Smart Message Language (SML) protocol specification.
    Sml(alloc::boxed::Box<SmlSpec<'a>>),
    /// Simple Network Paging Protocol v3 (SNPP) protocol specification.
    Snpp(alloc::boxed::Box<SnppSpec<'a>>),
    /// SOAP 1.2 Envelope over HTTP protocol specification.
    Soap(alloc::boxed::Box<SoapSpec<'a>>),
    /// Linux-CAN socketcand TCP Daemon protocol specification.
    Socketcand(alloc::boxed::Box<SocketcandSpec<'a>>),
    /// Apache Solr HTTP Query/Update API protocol specification.
    Solr(alloc::boxed::Box<SolrSpec<'a>>),
    /// Nasdaq SoupBinTCP 4.0 protocol specification.
    Soupbintcp(alloc::boxed::Box<SoupbintcpSpec<'a>>),
    /// Spartan Protocol protocol specification.
    Spartan(alloc::boxed::Box<SpartanSpec<'a>>),
    /// SPICE Remote Desktop Protocol protocol specification.
    Spice(alloc::boxed::Box<SpiceSpec<'a>>),
    /// MS-RPRN Print Spooler Service protocol specification.
    Spoolss(alloc::boxed::Box<SpoolssSpec<'a>>),
    /// ONC-RPC Spray Benchmark (sprayd) protocol specification.
    Spray(alloc::boxed::Box<SpraySpec>),
    /// ITU-T V.150.1 Simple Packet Relay Transport (SPRT) protocol specification.
    Sprt(alloc::boxed::Box<SprtSpec>),
    /// Secure RTCP (RFC 3711 SRTCP) protocol specification.
    Srtcp(alloc::boxed::Box<SrtcpSpec>),
    /// MS-SRVS Server Service protocol specification.
    Srvsvc(alloc::boxed::Box<SrvsvcSpec<'a>>),
    /// ITU-T Q.2110 SSCOP over UDP protocol specification.
    Sscop(alloc::boxed::Box<SscopSpec>),
    /// ONC-RPC NSM Callback (statnotify) protocol specification.
    Statnotify(alloc::boxed::Box<StatnotifySpec>),
    /// StatsD Metrics Protocol protocol specification.
    Statsd(alloc::boxed::Box<StatsdSpec<'a>>),
    /// STOMP 1.2 Messaging Protocol protocol specification.
    Stomp(alloc::boxed::Box<StompSpec<'a>>),
    /// Stratum v1 Mining JSON-RPC protocol specification.
    Stratumv1(alloc::boxed::Box<Stratumv1Spec<'a>>),
    /// MS-SCMR Service Control Manager protocol specification.
    Svcctl(alloc::boxed::Box<SvcctlSpec<'a>>),
    /// Syncthing Block Exchange Protocol (BEP v1) protocol specification.
    Syncthing(alloc::boxed::Box<SyncthingSpec<'a>>),
    /// Syslog over TLS protocol specification.
    Syslogtls(alloc::boxed::Box<SyslogtlsSpec<'a>>),
    /// Active Users (SYSTAT) protocol specification.
    Systat(alloc::boxed::Box<SystatSpec<'a>>),
    /// ITU-T T.124 Generic Conference Control (GCC) protocol specification.
    T124(alloc::boxed::Box<T124Spec<'a>>),
    /// ITU-T T.125 Multipoint Communication Service (MCS) protocol specification.
    T125(alloc::boxed::Box<T125Spec>),
    /// Classic TACACS (RFC 1492, UDP 49) protocol specification.
    Tacacsudp(alloc::boxed::Box<TacacsudpSpec<'a>>),
    /// Transport Adapter Layer Interface (RFC 3094) protocol specification.
    Tali(alloc::boxed::Box<TaliSpec<'a>>),
    /// BSD Talk v1 Control Protocol protocol specification.
    Talk(alloc::boxed::Box<TalkSpec<'a>>),
    /// MS-TRP Telephony API RPC protocol specification.
    Tapi(alloc::boxed::Box<TapiSpec<'a>>),
    /// Tarantool IPROTO Binary Protocol protocol specification.
    Tarantool(alloc::boxed::Box<TarantoolSpec>),
    /// DTN TCP Convergence Layer (TCPCL v3/v4) protocol specification.
    Tcpcl(alloc::boxed::Box<TcpclSpec<'a>>),
    /// ROS 1 TCPROS Transport Protocol protocol specification.
    Tcpros(alloc::boxed::Box<TcprosSpec<'a>>),
    /// Time Protocol (RFC 868) protocol specification.
    Timeproto(alloc::boxed::Box<TimeprotoSpec>),
    /// Tor Link/OR Cell Protocol (v4+) protocol specification.
    Tor(alloc::boxed::Box<TorSpec>),
    /// RFC 1006 TPKT ISO-on-TCP Header protocol specification.
    Tpkt(alloc::boxed::Box<TpktSpec<'a>>),
    /// Thread Radio Encapsulation Link (TREL) protocol specification.
    Trel(alloc::boxed::Box<TrelSpec>),
    /// MS-DLTM Distributed Link Tracking Server protocol specification.
    Trksvr(alloc::boxed::Box<TrksvrSpec<'a>>),
    /// MS-TSCH Task Scheduler Service protocol specification.
    Tsch(alloc::boxed::Box<TschSpec<'a>>),
    /// Tailscale Magicsock Disco Protocol protocol specification.
    Tsdisco(alloc::boxed::Box<TsdiscoSpec>),
    /// TeamSpeak 3 DNS (TSDNS) protocol specification.
    Tsdns(alloc::boxed::Box<TsdnsSpec<'a>>),
    /// BSD Time Synchronization Protocol (timed) protocol specification.
    Tsp(alloc::boxed::Box<TspSpec<'a>>),
    /// TURN ChannelData Framing (RFC 8656) protocol specification.
    Turnchannel(alloc::boxed::Box<TurnchannelSpec>),
    /// Oracle / BEA Tuxedo ATMI protocol specification.
    Tuxedo(alloc::boxed::Box<TuxedoSpec>),
    /// Alcatel-Lucent Universal Alcatel over UDP protocol specification.
    Uaudp(alloc::boxed::Box<UaudpSpec>),
    /// Ubiquiti Discovery Protocol (UBDP) protocol specification.
    Ubdp(alloc::boxed::Box<UbdpSpec>),
    /// UDP-based Data Transfer (UDT v4) protocol specification.
    Udt(alloc::boxed::Box<UdtSpec>),
    /// Ettus USRP Hardware Driver (UHD Control) protocol specification.
    Uhd(alloc::boxed::Box<UhdSpec>),
    /// UMTS RRC (via GSMTAP) protocol specification.
    Umtsrrc(alloc::boxed::Box<UmtsrrcSpec>),
    /// Nortel/Avaya UNISTIM IP Phone Protocol protocol specification.
    Unistim(alloc::boxed::Box<UnistimSpec>),
    /// Linux USB/IP Protocol protocol specification.
    Usbip(alloc::boxed::Box<UsbipSpec<'a>>),
    /// H3C/Huawei UserLog Telemetry protocol specification.
    Userlog(alloc::boxed::Box<UserlogSpec>),
    /// UUCP Network Daemon (uucpd) protocol specification.
    Uucp(alloc::boxed::Box<UucpSpec<'a>>),
    /// VB-Audio VBAN Audio-over-IP protocol specification.
    Vban(alloc::boxed::Box<VbanSpec<'a>>),
    /// Teledyne LeCroy VICP protocol specification.
    Vicp(alloc::boxed::Box<VicpSpec<'a>>),
    /// VMware ESXi Heartbeat protocol specification.
    Vmwarehb(alloc::boxed::Box<VmwarehbSpec>),
    /// VITA 49 VITA Radio Transport (VRT) protocol specification.
    Vrt(alloc::boxed::Box<VrtSpec>),
    /// Video Services over IP (VSIP) protocol specification.
    Vsip(alloc::boxed::Box<VsipSpec>),
    /// COVESA vSomeIP Internal Routing IPC protocol specification.
    Vsomeip(alloc::boxed::Box<VsomeipSpec>),
    /// VXI-11 Asynchronous Abort Channel protocol specification.
    Vxi11async(alloc::boxed::Box<Vxi11asyncSpec>),
    /// VXI-11 Core Instrument Channel protocol specification.
    Vxi11core(alloc::boxed::Box<Vxi11coreSpec>),
    /// VXI-11 Interrupt Channel protocol specification.
    Vxi11intr(alloc::boxed::Box<Vxi11intrSpec>),
    /// 3GPP W1AP (NG-RAN ng-eNB CU-DU) protocol specification.
    W1ap(alloc::boxed::Box<W1apSpec>),
    /// Extreme/Enterasys WASSP protocol specification.
    Wassp(alloc::boxed::Box<WasspSpec>),
    /// WebDAV HTTP Extensions protocol specification.
    Webdav(alloc::boxed::Box<WebdavSpec<'a>>),
    /// WiMAX MAC-PHY over Ethernet (NWGI) protocol specification.
    Wimaxmacphy(alloc::boxed::Box<WimaxmacphySpec>),
    /// MS-RRP Windows Remote Registry protocol specification.
    Winreg(alloc::boxed::Box<WinregSpec<'a>>),
    /// MS-SWN SMB Witness Service protocol specification.
    Witness(alloc::boxed::Box<WitnessSpec<'a>>),
    /// MS-WKST Workstation Service protocol specification.
    Wkssvc(alloc::boxed::Box<WkssvcSpec<'a>>),
    /// IEEE 802.11 Wireless LAN (via TZSP) protocol specification.
    Wlan(alloc::boxed::Box<WlanSpec<'a>>),
    /// World of Warcraft Auth Protocol protocol specification.
    Wow(alloc::boxed::Box<WowSpec>),
    /// WAP Wireless Transport Layer Security (WTLS) protocol specification.
    Wtls(alloc::boxed::Box<WtlsSpec>),
    /// ITU-T X.411 X.400 P1 MTS Transfer protocol specification.
    X400p1(alloc::boxed::Box<X400p1Spec<'a>>),
    /// ITU-T X.420 X.400 P22 IPM Object protocol specification.
    X400p22(alloc::boxed::Box<X400p22Spec<'a>>),
    /// ITU-T X.411 X.400 P3 MTS Access protocol specification.
    X400p3(alloc::boxed::Box<X400p3Spec<'a>>),
    /// ITU-T X.413 X.400 P7 MS Access protocol specification.
    X400p7(alloc::boxed::Box<X400p7Spec<'a>>),
    /// XML-RPC over HTTP protocol specification.
    Xmlrpc(alloc::boxed::Box<XmlrpcSpec<'a>>),
    /// Xyplex Terminal Server Protocol protocol specification.
    Xyplex(alloc::boxed::Box<XyplexSpec>),
    /// YAMI4 Messaging Protocol protocol specification.
    Yami(alloc::boxed::Box<YamiSpec>),
    /// ONC-RPC NIS/YP Binder (ypbind) protocol specification.
    Ypbind(alloc::boxed::Box<YpbindSpec>),
    /// ONC-RPC NIS Password Daemon (yppasswdd) protocol specification.
    Yppasswd(alloc::boxed::Box<YppasswdSpec>),
    /// ONC-RPC NIS/YP Server (ypserv) protocol specification.
    Ypserv(alloc::boxed::Box<YpservSpec>),
    /// ONC-RPC NIS Map Transfer (ypxfrd) protocol specification.
    Ypxfr(alloc::boxed::Box<YpxfrSpec>),
    /// ZigBee Application Support Layer (APS) protocol specification.
    Zbeeaps(alloc::boxed::Box<ZbeeapsSpec>),
    /// ZigBee Beacon Frame protocol specification.
    Zbeebeacon(alloc::boxed::Box<ZbeebeaconSpec>),
    /// ZigBee Green Power (ZGP) protocol specification.
    Zbeegp(alloc::boxed::Box<ZbeegpSpec>),
    /// ZigBee Network Layer (NWK) over ZEPv2 protocol specification.
    Zbeenwk(alloc::boxed::Box<ZbeenwkSpec>),
    /// ZigBee Cluster Library (ZCL) protocol specification.
    Zbeezcl(alloc::boxed::Box<ZbeezclSpec>),
    /// ZigBee Device Profile (ZDP) protocol specification.
    Zbeezdp(alloc::boxed::Box<ZbeezdpSpec>),
    /// ZigBee IP Beacon protocol specification.
    Zbipbeacon(alloc::boxed::Box<ZbipbeaconSpec>),
    /// Eclipse Zenoh v1 Wire Protocol protocol specification.
    Zenoh(alloc::boxed::Box<ZenohSpec<'a>>),
    /// CORBA Zipped Inter-ORB Protocol (ZIOP) protocol specification.
    Ziop(alloc::boxed::Box<ZiopSpec<'a>>),
    /// Zipkin HTTP v2 JSON Spans protocol specification.
    Zipkin(alloc::boxed::Box<ZipkinSpec<'a>>),
    /// ZeroMQ Message Transport Protocol (ZMTP 3.x) protocol specification.
    Zmtp(alloc::boxed::Box<ZmtpSpec<'a>>),
    /// Apache ZooKeeper Jute Protocol protocol specification.
    Zookeeper(alloc::boxed::Box<ZookeeperSpec<'a>>),
    /// Zebra Programming Language (ZPL II) protocol specification.
    Zpl(alloc::boxed::Box<ZplSpec<'a>>),
    /// ZRTP Media Path Key Negotiation (RFC 6189) protocol specification.
    Zrtp(alloc::boxed::Box<ZrtpSpec<'a>>),
    /// ZVT Kassenschnittstelle (German POS EFT) protocol specification.
    Zvt(alloc::boxed::Box<ZvtSpec>),
    /// DMTF DSP0236 MCTP base transport protocol specification.
    Mctp(alloc::boxed::Box<MctpSpec>),
    /// DMTF DSP0236 Section 12 MCTP Control protocol specification.
    Mctpc(alloc::boxed::Box<MctpcSpec>),
    /// DMTF DSP0240 PLDM over MCTP protocol specification.
    Pldm(alloc::boxed::Box<PldmSpec>),
    /// DMTF DSP0274 SPDM over MCTP protocol specification.
    Spdm(alloc::boxed::Box<SpdmSpec>),
    /// NVMe Management Interface over MCTP protocol specification.
    Nvmemi(alloc::boxed::Box<NvmemiSpec>),
    /// RFC 8915 NTS-KE protocol specification.
    Ntske(alloc::boxed::Box<NtskeSpec<'a>>),
    /// RFC 9292 Binary HTTP protocol specification.
    Bhttp(alloc::boxed::Box<BhttpSpec<'a>>),
    /// RFC 9458 Oblivious HTTP protocol specification.
    Ohttp(alloc::boxed::Box<OhttpSpec>),
    /// RFC 9298 / RFC 9484 / RFC 9297 MASQUE protocol specification.
    Masque(alloc::boxed::Box<MasqueSpec<'a>>),
    /// RFC 9528 EDHOC over CoAP protocol specification.
    Edhoc(alloc::boxed::Box<EdhocSpec>),
    /// RFC 8613 OSCORE over CoAP protocol specification.
    Oscore(alloc::boxed::Box<OscoreSpec>),
    /// RFC 9052 COSE protocol specification.
    Cose(alloc::boxed::Box<CoseSpec<'a>>),
    /// RFC 5040 / RFC 5041 / RFC 5044 iWARP RDMAP protocol specification.
    Rdmap(alloc::boxed::Box<RdmapSpec>),
    /// AUTOSAR SOME/IP-SD protocol specification.
    Someipsd(alloc::boxed::Box<SomeipsdSpec>),
    /// ISO 14229-1 UDS over DoIP protocol specification.
    Uds(alloc::boxed::Box<UdsSpec>),
    /// ASAM MCD-1 XCP on Ethernet v1.4 protocol specification.
    Xcp(alloc::boxed::Box<XcpSpec>),
    /// GSMA SGP.22 v2.x protocol specification.
    Sgp22(alloc::boxed::Box<Sgp22Spec<'a>>),
    /// GSMA SGP.32 v3.x protocol specification.
    Sgp32(alloc::boxed::Box<Sgp32Spec<'a>>),
    /// MAVLink v2 protocol specification.
    Mavlink(alloc::boxed::Box<MavlinkSpec>),
    /// Tailscale DERP protocol specification.
    Derp(alloc::boxed::Box<DerpSpec>),
    /// Raw payload.
    Raw(Vec<u8>),
}

/// Recorded numeric bound entry `(label, value, min, max, span)` for semantic range validation.
pub type RawBoundEntry = (&'static str, u64, u64, u64, (usize, usize));

/// A single frame statement inside a flow.
///
/// Syntax mapping: `<caller> ->|<- <callee> [l2/l3/l4 modifiers] <protocol> [protocol_spec] [wait <duration>]`
///
/// # Examples
/// ```text
/// client -> server tcp syn ack payload "World" wait 10ms
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameStatement<'a> {
    /// The caller (source) identifier with span.
    pub caller: Spanned<&'a str>,
    /// The direction of the packet.
    pub dir: Direction,
    /// Alias for direction matching the layered contract.
    pub arrow: ArrowDirection,
    /// The callee (destination) identifier with span.
    pub callee: Spanned<&'a str>,
    /// The protocol used.
    pub protocol: Protocol,
    /// Optional protocol-specific scoped details.
    pub protocol_spec: Option<ProtocolSpec<'a>>,
    /// Layer 2 modifiers.
    pub l2: L2Modifiers,
    /// Layer 3 modifiers.
    pub l3: L3Modifiers,
    /// Layer 4 modifiers.
    pub l4: L4Modifiers,
    /// Optional string payload.
    pub payload: Option<String>,
    /// Optional raw byte sequence decoded from `payload` (preserving `\x80`..`\xff` as raw octets).
    pub payload_bytes: Option<Vec<u8>>,
    /// Optional raw binary hex payload.
    pub hex_payload: Option<Vec<u8>>,
    /// Optional per-frame PCAPNG Enhanced Packet Block comment (`comment <str>`).
    pub comment: Option<String>,
    /// Optional wait time before sending the packet (in nanoseconds).
    pub wait: Option<u64>,
    /// Optional packet-level source IP override (distinct from payload `srcip` modifiers).
    pub src_ip_override: Option<IpAddr>,
    /// Optional packet-level destination IP override (distinct from payload `dstip` modifiers).
    pub dst_ip_override: Option<IpAddr>,
    /// Whether `wait random` was specified on this statement.
    pub wait_random: bool,
    /// Whether `payload random` was specified on this statement.
    pub payload_random: bool,
    /// Symbolic parameter, `random`, and inclusive range bindings attached to modifier slots.
    pub bindings: Vec<FieldBinding<'a>>,
    /// Source span of this statement.
    pub span: (usize, usize),
    /// Raw parsed VLAN ID and span for semantic range validation.
    pub raw_vlan: Option<(u32, (usize, usize))>,
    /// Raw parsed `qinq` modifier span for semantic conflict checks.
    pub raw_qinq_span: Option<(usize, usize)>,
    /// Raw parsed `innervlan` modifier span for semantic parent checks.
    pub raw_inner_vlan_span: Option<(usize, usize)>,
    /// Raw parsed `pcp` modifier span for semantic parent checks.
    pub raw_pcp_span: Option<(usize, usize)>,
    /// Raw parsed `dei` modifier span for semantic parent checks.
    pub raw_dei_span: Option<(usize, usize)>,
    /// Raw parsed MPLS sub-modifier (`exp`/`bos`/`mplsttl`) span for semantic parent checks.
    pub raw_mpls_sub_span: Option<(usize, usize)>,
    /// Raw parsed DSCP and span for semantic range validation.
    pub raw_dscp: Option<(u32, (usize, usize))>,
    /// Raw parsed ECN and span for semantic range validation.
    pub raw_ecn: Option<(u32, (usize, usize))>,
    /// Raw parsed TTL and span for semantic range validation.
    pub raw_ttl: Option<(u32, (usize, usize))>,
    /// Raw parsed FLOWLABEL and span for semantic range validation.
    pub raw_flowlabel: Option<(u32, (usize, usize))>,
    /// Raw parsed `df` modifier span for IPv6 incompatibility checks.
    pub raw_df_span: Option<(usize, usize)>,
    /// Raw parsed `fragoffset` modifier value and span for range/family validation.
    pub raw_frag_offset: Option<(u32, (usize, usize))>,
    /// Raw parsed `nochecksum` modifier span for non-UDP incompatibility checks.
    pub raw_no_checksum_span: Option<(usize, usize)>,
    /// Raw parsed `badipchecksum` modifier span for IPv6 incompatibility checks.
    pub raw_bad_ip_checksum_span: Option<(usize, usize)>,
    /// Raw parsed GENTRAP span for semantic range validation.
    pub raw_gentrap_span: Option<(usize, usize)>,
    /// Raw parsed `hellotime` value and span for HSRP semantic range validation (`0..=255`).
    pub raw_hellotime: Option<(u16, (usize, usize))>,
    /// Raw numeric field values `(label, value, min, max, span)` recorded for semantic range validation.
    pub raw_bounds: Vec<RawBoundEntry>,
    /// Source span of a bare `nop` modifier for cross-protocol validation.
    pub raw_nop_span: Option<(usize, usize)>,
    /// Source span of an explicit `tsn` modifier for SCTP carrier validation.
    pub raw_tsn_span: Option<(usize, usize)>,
    /// Any duplicate statement modifiers detected during parsing.
    pub duplicate_modifiers: Vec<(String, (usize, usize))>,

    // Flat compatibility fields for snmp_builder and backend
    /// Optional source port.
    pub src_port: Option<u16>,
    /// Optional destination port.
    pub dst_port: Option<u16>,
    /// TCP flags.
    pub flags: Vec<TcpFlag>,
    /// Optional TCP sequence number.
    pub seq: Option<u32>,
    /// Optional TCP acknowledgment number.
    pub ack_num: Option<u32>,
    /// Optional TCP window size.
    pub win: Option<u16>,
    /// Optional TCP urgent pointer.
    pub urgent: Option<u16>,
    /// Optional SNMP community string.
    pub community: Option<&'a str>,
    /// Optional SNMP user.
    pub user: Option<&'a str>,
    /// Optional SNMP OID.
    pub oid: Option<&'a str>,
    /// Optional SNMP system uptime.
    pub sys_up_time: Option<u32>,
    /// PDU Type.
    pub pdu_type: Option<SnmpPduType>,
    /// Optional enterprise OID for v1 traps.
    pub enterprise: Option<&'a str>,
    /// Optional agent IP for v1 traps.
    pub agent_ip: Option<IpAddr>,
    /// Optional generic trap for v1 traps.
    pub gen_trap: Option<u32>,
    /// Optional specific trap for v1 traps.
    pub spec_trap: Option<u32>,
    /// Optional engine ID for v3.
    pub engine_id: Option<&'a str>,
    /// Optional engine boots for v3.
    pub engine_boots: Option<u32>,
    /// Optional engine time for v3.
    pub engine_time: Option<u32>,
    /// Optional context name for v3.
    pub context_name: Option<&'a str>,
    /// Optional auth params for v3.
    pub auth: Option<(SnmpAuthType, &'a str)>,
    /// Optional priv params for v3.
    pub priv_param: Option<(SnmpPrivType, &'a str)>,
    /// List of variable bindings.
    pub varbinds: Vec<VarBindAst<'a>>,
    /// Optional Non-Repeaters for GETBULK.
    pub non_repeaters: Option<u32>,
    /// Optional Max-Repetitions for GETBULK.
    pub max_repetitions: Option<u32>,
    /// Optional Request ID.
    pub req_id: Option<u32>,
}

impl<'a> FrameStatement<'a> {
    /// Returns the effective payload bytes for this frame statement.
    ///
    /// Prioritizes `hex_payload` if present, then `payload_bytes` (preserving single-octet
    /// `\x80`..`\xff` escapes), falling back to UTF-8 bytes of `payload`.
    pub fn effective_payload(&self) -> Option<&[u8]> {
        if let Some(hex) = &self.hex_payload {
            Some(hex.as_slice())
        } else if let Some(bytes) = &self.payload_bytes {
            Some(bytes.as_slice())
        } else {
            self.payload.as_deref().map(str::as_bytes)
        }
    }
}

/// A statement inside a `flow` definition body.
///
/// Syntax mapping: `flow <name>(<params>) { <frame | invocation | repeat | iterate | sweep> ... }`
#[doc(alias = "flow")]
#[doc(alias = "repeat")]
#[doc(alias = "iterate")]
#[doc(alias = "sweep")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowStatement<'a> {
    /// A directional packet statement inside the flow body.
    Frame(alloc::boxed::Box<FrameStatement<'a>>),
    /// A nested flow invocation inside the flow body.
    Invocation(TemplateInvocation<'a>),
    /// A `repeat <count> { ... }` block replaying exact packet bytes and wait cadence.
    Repeat {
        /// Number of byte-identical copies (`u64`).
        count: u64,
        /// Nested flow statements captured on pass 1 and replayed `count` times.
        body: Vec<FlowStatement<'a>>,
        /// Source span of the `repeat` block.
        span: (usize, usize),
    },
    /// An `iterate <count> { ... }` block re-executing statements with live state and PRNG draws.
    Iterate {
        /// Number of stateful iterations (`u64`).
        count: u64,
        /// Nested flow statements re-executed `count` times.
        body: Vec<FlowStatement<'a>>,
        /// Source span of the `iterate` block.
        span: (usize, usize),
    },
    /// A `sweep { <stmt> }` block stepping a single inclusive `a..b` range.
    Sweep {
        /// Exactly one inline frame statement or one flow invocation.
        body: alloc::boxed::Box<FlowStatement<'a>>,
        /// Source span of the `sweep` block.
        span: (usize, usize),
    },
}

/// A flow definition in the form `flow name([type] arg1, [type] arg2) { statements }`
///
/// Syntax mapping: `flow <name>(<param1>, <param2>) { <statements> }`
///
/// # Examples
/// ```text
/// flow name(arg1, arg2) {
///     arg1 -> arg2 tcp syn
/// }
/// ```
#[doc(alias = "flow")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowDef<'a> {
    /// The name of the flow.
    pub name: &'a str,
    /// The parameter names of the flow.
    pub params: Vec<&'a str>,
    /// Parameter declarations including optional [`ParamType`] annotations.
    pub typed_params: Vec<FlowParam<'a>>,
    /// Top-level frame statements inside the flow (backwards-compatibility projection).
    pub statements: Vec<FrameStatement<'a>>,
    /// Structured statements inside the flow body (frames, nested invocations, `repeat`, `iterate`, and `sweep`).
    pub body: Vec<FlowStatement<'a>>,
    /// Whether the file defining this flow enabled `config { implicitsweep }`.
    pub implicit_sweep: bool,
    /// Source span of this flow definition.
    pub span: (usize, usize),
}

/// An argument passed to a flow invocation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Argument<'a> {
    /// A host or parameter variable reference, e.g., `my_client`.
    Variable(&'a str),
    /// A signed integer literal (including port and VLAN values).
    Int(i128),
    /// An IPv4 or IPv6 literal address.
    Ip(IpAddr),
    /// A CIDR prefix literal with verified zero host bits.
    Cidr(CidrBlock),
    /// A 6-byte IEEE 802.3 MAC address literal.
    Mac([u8; 6]),
    /// A duration literal converted to nanoseconds.
    DurationNs(u64),
    /// An unescaped quoted text literal.
    Text(String),
    /// A decoded raw hexadecimal byte vector.
    Hex(Vec<u8>),
    /// A dotted ASN.1 Object Identifier slice.
    Oid(&'a str),
    /// A single bounded `random` value evaluated once per call.
    Random,
    /// An inclusive `start..end` range argument (ascending or descending).
    Range {
        /// Inclusive starting bound.
        start: alloc::boxed::Box<Argument<'a>>,
        /// Inclusive ending bound.
        end: alloc::boxed::Box<Argument<'a>>,
        /// Source span of the range expression.
        span: (usize, usize),
    },
}

/// A flow invocation, e.g., `tcp_handshake(my_client, google_dns)`
///
/// # Examples
/// ```rust
/// use frameassembly::ast::RunStatement;
/// use frameassembly::parser::parse_program;
/// let prog = parse_program("host a { ip 10.0.0.1 }\nflow f(x) { x -> x icmp }\ncompile { f(a) }").unwrap();
/// assert!(matches!(prog.compile_block[0], RunStatement::Invocation(_)));
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateInvocation<'a> {
    /// The name of the flow being invoked.
    pub name: &'a str,
    /// The arguments passed to the flow.
    pub args: Vec<Argument<'a>>,
    /// Source span of the invocation.
    pub span: (usize, usize),
}

/// A statement in the `compile` block: invocation, inline frame, `repeat`, `iterate`, or `sweep`.
#[doc(alias = "compile")]
#[doc(alias = "repeat")]
#[doc(alias = "iterate")]
#[doc(alias = "sweep")]
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStatement<'a> {
    /// A single template invocation directly in the block.
    Invocation(TemplateInvocation<'a>),
    /// An inline directional frame statement directly inside `compile`.
    Frame(alloc::boxed::Box<FrameStatement<'a>>),
    /// A `repeat <count> { ... }` block replaying exact packet bytes and wait cadence.
    Repeat {
        /// Number of byte-identical copies (`u64`).
        count: u64,
        /// Nested compile statements captured on pass 1 and replayed `count` times.
        body: Vec<RunStatement<'a>>,
        /// Source span of the `repeat` block.
        span: (usize, usize),
    },
    /// An `iterate <count> { ... }` block re-executing statements with live state and PRNG draws.
    Iterate {
        /// Number of stateful iterations (`u64`).
        count: u64,
        /// Nested compile statements re-executed `count` times.
        body: Vec<RunStatement<'a>>,
        /// Source span of the `iterate` block.
        span: (usize, usize),
    },
    /// A `sweep { <stmt> }` block stepping a single inclusive `a..b` range.
    Sweep {
        /// Exactly one inline frame statement or one flow invocation.
        body: alloc::boxed::Box<RunStatement<'a>>,
        /// Source span of the `sweep` block.
        span: (usize, usize),
    },
}

/// The root of the AST containing configuration, hosts, flows, optional compile block, and warnings.
///
/// # Examples
/// ```rust
/// use frameassembly::parser::parse_program;
/// let prog = parse_program("host a { ip 10.0.0.1 }\ncompile {}").unwrap();
/// assert_eq!(prog.hosts.len(), 1);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program<'a> {
    /// Optional top-level `config { ... }` block directives.
    pub config: ConfigBlock<'a>,
    /// The list of host definitions.
    pub hosts: Vec<HostDef<'a>>,
    /// The list of flow definitions.
    pub flows: Vec<FlowDef<'a>>,
    /// The list of statements in the compile block.
    pub compile_block: Vec<RunStatement<'a>>,
    /// Whether this file omitted `compile { ... }` and represents a standalone library module.
    pub is_library: bool,
    /// Non-fatal compiler warnings (e.g. `repeat` wrapping stateful TCP/SCTP frames).
    pub warnings: Vec<crate::error::CompilerWarning>,
}

impl<'a> Program<'a> {
    /// Maximum number of protocols collected in [`Self::emitted_protocols`] to bound cyclic/large loop expansion.
    const MAX_COLLECTED_PROTOCOLS: usize = 100_000;

    /// Returns the ordered sequence of [`Protocol`] variants emitted by evaluating [`Self::compile_block`].
    pub fn emitted_protocols(&self) -> Vec<Protocol> {
        let mut protocols = Vec::new();
        let mut visiting = Vec::new();
        self.collect_run_protocols(&self.compile_block, &mut visiting, &mut protocols);
        protocols
    }

    /// Repeats `protocols[before_len..]` up to `cap` total iterations via exponential slice doubling,
    /// bounded by [`Self::MAX_COLLECTED_PROTOCOLS`].
    fn repeat_collected_slice(protocols: &mut Vec<Protocol>, before_len: usize, cap: usize) {
        let one_iter = protocols.len().saturating_sub(before_len);
        if one_iter == 0 || cap <= 1 {
            return;
        }
        let remaining_slots = Self::MAX_COLLECTED_PROTOCOLS.saturating_sub(protocols.len());
        let target_extra = (cap - 1).saturating_mul(one_iter).min(remaining_slots);
        if target_extra == 0 {
            return;
        }
        protocols.reserve(target_extra);
        let mut copied = 0usize;
        while copied < target_extra {
            let available = one_iter + copied;
            let chunk = available.min(target_extra - copied);
            protocols.extend_from_within(before_len..before_len + chunk);
            copied += chunk;
        }
    }

    /// Recursively collects emitted [`Protocol`] variants from `compile` block [`RunStatement`] items.
    fn collect_run_protocols(
        &self,
        items: &[RunStatement<'a>],
        visiting: &mut Vec<&'a str>,
        protocols: &mut Vec<Protocol>,
    ) {
        for item in items {
            if protocols.len() >= Self::MAX_COLLECTED_PROTOCOLS {
                break;
            }
            match item {
                RunStatement::Frame(stmt) => protocols.push(stmt.protocol),
                RunStatement::Invocation(inv) => {
                    self.collect_flow_by_name(inv.name, visiting, protocols);
                }
                RunStatement::Repeat { count, body, .. }
                | RunStatement::Iterate { count, body, .. } => {
                    let cap = (*count).min(Self::MAX_COLLECTED_PROTOCOLS as u64) as usize;
                    if cap == 0 || body.is_empty() {
                        continue;
                    }
                    let before_len = protocols.len();
                    self.collect_run_protocols(body, visiting, protocols);
                    Self::repeat_collected_slice(protocols, before_len, cap);
                }
                RunStatement::Sweep { body, .. } => {
                    self.collect_run_protocols(
                        core::slice::from_ref(body.as_ref()),
                        visiting,
                        protocols,
                    );
                }
            }
        }
    }

    /// Resolves a flow definition by name and collects its emitted [`Protocol`] variants while avoiding cycles.
    fn collect_flow_by_name(
        &self,
        name: &str,
        visiting: &mut Vec<&'a str>,
        protocols: &mut Vec<Protocol>,
    ) {
        let Some(flow) = self
            .flows
            .iter()
            .find(|candidate| candidate.name.eq_ignore_ascii_case(name))
        else {
            return;
        };
        if visiting
            .iter()
            .any(|&visited| visited.eq_ignore_ascii_case(flow.name))
        {
            return;
        }
        visiting.push(flow.name);
        if flow.body.is_empty() && !flow.statements.is_empty() {
            for stmt in &flow.statements {
                if protocols.len() >= Self::MAX_COLLECTED_PROTOCOLS {
                    break;
                }
                protocols.push(stmt.protocol);
            }
        } else {
            self.collect_flow_statements(&flow.body, visiting, protocols);
        }
        visiting.pop();
    }

    /// Recursively collects emitted [`Protocol`] variants from [`FlowStatement`] items inside a flow body.
    fn collect_flow_statements(
        &self,
        items: &[FlowStatement<'a>],
        visiting: &mut Vec<&'a str>,
        protocols: &mut Vec<Protocol>,
    ) {
        for item in items {
            if protocols.len() >= Self::MAX_COLLECTED_PROTOCOLS {
                break;
            }
            match item {
                FlowStatement::Frame(stmt) => protocols.push(stmt.protocol),
                FlowStatement::Invocation(inv) => {
                    self.collect_flow_by_name(inv.name, visiting, protocols);
                }
                FlowStatement::Repeat { count, body, .. }
                | FlowStatement::Iterate { count, body, .. } => {
                    let cap = (*count).min(Self::MAX_COLLECTED_PROTOCOLS as u64) as usize;
                    if cap == 0 || body.is_empty() {
                        continue;
                    }
                    let before_len = protocols.len();
                    self.collect_flow_statements(body, visiting, protocols);
                    Self::repeat_collected_slice(protocols, before_len, cap);
                }
                FlowStatement::Sweep { body, .. } => {
                    self.collect_flow_statements(
                        core::slice::from_ref(body.as_ref()),
                        visiting,
                        protocols,
                    );
                }
            }
        }
    }
}
