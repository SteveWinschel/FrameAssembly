//! Deterministic backend evaluation and `.pcap` / `PCAPNG` wire packet emission engine.
//!
//! This module evaluates a validated [`Program`] AST, materializes `random` host addresses (from
//! coherent LAN default pools `10.0.0.0/24` and `fd00::/64` or explicit CIDRs) and MAC alias
//! chains upfront, applies 4-tier `defaults {}` precedence with `host`/`session`/`packet` scoping,
//! handles `copies` (exact byte + `wait` replay), `iterations` (stateful re-execution), direct
//! single `a..b` ranges (ascending/descending), standalone `wait` timing deltas, `protocol`
//! parameter lowering, and `mtu` enforcement without silent splitting, maintains bounded
//! transport-scoped port (`49152` default) and TCP/SCTP state machines, and emits
//! nanosecond-precision wire frames via [`FrameSink`], [`compile_program_with_options`], and
//! [`stream_program_to_capture_file`].

use crate::ast::field_bag::{FieldVal, apply_field_mod};
use crate::ast::*;
use crate::builders::l7::snmp::SnmpUsmKeyCache;
use crate::error::{CompilerError, CompilerWarning};
use crate::packet::{build_wire_packet, measure_l2_payload_for_mtu};
use crate::parser::CompileLimits;
use crate::pcap::{
    AtomicOutputFile, StreamingClassicPcapSink, StreamingPcapNgSink, analyze_capture_header,
};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

pub(crate) mod l2_l3_dispatch;
pub(crate) mod l7_dispatch;
pub mod rng;
pub(crate) mod state;

use l2_l3_dispatch::{
    L2L3DispatchContext, build_l3_stream_payload, try_build_l2_l3_or_sctp_packet,
};
use l7_dispatch::build_l7_packet_payload;
use rng::{
    RngState, default_ipv4_cidr, default_ipv6_cidr, default_os_seed, usable_ipv4_bounds,
    usable_ipv4_pool_size, usable_ipv6_bounds, usable_ipv6_pool_size,
};
use state::{
    Canonical4Tuple, DEFAULT_SRC_PORT, EndpointPairPorts, PortPairKey, PortQuery,
    PortTransportClass, SctpAssocState, TcpStreamState, apply_builder_port_overrides,
    canonical_4tuple, canonical_host_pair_idx, classify_port_transport, default_dst_port,
    evict_per_connection_defaults, evict_sctp_associations, evict_tcp_connections, modular_seq_max,
    resolve_and_update_pair_ports, rotate_closed_client_port, writeback_port_slot,
};

/// Maximum number of frames emitted by bounded in-memory / WASM compilations.
pub const MAX_EMITTED_FRAMES: usize = 100_000;

/// Maximum cumulative compiled frame + comment bytes emitted by bounded in-memory compilations (`300 MiB`).
const MAX_COMPILED_TOTAL_BYTES: usize = 300 * 1024 * 1024;

/// Maximum pass-1 template cache retained in RAM for `copies` replay (`16 MiB`).
///
/// Blocks whose pass-1 output exceeds this threshold snapshot `(ExecutionMaps, RngState)` and
/// deterministically re-stream passes `2..=N` in bounded RAM.
const REPEAT_CACHE_LIMIT_BYTES: usize = 16 * 1024 * 1024;

/// Safety depth cap guarding nested `flow` execution against programmatic AST cycles.
const MAX_FLOW_DEPTH: usize = 64;

/// Default capture start epoch in Unix seconds (`2023-11-14T22:13:20Z`).
const DEFAULT_CAPTURE_START_SEC: u64 = 1_700_000_000;

/// Default post-packet interval (`10ms`) when no `wait` or `defaults { wait }` is configured.
const DEFAULT_WAIT_NS: u64 = 10_000_000;

/// Default inclusive wait range (`0..=10ms`) for `wait random` when `random { wait }` is omitted.
const DEFAULT_RANDOM_WAIT_RANGE_NS: (u64, u64) = (0, 10_000_000);

/// Default inclusive byte-length range (`64..=64`) for `payload random` when `random { payload }` is omitted.
const DEFAULT_RANDOM_PAYLOAD_RANGE: (usize, usize) = (64, 64);

/// Default IPv4 TTL / IPv6 Hop Limit fallback.
const DEFAULT_TTL: u8 = 64;

/// Default TCP receive window fallback.
const DEFAULT_TCP_WINDOW: u16 = 64_240;

/// Default IPv4 Identification fallback.
const DEFAULT_IPID: u16 = 0;

/// Compiled wire frame paired with nanosecond timestamp, optional PCAPNG comment, linktype, and protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFrame {
    /// Raw synthesized frame bytes (Ethernet II or `LINUX_SLL2` for MCTP protocols).
    pub data: Vec<u8>,
    /// Capture timestamp in nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Optional per-packet comment propagated from `FrameStatement::comment`.
    pub comment: Option<String>,
    /// Standard libpcap/PCAPNG link-layer header type (`LINKTYPE_ETHERNET = 1` or `LINKTYPE_LINUX_SLL2 = 276`).
    pub linktype: u32,
    /// Source protocol discriminator emitted by the originating statement.
    pub protocol: Protocol,
}

/// Compilation options controlling PRNG seeding and frame/byte resource caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileOptions {
    /// Optional fallback PRNG seed used when `program.config.random_seed` is `None`.
    pub seed_override: Option<u64>,
    /// Emitted frame and byte ceilings (`WASM` defaults or `UNLIMITED` for native streaming).
    pub limits: CompileLimits,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            seed_override: None,
            limits: CompileLimits::WASM,
        }
    }
}

/// Streaming destination receiving compiled frames one packet at a time.
pub trait FrameSink {
    /// Consumes a single synthesized [`CompiledFrame`].
    ///
    /// # Errors
    /// Returns a descriptive `String` error if writing or validating the frame fails.
    fn emit_frame(&mut self, frame: CompiledFrame) -> Result<(), String>;
}

/// Summary statistics returned by streaming compilation entry points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamCompileStats {
    /// Total number of wire frames emitted across all blocks.
    pub packet_count: u64,
    /// Total number of declared hosts in the merged program.
    pub host_count: usize,
    /// Unique protocols emitted, ordered by first appearance (bounded by the 1,175 protocol set).
    pub protocols: Vec<Protocol>,
    /// Non-fatal compiler warnings propagated from parsing/validation.
    pub warnings: Vec<CompilerWarning>,
}

/// In-memory [`FrameSink`] used by [`compile_program_with_options`].
struct VecFrameSink {
    /// Accumulated compiled frames.
    frames: Vec<CompiledFrame>,
}

impl FrameSink for VecFrameSink {
    fn emit_frame(&mut self, frame: CompiledFrame) -> Result<(), String> {
        self.frames.push(frame);
        Ok(())
    }
}

/// Resolved host metadata combining materialized IP/MAC values with declaration and auto-MAC indices.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedHost<'a> {
    /// Materialized host definition (`ip` and `mac` concrete whenever random or aliased).
    pub host_def: HostDef<'a>,
    /// 0-based declaration index in `program.hosts` (keys `perhost` defaults independently of IP/MAC).
    pub decl_idx: usize,
    /// Index used for auto-derived unicast MAC numbering (`host_order_index.unwrap_or(decl_idx)`).
    pub mac_order_idx: usize,
}

/// Concrete evaluated value bound to a `flow` parameter or protocol-spec field override.
#[derive(Debug, Clone)]
pub(crate) enum BoundArg<'a> {
    /// Resolved host endpoint reference.
    Host(ResolvedHost<'a>),
    /// Signed/unsigned integer scalar (`int`, `port`, `vlan`, etc.).
    Int(i128),
    /// IPv4 or IPv6 address.
    Ip(IpAddr),
    /// CIDR prefix (`<ip>/<prefix_len>`).
    Cidr(CidrBlock),
    /// 6-byte Ethernet MAC address.
    Mac([u8; 6]),
    /// Duration scalar in nanoseconds.
    DurationNs(u64),
    /// UTF-8 string value.
    Text(String),
    /// Raw hexadecimal byte payload.
    Hex(Vec<u8>),
    /// Borrowed SNMP OID string slice.
    Oid(&'a str),
    /// Resolved protocol keyword bound to a `protocol`-typed flow parameter.
    Protocol(Protocol),
}

/// Identifier distinguishing the five `config { defaults { ... } }` directive families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DefaultKind {
    /// Post-packet delay (`defaults { wait }`).
    Wait,
    /// IPv4 TTL / IPv6 Hop Limit (`defaults { ttl }`).
    Ttl,
    /// Default ephemeral client source port (`defaults { srcport }`).
    SrcPort,
    /// Default TCP receive window (`defaults { win | window }`).
    Window,
    /// Default IPv4 Identification field (`defaults { ipid }`).
    Ipid,
}

/// Scoping key for `defaults { ... random session }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PerConnKey {
    /// L4 port-bearing traffic keyed by transport class and canonical sorted 4-tuple.
    Ported {
        /// Transport namespace isolating TCP/UDP/SCTP/DCCP/UDP-Lite.
        transport: PortTransportClass,
        /// Lower canonical `(ip, port)` endpoint.
        ep1: (IpAddr, u16),
        /// Upper canonical `(ip, port)` endpoint.
        ep2: (IpAddr, u16),
    },
    /// Ephemeral client source-port selection keyed before `src_port` is chosen.
    ClientPort {
        /// Transport namespace isolating TCP/UDP/SCTP/DCCP/UDP-Lite.
        transport: PortTransportClass,
        /// Lower host declaration index.
        host_a: usize,
        /// Upper host declaration index.
        host_b: usize,
        /// Destination server port.
        dst_port: u16,
    },
    /// Portless L2/L3 traffic keyed by protocol discriminant and unordered host index pair.
    Portless {
        /// Protocol discriminant (stored as `usize` because `Protocol` does not derive `Hash`).
        proto_id: usize,
        /// Lower host declaration index.
        host_a: usize,
        /// Upper host declaration index.
        host_b: usize,
    },
}

/// Cloneable mutable execution tables snapshotted only when a `copies` block overflows `16 MiB`.
#[derive(Debug, Clone, Default)]
struct ExecutionMaps {
    /// Per-(host-pair, transport) active port inheritance state.
    endpoint_ports: HashMap<PortPairKey, EndpointPairPorts>,
    /// FIFO insertion order backing bounded eviction for `endpoint_ports`.
    endpoint_ports_order: VecDeque<PortPairKey>,
    /// Per-4-tuple TCP sequence and teardown tracking state.
    tcp_connections: HashMap<Canonical4Tuple, TcpStreamState>,
    /// FIFO insertion order backing closed-first bounded eviction for `tcp_connections`.
    tcp_order: VecDeque<Canonical4Tuple>,
    /// Per-4-tuple SCTP association verification tag and TSN tracking state.
    sctp_associations: HashMap<Canonical4Tuple, SctpAssocState>,
    /// FIFO insertion order backing bounded eviction for `sctp_associations`.
    sctp_order: VecDeque<Canonical4Tuple>,
    /// Cached `defaults { ... random host }` values keyed by `(DefaultKind, host_decl_idx)`.
    per_host_defaults: HashMap<(DefaultKind, usize), u64>,
    /// Cached `defaults { ... random session }` values keyed by `(DefaultKind, PerConnKey)`.
    per_conn_defaults: HashMap<(DefaultKind, PerConnKey), u64>,
    /// FIFO insertion order backing bounded eviction for `per_conn_defaults`.
    per_conn_order: VecDeque<(DefaultKind, PerConnKey)>,
}

/// One pass-1 wire frame cached for `copies` byte- and timing-identical replay.
#[derive(Debug, Clone)]
struct RepeatTemplateFrame {
    /// Exact serialized frame bytes from pass 1.
    data: Vec<u8>,
    /// Optional per-frame comment from pass 1.
    comment: Option<String>,
    /// Link-layer header type (`1` or `276`).
    linktype: u32,
    /// Protocol emitted by the statement.
    protocol: Protocol,
    /// Exact post-frame delay in nanoseconds applied during pass 1.
    wait_after_ns: u64,
    /// Whether `wait_after_ns` came from an implicit default wait (replaceable by standalone `wait`).
    was_implicit: bool,
}

/// Active pass-1 template buffer for a single enclosing `copies` block (`count > 1`).
#[derive(Debug, Default)]
struct RepeatCapture {
    /// Cached frames captured during pass 1 while `cached_bytes <= REPEAT_CACHE_LIMIT_BYTES`.
    frames: Vec<RepeatTemplateFrame>,
    /// Leading standalone `wait` duration accumulated before the first emitted frame in pass 1.
    leading_wait_ns: u64,
    /// Whether a standalone `wait` appeared before pass 1 emitted its first frame.
    has_leading_wait: bool,
    /// Cumulative bytes currently held in `frames`.
    cached_bytes: usize,
    /// Set once pass 1 exceeds `16 MiB`; clears `frames` and triggers snapshot re-streaming.
    overflowed: bool,
}

/// Mutable compiler state threaded across recursive `capture`, `flow`, `copies`, `iterations`, and `wait`.
struct ExecutionState<'a> {
    /// Reference to the root [`Program`] for `config` defaults and limits.
    program: &'a Program<'a>,
    /// Compilation limits enforced across emitted frames and total bytes.
    limits: CompileLimits,
    /// Materialized hosts keyed by exact declared identifier.
    hosts_exact: &'a HashMap<&'a str, ResolvedHost<'a>>,
    /// Materialized hosts keyed by lowercased identifier for case-insensitive fallback lookups.
    hosts_lower: &'a HashMap<String, ResolvedHost<'a>>,
    /// Declared flow templates mapped by lowercase identifier.
    flows: &'a HashMap<String, &'a FlowDef<'a>>,
    /// Monotonic simulated wire clock in nanoseconds.
    current_time_ns: u64,
    /// Implicit default wait appended after the immediately preceding packet, if any.
    last_implicit_wait_ns: Option<u64>,
    /// Active deterministic PRNG state.
    rng: RngState,
    /// Cloneable connection/default state tables.
    maps: ExecutionMaps,
    /// Per-compile SNMPv3 USM localized-key cache avoiding repeated 1 MiB key-stretching loops.
    snmp_usm_cache: SnmpUsmKeyCache,
    /// Active pass-1 capture buffers for enclosing `copies` blocks.
    repeat_captures: Vec<RepeatCapture>,
    /// Total emitted frame count across the entire compile.
    emitted_count: u64,
    /// Cumulative emitted frame + comment bytes enforced against `limits.max_bytes`.
    total_compiled_bytes: usize,
    /// Unique protocols observed in first-seen emission order.
    seen_protocols: Vec<Protocol>,
}

/// Formats a [`CompilerError`] into a clean human-readable message without `Debug` enum wrappers.
pub(crate) fn err_msg(err: CompilerError) -> String {
    match err {
        CompilerError::BackendError(msg) => msg,
        other => alloc::format!("{}", other),
    }
}

/// Resolves a host definition for a given argument in a flow invocation from the environment.
///
/// # Examples
/// ```
/// use std::collections::HashMap;
/// use frameassembly::ast::Argument;
/// use frameassembly::backend::resolve_endpoint;
/// use frameassembly::parser::parse_program;
///
/// let prog = parse_program("host h1 { ip 10.0.0.1 }\ncapture { h1 -> h1 icmp }").unwrap();
/// let mut env = HashMap::new();
/// env.insert("h1", prog.hosts[0].clone());
/// assert!(resolve_endpoint(&Argument::Variable("h1"), &env).is_ok());
/// ```
///
/// # Errors
/// Returns a `String` error if `arg` is not a variable or the name is not defined in `env`.
pub fn resolve_endpoint<'a>(
    arg: &Argument<'a>,
    env: &HashMap<&'a str, HostDef<'a>>,
) -> Result<HostDef<'a>, String> {
    match arg {
        Argument::Variable(var_name) => {
            if let Some(host_def) = env.get(var_name) {
                Ok(host_def.clone())
            } else if let Some((_, host_def)) = env
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(var_name))
            {
                Ok(host_def.clone())
            } else {
                Err(alloc::format!("Undefined variable: '{}'", var_name))
            }
        }
        _ => Err(String::from("Expected a host identifier argument")),
    }
}

/// Derives an Ethernet MAC address for an endpoint following RFC 2464, RFC 1112, or caller/callee defaults.
pub(crate) fn derive_mac(
    host_mac: Option<[u8; 6]>,
    stmt_mac: Option<[u8; 6]>,
    ip: Option<IpAddr>,
    is_caller: bool,
) -> [u8; 6] {
    let idx = usize::from(!is_caller);
    derive_host_mac(host_mac, stmt_mac, ip, idx)
}

/// Derives an Ethernet MAC address using statement override, host MAC, multicast RFCs, or 1-based host order index.
fn derive_host_mac(
    host_mac: Option<[u8; 6]>,
    stmt_mac: Option<[u8; 6]>,
    ip: Option<IpAddr>,
    host_order_index: usize,
) -> [u8; 6] {
    if let Some(mac) = stmt_mac {
        return mac;
    }
    if let Some(mac) = host_mac {
        return mac;
    }
    match ip {
        Some(IpAddr::V4(v4)) if v4.is_broadcast() => {
            return [0xFF; 6];
        }
        Some(IpAddr::V6(v6)) if v6.octets()[0] == 0xFF => {
            let octets = v6.octets();
            return [0x33, 0x33, octets[12], octets[13], octets[14], octets[15]];
        }
        Some(IpAddr::V4(v4)) if (224..=239).contains(&v4.octets()[0]) => {
            let octets = v4.octets();
            return [0x01, 0x00, 0x5E, octets[1] & 0x7F, octets[2], octets[3]];
        }
        _ => {}
    }
    let id = (host_order_index as u32).saturating_add(1).to_be_bytes();
    [0x00, 0x00, id[0], id[1], id[2], id[3]]
}

/// Returns `true` when `protocol` natively runs over SCTP without an explicit `transport sctp` modifier.
pub(crate) fn is_native_sctp(protocol: &Protocol) -> bool {
    if (*protocol as usize) >= 206 {
        return protocol.meta().is_native_sctp();
    }
    matches!(
        protocol,
        Protocol::Ngap
            | Protocol::S1ap
            | Protocol::M3ua
            | Protocol::Xnap
            | Protocol::F1ap
            | Protocol::E1ap
            | Protocol::X2ap
    )
}

/// Determines if the given protocol uses TCP transport based on protocol defaults and overrides.
pub(crate) fn is_tcp_protocol(protocol: &Protocol, transport: Option<TransportProto>) -> bool {
    if matches!(
        protocol,
        Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite | Protocol::Mdns
    ) || is_native_sctp(protocol)
    {
        return false;
    }
    if *protocol == Protocol::Tcp {
        return true;
    }
    if let Some(transport) = transport {
        return match transport {
            TransportProto::Tcp => true,
            TransportProto::Udp
            | TransportProto::Sctp
            | TransportProto::Dccp
            | TransportProto::Udplite => false,
        };
    }
    if (*protocol as usize) >= 206 {
        return protocol.meta().default_tcp;
    }
    matches!(
        protocol,
        Protocol::Bgp
            | Protocol::Openflow
            | Protocol::Ldp
            | Protocol::Bmp
            | Protocol::Rpkirtr
            | Protocol::Tacacs
            | Protocol::Ftp
            | Protocol::Ssh
            | Protocol::Telnet
            | Protocol::Http
            | Protocol::Http2
            | Protocol::Grpc
            | Protocol::Websocket
            | Protocol::Tls
            | Protocol::Rtsp
            | Protocol::Smtp
            | Protocol::Imap
            | Protocol::Pop3
            | Protocol::Ldap
            | Protocol::Smb
            | Protocol::Redis
            | Protocol::Mysql
            | Protocol::Postgres
            | Protocol::Mqtt
            | Protocol::Amqp
            | Protocol::Whois
            | Protocol::S7comm
            | Protocol::Opcua
            | Protocol::Modbus
            | Protocol::Nfs
            | Protocol::Memcached
            | Protocol::Dnp3
            | Protocol::Ethernetip
            | Protocol::Dcerpc
            | Protocol::Ntlm
            | Protocol::Rdp
            | Protocol::Socks
            | Protocol::Vnc
            | Protocol::Doh
            | Protocol::Ocsp
            | Protocol::Bittorrent
            | Protocol::Irc
            | Protocol::Iec104
            | Protocol::Mms
            | Protocol::S7commplus
            | Protocol::Gesrtp
            | Protocol::Netconf
            | Protocol::Diameter
            | Protocol::Mongodb
            | Protocol::Tns
            | Protocol::Iscsi
            | Protocol::Nvmetcp
            | Protocol::Sccp
            | Protocol::Synchrophasor
            | Protocol::Melsec
            | Protocol::Doip
            | Protocol::Rocplus
            | Protocol::H323
            | Protocol::Mssql
            | Protocol::Kafka
            | Protocol::Zabbix
            | Protocol::Icap
            | Protocol::Pcep
            | Protocol::Ams
            | Protocol::Dlms
            | Protocol::Pcom
            | Protocol::Nbss
            | Protocol::Smb1
            | Protocol::Agentx
            | Protocol::Smpp
            | Protocol::Cql
            | Protocol::Drda
            | Protocol::P9
            | Protocol::Isns
            | Protocol::Proxyproto
    )
}

/// Determines whether a parsed statement uses TCP transport, accounting for H.323 RAS vs H.225 signaling.
pub(crate) fn statement_uses_tcp(stmt: &FrameStatement<'_>) -> bool {
    if stmt.protocol == Protocol::H323 {
        if let Some(transport) = stmt.l4.transport {
            return transport == TransportProto::Tcp;
        }
        if let Some(ProtocolSpec::H323(spec)) = &stmt.protocol_spec {
            return !crate::builders::l7::is_h323_ras(spec, stmt.l4.transport);
        }
        return true;
    }
    is_tcp_protocol(&stmt.protocol, stmt.l4.transport)
}

/// Returns `true` when `protocol` defines its own payload-level `srcip`/`dstip` modifier.
const fn protocol_has_payload_src_ip(protocol: Protocol) -> bool {
    matches!(
        protocol,
        Protocol::Proxy
            | Protocol::Netflow
            | Protocol::Ipfix
            | Protocol::Userlog
            | Protocol::Brp
            | Protocol::Manolito
            | Protocol::Rsvp
            | Protocol::Ipip
    )
}

/// Returns `true` when `protocol` defines its own payload-level `dstip` modifier.
const fn protocol_has_payload_dst_ip(protocol: Protocol) -> bool {
    protocol_has_payload_src_ip(protocol) || matches!(protocol, Protocol::Aodv)
}

/// Returns `true` when `slot` expects an IPv4/IPv6 address (enabling `host -> IpAddr` extraction).
fn is_ip_slot(slot: &str) -> bool {
    matches!(
        slot,
        "rdata"
            | "srcip"
            | "dstip"
            | "yiaddr"
            | "ciaddr"
            | "siaddr"
            | "giaddr"
            | "router"
            | "dnsserver"
            | "nexthop"
            | "target"
            | "spa"
            | "tpa"
            | "gateway"
            | "addr"
            | "bgpid"
            | "lsrid"
            | "nasip"
            | "agentip"
            | "ip"
            | "ipv4"
            | "ipv6"
    )
}

/// Allocates one distinct usable IPv4 address from `cidr`, tracking collisions globally in `used`
/// and building a shuffled dense pool on demand for small subnets.
fn allocate_distinct_v4(
    cidr: &CidrBlock,
    host_name: &str,
    used: &mut HashSet<Ipv4Addr>,
    dense_pools: &mut HashMap<CidrBlock, Vec<u32>>,
    rng: &mut RngState,
) -> Result<Ipv4Addr, String> {
    let pool_size = usable_ipv4_pool_size(cidr)?;
    let (first, last) = usable_ipv4_bounds(cidr)?;
    if let Some(pool) = dense_pools.get_mut(cidr) {
        while let Some(raw) = pool.pop() {
            let ip = Ipv4Addr::from(raw);
            if used.insert(ip) {
                return Ok(ip);
            }
        }
        return Err(alloc::format!(
            "random ip pool {}/{} exhausted: cannot allocate distinct IPv4 address for host '{host_name}' (only {pool_size} usable addresses)",
            cidr.addr,
            cidr.prefix_len
        ));
    }
    if pool_size <= 65_536 {
        let mut pool: Vec<u32> = (first..=last)
            .filter(|&raw| !used.contains(&Ipv4Addr::from(raw)))
            .collect();
        if pool.is_empty() {
            return Err(alloc::format!(
                "random ip pool {}/{} exhausted: cannot allocate distinct IPv4 address for host '{host_name}' (only {pool_size} usable addresses)",
                cidr.addr,
                cidr.prefix_len
            ));
        }
        for i in (1..pool.len()).rev() {
            let j = rng.next_range_u64(0, i as u64) as usize;
            pool.swap(i, j);
        }
        let chosen = pool.pop().map(Ipv4Addr::from).ok_or_else(|| {
            alloc::format!(
                "random ip pool {}/{} exhausted for host '{host_name}'",
                cidr.addr,
                cidr.prefix_len
            )
        })?;
        used.insert(chosen);
        dense_pools.insert(*cidr, pool);
        return Ok(chosen);
    }
    loop {
        let candidate = rng.next_usable_ipv4(cidr)?;
        if used.insert(candidate) {
            return Ok(candidate);
        }
    }
}

/// Allocates one distinct usable IPv6 address from `cidr`, tracking collisions globally in `used`
/// and building a shuffled dense pool on demand for small subnets.
fn allocate_distinct_v6(
    cidr: &CidrBlock,
    host_name: &str,
    used: &mut HashSet<Ipv6Addr>,
    dense_pools: &mut HashMap<CidrBlock, Vec<u128>>,
    rng: &mut RngState,
) -> Result<Ipv6Addr, String> {
    let pool_size = usable_ipv6_pool_size(cidr)?;
    let (first, last) = usable_ipv6_bounds(cidr)?;
    if let Some(pool) = dense_pools.get_mut(cidr) {
        while let Some(raw) = pool.pop() {
            let ip = Ipv6Addr::from(raw);
            if used.insert(ip) {
                return Ok(ip);
            }
        }
        return Err(alloc::format!(
            "random ip pool {}/{} exhausted: cannot allocate distinct IPv6 address for host '{host_name}' (only {pool_size} usable addresses)",
            cidr.addr,
            cidr.prefix_len
        ));
    }
    if pool_size <= 65_536 {
        let mut pool: Vec<u128> = (first..=last)
            .filter(|&raw| !used.contains(&Ipv6Addr::from(raw)))
            .collect();
        if pool.is_empty() {
            return Err(alloc::format!(
                "random ip pool {}/{} exhausted: cannot allocate distinct IPv6 address for host '{host_name}' (only {pool_size} usable addresses)",
                cidr.addr,
                cidr.prefix_len
            ));
        }
        for i in (1..pool.len()).rev() {
            let j = rng.next_range_u64(0, i as u64) as usize;
            pool.swap(i, j);
        }
        let chosen = pool.pop().map(Ipv6Addr::from).ok_or_else(|| {
            alloc::format!(
                "random ip pool {}/{} exhausted for host '{host_name}'",
                cidr.addr,
                cidr.prefix_len
            )
        })?;
        used.insert(chosen);
        dense_pools.insert(*cidr, pool);
        return Ok(chosen);
    }
    loop {
        let candidate = rng.next_usable_ipv6(cidr)?;
        if used.insert(candidate) {
            return Ok(candidate);
        }
    }
}

/// Resolves all declared hosts upfront: distinct random IPs (allocating narrower per-host subnets
/// before wider default pools), single-materialized random MACs, and cycle-checked
/// `mac <other_host>` alias chains using dense-ranked `host_order_index` for auto-MACs.
fn resolve_all_hosts<'a>(
    program: &'a Program<'a>,
    rng: &mut RngState,
) -> Result<Vec<ResolvedHost<'a>>, String> {
    let default_v4 = program.config.random_ipv4.unwrap_or_else(default_ipv4_cidr);
    let default_v6 = program.config.random_ipv6.unwrap_or_else(default_ipv6_cidr);

    let mut v4_requests: Vec<(u64, usize, CidrBlock)> = Vec::new();
    let mut v6_requests: Vec<(u128, usize, CidrBlock)> = Vec::new();
    for (decl_idx, host) in program.hosts.iter().enumerate() {
        match host.ip_spec {
            Some(HostIpSpec::RandomDefaultV4) | Some(HostIpSpec::RandomV4) => {
                v4_requests.push((usable_ipv4_pool_size(&default_v4)?, decl_idx, default_v4));
            }
            Some(HostIpSpec::RandomV6) => {
                v6_requests.push((usable_ipv6_pool_size(&default_v6)?, decl_idx, default_v6));
            }
            Some(HostIpSpec::RandomSubnet(cidr)) => match cidr.addr {
                IpAddr::V4(_) => {
                    v4_requests.push((usable_ipv4_pool_size(&cidr)?, decl_idx, cidr));
                }
                IpAddr::V6(_) => {
                    v6_requests.push((usable_ipv6_pool_size(&cidr)?, decl_idx, cidr));
                }
            },
            Some(HostIpSpec::Literal(_)) | None => {}
        }
    }
    // Allocate smallest subnets first (breaking ties by declaration order) so narrow per-host
    // subnets are never starved by broader pool draws.
    v4_requests.sort_unstable_by_key(|&(pool_size, decl_idx, _)| (pool_size, decl_idx));
    v6_requests.sort_unstable_by_key(|&(pool_size, decl_idx, _)| (pool_size, decl_idx));

    let mut assigned_ips: Vec<Option<IpAddr>> = vec![None; program.hosts.len()];
    let mut used_v4: HashSet<Ipv4Addr> = HashSet::with_capacity(v4_requests.len());
    let mut dense_v4: HashMap<CidrBlock, Vec<u32>> = HashMap::new();
    for (_, decl_idx, cidr) in v4_requests {
        let host_name = program.hosts[decl_idx].name;
        let ip = allocate_distinct_v4(&cidr, host_name, &mut used_v4, &mut dense_v4, rng)?;
        assigned_ips[decl_idx] = Some(IpAddr::V4(ip));
    }
    let mut used_v6: HashSet<Ipv6Addr> = HashSet::with_capacity(v6_requests.len());
    let mut dense_v6: HashMap<CidrBlock, Vec<u128>> = HashMap::new();
    for (_, decl_idx, cidr) in v6_requests {
        let host_name = program.hosts[decl_idx].name;
        let ip = allocate_distinct_v6(&cidr, host_name, &mut used_v6, &mut dense_v6, rng)?;
        assigned_ips[decl_idx] = Some(IpAddr::V6(ip));
    }

    // Dense-rank `host_order_index` (tolerating 0- or 1-based producers) so auto-MACs number
    // main-file hosts `1..=K` first, then imported hosts, independent of declaration order.
    let mut rank_order: Vec<(usize, usize)> = program
        .hosts
        .iter()
        .enumerate()
        .map(|(decl_idx, host)| (host.host_order_index.unwrap_or(decl_idx), decl_idx))
        .collect();
    rank_order.sort_unstable();
    let mut mac_rank = vec![0usize; program.hosts.len()];
    for (rank, (_, decl_idx)) in rank_order.into_iter().enumerate() {
        mac_rank[decl_idx] = rank;
    }

    let mut resolved: Vec<ResolvedHost<'a>> = Vec::with_capacity(program.hosts.len());
    let mut lower_to_idx: HashMap<String, usize> = HashMap::with_capacity(program.hosts.len());

    // Pass 1: Materialize IPs and non-alias MACs (`Literal` / `Random`).
    for (decl_idx, host) in program.hosts.iter().enumerate() {
        let mut def = host.clone();
        match host.ip_spec {
            Some(HostIpSpec::RandomDefaultV4)
            | Some(HostIpSpec::RandomV4)
            | Some(HostIpSpec::RandomV6)
            | Some(HostIpSpec::RandomSubnet(_)) => {
                def.ip = assigned_ips[decl_idx];
            }
            Some(HostIpSpec::Literal(ip)) => {
                def.ip = Some(ip);
            }
            None => {}
        }
        match host.mac_spec {
            Some(HostMacSpec::Random) => {
                def.mac = Some(rng.next_mac_local_unicast());
            }
            Some(HostMacSpec::Literal(mac)) => {
                def.mac = Some(mac);
            }
            Some(HostMacSpec::Alias(_, _)) => {
                def.mac = None;
            }
            None => {}
        }
        let mac_order_idx = mac_rank[decl_idx];
        lower_to_idx.insert(host.name.to_ascii_lowercase(), decl_idx);
        resolved.push(ResolvedHost {
            host_def: def,
            decl_idx,
            mac_order_idx,
        });
    }

    // Pass 2: Resolve `mac <other_host>` alias chains with cycle detection.
    fn resolve_mac_idx(
        idx: usize,
        resolved: &mut [ResolvedHost<'_>],
        lower_to_idx: &HashMap<String, usize>,
        visiting: &mut Vec<usize>,
    ) -> Result<[u8; 6], String> {
        if let Some(mac) = resolved[idx].host_def.mac {
            return Ok(mac);
        }
        let Some(HostMacSpec::Alias(target_name, _)) = resolved[idx].host_def.mac_spec else {
            return Ok(derive_host_mac(
                None,
                None,
                resolved[idx].host_def.ip,
                resolved[idx].mac_order_idx,
            ));
        };
        if visiting.contains(&idx) {
            return Err(alloc::format!(
                "Cyclic host MAC alias involving '{}'",
                resolved[idx].host_def.name
            ));
        }
        let Some(&target_idx) = lower_to_idx.get(&target_name.to_ascii_lowercase()) else {
            return Err(alloc::format!(
                "Undefined host '{}' referenced by mac alias of '{}'",
                target_name,
                resolved[idx].host_def.name
            ));
        };
        if target_idx == idx {
            return Err(alloc::format!(
                "Cyclic host MAC alias: host '{}' references itself",
                resolved[idx].host_def.name
            ));
        }
        visiting.push(idx);
        let target_mac = resolve_mac_idx(target_idx, resolved, lower_to_idx, visiting)?;
        visiting.pop();
        resolved[idx].host_def.mac = Some(target_mac);
        Ok(target_mac)
    }

    let mut visiting = Vec::new();
    for idx in 0..resolved.len() {
        if matches!(
            resolved[idx].host_def.mac_spec,
            Some(HostMacSpec::Alias(_, _))
        ) {
            let _ = resolve_mac_idx(idx, &mut resolved, &lower_to_idx, &mut visiting)?;
        }
    }
    Ok(resolved)
}

/// Evaluates a random default or line-level `random` value for the given [`DefaultKind`].
fn draw_default_random(kind: DefaultKind, config: &ConfigBlock<'_>, rng: &mut RngState) -> u64 {
    match kind {
        DefaultKind::Wait => {
            let range = config
                .random_wait_ns
                .unwrap_or(DEFAULT_RANDOM_WAIT_RANGE_NS);
            rng.next_wait_ns(range)
        }
        DefaultKind::Ttl => u64::from(rng.next_range_u8(1, 255)),
        DefaultKind::SrcPort => u64::from(rng.next_range_u16(49_152, 65_535)),
        DefaultKind::Window => u64::from(rng.next_range_u16(1, 65_535)),
        DefaultKind::Ipid => u64::from(rng.next_range_u16(0, 65_535)),
    }
}

/// Returns the built-in RFC protocol TTL rule (Tier 2), if any.
fn builtin_protocol_ttl(protocol: Protocol, src_ip: IpAddr) -> Option<u8> {
    if matches!(protocol, Protocol::Ndp | Protocol::Vrrp | Protocol::Bfd)
        || (protocol == Protocol::Arp && src_ip.is_ipv6())
        || (protocol == Protocol::Rip && src_ip.is_ipv6())
    {
        Some(255)
    } else if protocol == Protocol::Eigrp {
        Some(2)
    } else if matches!(
        protocol,
        Protocol::Igmp
            | Protocol::Mld
            | Protocol::Ospf
            | Protocol::Pim
            | Protocol::Hsrp
            | Protocol::Glbp
            | Protocol::Llmnr
            | Protocol::Babel
    ) || (protocol == Protocol::Rip && !src_ip.is_ipv6())
    {
        Some(1)
    } else {
        None
    }
}

/// Materializes a [`DefaultValueSpec`] honoring `host`, `session`, and `packet` scoping.
fn eval_default_spec<T: Copy + Into<u64>>(
    kind: DefaultKind,
    spec: &DefaultValueSpec<T>,
    src_decl_idx: usize,
    conn_key: PerConnKey,
    state: &mut ExecutionState<'_>,
) -> u64 {
    match spec {
        DefaultValueSpec::Fixed(v) => (*v).into(),
        DefaultValueSpec::Random(RandomGranularity::Packet) => {
            draw_default_random(kind, &state.program.config, &mut state.rng)
        }
        DefaultValueSpec::Random(RandomGranularity::Host) => {
            let key = (kind, src_decl_idx);
            if let Some(&val) = state.maps.per_host_defaults.get(&key) {
                val
            } else {
                let val = draw_default_random(kind, &state.program.config, &mut state.rng);
                state.maps.per_host_defaults.insert(key, val);
                val
            }
        }
        DefaultValueSpec::Random(RandomGranularity::Session) => {
            let key = (kind, conn_key);
            if let Some(&val) = state.maps.per_conn_defaults.get(&key) {
                val
            } else {
                let val = draw_default_random(kind, &state.program.config, &mut state.rng);
                evict_per_connection_defaults(
                    &mut state.maps.per_conn_defaults,
                    &mut state.maps.per_conn_order,
                );
                state.maps.per_conn_order.push_back(key);
                state.maps.per_conn_defaults.insert(key, val);
                val
            }
        }
    }
}

/// Resolves a `config { defaults { ... } }` value using exact 4-tier precedence:
/// `line > built-in RFC proto rule > defaults {} > built-in fallback`.
fn resolve_default_value<T: Copy + Into<u64>>(
    kind: DefaultKind,
    configured: Option<&DefaultValueSpec<T>>,
    builtin_proto_rule: Option<u64>,
    builtin_fallback: u64,
    src_decl_idx: usize,
    conn_key: PerConnKey,
    state: &mut ExecutionState<'_>,
) -> u64 {
    if let Some(rule_val) = builtin_proto_rule {
        return rule_val;
    }
    if let Some(spec) = configured {
        return eval_default_spec(kind, spec, src_decl_idx, conn_key, state);
    }
    builtin_fallback
}

/// Draws a bounded random value for a statement modifier slot (or full field width when generic).
fn draw_random_for_slot(
    slot: &str,
    src_ip: IpAddr,
    config: &ConfigBlock<'_>,
    rng: &mut RngState,
) -> Result<BoundArg<'static>, String> {
    Ok(match slot {
        "srcport" => BoundArg::Int(i128::from(rng.next_range_u16(49_152, 65_535))),
        "dstport" => BoundArg::Int(i128::from(rng.next_range_u16(1, 65_535))),
        "vlan" | "vid" | "innervlan" | "qinq" => {
            BoundArg::Int(i128::from(rng.next_range_u16(1, 4_094)))
        }
        "ttl" => BoundArg::Int(i128::from(rng.next_range_u8(1, 255))),
        "win" | "window" => BoundArg::Int(i128::from(rng.next_range_u16(1, 65_535))),
        "ipid" => BoundArg::Int(i128::from(rng.next_range_u16(0, 65_535))),
        "dscp" => BoundArg::Int(i128::from(rng.next_range_u8(0, 63))),
        "ecn" => BoundArg::Int(i128::from(rng.next_range_u8(0, 3))),
        "flowlabel" => BoundArg::Int(i128::from(rng.next_range_u32(0, 0x000F_FFFF))),
        "fragoffset" => BoundArg::Int(i128::from(rng.next_range_u16(0, 0x1FFF))),
        "pcp" => BoundArg::Int(i128::from(rng.next_range_u8(0, 7))),
        "dei" | "bos" => BoundArg::Int(i128::from(rng.next_range_u8(0, 1))),
        "exp" => BoundArg::Int(i128::from(rng.next_range_u8(0, 7))),
        "mpls" | "label" => BoundArg::Int(i128::from(rng.next_range_u32(0, 0x000F_FFFF))),
        "mplsttl" | "rcode" | "type" | "code" | "version" => {
            BoundArg::Int(i128::from(rng.next_range_u8(0, u8::MAX)))
        }
        "txid" | "id" | "icmpseq" | "urgent" | "stream" | "ssn" | "flags" | "ciphersuite"
        | "udpsize" | "holdtime" | "labelspace" | "sessionid" | "errcode" | "status" => {
            BoundArg::Int(i128::from(rng.next_range_u16(0, u16::MAX)))
        }
        "srcmac" | "dstmac" | "chaddr" => BoundArg::Mac(rng.next_mac_local_unicast()),
        "srcip" | "dstip" | "ciaddr" | "yiaddr" | "siaddr" | "giaddr" | "router" | "dnsserver"
        | "nexthop" | "bgpid" | "lsrid" | "gateway" | "target" | "spa" | "tpa" | "addr"
        | "nasip" | "agentip" | "rdata" => {
            let ip = if src_ip.is_ipv6() {
                if let Some(ref cidr) = config.random_ipv6 {
                    IpAddr::V6(rng.next_usable_ipv6(cidr)?)
                } else {
                    IpAddr::V6(rng.next_default_ipv6())
                }
            } else if let Some(ref cidr) = config.random_ipv4 {
                IpAddr::V4(rng.next_usable_ipv4(cidr)?)
            } else {
                IpAddr::V4(rng.next_default_ipv4())
            };
            BoundArg::Ip(ip)
        }
        "wait" => {
            let range = config
                .random_wait_ns
                .unwrap_or(DEFAULT_RANDOM_WAIT_RANGE_NS);
            BoundArg::DurationNs(rng.next_wait_ns(range))
        }
        "payload" | "hexpayload" => {
            let range = config
                .random_payload_bytes
                .unwrap_or(DEFAULT_RANDOM_PAYLOAD_RANGE);
            BoundArg::Hex(rng.next_payload_bytes(range))
        }
        _ => BoundArg::Int(i128::from(rng.next_range_u32(0, u32::MAX))),
    })
}

/// Evaluates a concrete [`Argument`] into a [`BoundArg`] (drawing `random` once per call site).
///
/// Mirrors `parser::validation` resolution for protocol-keyword collisions: when `param_ty` is
/// not explicitly [`ParamType::Protocol`], [`Argument::Protocol`] checks enclosing flow
/// parameters and declared hosts first so hosts named like protocol keywords (`h1`, `radius`,
/// `nms`, `ms`, `nop`) still resolve as host endpoints (and coerce to IP when `param_ty` is
/// `ip`/`ipv4`/`ipv6`).
fn eval_argument<'a>(
    arg: &Argument<'a>,
    outer_params: Option<&HashMap<String, BoundArg<'a>>>,
    state: &mut ExecutionState<'a>,
    param_ty: Option<ParamType>,
) -> Result<BoundArg<'a>, String> {
    let coerce_host_to_ip = matches!(
        param_ty,
        Some(ParamType::Ip | ParamType::Ipv4 | ParamType::Ipv6)
    );
    let finish_host = |resolved: BoundArg<'a>| -> Result<BoundArg<'a>, String> {
        if coerce_host_to_ip && let BoundArg::Host(ref h) = resolved {
            let ip = h
                .host_def
                .ip
                .ok_or_else(|| alloc::format!("Host '{}' has no IP address", h.host_def.name))?;
            return Ok(BoundArg::Ip(ip));
        }
        Ok(resolved)
    };
    match arg {
        Argument::Variable(name) => {
            let resolved = if let Some(params) = outer_params
                && let Some(val) = params.get(&name.to_ascii_lowercase())
            {
                val.clone()
            } else {
                BoundArg::Host(lookup_resolved_host(
                    name,
                    state.hosts_exact,
                    state.hosts_lower,
                )?)
            };
            finish_host(resolved)
        }
        Argument::Int(n) => Ok(BoundArg::Int(*n)),
        Argument::Ip(ip) => Ok(BoundArg::Ip(*ip)),
        Argument::Cidr(c) => Ok(BoundArg::Cidr(*c)),
        Argument::Mac(m) => Ok(BoundArg::Mac(*m)),
        Argument::DurationNs(ns) => Ok(BoundArg::DurationNs(*ns)),
        Argument::Text(s) => Ok(BoundArg::Text(s.clone())),
        Argument::Hex(b) => Ok(BoundArg::Hex(b.clone())),
        Argument::Oid(o) => Ok(BoundArg::Oid(o)),
        Argument::Protocol(proto) if param_ty == Some(ParamType::Protocol) => {
            Ok(BoundArg::Protocol(*proto))
        }
        Argument::Protocol(proto) => {
            let kw = proto.meta().keyword;
            if let Some(params) = outer_params
                && let Some(val) = params.get(&kw.to_ascii_lowercase())
            {
                return finish_host(val.clone());
            }
            if let Ok(host) = lookup_resolved_host(kw, state.hosts_exact, state.hosts_lower) {
                return finish_host(BoundArg::Host(host));
            }
            Ok(BoundArg::Protocol(*proto))
        }
        Argument::Random => {
            let slot = param_ty
                .map(|ty| match ty {
                    ParamType::Port => "dstport",
                    ParamType::Vlan => "vlan",
                    ParamType::Mac => "srcmac",
                    ParamType::Duration => "wait",
                    ParamType::Ipv4 | ParamType::Ipv6 | ParamType::Ip => "srcip",
                    ParamType::Hex => "hexpayload",
                    ParamType::Host
                    | ParamType::Protocol
                    | ParamType::Cidr
                    | ParamType::Netmask
                    | ParamType::Int
                    | ParamType::String
                    | ParamType::Oid => "",
                })
                .unwrap_or("");
            let ip_family_hint = if param_ty == Some(ParamType::Ipv6) {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            let drawn =
                draw_random_for_slot(slot, ip_family_hint, &state.program.config, &mut state.rng)?;
            Ok(drawn)
        }
        Argument::Range { .. } => Err(String::from(
            "Range argument cannot be passed directly in this position",
        )),
    }
}

/// Expands an inclusive ascending or descending `start..end` range into concrete [`BoundArg`] values.
fn expand_range<'a>(start: &Argument<'a>, end: &Argument<'a>) -> Result<Vec<BoundArg<'a>>, String> {
    match (start, end) {
        (Argument::Int(a), Argument::Int(b)) => {
            let step: i128 = if a <= b { 1 } else { -1 };
            let count_u128 = if a <= b {
                (*b as u128).wrapping_sub(*a as u128)
            } else {
                (*a as u128).wrapping_sub(*b as u128)
            };
            if count_u128 > usize::MAX as u128 {
                return Err(String::from("Range span exceeds addressable bounds"));
            }
            let mut out = Vec::new();
            let mut cur = *a;
            loop {
                out.push(BoundArg::Int(cur));
                if cur == *b {
                    break;
                }
                cur += step;
            }
            Ok(out)
        }
        (Argument::Ip(IpAddr::V4(a)), Argument::Ip(IpAddr::V4(b))) => {
            let start_u = u32::from(*a);
            let end_u = u32::from(*b);
            let mut out = Vec::new();
            let mut cur = start_u;
            loop {
                out.push(BoundArg::Ip(IpAddr::V4(Ipv4Addr::from(cur))));
                if cur == end_u {
                    break;
                }
                cur = if start_u <= end_u { cur + 1 } else { cur - 1 };
            }
            Ok(out)
        }
        (Argument::Ip(IpAddr::V6(a)), Argument::Ip(IpAddr::V6(b))) => {
            let start_u = u128::from(*a);
            let end_u = u128::from(*b);
            let mut out = Vec::new();
            let mut cur = start_u;
            loop {
                out.push(BoundArg::Ip(IpAddr::V6(Ipv6Addr::from(cur))));
                if cur == end_u {
                    break;
                }
                cur = if start_u <= end_u { cur + 1 } else { cur - 1 };
            }
            Ok(out)
        }
        _ => Err(String::from(
            "Ranges only support inclusive integers, ports, VLANs, or matching IPv4/IPv6 addresses",
        )),
    }
}

/// Streams an inclusive ascending or descending range lazily without materializing huge `Vec`s.
fn for_each_range_value<'a>(
    start: &Argument<'a>,
    end: &Argument<'a>,
    mut f: impl FnMut(BoundArg<'a>) -> Result<(), String>,
) -> Result<(), String> {
    match (start, end) {
        (Argument::Int(a), Argument::Int(b)) => {
            let asc = a <= b;
            let mut cur = *a;
            loop {
                f(BoundArg::Int(cur))?;
                if cur == *b {
                    break;
                }
                cur = if asc { cur + 1 } else { cur - 1 };
            }
            Ok(())
        }
        (Argument::Ip(IpAddr::V4(a)), Argument::Ip(IpAddr::V4(b))) => {
            let start_u = u32::from(*a);
            let end_u = u32::from(*b);
            let asc = start_u <= end_u;
            let mut cur = start_u;
            loop {
                f(BoundArg::Ip(IpAddr::V4(Ipv4Addr::from(cur))))?;
                if cur == end_u {
                    break;
                }
                cur = if asc { cur + 1 } else { cur - 1 };
            }
            Ok(())
        }
        (Argument::Ip(IpAddr::V6(a)), Argument::Ip(IpAddr::V6(b))) => {
            let start_u = u128::from(*a);
            let end_u = u128::from(*b);
            let asc = start_u <= end_u;
            let mut cur = start_u;
            loop {
                f(BoundArg::Ip(IpAddr::V6(Ipv6Addr::from(cur))))?;
                if cur == end_u {
                    break;
                }
                cur = if asc { cur + 1 } else { cur - 1 };
            }
            Ok(())
        }
        _ => {
            // Fall back to `expand_range` error formatting for unsupported range types.
            let _ = expand_range(start, end)?;
            Ok(())
        }
    }
}

/// Looks up a materialized host by exact or ASCII-case-insensitive name.
fn lookup_resolved_host<'a>(
    name: &str,
    exact: &HashMap<&'a str, ResolvedHost<'a>>,
    lower: &HashMap<String, ResolvedHost<'a>>,
) -> Result<ResolvedHost<'a>, String> {
    if let Some(h) = exact.get(name) {
        Ok(h.clone())
    } else if let Some(h) = lower.get(&name.to_ascii_lowercase()) {
        Ok(h.clone())
    } else {
        Err(alloc::format!("Undefined variable: '{}'", name))
    }
}

/// Resolves an endpoint identifier against local flow params first, then declared global hosts.
fn resolve_host_or_param<'a>(
    name: &str,
    param_map: Option<&HashMap<String, BoundArg<'a>>>,
    state: &ExecutionState<'a>,
    is_caller: bool,
) -> Result<ResolvedHost<'a>, String> {
    if let Some(params) = param_map
        && let Some(val) = params.get(&name.to_ascii_lowercase())
    {
        return match val {
            BoundArg::Host(h) => Ok(h.clone()),
            _ => Err(alloc::format!(
                "Flow parameter '{}' is not a host endpoint",
                name
            )),
        };
    }
    lookup_resolved_host(name, state.hosts_exact, state.hosts_lower).map_err(|err| {
        if param_map.is_some() {
            if is_caller {
                alloc::format!("Unknown caller '{}' in flow", name)
            } else {
                alloc::format!("Unknown callee '{}' in flow", name)
            }
        } else {
            err
        }
    })
}

/// Applies a single resolved [`BoundArg`] onto header/modifier fields or returns `false` if it
/// belongs inside `spec_overrides`.
fn apply_header_binding<'a>(
    slot: &'static str,
    val: &BoundArg<'a>,
    stmt: &mut FrameStatement<'a>,
) -> bool {
    match (slot, val) {
        ("srcport", BoundArg::Int(v)) => {
            stmt.src_port = Some(*v as u16);
            true
        }
        ("dstport", BoundArg::Int(v)) => {
            stmt.dst_port = Some(*v as u16);
            true
        }
        ("vlan" | "vid", BoundArg::Int(v)) => {
            let vlan = stmt.l2.vlan.get_or_insert_with(VlanSpec::default);
            vlan.vid = *v as u16;
            if let Some(ProtocolSpec::Vlan(ref mut spec)) = stmt.protocol_spec {
                spec.vid = *v as u16;
            }
            true
        }
        ("innervlan", BoundArg::Int(v)) => {
            let qinq = stmt.l2.qinq.get_or_insert_with(QinqSpec::default);
            qinq.inner_vid = Some(*v as u16);
            if let Some(ProtocolSpec::Qinq(ref mut spec)) = stmt.protocol_spec {
                spec.inner_vid = Some(*v as u16);
            }
            true
        }
        ("qinq", BoundArg::Int(v)) => {
            let qinq = stmt.l2.qinq.get_or_insert_with(QinqSpec::default);
            qinq.outer_vid = *v as u16;
            if let Some(ProtocolSpec::Qinq(ref mut spec)) = stmt.protocol_spec {
                spec.outer_vid = *v as u16;
            }
            true
        }
        ("pcp", BoundArg::Int(v)) => {
            if let Some(ref mut q) = stmt.l2.qinq {
                q.pcp = Some(*v as u8);
            } else {
                stmt.l2.vlan.get_or_insert_with(VlanSpec::default).pcp = Some(*v as u8);
            }
            true
        }
        ("dei", BoundArg::Int(v)) => {
            if let Some(ref mut q) = stmt.l2.qinq {
                q.dei = Some(*v as u8);
            } else {
                stmt.l2.vlan.get_or_insert_with(VlanSpec::default).dei = Some(*v as u8);
            }
            true
        }
        ("mpls" | "label", BoundArg::Int(v))
            if matches!(stmt.protocol, Protocol::Mpls) || stmt.l2.mpls.is_some() =>
        {
            stmt.l2.mpls.get_or_insert_with(MplsSpec::default).label = *v as u32;
            if let Some(ProtocolSpec::Mpls(ref mut spec)) = stmt.protocol_spec {
                spec.label = *v as u32;
            }
            true
        }
        ("exp", BoundArg::Int(v)) => {
            stmt.l2.mpls.get_or_insert_with(MplsSpec::default).exp = Some(*v as u8);
            true
        }
        ("bos", BoundArg::Int(v)) => {
            stmt.l2.mpls.get_or_insert_with(MplsSpec::default).bos = Some(*v as u8);
            true
        }
        ("mplsttl", BoundArg::Int(v)) => {
            stmt.l2.mpls.get_or_insert_with(MplsSpec::default).ttl = Some(*v as u8);
            true
        }
        ("srcmac", BoundArg::Mac(m)) => {
            stmt.l2.src_mac = Some(*m);
            true
        }
        ("dstmac", BoundArg::Mac(m)) => {
            stmt.l2.dst_mac = Some(*m);
            true
        }
        ("ethertype", BoundArg::Int(v)) => {
            stmt.l2.ethertype = Some(*v as u16);
            true
        }
        ("ttl", BoundArg::Int(v)) => {
            stmt.l3.ttl = Some(*v as u8);
            true
        }
        ("dscp", BoundArg::Int(v)) => {
            stmt.l3.dscp = Some(*v as u8);
            true
        }
        ("ecn", BoundArg::Int(v)) => {
            stmt.l3.ecn = Some(*v as u8);
            true
        }
        ("ipid", BoundArg::Int(v)) => {
            stmt.l3.ipid = Some(*v as u32);
            true
        }
        ("flowlabel", BoundArg::Int(v)) => {
            stmt.l3.flowlabel = Some(*v as u32);
            true
        }
        ("fragoffset", BoundArg::Int(v)) => {
            stmt.l3.frag_offset = Some(*v as u16);
            true
        }
        ("seq", BoundArg::Int(v)) if !matches!(stmt.protocol, Protocol::Icmp) => {
            stmt.seq = Some(*v as u32);
            true
        }
        ("tsn", BoundArg::Int(v)) => {
            stmt.seq = Some(*v as u32);
            true
        }
        ("ack" | "acknum", BoundArg::Int(v)) => {
            stmt.ack_num = Some(*v as u32);
            true
        }
        ("win" | "window", BoundArg::Int(v)) => {
            stmt.win = Some(*v as u16);
            true
        }
        ("urgent", BoundArg::Int(v)) => {
            stmt.urgent = Some(*v as u16);
            true
        }
        ("wait", BoundArg::DurationNs(ns)) => {
            stmt.wait = Some(*ns);
            stmt.wait_random = false;
            true
        }
        ("wait", BoundArg::Int(ns)) => {
            stmt.wait = Some((*ns).max(0) as u64);
            stmt.wait_random = false;
            true
        }
        ("payload", BoundArg::Text(s)) => {
            stmt.payload = Some(s.clone());
            stmt.payload_bytes = Some(s.as_bytes().to_vec());
            stmt.payload_random = false;
            true
        }
        ("payload", BoundArg::Hex(b)) | ("hexpayload", BoundArg::Hex(b)) => {
            stmt.hex_payload = Some(b.clone());
            stmt.payload_random = false;
            true
        }
        ("comment", BoundArg::Text(s)) => {
            stmt.comment = Some(s.clone());
            true
        }
        ("srcip", BoundArg::Ip(ip)) if !protocol_has_payload_src_ip(stmt.protocol) => {
            stmt.src_ip_override = Some(*ip);
            true
        }
        ("dstip", BoundArg::Ip(ip)) if !protocol_has_payload_dst_ip(stmt.protocol) => {
            stmt.dst_ip_override = Some(*ip);
            true
        }
        _ => false,
    }
}

/// Applies non-string [`BoundArg`] values directly onto schema-backed [`ProtocolSpec`] variants
/// via `apply_field_mod` (covering payload `srcip`/`dstip` and `host -> IpAddr` extraction).
fn apply_schema_spec_binding<'a>(
    spec: &mut ProtocolSpec<'a>,
    slot: &'static str,
    val: &BoundArg<'a>,
) {
    let field_val = match val {
        BoundArg::Host(h) => {
            let Some(ip) = h.host_def.ip else {
                return;
            };
            FieldVal::Ip(ip)
        }
        BoundArg::Int(n) if *n >= 0 => FieldVal::U64(*n as u64),
        BoundArg::Int(n) => FieldVal::I64(*n as i64),
        BoundArg::Ip(ip) => FieldVal::Ip(*ip),
        BoundArg::Mac(m) => FieldVal::Mac(*m),
        BoundArg::Hex(b) => FieldVal::Bytes(b.clone()),
        BoundArg::Oid(o) => FieldVal::Str(o),
        _ => return,
    };
    let _ = apply_field_mod(spec, slot, &field_val);
}

/// Resolves `(src_port, dst_port)` using transport-scoped [`EndpointPairPorts`] and 4-tier
/// `defaults { srcport }` precedence (`line > defaults {} > 49152`).
fn resolve_and_record_ports(
    stmt: &FrameStatement<'_>,
    src_decl_idx: usize,
    dst_decl_idx: usize,
    state: &mut ExecutionState<'_>,
) -> (u16, u16, Option<(PortPairKey, bool, bool)>) {
    let default_srv_port = match (&stmt.protocol, stmt.l4.transport) {
        (Protocol::Profinet, Some(TransportProto::Udp)) => 34964,
        (Protocol::Ethercat, Some(TransportProto::Udp)) => 34980,
        (Protocol::Ecpri, Some(TransportProto::Udp)) => 44798,
        (Protocol::L2tp, transport)
            if transport != Some(TransportProto::Udp)
                && matches!(
                    &stmt.protocol_spec,
                    Some(ProtocolSpec::L2tp(spec)) if spec.version == Some(3)
                ) =>
        {
            0
        }
        (Protocol::H323, transport)
            if matches!(
                &stmt.protocol_spec,
                Some(ProtocolSpec::H323(spec))
                    if crate::builders::l7::is_h323_ras(spec, transport)
            ) =>
        {
            1719
        }
        (Protocol::H323, Some(TransportProto::Udp)) => 1719,
        (Protocol::Bfd, _) if matches!(&stmt.protocol_spec, Some(ProtocolSpec::Bfd(spec)) if spec.sbfd) => {
            7784
        }
        (Protocol::Capwap, _) if matches!(&stmt.protocol_spec, Some(ProtocolSpec::Capwap(spec)) if spec.is_data) => {
            5247
        }
        _ => default_dst_port(&stmt.protocol, stmt.pdu_type.as_ref()),
    };

    if default_srv_port == 0 {
        let src_port = if let Some(explicit) = stmt.src_port {
            explicit
        } else {
            let key = PerConnKey::Portless {
                proto_id: stmt.protocol as usize,
                host_a: src_decl_idx.min(dst_decl_idx),
                host_b: src_decl_idx.max(dst_decl_idx),
            };
            resolve_default_value(
                DefaultKind::SrcPort,
                state.program.config.default_srcport.as_ref(),
                None,
                u64::from(DEFAULT_SRC_PORT),
                src_decl_idx,
                key,
                state,
            ) as u16
        };
        let dst_port = stmt.dst_port.unwrap_or(0);
        return (src_port, dst_port, None);
    }

    let transport_class =
        classify_port_transport(&stmt.protocol, stmt.l4.transport, statement_uses_tcp(stmt));
    let (first_idx, second_idx, src_is_b) =
        canonical_host_pair_idx(src_decl_idx, dst_decl_idx, stmt.dir);
    let pair_key = (first_idx, second_idx, transport_class);

    if !state.maps.endpoint_ports.contains_key(&pair_key) {
        evict_per_connection_defaults(
            &mut state.maps.endpoint_ports,
            &mut state.maps.endpoint_ports_order,
        );
        state.maps.endpoint_ports_order.push_back(pair_key);
    }

    let query = PortQuery {
        protocol: &stmt.protocol,
        dir: stmt.dir,
        is_loopback: src_decl_idx == dst_decl_idx,
        src_is_b,
        default_srv_port,
    };

    // Determine if `defaultsrcport` should supply a fresh client ephemeral port when unset & uninherited.
    let explicit_src_override = if stmt.src_port.is_none() {
        let is_raw_l4 = matches!(
            stmt.protocol,
            Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite
        );
        let pair_ref = state.maps.endpoint_ports.get(&pair_key);
        let src_is_server = state::compute_src_is_server(&query, pair_ref, is_raw_l4);
        let has_inherited_client = pair_ref.is_some_and(|pair| {
            let active_server_is_b = if src_is_server { src_is_b } else { !src_is_b };
            if pair.server_is_b.is_some() && pair.server_is_b != Some(active_server_is_b) {
                return false;
            }
            let stored_client = if active_server_is_b {
                pair.port_a
            } else {
                pair.port_b
            };
            stored_client.is_some()
                && state::can_inherit_client_port(pair, &stmt.protocol, is_raw_l4)
        });
        if !src_is_server && !has_inherited_client && state.program.config.default_srcport.is_some()
        {
            let conn_key = PerConnKey::ClientPort {
                transport: transport_class,
                host_a: first_idx,
                host_b: second_idx,
                dst_port: stmt.dst_port.unwrap_or(default_srv_port),
            };
            Some(resolve_default_value(
                DefaultKind::SrcPort,
                state.program.config.default_srcport.as_ref(),
                None,
                u64::from(DEFAULT_SRC_PORT),
                src_decl_idx,
                conn_key,
                state,
            ) as u16)
        } else {
            None
        }
    } else {
        None
    };

    let pair_ports = state.maps.endpoint_ports.entry(pair_key).or_default();
    let (mut resolved_src_port, resolved_dst_port, src_is_server) =
        resolve_and_update_pair_ports(pair_ports, &query, stmt.src_port, stmt.dst_port);
    if let Some(default_src) = explicit_src_override {
        resolved_src_port = default_src;
        state::record_pair_ports(pair_ports, src_is_b, resolved_src_port, resolved_dst_port);
    }

    (
        resolved_src_port,
        resolved_dst_port,
        Some((pair_key, src_is_b, src_is_server)),
    )
}

/// Checks `config.mtu` against the serialized wire frame without splitting or truncating.
fn enforce_mtu(
    frame: &[u8],
    stmt: &FrameStatement<'_>,
    linktype: u32,
    mtu: u32,
) -> Result<(), String> {
    let (payload_len, effective_max) = measure_l2_payload_for_mtu(
        frame,
        &stmt.l2,
        stmt.protocol == Protocol::Vlan,
        stmt.protocol == Protocol::Qinq,
        linktype,
        mtu,
    );
    if payload_len > effective_max as usize {
        return Err(alloc::format!(
            "Frame at byte offset {} exceeds mtu {effective_max}: L2 payload is {payload_len} bytes",
            stmt.span.0
        ));
    }
    Ok(())
}

/// Maps a [`Protocol`] keyword to its Layer 4 [`TransportProto`] override, if valid.
fn transport_from_protocol(protocol: Protocol) -> Result<TransportProto, String> {
    match protocol {
        Protocol::Tcp => Ok(TransportProto::Tcp),
        Protocol::Udp => Ok(TransportProto::Udp),
        Protocol::Sctp => Ok(TransportProto::Sctp),
        Protocol::Dccp => Ok(TransportProto::Dccp),
        Protocol::Udplite => Ok(TransportProto::Udplite),
        other => Err(alloc::format!(
            "Protocol '{other:?}' cannot be used as a transport override (expected tcp, udp, sctp, dccp, or udplite)"
        )),
    }
}

/// Synthesizes a single wire frame, enforces `limits` and `mtu`, emits to `sink`, captures
/// pass-1 `copies` templates, and advances the simulated nanosecond clock.
fn execute_statement<'a>(
    raw_stmt: &FrameStatement<'a>,
    caller_ep: &ResolvedHost<'a>,
    callee_ep: &ResolvedHost<'a>,
    param_map: Option<&HashMap<String, BoundArg<'a>>>,
    range_override: Option<(&'static str, BoundArg<'a>)>,
    state: &mut ExecutionState<'a>,
    sink: &mut impl FrameSink,
) -> Result<(), String> {
    if let Some(max_frames) = state.limits.max_frames
        && state.emitted_count >= max_frames
    {
        return Err(alloc::format!(
            "Program exceeds maximum emitted frame limit ({max_frames})"
        ));
    }

    let (src_host, dst_host) = match raw_stmt.dir {
        Direction::LeftToRight => (caller_ep, callee_ep),
        Direction::RightToLeft => (callee_ep, caller_ep),
    };
    let base_src_ip = src_host
        .host_def
        .ip
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let has_explicit_wait = raw_stmt.wait.is_some()
        || raw_stmt.wait_random
        || raw_stmt.bindings.iter().any(|b| b.slot == "wait");

    // Apply `protocol_param`, `transport_param`, and `FieldBinding` substitutions onto a local copy.
    let needs_clone = !raw_stmt.bindings.is_empty()
        || range_override.is_some()
        || raw_stmt.payload_random
        || raw_stmt.wait_random
        || raw_stmt.protocol_param.is_some()
        || raw_stmt.transport_param.is_some();
    let mut owned_stmt;
    let mut spec_overrides: Vec<(&'static str, BoundArg<'a>)> = Vec::new();
    let stmt: &FrameStatement<'a> = if needs_clone {
        owned_stmt = raw_stmt.clone();
        if let Some(proto_param_name) = raw_stmt.protocol_param {
            let bound = param_map
                .and_then(|params| params.get(&proto_param_name.to_ascii_lowercase()))
                .ok_or_else(|| {
                    alloc::format!(
                        "Undefined flow parameter '{proto_param_name}' in protocol position"
                    )
                })?;
            let BoundArg::Protocol(proto) = bound else {
                return Err(alloc::format!(
                    "Flow parameter '{proto_param_name}' in protocol position must bind to a protocol"
                ));
            };
            if owned_stmt.protocol != *proto {
                owned_stmt.protocol = *proto;
                owned_stmt.protocol_spec = None;
            }
        }
        if let Some(tr_param_name) = raw_stmt.transport_param {
            let bound = param_map
                .and_then(|params| params.get(&tr_param_name.to_ascii_lowercase()))
                .ok_or_else(|| {
                    alloc::format!(
                        "Undefined flow parameter '{tr_param_name}' in transport position"
                    )
                })?;
            let BoundArg::Protocol(proto) = bound else {
                return Err(alloc::format!(
                    "Flow parameter '{tr_param_name}' in transport position must bind to a transport protocol"
                ));
            };
            owned_stmt.l4.transport = Some(transport_from_protocol(*proto)?);
        }
        for binding in &raw_stmt.bindings {
            let raw_bound = match &binding.value {
                FieldBindingValue::Param(param_name) => {
                    if let Some(params) = param_map
                        && let Some(val) = params.get(&param_name.to_ascii_lowercase())
                    {
                        val.clone()
                    } else {
                        return Err(alloc::format!(
                            "Undefined flow parameter '{}' bound to '{}'",
                            param_name,
                            binding.slot
                        ));
                    }
                }
                FieldBindingValue::Random => draw_random_for_slot(
                    binding.slot,
                    base_src_ip,
                    &state.program.config,
                    &mut state.rng,
                )?,
                FieldBindingValue::Range { .. } => {
                    if let Some((rg_slot, ref rg_val)) = range_override
                        && rg_slot == binding.slot
                    {
                        rg_val.clone()
                    } else {
                        return Err(alloc::format!(
                            "Range binding on '{}' could not be resolved",
                            binding.slot
                        ));
                    }
                }
            };
            let bound = match raw_bound {
                BoundArg::Host(ref h) if is_ip_slot(binding.slot) => {
                    let ip = h.host_def.ip.ok_or_else(|| {
                        alloc::format!(
                            "Host '{}' has no IP address for modifier '{}'",
                            h.host_def.name,
                            binding.slot
                        )
                    })?;
                    BoundArg::Ip(ip)
                }
                other => other,
            };
            if !apply_header_binding(binding.slot, &bound, &mut owned_stmt) {
                if let Some(ref mut spec) = owned_stmt.protocol_spec {
                    apply_schema_spec_binding(spec, binding.slot, &bound);
                }
                spec_overrides.push((binding.slot, bound));
            }
        }
        if let Some((rg_slot, raw_rg_val)) = range_override
            && !raw_stmt.bindings.iter().any(|b| b.slot == rg_slot)
        {
            let rg_val = match raw_rg_val {
                BoundArg::Host(ref h) if is_ip_slot(rg_slot) => {
                    let ip = h.host_def.ip.ok_or_else(|| {
                        alloc::format!(
                            "Host '{}' has no IP address for modifier '{rg_slot}'",
                            h.host_def.name
                        )
                    })?;
                    BoundArg::Ip(ip)
                }
                other => other,
            };
            if !apply_header_binding(rg_slot, &rg_val, &mut owned_stmt) {
                if let Some(ref mut spec) = owned_stmt.protocol_spec {
                    apply_schema_spec_binding(spec, rg_slot, &rg_val);
                }
                spec_overrides.push((rg_slot, rg_val));
            }
        }
        if owned_stmt.payload_random {
            let range = state
                .program
                .config
                .random_payload_bytes
                .unwrap_or(DEFAULT_RANDOM_PAYLOAD_RANGE);
            owned_stmt.hex_payload = Some(state.rng.next_payload_bytes(range));
            owned_stmt.payload_random = false;
        }
        if owned_stmt.wait_random {
            let range = state
                .program
                .config
                .random_wait_ns
                .unwrap_or(DEFAULT_RANDOM_WAIT_RANGE_NS);
            owned_stmt.wait = Some(state.rng.next_wait_ns(range));
            owned_stmt.wait_random = false;
        }
        // Mirror `FrameBuilder::finish()` default TCP flags after lowering a dynamic `protocol_param`.
        if raw_stmt.protocol_param.is_some()
            && owned_stmt.protocol == Protocol::Tcp
            && owned_stmt.flags.is_empty()
        {
            if owned_stmt.payload.is_some()
                || owned_stmt.payload_bytes.is_some()
                || owned_stmt.hex_payload.is_some()
                || owned_stmt.payload_random
            {
                owned_stmt.flags.push(TcpFlag::Psh);
                owned_stmt.flags.push(TcpFlag::Ack);
            } else {
                owned_stmt.flags.push(TcpFlag::Syn);
            }
        }
        &owned_stmt
    } else {
        raw_stmt
    };

    let src_ip = stmt.src_ip_override.unwrap_or(base_src_ip);
    let mut dst_ip = stmt.dst_ip_override.unwrap_or(
        dst_host
            .host_def
            .ip
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    );

    let src_mac = derive_host_mac(
        src_host.host_def.mac,
        stmt.l2.src_mac,
        Some(src_ip),
        src_host.mac_order_idx,
    );
    let mut dst_mac = if stmt.dst_ip_override.is_some() {
        derive_host_mac(None, stmt.l2.dst_mac, Some(dst_ip), dst_host.mac_order_idx)
    } else {
        derive_host_mac(
            dst_host.host_def.mac,
            stmt.l2.dst_mac,
            Some(dst_ip),
            dst_host.mac_order_idx,
        )
    };

    // Stage 1: Transport-scoped canonical endpoint-pair port inheritance + `defaultsrcport`.
    let (mut src_port, mut dst_port, port_slot) =
        resolve_and_record_ports(stmt, src_host.decl_idx, dst_host.decl_idx, state);

    let transport_class =
        classify_port_transport(&stmt.protocol, stmt.l4.transport, statement_uses_tcp(stmt));
    let conn_key = if port_slot.is_some() {
        let (ep1, ep2) = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port)).0;
        PerConnKey::Ported {
            transport: transport_class,
            ep1,
            ep2,
        }
    } else {
        PerConnKey::Portless {
            proto_id: stmt.protocol as usize,
            host_a: src_host.decl_idx.min(dst_host.decl_idx),
            host_b: src_host.decl_idx.max(dst_host.decl_idx),
        }
    };

    let payload_bytes = stmt.effective_payload().unwrap_or(&[]);

    // 4-tier precedence for `defaults { ttl }` and `defaults { ipid }`.
    let mut effective_l3 = stmt.l3.clone();
    if effective_l3.ttl.is_none() {
        let builtin_rule = builtin_protocol_ttl(stmt.protocol, src_ip).map(u64::from);
        let ttl = resolve_default_value(
            DefaultKind::Ttl,
            state.program.config.default_ttl.as_ref(),
            builtin_rule,
            u64::from(DEFAULT_TTL),
            src_host.decl_idx,
            conn_key,
            state,
        ) as u8;
        effective_l3.ttl = Some(ttl);
    }
    if effective_l3.ipid.is_none()
        && src_ip.is_ipv4()
        && state.program.config.default_ipid.is_some()
    {
        let ipid = resolve_default_value(
            DefaultKind::Ipid,
            state.program.config.default_ipid.as_ref(),
            None,
            u64::from(DEFAULT_IPID),
            src_host.decl_idx,
            conn_key,
            state,
        ) as u32;
        effective_l3.ipid = Some(ipid);
    }

    let is_stream_tcp = statement_uses_tcp(stmt);
    let effective_win =
        if stmt.win.is_none() && is_stream_tcp && state.program.config.default_window.is_some() {
            Some(resolve_default_value(
                DefaultKind::Window,
                state.program.config.default_window.as_ref(),
                None,
                u64::from(DEFAULT_TCP_WINDOW),
                src_host.decl_idx,
                conn_key,
                state,
            ) as u16)
        } else {
            stmt.win
        };

    let src_is_server = port_slot
        .as_ref()
        .is_some_and(|(_, _, is_server)| *is_server);
    let ctx = crate::builders::WireContext {
        src_ip,
        dst_ip,
        src_mac,
        dst_mac,
        transport: stmt.l4.transport,
        src_port,
        dst_port,
        seq: stmt.seq,
        ack: stmt.ack_num,
        l2: &stmt.l2,
        l3: &effective_l3,
        l4: &stmt.l4,
        src_is_server,
    };

    let l7_dispatch = build_l7_packet_payload(&ctx, stmt, payload_bytes, &spec_overrides);
    if let Some(dispatch_result) = &l7_dispatch {
        apply_builder_port_overrides(
            &stmt.protocol,
            src_is_server,
            (stmt.src_port.is_some(), stmt.dst_port.is_some()),
            (dispatch_result.src_port, dispatch_result.dst_port),
            &mut src_port,
            &mut dst_port,
        );
        writeback_port_slot(
            &mut state.maps.endpoint_ports,
            port_slot.as_ref(),
            src_port,
            dst_port,
        );
        if let Some(target_ip) = dispatch_result.target_ip {
            let apply_target = stmt.protocol == Protocol::Mdns
                || dst_ip.is_unspecified()
                || dst_ip.is_multicast()
                || dst_ip == IpAddr::V4(Ipv4Addr::BROADCAST);
            if apply_target && dst_ip != target_ip {
                dst_ip = target_ip;
                dst_mac = derive_mac(None, stmt.l2.dst_mac, Some(target_ip), false);
            }
        }
    }

    let snmp_payload = match stmt.protocol {
        Protocol::Snmp1 => Some(crate::builders::l7::snmp::build_snmp1_payload(
            stmt, src_ip,
        )?),
        Protocol::Snmp2 => Some(crate::builders::l7::snmp::build_snmp2_payload(stmt)?),
        Protocol::Snmp3 => Some(crate::builders::l7::snmp::build_snmp3_payload_with_cache(
            stmt,
            Some(&mut state.snmp_usm_cache),
        )?),
        _ => None,
    };

    // Stage 2: Canonical 4-Tuple TCP Sequence and Acknowledgment State Machine.
    let mut final_seq = stmt.seq;
    let mut final_ack_num = stmt.ack_num;

    if is_stream_tcp {
        let is_fresh_syn =
            stmt.flags.contains(&TcpFlag::Syn) && !stmt.flags.contains(&TcpFlag::Ack);
        let initial_key = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port)).0;
        if is_fresh_syn
            && state
                .maps
                .tcp_connections
                .get(&initial_key)
                .is_some_and(|stream| stream.closed)
        {
            if stmt.src_port.is_none() && !src_is_server {
                src_port = rotate_closed_client_port(
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                    &state.maps.tcp_connections,
                );
                writeback_port_slot(
                    &mut state.maps.endpoint_ports,
                    port_slot.as_ref(),
                    src_port,
                    dst_port,
                );
            } else if let Some(existing) = state.maps.tcp_connections.get_mut(&initial_key) {
                existing.seq1 = 1000;
                existing.seq2 = 1000;
                existing.sent1 = false;
                existing.sent2 = false;
                existing.closed = false;
            }
        }

        let (key, is_stream_forward) = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port));
        if !state.maps.tcp_connections.contains_key(&key) {
            evict_tcp_connections(&mut state.maps.tcp_connections, &mut state.maps.tcp_order);
            state.maps.tcp_order.push_back(key);
        }

        let stream = state
            .maps
            .tcp_connections
            .entry(key)
            .or_insert(TcpStreamState {
                seq1: 1000,
                seq2: 1000,
                sent1: false,
                sent2: false,
                closed: false,
            });

        let (sender_seq, receiver_seq, sender_sent) = if is_stream_forward {
            (&mut stream.seq1, &mut stream.seq2, &mut stream.sent1)
        } else {
            (&mut stream.seq2, &mut stream.seq1, &mut stream.sent2)
        };

        let seq_val = stmt.seq.unwrap_or(*sender_seq);
        final_seq = Some(seq_val);

        let should_set_ack = stmt.flags.contains(&TcpFlag::Ack)
            || (stmt.protocol != Protocol::Tcp && stmt.flags.is_empty());
        if final_ack_num.is_none() && should_set_ack {
            final_ack_num = Some(*receiver_seq);
        }

        let payload_len = if let Some(dispatch_result) = &l7_dispatch {
            dispatch_result.payload.len() as u32
        } else if let Some(snmp_pdu) = &snmp_payload {
            snmp_pdu.len() as u32
        } else if let Some((l3_payload, _)) =
            build_l3_stream_payload(stmt, &ctx, payload_bytes, &spec_overrides)
        {
            l3_payload.len() as u32
        } else {
            payload_bytes.len() as u32
        };

        let mut advance = payload_len;
        if stmt.flags.contains(&TcpFlag::Syn) {
            advance += 1;
        }
        if stmt.flags.contains(&TcpFlag::Fin) {
            advance += 1;
        }
        let candidate_next = seq_val.wrapping_add(advance);
        if !*sender_sent {
            *sender_seq = candidate_next;
            *sender_sent = true;
        } else {
            *sender_seq = modular_seq_max(*sender_seq, candidate_next);
        }
        if stmt.flags.contains(&TcpFlag::Fin) || stmt.flags.contains(&TcpFlag::Rst) {
            stream.closed = true;
        }
    }

    let dispatch_ctx = L2L3DispatchContext {
        src_host: &src_host.host_def,
        dst_host: &dst_host.host_def,
        src_ip,
        dst_ip,
        src_mac,
        dst_mac,
        effective_l3: &effective_l3,
        wire_ctx: &ctx,
        payload_bytes,
        final_seq,
        final_ack_num,
        src_is_server,
    };

    let packet_data: Vec<u8> = if let Some(frame_result) = try_build_l2_l3_or_sctp_packet(
        stmt,
        &dispatch_ctx,
        &mut src_port,
        &mut dst_port,
        port_slot.as_ref(),
        &mut state.maps.endpoint_ports,
        &mut state.maps.sctp_associations,
        &mut state.maps.sctp_order,
        &spec_overrides,
    ) {
        frame_result.map_err(|err| format_mtu_or_wire_err(err, stmt, state.program.config.mtu))?
    } else {
        let (actual_payload, is_tcp) = if let Some(dispatch_result) = l7_dispatch {
            (dispatch_result.payload, dispatch_result.is_tcp)
        } else if let Some(snmp_pdu) = snmp_payload {
            (snmp_pdu, is_stream_tcp)
        } else if let Some(l3_stream) =
            build_l3_stream_payload(stmt, &ctx, payload_bytes, &spec_overrides)
        {
            l3_stream
        } else {
            match stmt.protocol {
                Protocol::Tcp => (payload_bytes.to_vec(), true),
                Protocol::Udp => (payload_bytes.to_vec(), false),
                _ => unreachable!(),
            }
        };

        if !matches!(
            stmt.protocol,
            Protocol::Tcp | Protocol::Udp | Protocol::Sctp | Protocol::Dccp | Protocol::Udplite
        ) && (stmt.l4.transport == Some(TransportProto::Sctp)
            || (stmt.l4.transport.is_none() && is_native_sctp(&stmt.protocol)))
        {
            let (assoc_key, is_assoc_forward) =
                canonical_4tuple((src_ip, src_port), (dst_ip, dst_port));
            if !state.maps.sctp_associations.contains_key(&assoc_key) {
                evict_sctp_associations(
                    &mut state.maps.sctp_associations,
                    &mut state.maps.sctp_order,
                );
                state.maps.sctp_order.push_back(assoc_key);
            }
            let assoc = state
                .maps
                .sctp_associations
                .entry(assoc_key)
                .or_insert(SctpAssocState {
                    vtag: 0x1234_5678,
                    tsn1: 1000,
                    tsn2: 1000,
                    sent1: false,
                    sent2: false,
                });
            let sctp_params = stmt.l4.sctp_params.as_ref();
            let vtag = if let Some(vtag_override) = sctp_params.and_then(|params| params.vtag) {
                assoc.vtag = vtag_override;
                vtag_override
            } else {
                assoc.vtag
            };
            let (sender_tsn, sender_sent) = if is_assoc_forward {
                (&mut assoc.tsn1, &mut assoc.sent1)
            } else {
                (&mut assoc.tsn2, &mut assoc.sent2)
            };
            let tsn = if let Some(explicit_tsn) = stmt.seq {
                let next_tsn = explicit_tsn.wrapping_add(1);
                if !*sender_sent {
                    *sender_tsn = next_tsn;
                    *sender_sent = true;
                } else {
                    *sender_tsn = modular_seq_max(*sender_tsn, next_tsn);
                }
                explicit_tsn
            } else {
                let current_tsn = *sender_tsn;
                *sender_tsn = current_tsn.wrapping_add(1);
                *sender_sent = true;
                current_tsn
            };
            let stream = sctp_params.and_then(|params| params.stream).unwrap_or(0);
            let ssn = sctp_params.and_then(|params| params.ssn).unwrap_or(0);
            let default_ppid = match stmt.protocol {
                Protocol::Ngap => 60,
                Protocol::S1ap => 18,
                Protocol::Diameter => 46,
                Protocol::M3ua => 3,
                Protocol::Xnap => 61,
                Protocol::F1ap => 62,
                Protocol::E1ap => 64,
                Protocol::X2ap => 27,
                Protocol::M2pa => 5,
                Protocol::M2ua => 2,
                Protocol::Sua => 4,
                Protocol::Iua => 1,
                Protocol::V5ua => 6,
                Protocol::Dua => 10,
                Protocol::Bicc => 8,
                Protocol::Hnbap => 20,
                Protocol::Rua => 19,
                Protocol::Sbcap => 24,
                Protocol::M2ap => 43,
                Protocol::M3ap => 44,
                Protocol::Lcsap => 29,
                Protocol::Nbap => 25,
                Protocol::E2ap => 70,
                Protocol::Q931 => 13,
                Protocol::Rtcdc => 50,
                Protocol::W1ap => 73,
                _ => 0,
            };
            let ppid = sctp_params
                .and_then(|params| params.ppid)
                .unwrap_or(default_ppid);
            let l4_payload = if effective_l3.frag_offset.unwrap_or(0) > 0 {
                actual_payload
            } else {
                crate::builders::l4::build_sctp_l7_packet(
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    vtag,
                    tsn,
                    stream,
                    ssn,
                    ppid,
                    &actual_payload,
                    stmt.l4.bad_checksum,
                )
                .map_err(err_msg)?
            };
            let ip_pkt =
                crate::packet::build_ip_packet(src_ip, dst_ip, 132, &effective_l3, &l4_payload)
                    .map_err(|e| {
                        format_mtu_or_wire_err(err_msg(e), stmt, state.program.config.mtu)
                    })?;
            crate::packet::build_ethernet_and_l2(
                src_mac,
                dst_mac,
                &stmt.l2,
                if src_ip.is_ipv4() { 0x0800 } else { 0x86DD },
                &ip_pkt,
            )
        } else {
            let flags = if is_tcp && stmt.flags.is_empty() {
                vec![TcpFlag::Psh, TcpFlag::Ack]
            } else {
                stmt.flags.clone()
            };

            build_wire_packet(
                src_ip,
                dst_ip,
                src_mac,
                dst_mac,
                &stmt.l2,
                &effective_l3,
                &stmt.l4,
                is_tcp,
                src_port,
                dst_port,
                &flags,
                final_seq,
                final_ack_num,
                effective_win,
                stmt.urgent,
                Some(&actual_payload),
            )
            .map_err(|e| format_mtu_or_wire_err(err_msg(e), stmt, state.program.config.mtu))?
        }
    };

    let linktype = if matches!(
        stmt.protocol,
        Protocol::Mctp | Protocol::Mctpc | Protocol::Pldm | Protocol::Spdm | Protocol::Nvmemi
    ) {
        crate::pcap::LINKTYPE_LINUX_SLL2
    } else {
        crate::pcap::LINKTYPE_ETHERNET
    };

    if let Some(mtu) = state.program.config.mtu {
        enforce_mtu(&packet_data, stmt, linktype, mtu)?;
    }

    let (wait_after_ns, was_implicit) = if let Some(w) = stmt.wait {
        (w, !has_explicit_wait)
    } else {
        let final_conn_key = if port_slot.is_some() {
            let (ep1, ep2) = canonical_4tuple((src_ip, src_port), (dst_ip, dst_port)).0;
            PerConnKey::Ported {
                transport: transport_class,
                ep1,
                ep2,
            }
        } else {
            conn_key
        };
        let w = resolve_default_value(
            DefaultKind::Wait,
            state.program.config.default_wait.as_ref(),
            None,
            DEFAULT_WAIT_NS,
            src_host.decl_idx,
            final_conn_key,
            state,
        );
        (w, true)
    };

    emit_single_frame(
        packet_data,
        stmt.comment.clone(),
        linktype,
        stmt.protocol,
        wait_after_ns,
        was_implicit,
        state,
        sink,
        true,
    )
}

/// Rewrites `> 65,535 B` wire-limit errors to clearly report `mtu` when configured.
fn format_mtu_or_wire_err(err: String, stmt: &FrameStatement<'_>, mtu: Option<u32>) -> String {
    if let Some(limit) = mtu
        && err.contains("65,535")
    {
        return alloc::format!(
            "Frame at byte offset {} exceeds mtu {limit} ({err})",
            stmt.span.0
        );
    }
    err
}

/// Applies a standalone `wait <duration | random>` statement.
///
/// Subtracts the immediately preceding packet's implicit default wait (if any) so `wait 30s`
/// produces an exact `+30.000s` gap rather than `+30.010s`, while consecutive standalone `wait`
/// statements sum cleanly. Also updates active `copies` pass-1 template timing.
fn apply_standalone_wait(duration_ns: Option<u64>, random: bool, state: &mut ExecutionState<'_>) {
    let wait_ns = if random {
        let range = state
            .program
            .config
            .random_wait_ns
            .unwrap_or(DEFAULT_RANDOM_WAIT_RANGE_NS);
        state.rng.next_wait_ns(range)
    } else {
        duration_ns.unwrap_or(0)
    };
    let implicit = state.last_implicit_wait_ns.take().unwrap_or(0);
    state.current_time_ns = state
        .current_time_ns
        .saturating_sub(implicit)
        .saturating_add(wait_ns);
    for cap in &mut state.repeat_captures {
        if cap.overflowed {
            continue;
        }
        if let Some(last) = cap.frames.last_mut() {
            last.wait_after_ns = last
                .wait_after_ns
                .saturating_sub(implicit)
                .saturating_add(wait_ns);
            last.was_implicit = false;
        } else {
            cap.leading_wait_ns = cap.leading_wait_ns.saturating_add(wait_ns);
            cap.has_leading_wait = true;
        }
    }
}

/// Accounts limits, pushes into active `copies` capture buffers, emits to `sink`, and advances clock.
#[allow(
    clippy::too_many_arguments,
    reason = "single unified emission funnel for synthesized and copies-replayed frames"
)]
fn emit_single_frame(
    data: Vec<u8>,
    comment: Option<String>,
    linktype: u32,
    protocol: Protocol,
    wait_after_ns: u64,
    was_implicit: bool,
    state: &mut ExecutionState<'_>,
    sink: &mut impl FrameSink,
    record_in_captures: bool,
) -> Result<(), String> {
    if let Some(max_frames) = state.limits.max_frames
        && state.emitted_count >= max_frames
    {
        return Err(alloc::format!(
            "Program exceeds maximum emitted frame limit ({max_frames})"
        ));
    }
    let frame_bytes = data
        .len()
        .saturating_add(comment.as_ref().map_or(0, String::len));
    let next_total_bytes = state
        .total_compiled_bytes
        .checked_add(frame_bytes)
        .ok_or_else(|| String::from("Total compiled output overflowed byte budget"))?;
    if let Some(max_bytes) = state.limits.max_bytes
        && next_total_bytes > max_bytes
    {
        return Err(alloc::format!(
            "Total compiled output ({next_total_bytes} bytes) exceeds maximum budget of {max_bytes} bytes"
        ));
    }
    state.total_compiled_bytes = next_total_bytes;

    if record_in_captures {
        for cap in &mut state.repeat_captures {
            if cap.overflowed {
                continue;
            }
            let added = cap.cached_bytes.saturating_add(frame_bytes);
            if added > REPEAT_CACHE_LIMIT_BYTES {
                cap.frames.clear();
                cap.frames.shrink_to_fit();
                cap.cached_bytes = 0;
                cap.overflowed = true;
            } else {
                cap.cached_bytes = added;
                cap.frames.push(RepeatTemplateFrame {
                    data: data.clone(),
                    comment: comment.clone(),
                    linktype,
                    protocol,
                    wait_after_ns,
                    was_implicit,
                });
            }
        }
    }

    if !state.seen_protocols.contains(&protocol) {
        state.seen_protocols.push(protocol);
    }
    let timestamp_ns = state.current_time_ns;
    sink.emit_frame(CompiledFrame {
        data,
        timestamp_ns,
        comment,
        linktype,
        protocol,
    })?;
    state.emitted_count = state.emitted_count.saturating_add(1);
    state.current_time_ns = state.current_time_ns.saturating_add(wait_after_ns);
    state.last_implicit_wait_ns = was_implicit.then_some(wait_after_ns);
    Ok(())
}

/// Evaluates a single `flow` template invocation with optional caller parameter bindings.
fn execute_flow_invocation<'a>(
    invocation: &TemplateInvocation<'a>,
    outer_params: Option<&HashMap<String, BoundArg<'a>>>,
    state: &mut ExecutionState<'a>,
    sink: &mut impl FrameSink,
    depth: usize,
) -> Result<(), String> {
    // Detect if a single `Argument::Range` appears inside this invocation (e.g. `probe(c, s, 20..25)`).
    let mut range_arg_idx = None;
    for (idx, arg) in invocation.args.iter().enumerate() {
        if matches!(arg, Argument::Range { .. }) {
            if range_arg_idx.is_some() {
                return Err(alloc::format!(
                    "Flow invocation '{}' contains more than one range argument",
                    invocation.name
                ));
            }
            range_arg_idx = Some(idx);
        }
    }
    if let Some(ridx) = range_arg_idx
        && let Argument::Range { start, end, .. } = &invocation.args[ridx]
    {
        return for_each_range_value(start, end, |val| {
            execute_flow_invocation_single(
                invocation,
                outer_params,
                Some((ridx, val)),
                state,
                sink,
                depth,
            )
        });
    }
    execute_flow_invocation_single(invocation, outer_params, None, state, sink, depth)
}

/// Evaluates one concrete (non-range) invocation of a `flow` definition.
fn execute_flow_invocation_single<'a>(
    invocation: &TemplateInvocation<'a>,
    outer_params: Option<&HashMap<String, BoundArg<'a>>>,
    range_override: Option<(usize, BoundArg<'a>)>,
    state: &mut ExecutionState<'a>,
    sink: &mut impl FrameSink,
    depth: usize,
) -> Result<(), String> {
    if depth >= MAX_FLOW_DEPTH {
        return Err(alloc::format!(
            "Flow nesting depth exceeded maximum limit ({MAX_FLOW_DEPTH}) invoking '{}'",
            invocation.name
        ));
    }
    let flow = state
        .flows
        .get(&invocation.name.to_ascii_lowercase())
        .copied()
        .ok_or_else(|| alloc::format!("Undefined flow: '{}'", invocation.name))?;

    if flow.params.len() != invocation.args.len() {
        return Err(alloc::format!(
            "Flow '{}' expects {} arguments, got {}",
            flow.name,
            flow.params.len(),
            invocation.args.len()
        ));
    }

    let mut param_map: HashMap<String, BoundArg<'a>> = HashMap::with_capacity(flow.params.len());
    for (arg_index, param_name) in flow.params.iter().enumerate() {
        let bound = if let Some((ridx, ref val)) = range_override
            && ridx == arg_index
        {
            val.clone()
        } else {
            let param_ty = flow.typed_params.get(arg_index).and_then(|fp| fp.ty);
            eval_argument(&invocation.args[arg_index], outer_params, state, param_ty)?
        };
        param_map.insert(param_name.to_ascii_lowercase(), bound);
    }

    if !flow.body.is_empty() {
        execute_flow_statements(&flow.body, Some(&param_map), state, sink, depth + 1)
    } else {
        for stmt in &flow.statements {
            execute_frame_with_optional_range(stmt, Some(&param_map), state, sink)?;
        }
        Ok(())
    }
}

/// Resolves a range endpoint (`Argument::Variable`) through active flow `param_map` bindings.
fn resolve_range_arg<'a>(
    arg: &Argument<'a>,
    param_map: Option<&HashMap<String, BoundArg<'a>>>,
) -> Result<Argument<'a>, String> {
    match arg {
        Argument::Variable(name) => {
            if let Some(params) = param_map
                && let Some(bound) = params.get(&name.to_ascii_lowercase())
            {
                return match bound {
                    BoundArg::Int(v) => Ok(Argument::Int(*v)),
                    BoundArg::Ip(ip) => Ok(Argument::Ip(*ip)),
                    BoundArg::Host(h) => h.host_def.ip.map(Argument::Ip).ok_or_else(|| {
                        alloc::format!("Host '{name}' has no IP address for range endpoint")
                    }),
                    _ => Err(alloc::format!(
                        "Range endpoint '{name}' must bind to an integer, port, VLAN, or IP address"
                    )),
                };
            }
            Err(alloc::format!(
                "Undefined flow parameter '{name}' used in range"
            ))
        }
        other => Ok(other.clone()),
    }
}

/// Executes a single [`FrameStatement`], expanding at most one `a..b` range binding if present.
fn execute_frame_with_optional_range<'a>(
    stmt: &FrameStatement<'a>,
    param_map: Option<&HashMap<String, BoundArg<'a>>>,
    state: &mut ExecutionState<'a>,
    sink: &mut impl FrameSink,
) -> Result<(), String> {
    let caller_ep = resolve_host_or_param(stmt.caller.node, param_map, state, true)?;
    let callee_ep = resolve_host_or_param(stmt.callee.node, param_map, state, false)?;

    let mut range_binding = None;
    for binding in &stmt.bindings {
        if let FieldBindingValue::Range { start, end } = &binding.value {
            if range_binding.is_some() {
                return Err(String::from(
                    "A single packet statement may contain at most one range",
                ));
            }
            range_binding = Some((binding.slot, start.as_ref(), end.as_ref()));
        }
    }
    if let Some((slot, start, end)) = range_binding {
        let resolved_start = resolve_range_arg(start, param_map)?;
        let resolved_end = resolve_range_arg(end, param_map)?;
        return for_each_range_value(&resolved_start, &resolved_end, |val| {
            execute_statement(
                stmt,
                &caller_ep,
                &callee_ep,
                param_map,
                Some((slot, val)),
                state,
                sink,
            )
        });
    }
    execute_statement(stmt, &caller_ep, &callee_ep, param_map, None, state, sink)
}

/// Executes a `copies N { ... }` block: replays pass 1's exact bytes and `wait` cadence across
/// copies `2..=N`, caching up to `16 MiB` and falling back to `(ExecutionMaps, RngState)`
/// snapshot re-streaming in bounded RAM above that threshold.
fn execute_repeat<'a, S: FrameSink>(
    count: u64,
    state: &mut ExecutionState<'a>,
    sink: &mut S,
    mut run_pass: impl FnMut(&mut ExecutionState<'a>, &mut S) -> Result<(), String>,
) -> Result<(), String> {
    if count == 0 {
        return Ok(());
    }
    if count == 1 {
        return run_pass(state, sink);
    }

    let snap_maps_before = state.maps.clone();
    let snap_rng_before = state.rng.clone();
    let snap_last_implicit_before = state.last_implicit_wait_ns;

    state.repeat_captures.push(RepeatCapture::default());
    let pass1_res = run_pass(state, sink);
    let capture = state.repeat_captures.pop();
    pass1_res?;

    let Some(cap) = capture else {
        return Ok(());
    };

    if !cap.overflowed {
        if cap.frames.is_empty() && !cap.has_leading_wait {
            return Ok(());
        }
        for _ in 1..count {
            if cap.has_leading_wait {
                apply_standalone_wait(Some(cap.leading_wait_ns), false, state);
            }
            for tpl in &cap.frames {
                emit_single_frame(
                    tpl.data.clone(),
                    tpl.comment.clone(),
                    tpl.linktype,
                    tpl.protocol,
                    tpl.wait_after_ns,
                    tpl.was_implicit,
                    state,
                    sink,
                    true,
                )?;
            }
        }
        return Ok(());
    }

    // Pass 1 exceeded `16 MiB`: save pass-1 end state and deterministically re-stream passes `2..=N`.
    let pass1_end_maps = core::mem::replace(&mut state.maps, snap_maps_before.clone());
    let pass1_end_rng = core::mem::replace(&mut state.rng, snap_rng_before.clone());
    let pass1_end_last_implicit = state.last_implicit_wait_ns;
    let mut err_opt = None;
    for _ in 1..count {
        state.maps = snap_maps_before.clone();
        state.rng = snap_rng_before.clone();
        state.last_implicit_wait_ns = snap_last_implicit_before;
        if let Err(err) = run_pass(state, sink) {
            err_opt = Some(err);
            break;
        }
    }
    state.maps = pass1_end_maps;
    state.rng = pass1_end_rng;
    state.last_implicit_wait_ns = pass1_end_last_implicit;
    if let Some(err) = err_opt {
        return Err(err);
    }
    Ok(())
}

/// Recursively executes `flow` body statements (`frame`, invocation, `wait`, `copies`, `iterations`).
fn execute_flow_statements<'a>(
    body: &[FlowStatement<'a>],
    param_map: Option<&HashMap<String, BoundArg<'a>>>,
    state: &mut ExecutionState<'a>,
    sink: &mut impl FrameSink,
    depth: usize,
) -> Result<(), String> {
    for item in body {
        match item {
            FlowStatement::Frame(stmt) => {
                execute_frame_with_optional_range(stmt, param_map, state, sink)?;
            }
            FlowStatement::Invocation(inv) => {
                execute_flow_invocation(inv, param_map, state, sink, depth)?;
            }
            FlowStatement::Wait {
                duration_ns,
                random,
                ..
            } => {
                apply_standalone_wait(*duration_ns, *random, state);
            }
            FlowStatement::Copies { count, body, .. } => {
                execute_repeat(*count, state, sink, |st, sk| {
                    execute_flow_statements(body, param_map, st, sk, depth)
                })?;
            }
            FlowStatement::Iterations { count, body, .. } => {
                for iter_idx in 0..*count {
                    let before = state.emitted_count;
                    let before_time = state.current_time_ns;
                    execute_flow_statements(body, param_map, state, sink, depth)?;
                    if iter_idx == 0
                        && state.emitted_count == before
                        && state.current_time_ns == before_time
                    {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Recursively executes `capture` block statements (`frame`, invocation, `wait`, `copies`, `iterations`).
fn execute_run_statements<'a>(
    statements: &[RunStatement<'a>],
    state: &mut ExecutionState<'a>,
    sink: &mut impl FrameSink,
) -> Result<(), String> {
    for stmt in statements {
        match stmt {
            RunStatement::Invocation(inv) => {
                execute_flow_invocation(inv, None, state, sink, 0)?;
            }
            RunStatement::Frame(frame_stmt) => {
                execute_frame_with_optional_range(frame_stmt, None, state, sink)?;
            }
            RunStatement::Wait {
                duration_ns,
                random,
                ..
            } => {
                apply_standalone_wait(*duration_ns, *random, state);
            }
            RunStatement::Copies { count, body, .. } => {
                execute_repeat(*count, state, sink, |st, sk| {
                    execute_run_statements(body, st, sk)
                })?;
            }
            RunStatement::Iterations { count, body, .. } => {
                for iter_idx in 0..*count {
                    let before = state.emitted_count;
                    let before_time = state.current_time_ns;
                    execute_run_statements(body, state, sink)?;
                    if iter_idx == 0
                        && state.emitted_count == before
                        && state.current_time_ns == before_time
                    {
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Materialized hosts, `(name, ip)` capture metadata, PRNG state, and capture start epoch seconds.
type PreparedCompileContext<'a> = (Vec<ResolvedHost<'a>>, Vec<(String, IpAddr)>, RngState, u64);

/// Prepares materialized hosts, lookup maps, initial clock, and PRNG state for compilation.
fn prepare_compile_context<'a>(
    program: &'a Program<'a>,
    seed_override: Option<u64>,
) -> Result<PreparedCompileContext<'a>, String> {
    // Explicit `config { randomseed <u64> }` takes precedence over external fallback seeds.
    let effective_seed = program
        .config
        .random_seed
        .or(seed_override)
        .unwrap_or_else(default_os_seed);
    let mut rng = RngState::from_seed(effective_seed);
    let resolved_hosts = resolve_all_hosts(program, &mut rng)?;
    let hosts_meta = resolved_hosts
        .iter()
        .filter_map(|h| h.host_def.ip.map(|ip| (h.host_def.name.to_string(), ip)))
        .collect();
    let start_sec = program
        .config
        .capture_start_sec
        .unwrap_or(DEFAULT_CAPTURE_START_SEC);
    let start_ns = start_sec.checked_mul(1_000_000_000).ok_or_else(|| {
        alloc::format!("capturestart ({start_sec}s) overflows 64-bit nanoseconds")
    })?;
    Ok((resolved_hosts, hosts_meta, rng, start_ns))
}

/// Streams compiled wire frames from `program` directly into `sink`, returning statistics and
/// resolved `(host_name, ip_addr)` mappings for `PCAPNG` `NameResolutionBlock` emission.
///
/// # Errors
/// Returns a `String` error if host resolution, `randomip` pool allocation, `maxmtu`,
/// [`CompileLimits`], wire synthesis, or `sink.emit_frame` fails.
pub fn stream_program_with_sink(
    program: &Program<'_>,
    options: CompileOptions,
    sink: &mut impl FrameSink,
) -> Result<(StreamCompileStats, Vec<(String, IpAddr)>), String> {
    let (resolved_hosts, hosts_meta, rng, start_ns) =
        prepare_compile_context(program, options.seed_override)?;
    run_with_prepared_context(
        program,
        options.limits,
        resolved_hosts,
        hosts_meta,
        rng,
        start_ns,
        sink,
    )
}

/// Executes `program` into `sink` using already-materialized hosts and PRNG state.
fn run_with_prepared_context<'a>(
    program: &'a Program<'a>,
    limits: CompileLimits,
    resolved_hosts: Vec<ResolvedHost<'a>>,
    hosts_meta: Vec<(String, IpAddr)>,
    rng: RngState,
    start_ns: u64,
    sink: &mut impl FrameSink,
) -> Result<(StreamCompileStats, Vec<(String, IpAddr)>), String> {
    let mut hosts_exact = HashMap::with_capacity(resolved_hosts.len());
    let mut hosts_lower = HashMap::with_capacity(resolved_hosts.len());
    for host in resolved_hosts {
        hosts_exact.insert(host.host_def.name, host.clone());
        hosts_lower.insert(host.host_def.name.to_ascii_lowercase(), host);
    }
    let mut flows = HashMap::with_capacity(program.flows.len());
    for flow in &program.flows {
        flows.insert(flow.name.to_ascii_lowercase(), flow);
    }

    let mut state = ExecutionState {
        program,
        limits,
        hosts_exact: &hosts_exact,
        hosts_lower: &hosts_lower,
        flows: &flows,
        current_time_ns: start_ns,
        last_implicit_wait_ns: None,
        rng,
        maps: ExecutionMaps::default(),
        snmp_usm_cache: SnmpUsmKeyCache::default(),
        repeat_captures: Vec::new(),
        emitted_count: 0,
        total_compiled_bytes: 0,
        seen_protocols: Vec::new(),
    };

    execute_run_statements(&program.compile_block, &mut state, sink)?;
    let stats = StreamCompileStats {
        packet_count: state.emitted_count,
        host_count: program.hosts.len(),
        protocols: state.seen_protocols,
        warnings: program.warnings.clone(),
    };
    Ok((stats, hosts_meta))
}

/// Streams `program` directly to `out_path` (classic `.pcap` or multi-IDB `.pcapng`) with zero
/// native frame/byte caps and atomic sibling temporary-file replacement.
///
/// # Errors
/// Returns a `String` error if header analysis detects mixed linktypes for classic `.pcap`,
/// host resolution or wire synthesis fails, `maxmtu` is violated, or file I/O fails.
pub fn stream_program_to_capture_file(
    program: &Program<'_>,
    out_path: &Path,
    is_classic_pcap: bool,
    seed_override: Option<u64>,
) -> Result<StreamCompileStats, String> {
    let header_plan = analyze_capture_header(program)?;
    if is_classic_pcap && let Some(err) = header_plan.classic_linktype_error {
        return Err(err);
    }
    let (resolved_hosts, hosts_meta, rng, start_ns) =
        prepare_compile_context(program, seed_override)?;

    let (atomic_file, file) = AtomicOutputFile::open(out_path)?;
    let stats = if is_classic_pcap {
        let mut sink = StreamingClassicPcapSink::new(
            file,
            header_plan.classic_linktype,
            header_plan.classic_ts_resolution,
        )?;
        let (stats, _) = run_with_prepared_context(
            program,
            CompileLimits::UNLIMITED,
            resolved_hosts,
            hosts_meta,
            rng,
            start_ns,
            &mut sink,
        )?;
        let finished_file = sink.finish()?;
        drop(finished_file);
        stats
    } else {
        let mut sink = StreamingPcapNgSink::new(file, &hosts_meta, &header_plan.pcapng_linktypes)?;
        let (stats, _) = run_with_prepared_context(
            program,
            CompileLimits::UNLIMITED,
            resolved_hosts,
            hosts_meta,
            rng,
            start_ns,
            &mut sink,
        )?;
        let finished_file = sink.finish()?;
        drop(finished_file);
        stats
    };
    atomic_file.commit()?;
    Ok(stats)
}

/// Synthesized [`CompiledFrame`] buffer paired with resolved `(host_name, ip_addr)` mappings.
type CompiledProgramWithMetadata = (Vec<CompiledFrame>, Vec<(String, IpAddr)>);

/// Evaluates the [`Program`] AST with explicit [`CompileOptions`] and returns all synthesized
/// [`CompiledFrame`] packets paired with resolved host IP name mappings.
///
/// # Errors
/// Returns a `String` error if endpoint resolution, configured [`CompileLimits`], `maxmtu`,
/// or wire packet construction fails.
pub fn compile_program_with_options(
    program: &Program<'_>,
    options: CompileOptions,
) -> Result<CompiledProgramWithMetadata, String> {
    let mut sink = VecFrameSink { frames: Vec::new() };
    let (_, hosts_meta) = stream_program_with_sink(program, options, &mut sink)?;
    Ok((sink.frames, hosts_meta))
}

/// Evaluates the [`Program`] AST with default bounded options ([`CompileLimits::WASM`]) and
/// synthesizes [`CompiledFrame`] packets paired with resolved host IP name mappings.
///
/// # Errors
/// Returns a `String` error if endpoint resolution, frame count limits ([`MAX_EMITTED_FRAMES`]),
/// or wire packet construction fails.
pub fn compile_program_with_metadata(
    program: &Program,
) -> Result<CompiledProgramWithMetadata, String> {
    compile_program_with_options(
        program,
        CompileOptions {
            seed_override: None,
            limits: CompileLimits {
                max_frames: Some(MAX_EMITTED_FRAMES as u64),
                max_bytes: Some(MAX_COMPILED_TOTAL_BYTES),
            },
        },
    )
}

/// Evaluates the [`Program`] AST and synthesizes raw Ethernet frames paired with nanosecond timestamps in memory.
///
/// # Examples
/// ```
/// use frameassembly::parser::parse_program;
/// use frameassembly::backend::compile_program;
///
/// let src = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\nflow f(c, s) { c -> s icmp echorequest }\ncapture { f(a, b) }";
/// let program = parse_program(src).unwrap();
/// let packets = compile_program(&program).unwrap();
/// assert_eq!(packets.len(), 1);
/// ```
///
/// # Errors
/// Returns a `String` error if endpoint resolution or wire packet construction fails.
pub fn compile_program(program: &Program) -> Result<Vec<(Vec<u8>, u64)>, String> {
    let (frames, _) = compile_program_with_metadata(program)?;
    Ok(frames
        .into_iter()
        .map(|frame| (frame.data, frame.timestamp_ns))
        .collect())
}

/// Evaluates the AST and streams the output capture file atomically to `output_path`.
///
/// Writes classic libpcap (`.pcap`) when `output_path` ends with `.pcap` (case-insensitive)
/// and metadata-rich multi-IDB `PCAPNG` otherwise.
///
/// # Examples
/// ```no_run
/// use frameassembly::parser::parse_program;
/// use frameassembly::backend::generate_pcap;
///
/// let program = parse_program("host a { ip 10.0.0.1 }\ncapture { a -> a icmp }").unwrap();
/// generate_pcap(&program, "output.pcap").unwrap();
/// ```
///
/// # Errors
/// Returns a `String` error if endpoint resolution, header analysis, `maxmtu`, or file I/O fails.
pub fn generate_pcap(program: &Program, output_path: &str) -> Result<(), String> {
    let is_classic_pcap = output_path.len() >= 5
        && output_path.as_bytes()[output_path.len() - 5..].eq_ignore_ascii_case(b".pcap");
    let _ = stream_program_to_capture_file(program, Path::new(output_path), is_classic_pcap, None)?;
    Ok(())
}

#[cfg(test)]
mod tests;
