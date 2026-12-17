//! Single-source-of-truth metadata registry for all 206 FrameAssembly protocols and built-in keywords.
//!
//! This module centralizes canonical protocol metadata ([`ALL_PROTOCOLS`], [`ProtocolMeta`],
//! [`OsiLayer`], and [`TransportClass`]) alongside structural, duration-unit, SNMP sub-value, and
//! universal frame modifier tables. Compiler diagnostics, semantic validation, protocol-scoped
//! typo suggestions, WASM IDE language metadata, and contract checks all draw from this registry
//! so protocol lists and keyword sets cannot drift across files.

use alloc::string::String;
use alloc::vec::Vec;

use super::Protocol;
use super::l4::TransportProto;

/// OSI layer classification for a built-in FrameAssembly [`Protocol`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OsiLayer {
    /// Layer 2 data-link protocol (34 protocols, MAC-only endpoints permitted by default).
    L2,
    /// Layer 3 network, routing, tunneling, or IP-layer control protocol (39 protocols).
    L3,
    /// Layer 4 native transport protocol (`tcp`, `udp`, `sctp`, `dccp`, `udplite`).
    L4,
    /// Layer 7 application protocol (128 protocols; supports universal L4 carriers).
    L7,
}

impl OsiLayer {
    /// Returns the short display label (`"L2"`, `"L3"`, `"L4"`, or `"L7"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
            Self::L7 => "L7",
        }
    }
}

/// Transport encapsulation and `transport <proto>` override capability class for a [`Protocol`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportClass {
    /// Pure Layer 2 Ethernet/LLC protocol requiring no IP address and accepting no `transport` override.
    L2MacOnly,
    /// Layer 2 protocol (`profinet`, `ethercat`) that optionally accepts `transport udp` over IP.
    L2OptionalUdp,
    /// Layer 3 protocol riding directly over IPv4/IPv6 with no Layer 4 transport header.
    L3Raw,
    /// Layer 3 tunnel/control protocol encapsulated over UDP with no `transport` override.
    L3Udp,
    /// Layer 3 tunnel protocol (`l2tp`) defaulting to UDP and accepting explicit `transport udp`.
    L3UdpOptional,
    /// Layer 3 control/routing protocol encapsulated over TCP with no `transport` override.
    L3Tcp,
    /// Layer 3 protocol (`ldp`, `openvpn`) supporting `transport tcp` and `transport udp`.
    L3DualTcpUdp,
    /// Native Layer 4 transport protocol (`tcp`, `udp`, `sctp`, `dccp`, `udplite`).
    L4Native,
    /// Layer 7 protocol defaulting to TCP (plus universal L7 carriers `sctp`, `dccp`, `udplite`).
    L7Tcp,
    /// Layer 7 protocol defaulting to UDP (plus universal L7 carriers `sctp`, `dccp`, `udplite`).
    L7Udp,
    /// Layer 7 protocol natively carried over SCTP (plus universal L7 carriers `sctp`, `dccp`, `udplite`).
    L7Sctp,
    /// Layer 7 protocol supporting both `transport tcp` and `transport udp` (plus universal L7 carriers).
    L7DualTcpUdp,
}

/// Canonical metadata record for a built-in FrameAssembly protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolMeta {
    /// Typed [`Protocol`] enum discriminator.
    pub protocol: Protocol,
    /// Strictly lowercase `[a-z0-9]+` protocol keyword as written in `.frasm`.
    pub keyword: &'static str,
    /// OSI layer classification (`L2`, `L3`, `L4`, or `L7`).
    pub layer: OsiLayer,
    /// Transport encapsulation and `transport <proto>` override rules.
    pub transport: TransportClass,
    /// Whether this protocol defaults to TCP when no `transport` override is specified.
    pub default_tcp: bool,
    /// Default server destination port when the protocol uses a port-bearing L4 transport.
    pub default_port: Option<u16>,
    /// Protocol-scoped modifier keywords accepted after this protocol keyword.
    pub modifiers: &'static [&'static str],
}

impl ProtocolMeta {
    /// Returns `true` if this protocol requires IP addresses on endpoints by default.
    #[must_use]
    pub const fn requires_ip(&self) -> bool {
        !matches!(self.layer, OsiLayer::L2)
    }

    /// Returns `true` if this protocol is a Layer 7 application protocol.
    #[must_use]
    pub const fn is_l7(&self) -> bool {
        matches!(self.layer, OsiLayer::L7)
    }

    /// Returns `true` if this protocol natively runs over SCTP without an explicit `transport` override.
    #[must_use]
    pub const fn is_native_sctp(&self) -> bool {
        matches!(self.transport, TransportClass::L7Sctp)
    }

    /// Returns `true` if `tp` is a valid `transport <tp>` override for this protocol.
    #[must_use]
    pub const fn supports_transport(&self, tp: TransportProto) -> bool {
        match tp {
            TransportProto::Tcp => matches!(
                self.transport,
                TransportClass::L3DualTcpUdp | TransportClass::L7DualTcpUdp
            ),
            TransportProto::Udp => matches!(
                self.transport,
                TransportClass::L2OptionalUdp
                    | TransportClass::L3UdpOptional
                    | TransportClass::L3DualTcpUdp
                    | TransportClass::L7DualTcpUdp
            ),
            TransportProto::Sctp | TransportProto::Dccp | TransportProto::Udplite => {
                matches!(self.layer, OsiLayer::L7)
            }
        }
    }

    /// Returns `true` when `keyword` is a protocol-scoped modifier accepted by this protocol.
    #[must_use]
    pub fn has_modifier(&self, keyword: &str) -> bool {
        self.modifiers.contains(&keyword)
    }
}

/// Top-level structural keywords of the `.frasm` language.
pub const STRUCTURAL_KEYWORDS: &[&str] = &["host", "ip", "mac", "flow", "compile", "repeat"];

/// Duration unit suffixes accepted after `wait <u64>`.
pub const TIME_UNITS: &[&str] = &["ns", "us", "ms", "s", "m"];

/// Sub-value keywords used inside SNMP `varbind`, `auth`, and `priv` clauses.
pub const SNMP_VALUE_KEYWORDS: &[&str] = &[
    "nullval", "null", "string", "int", "timeticks", "ipval", "oidval", "counter32", "gauge32",
    "counter64", "md5", "sha", "sha256", "sha384", "sha512", "des", "aes",
];

/// Universal frame modifiers accepted across protocols (timing, payload, comment, L2/L3/L4 headers, and universal L4 carriers).
pub const UNIVERSAL_MODIFIERS: &[&str] = &[
    "wait", "payload", "hexpayload", "comment", "fcs", "badfcs", "srcmac", "dstmac",
    "ethertype", "vlan", "pcp", "dei", "qinq", "innervlan", "mpls", "exp", "tc", "bos",
    "mplsttl", "dscp", "ecn", "ttl", "flowlabel", "ipid", "df", "mf", "fragoffset",
    "routeralert", "badipchecksum", "nextheader", "srcport", "dstport", "transport",
    "badchecksum", "nochecksum", "seq", "acknum", "win", "window", "urgent", "mss",
    "wscale", "sackperm", "sackblock", "tsval", "tsecr", "tcpmd5", "tfo", "tcpao",
    "mptcp", "syn", "ack", "fin", "rst", "psh", "urg", "ece", "cwr", "vtag", "stream",
    "ssn", "ppid", "tsn", "coverage", "ccval", "cscov",
];

/// Canonical table of all 206 built-in FrameAssembly protocols, indexed by `Protocol as usize`.
pub const ALL_PROTOCOLS: &[ProtocolMeta] = &[
    ProtocolMeta {
        protocol: Protocol::Tcp, keyword: "tcp", layer: OsiLayer::L4, transport: TransportClass::L4Native,
        default_tcp: true, default_port: Some(80),
        modifiers: &["win", "window", "urgent", "mss", "wscale", "sackperm", "sackblock", "tsval", "tsecr", "tcpmd5", "tfo", "tcpao", "mptcp", "syn", "ack", "fin", "rst", "psh", "urg", "ece", "cwr"],
    },
    ProtocolMeta {
        protocol: Protocol::Udp, keyword: "udp", layer: OsiLayer::L4, transport: TransportClass::L4Native,
        default_tcp: false, default_port: Some(80),
        modifiers: &[],
    },
    ProtocolMeta {
        protocol: Protocol::Sctp, keyword: "sctp", layer: OsiLayer::L4, transport: TransportClass::L4Native,
        default_tcp: false, default_port: Some(80),
        modifiers: &["vtag", "stream", "ssn", "ppid", "tsn", "chunk", "data", "init", "initack", "sack", "heartbeat", "heartbeatack", "abort", "shutdown", "shutdownack", "shutdowncomplete", "cookieecho", "cookieack"],
    },
    ProtocolMeta {
        protocol: Protocol::Dccp, keyword: "dccp", layer: OsiLayer::L4, transport: TransportClass::L4Native,
        default_tcp: false, default_port: Some(80),
        modifiers: &["servicecode", "seq", "acknum", "ccval", "cscov", "resetcode", "request", "response", "data", "ack", "dataack", "closereq", "close", "reset", "sync", "syncack"],
    },
    ProtocolMeta {
        protocol: Protocol::Udplite, keyword: "udplite", layer: OsiLayer::L4, transport: TransportClass::L4Native,
        default_tcp: false, default_port: Some(80),
        modifiers: &["coverage"],
    },
    ProtocolMeta {
        protocol: Protocol::Snmp1, keyword: "snmp1", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(161),
        modifiers: &["community", "sysuptime", "agentip", "gentrap", "spectrap", "reqid", "trap", "get", "set", "response", "getnext", "oid", "enterprise", "varbind"],
    },
    ProtocolMeta {
        protocol: Protocol::Snmp2, keyword: "snmp2", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(161),
        modifiers: &["community", "sysuptime", "nonrepeaters", "maxrepetitions", "reqid", "trap", "get", "set", "response", "inform", "getnext", "getbulk", "report", "oid", "varbind"],
    },
    ProtocolMeta {
        protocol: Protocol::Snmp3, keyword: "snmp3", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(161),
        modifiers: &["user", "sysuptime", "engineid", "engineboots", "enginetime", "contextname", "nonrepeaters", "maxrepetitions", "reqid", "trap", "get", "set", "response", "inform", "getnext", "getbulk", "report", "oid", "varbind", "auth", "priv"],
    },
    ProtocolMeta {
        protocol: Protocol::Arp, keyword: "arp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["request", "reply", "gratuitous", "garp", "sha", "sendermac", "spa", "senderip", "tha", "targetmac", "tpa", "targetip"],
    },
    ProtocolMeta {
        protocol: Protocol::Vlan, keyword: "vlan", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["pcp", "dei"],
    },
    ProtocolMeta {
        protocol: Protocol::Qinq, keyword: "qinq", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["innervlan"],
    },
    ProtocolMeta {
        protocol: Protocol::Lldp, keyword: "lldp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["chassisid", "sysname", "sysdesc", "portid", "addr"],
    },
    ProtocolMeta {
        protocol: Protocol::Stp, keyword: "stp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["rootid", "bridgeid", "portid", "cost", "maxage", "hellotime", "forwarddelay", "rstp", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Lacp, keyword: "lacp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["actorsys", "actorkey", "actorport", "partnersys", "partnerkey", "partnerport", "actorstate", "partnerstate"],
    },
    ProtocolMeta {
        protocol: Protocol::Eapol, keyword: "eapol", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["version", "eapcode", "eapid", "eapmethod", "identity", "type", "start", "logoff", "key", "eappacket"],
    },
    ProtocolMeta {
        protocol: Protocol::Mpls, keyword: "mpls", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["label", "exp", "tc", "bos", "mplsttl"],
    },
    ProtocolMeta {
        protocol: Protocol::Cdp, keyword: "cdp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["version", "deviceid", "addr", "portid", "capabilities", "swversion", "platform", "nativevlan"],
    },
    ProtocolMeta {
        protocol: Protocol::Isis, keyword: "isis", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["type", "sysid", "area", "holdtime", "priority", "lanid", "circuittype", "lifetime", "seqnum", "hostname", "l1iih", "hello", "l2iih", "p2piih", "l1lsp", "l2lsp", "l1csnp", "l2csnp", "l1psnp", "l2psnp"],
    },
    ProtocolMeta {
        protocol: Protocol::Macsec, keyword: "macsec", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["tci", "an", "sl", "pn", "sci", "icv"],
    },
    ProtocolMeta {
        protocol: Protocol::Pfc, keyword: "pfc", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["enable", "quanta", "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7"],
    },
    ProtocolMeta {
        protocol: Protocol::Pppoe, keyword: "pppoe", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["sessionid", "servicename", "acname", "hostuniq", "accookie", "pppproto", "type", "padi", "pado", "padr", "pads", "padt", "session"],
    },
    ProtocolMeta {
        protocol: Protocol::Nsh, keyword: "nsh", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["version", "oam", "mdtype", "nextproto", "spi", "si", "context"],
    },
    ProtocolMeta {
        protocol: Protocol::Profinet, keyword: "profinet", layer: OsiLayer::L2, transport: TransportClass::L2OptionalUdp,
        default_tcp: false, default_port: None,
        modifiers: &["frameid", "cycle", "datastatus", "transferstatus", "xid", "service", "request", "response", "read", "write", "get", "set", "release", "connect"],
    },
    ProtocolMeta {
        protocol: Protocol::Goose, keyword: "goose", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["appid", "gocbref", "timetolive", "datset", "goid", "stnum", "sqnum", "simulation", "confrev", "ndscom", "numdatsetentries"],
    },
    ProtocolMeta {
        protocol: Protocol::Sv, keyword: "sv", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["appid", "svid", "datset", "smpcnt", "confrev", "smpsynch", "smprate", "simulation"],
    },
    ProtocolMeta {
        protocol: Protocol::Ethercat, keyword: "ethercat", layer: OsiLayer::L2, transport: TransportClass::L2OptionalUdp,
        default_tcp: false, default_port: None,
        modifiers: &["cmd", "nop", "read", "write", "idx", "adp", "ado", "offset", "addr", "irq", "wkc"],
    },
    ProtocolMeta {
        protocol: Protocol::Cfm, keyword: "cfm", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["ccm", "lbm", "lbr", "ltm", "ltr", "dmm", "dmr", "raps", "mdlevel", "mepid", "maid", "seqnum"],
    },
    ProtocolMeta {
        protocol: Protocol::Icmp, keyword: "icmp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["echorequest", "echoreply", "destunreach", "timeexceeded", "redirect", "gateway", "type", "code", "id", "seq"],
    },
    ProtocolMeta {
        protocol: Protocol::Ndp, keyword: "ndp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["routersolicit", "routeradvert", "neighborsolicit", "neighboradvert", "redirect", "target", "slla", "tlla", "routerlifetime"],
    },
    ProtocolMeta {
        protocol: Protocol::Igmp, keyword: "igmp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["query", "report", "leave", "v1", "v2", "v3", "version", "group", "maxresp"],
    },
    ProtocolMeta {
        protocol: Protocol::Mld, keyword: "mld", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["query", "report", "done", "multicastaddr", "maxrespdelay"],
    },
    ProtocolMeta {
        protocol: Protocol::Gre, keyword: "gre", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["grekey", "key", "greseq", "greproto", "checksum"],
    },
    ProtocolMeta {
        protocol: Protocol::Vxlan, keyword: "vxlan", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(4789),
        modifiers: &["vni", "vnid"],
    },
    ProtocolMeta {
        protocol: Protocol::Geneve, keyword: "geneve", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(6081),
        modifiers: &["vni", "vnid", "optclass", "opttype", "protocoltype"],
    },
    ProtocolMeta {
        protocol: Protocol::Ipsec, keyword: "ipsec", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["spi", "seq", "iv", "icv", "nextheader"],
    },
    ProtocolMeta {
        protocol: Protocol::Esp, keyword: "esp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["spi", "seq", "iv", "icv", "nextheader"],
    },
    ProtocolMeta {
        protocol: Protocol::Ah, keyword: "ah", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["spi", "seq", "icv", "nextheader"],
    },
    ProtocolMeta {
        protocol: Protocol::Ikev2, keyword: "ikev2", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(500),
        modifiers: &["auth", "initiatorspi", "responderspi", "exchange", "sainit", "createchildsa", "informational", "msgid", "flags", "nextpayload", "nextheader"],
    },
    ProtocolMeta {
        protocol: Protocol::Wireguard, keyword: "wireguard", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(51820),
        modifiers: &["type", "initiation", "response", "cookie", "data", "sender", "receiver", "counter"],
    },
    ProtocolMeta {
        protocol: Protocol::Ospf, keyword: "ospf", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["hello", "dbd", "lsr", "lsu", "lsack", "routerid", "areaid", "hellointerval", "deadinterval", "priority"],
    },
    ProtocolMeta {
        protocol: Protocol::Bgp, keyword: "bgp", layer: OsiLayer::L3, transport: TransportClass::L3Tcp,
        default_tcp: true, default_port: Some(179),
        modifiers: &["open", "update", "notification", "keepalive", "asn", "holdtime", "bgpid", "prefix", "nlri", "nexthop", "withdraw", "community"],
    },
    ProtocolMeta {
        protocol: Protocol::Rip, keyword: "rip", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(520),
        modifiers: &["request", "reply", "response", "command", "metric", "prefix", "nexthop", "tag"],
    },
    ProtocolMeta {
        protocol: Protocol::Vrrp, keyword: "vrrp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["vrid", "priority", "advint", "vip", "version"],
    },
    ProtocolMeta {
        protocol: Protocol::Hsrp, keyword: "hsrp", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(1985),
        modifiers: &["group", "priority", "state", "auth", "vip", "hellotime", "holdtime"],
    },
    ProtocolMeta {
        protocol: Protocol::Pim, keyword: "pim", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["hello", "joinprune", "register", "group", "source", "rp", "holdtime", "drpriority"],
    },
    ProtocolMeta {
        protocol: Protocol::Bfd, keyword: "bfd", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(3784),
        modifiers: &["state", "diag", "mydisc", "yourdisc", "mintx", "minrx", "mult", "sbfd", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Openflow, keyword: "openflow", layer: OsiLayer::L3, transport: TransportClass::L3Tcp,
        default_tcp: true, default_port: Some(6653),
        modifiers: &["version", "xid", "dpid", "tableid", "priority", "type", "featuresreq", "featuresreply", "packetin", "packetout", "flowmod", "echoreq", "echorequest", "echoreply", "hello"],
    },
    ProtocolMeta {
        protocol: Protocol::Ipip, keyword: "ipip", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["v4", "v6", "version", "srcip", "dstip", "innerttl", "innerdscp", "proto"],
    },
    ProtocolMeta {
        protocol: Protocol::Srv6, keyword: "srv6", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["nextheader", "segleft", "flags", "tag", "sid"],
    },
    ProtocolMeta {
        protocol: Protocol::Erspan, keyword: "erspan", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["v2", "v3", "version", "sessionid", "vid", "cos", "greseq", "index", "timestamp", "direction"],
    },
    ProtocolMeta {
        protocol: Protocol::Rsvp, keyword: "rsvp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["path", "resv", "patherr", "resverr", "pathtear", "resvtear", "resvconf", "hello", "tunnelid", "lspid", "label", "refresh", "srcip", "dstip", "errcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Ldp, keyword: "ldp", layer: OsiLayer::L3, transport: TransportClass::L3DualTcpUdp,
        default_tcp: true, default_port: Some(646),
        modifiers: &["hello", "init", "keepalive", "notification", "labelmapping", "labelrequest", "labelwithdraw", "labelrelease", "lsrid", "labelspace", "msgid", "holdtime", "label", "prefix", "status"],
    },
    ProtocolMeta {
        protocol: Protocol::Bmp, keyword: "bmp", layer: OsiLayer::L3, transport: TransportClass::L3Tcp,
        default_tcp: true, default_port: Some(1790),
        modifiers: &["routemon", "statsreport", "peerdown", "peerup", "initiation", "termination", "version", "peertype", "flags", "peerip", "asn", "bgpid", "sysname", "sysdesc", "reason"],
    },
    ProtocolMeta {
        protocol: Protocol::Rpkirtr, keyword: "rpkirtr", layer: OsiLayer::L3, transport: TransportClass::L3Tcp,
        default_tcp: true, default_port: Some(323),
        modifiers: &["version", "sessionid", "serial", "announce", "withdraw", "flags", "prefix", "maxlen", "asn", "refresh", "retry", "expire", "errcode", "errmsg", "serialnotify", "serialquery", "resetquery", "cacheresponse", "ipv4prefix", "ipv6prefix", "endofdata", "cachereset", "errorreport"],
    },
    ProtocolMeta {
        protocol: Protocol::L2tp, keyword: "l2tp", layer: OsiLayer::L3, transport: TransportClass::L3UdpOptional,
        default_tcp: false, default_port: Some(1701),
        modifiers: &["v2", "v3", "version", "data", "hello", "sccrq", "sccrp", "scccn", "stopccn", "msgtype", "tunnelid", "sessionid", "ns", "nr", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Lisp, keyword: "lisp", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(4341),
        modifiers: &["data", "maprequest", "mapreply", "mapregister", "mapnotify", "ecm", "flags", "iid", "nonce", "eid", "rloc", "priority", "weight"],
    },
    ProtocolMeta {
        protocol: Protocol::Glbp, keyword: "glbp", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(3222),
        modifiers: &["hello", "request", "response", "version", "group", "ownerid", "state", "priority", "weight", "forwarder", "hellotime", "holdtime", "redirect", "timeout", "vip", "vmac", "auth"],
    },
    ProtocolMeta {
        protocol: Protocol::Gtpu, keyword: "gtpu", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(2152),
        modifiers: &["gpdu", "echorequest", "echoreply", "errorindication", "endmarker", "teid", "flags", "seqnum", "npdu", "qfi"],
    },
    ProtocolMeta {
        protocol: Protocol::Eigrp, keyword: "eigrp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["hello", "update", "query", "reply", "ack", "asnum", "seq", "acknum", "k1", "holdtime"],
    },
    ProtocolMeta {
        protocol: Protocol::Pcep, keyword: "pcep", layer: OsiLayer::L3, transport: TransportClass::L3Tcp,
        default_tcp: true, default_port: Some(4189),
        modifiers: &["open", "pcreq", "pcrep", "pcinitiate", "pcupd", "pcrpt", "close", "sid", "deadtimer", "keepalive"],
    },
    ProtocolMeta {
        protocol: Protocol::Nhrp, keyword: "nhrp", layer: OsiLayer::L3, transport: TransportClass::L3Raw,
        default_tcp: false, default_port: None,
        modifiers: &["resolutionreq", "resolutionrep", "registrationreq", "registrationrep", "purgereq", "trafficind", "directip", "reqid", "nbma", "protoaddr"],
    },
    ProtocolMeta {
        protocol: Protocol::Babel, keyword: "babel", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(6696),
        modifiers: &["hello", "ihu", "update", "routereq", "seqnoreq", "seqno", "interval", "metric", "prefix", "plen"],
    },
    ProtocolMeta {
        protocol: Protocol::Capwap, keyword: "capwap", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(5246),
        modifiers: &["discoveryreq", "discoveryresp", "joinreq", "joinresp", "echoreq", "echoresp", "data", "msgtype", "seqnum", "wtpname"],
    },
    ProtocolMeta {
        protocol: Protocol::Openvpn, keyword: "openvpn", layer: OsiLayer::L3, transport: TransportClass::L3DualTcpUdp,
        default_tcp: false, default_port: Some(1194),
        modifiers: &["hardresetclientv2", "hardresetserverv2", "controlv1", "ackv1", "datav1", "datav2", "keyid", "sessionid", "pktid", "peerid"],
    },
    ProtocolMeta {
        protocol: Protocol::Dns, keyword: "dns", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(53),
        modifiers: &["txid", "qname", "qtype", "rdata", "rcode", "ansttl", "query", "response", "edns0", "udpsize", "dobit", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Mdns, keyword: "mdns", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(5353),
        modifiers: &["txid", "qname", "qtype", "rdata", "rcode", "ansttl", "query", "response", "edns0", "udpsize", "dobit", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Dhcp, keyword: "dhcp", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(67),
        modifiers: &["discover", "solicit", "offer", "advertise", "request", "ack", "reply", "release", "xid", "ciaddr", "yiaddr", "siaddr", "chaddr", "hostname", "dnsserver", "router", "subnetmask", "leasetime"],
    },
    ProtocolMeta {
        protocol: Protocol::Ntp, keyword: "ntp", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(123),
        modifiers: &["li", "vn", "mode", "stratum", "poll", "precision", "refid", "txtimestamp"],
    },
    ProtocolMeta {
        protocol: Protocol::Ptp, keyword: "ptp", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(319),
        modifiers: &["msgtype", "sync", "delayreq", "followup", "delayresp", "announce", "domain", "seqid", "clockid"],
    },
    ProtocolMeta {
        protocol: Protocol::Radius, keyword: "radius", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(1812),
        modifiers: &["accessrequest", "accessaccept", "accessreject", "accesschallenge", "accountingrequest", "accountingresponse", "disconnectrequest", "disconnectack", "disconnectnak", "coarequest", "coaack", "coanak", "code", "id", "user", "nasip", "servicetype", "framedip", "callingid", "calledid", "hostname"],
    },
    ProtocolMeta {
        protocol: Protocol::Tacacs, keyword: "tacacs", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(49),
        modifiers: &["type", "authen", "author", "acct", "seq", "flags", "sessionid", "data", "user"],
    },
    ProtocolMeta {
        protocol: Protocol::Syslog, keyword: "syslog", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(514),
        modifiers: &["facility", "severity", "pri", "hostname", "app", "procid", "msgid", "msg"],
    },
    ProtocolMeta {
        protocol: Protocol::Netflow, keyword: "netflow", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(2055),
        modifiers: &["srcip", "dstip", "proto", "packets", "octets"],
    },
    ProtocolMeta {
        protocol: Protocol::Ipfix, keyword: "ipfix", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(4739),
        modifiers: &["srcip", "dstip", "proto", "packets", "octets", "domainid"],
    },
    ProtocolMeta {
        protocol: Protocol::Sflow, keyword: "sflow", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(6343),
        modifiers: &["agentip", "subagentid", "uptime", "samples"],
    },
    ProtocolMeta {
        protocol: Protocol::Tftp, keyword: "tftp", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(69),
        modifiers: &["rrq", "wrq", "data", "ack", "err", "error", "filename", "mode", "block", "errcode", "errmsg"],
    },
    ProtocolMeta {
        protocol: Protocol::Ftp, keyword: "ftp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(21),
        modifiers: &["cmd", "arg", "code", "reply"],
    },
    ProtocolMeta {
        protocol: Protocol::Ssh, keyword: "ssh", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(22),
        modifiers: &["banner", "kexinit", "newkeys", "msgcode", "cookie"],
    },
    ProtocolMeta {
        protocol: Protocol::Telnet, keyword: "telnet", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(23),
        modifiers: &["will", "option", "wont", "do", "dont", "data"],
    },
    ProtocolMeta {
        protocol: Protocol::Http, keyword: "http", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(80),
        modifiers: &["get", "post", "put", "delete", "head", "options", "patch", "method", "uri", "version", "hosthdr", "useragent", "contenttype", "status", "reason", "body", "header"],
    },
    ProtocolMeta {
        protocol: Protocol::Http2, keyword: "http2", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(443),
        modifiers: &["preface", "settings", "headers", "data", "windowupdate", "ping", "goaway", "streamid"],
    },
    ProtocolMeta {
        protocol: Protocol::Grpc, keyword: "grpc", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(50051),
        modifiers: &["service", "method", "grpcstatus"],
    },
    ProtocolMeta {
        protocol: Protocol::Websocket, keyword: "websocket", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(80),
        modifiers: &["text", "binary", "ping", "pong", "close", "opcode", "finbit", "maskkey"],
    },
    ProtocolMeta {
        protocol: Protocol::Tls, keyword: "tls", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(443),
        modifiers: &["clienthello", "serverhello", "certificate", "finished", "appdata", "alert", "recordversion", "handshakeversion", "sni", "ciphersuite", "alpn"],
    },
    ProtocolMeta {
        protocol: Protocol::Quic, keyword: "quic", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(443),
        modifiers: &["initial", "zerortt", "handshake", "retry", "short", "version", "dcid", "scid", "token", "pktnum", "sni", "alpn"],
    },
    ProtocolMeta {
        protocol: Protocol::Stun, keyword: "stun", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(3478),
        modifiers: &["bindingrequest", "bindingresponse", "bindingerror", "txid", "xormappedaddr", "software"],
    },
    ProtocolMeta {
        protocol: Protocol::Sip, keyword: "sip", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(5060),
        modifiers: &["invite", "ack", "bye", "cancel", "register", "options", "method", "uri", "from", "to", "callid", "cseq", "via", "contact", "contenttype", "status", "reason", "body", "header"],
    },
    ProtocolMeta {
        protocol: Protocol::Rtp, keyword: "rtp", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(5004),
        modifiers: &["pt", "timestamp", "ssrc", "marker"],
    },
    ProtocolMeta {
        protocol: Protocol::Rtsp, keyword: "rtsp", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(554),
        modifiers: &["options", "describe", "setup", "play", "teardown", "method", "uri", "cseq", "transporthdr", "session", "status"],
    },
    ProtocolMeta {
        protocol: Protocol::Smtp, keyword: "smtp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(25),
        modifiers: &["ehlo", "helo", "mailfrom", "rcptto", "data", "quit", "cmd", "param", "code", "reply", "body"],
    },
    ProtocolMeta {
        protocol: Protocol::Imap, keyword: "imap", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(143),
        modifiers: &["tag", "cmd", "arg", "status", "response"],
    },
    ProtocolMeta {
        protocol: Protocol::Pop3, keyword: "pop3", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(110),
        modifiers: &["cmd", "arg", "ok", "err", "response"],
    },
    ProtocolMeta {
        protocol: Protocol::Kerberos, keyword: "kerberos", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(88),
        modifiers: &["asreq", "asrep", "tgsreq", "tgsrep", "krberror", "realm", "cname", "sname", "etype"],
    },
    ProtocolMeta {
        protocol: Protocol::Ldap, keyword: "ldap", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(389),
        modifiers: &["msgid", "bindreq", "bindres", "searchreq", "searchentry", "searchdone", "unbindreq", "basedn", "filter", "resultcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Smb, keyword: "smb", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(445),
        modifiers: &["negotiate", "sessionsetup", "treeconnect", "create", "treedisconnect", "command", "status", "treeid", "sessionid", "msgid", "share", "filename"],
    },
    ProtocolMeta {
        protocol: Protocol::Nfs, keyword: "nfs", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(2049),
        modifiers: &["compound", "xid", "vers", "proc", "tag", "path"],
    },
    ProtocolMeta {
        protocol: Protocol::Redis, keyword: "redis", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(6379),
        modifiers: &["get", "set", "cmd", "key", "args", "replytype", "value"],
    },
    ProtocolMeta {
        protocol: Protocol::Memcached, keyword: "memcached", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(11211),
        modifiers: &["get", "set", "cmd", "key", "value", "flags", "exptime", "opcode", "opaque", "cas"],
    },
    ProtocolMeta {
        protocol: Protocol::Mysql, keyword: "mysql", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(3306),
        modifiers: &["greeting", "login", "query", "sql", "ok", "err", "eof", "user", "serverversion", "db", "errcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Postgres, keyword: "postgres", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(5432),
        modifiers: &["startup", "query", "sql", "readyforquery", "commandcomplete", "errorresponse", "authok", "user", "db"],
    },
    ProtocolMeta {
        protocol: Protocol::Mqtt, keyword: "mqtt", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(1883),
        modifiers: &["connect", "connack", "publish", "puback", "subscribe", "suback", "pingreq", "pingresp", "disconnect", "pkttype", "clientid", "topic", "qos", "retain", "pktid", "keepalive", "returncode"],
    },
    ProtocolMeta {
        protocol: Protocol::Coap, keyword: "coap", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(5683),
        modifiers: &["con", "non", "ack", "rst", "msgtype", "get", "post", "put", "delete", "created", "changed", "notfound", "code", "msgid", "token", "uripath", "contentformat"],
    },
    ProtocolMeta {
        protocol: Protocol::Amqp, keyword: "amqp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(5672),
        modifiers: &["version", "protocolheader", "connectionstart", "channelopen", "basicpublish", "basicdeliver", "heartbeat", "channel", "exchange", "routingkey"],
    },
    ProtocolMeta {
        protocol: Protocol::Ssdp, keyword: "ssdp", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(1900),
        modifiers: &["msearch", "notify", "hosthdr", "man", "mx", "st", "nt", "nts", "usn", "location"],
    },
    ProtocolMeta {
        protocol: Protocol::Whois, keyword: "whois", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(43),
        modifiers: &["domain", "registrar", "query", "response"],
    },
    ProtocolMeta {
        protocol: Protocol::Modbus, keyword: "modbus", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(502),
        modifiers: &["readcoils", "readdiscreteinputs", "readholdingregisters", "readinputregisters", "writesinglecoil", "writesingleregister", "writemultipleregisters", "txid", "protoid", "unitid", "func", "addr", "count", "value", "errcode", "isresponse"],
    },
    ProtocolMeta {
        protocol: Protocol::Bacnet, keyword: "bacnet", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(47808),
        modifiers: &["whois", "iam", "readproperty", "writeproperty", "complexack", "invokeid", "objecttype", "objectinstance", "propertyid", "value", "real"],
    },
    ProtocolMeta {
        protocol: Protocol::Dnp3, keyword: "dnp3", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(20000),
        modifiers: &["confirm", "read", "write", "select", "operate", "directoperate", "unsolicitedresponse", "response", "func", "src", "dst", "group", "variation", "crc"],
    },
    ProtocolMeta {
        protocol: Protocol::S7comm, keyword: "s7comm", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(102),
        modifiers: &["setupcomm", "readvar", "writevar", "plccontrol", "szl", "rosctr", "pduref", "func", "area", "dbnum", "offset", "count"],
    },
    ProtocolMeta {
        protocol: Protocol::Ethernetip, keyword: "ethernetip", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(44818),
        modifiers: &["nop", "listidentity", "listinterfaces", "listservices", "registersession", "unregistersession", "sendrrdata", "sendunitdata", "cmd", "status", "sessionhandle", "context", "cipservice", "cipclass", "cipinstance", "cipattr"],
    },
    ProtocolMeta {
        protocol: Protocol::Opcua, keyword: "opcua", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(4840),
        modifiers: &["msgtype", "chunktype", "securechannelid", "tokenid", "seqnum", "reqid", "endpointurl", "nodeid"],
    },
    ProtocolMeta {
        protocol: Protocol::Dcerpc, keyword: "dcerpc", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(135),
        modifiers: &["bind", "bindack", "bindnak", "request", "response", "fault", "altercontext", "msgtype", "uuid", "vers", "opnum", "callid", "ctxid", "flags", "status"],
    },
    ProtocolMeta {
        protocol: Protocol::Ntlm, keyword: "ntlm", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(80),
        modifiers: &["negotiate", "challenge", "authenticate", "msgtype", "domain", "user", "workstation", "nonce", "flags", "method", "uri", "hosthdr", "status"],
    },
    ProtocolMeta {
        protocol: Protocol::Rdp, keyword: "rdp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(3389),
        modifiers: &["x224cr", "x224cc", "mcs", "msgtype", "cookie", "proto", "flags", "sessionid", "width", "height"],
    },
    ProtocolMeta {
        protocol: Protocol::Llmnr, keyword: "llmnr", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(5355),
        modifiers: &["query", "response", "txid", "qname", "qtype", "rdata", "rcode", "ansttl", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Nbns, keyword: "nbns", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(137),
        modifiers: &["query", "register", "release", "refresh", "response", "group", "opcode", "txid", "qname", "nbtype", "qtype", "scope", "rdata", "rcode", "ansttl", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Socks, keyword: "socks", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(1080),
        modifiers: &["greeting", "reply", "connect", "bind", "udpassociate", "cmd", "version", "method", "status", "addr", "targetport", "user", "password"],
    },
    ProtocolMeta {
        protocol: Protocol::Vnc, keyword: "vnc", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(5900),
        modifiers: &["msgtype", "version", "securitytype", "width", "height", "desktop", "key", "flags", "xpos", "ypos"],
    },
    ProtocolMeta {
        protocol: Protocol::Doh, keyword: "doh", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(80),
        modifiers: &["get", "post", "method", "uri", "hosthdr", "useragent", "status", "reason", "query", "response", "txid", "qname", "qtype", "rdata", "rcode", "ansttl", "edns0", "udpsize", "dobit", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Wsdiscovery, keyword: "wsdiscovery", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(3702),
        modifiers: &["probe", "hello", "msgtype", "msgid", "types", "scopes", "xaddrs", "addr"],
    },
    ProtocolMeta {
        protocol: Protocol::Irc, keyword: "irc", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(6667),
        modifiers: &["nick", "join", "privmsg", "ping", "pong", "quit", "cmd", "prefix", "channel", "target", "param", "msg"],
    },
    ProtocolMeta {
        protocol: Protocol::Iec104, keyword: "iec104", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(2404),
        modifiers: &["startdt", "stopdt", "testfr", "sframe", "confirm", "msgtype", "txseq", "rxseq", "typeid", "cot", "ca", "ioa", "value", "real"],
    },
    ProtocolMeta {
        protocol: Protocol::Mms, keyword: "mms", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(102),
        modifiers: &["init", "initack", "getnamelist", "read", "write", "report", "conclude", "isresponse", "response", "service", "invokeid", "domain", "item", "value"],
    },
    ProtocolMeta {
        protocol: Protocol::S7commplus, keyword: "s7commplus", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(102),
        modifiers: &["isresponse", "response", "version", "opcode", "func", "seqnum", "sessionid", "id", "flags"],
    },
    ProtocolMeta {
        protocol: Protocol::Synchrophasor, keyword: "synchrophasor", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(4712),
        modifiers: &["msgtype", "version", "id", "timestamp", "fracsec", "cmd", "status", "station", "crc"],
    },
    ProtocolMeta {
        protocol: Protocol::Hartip, keyword: "hartip", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(5094),
        modifiers: &["init", "close", "keepalive", "isresponse", "response", "version", "msgtype", "msgid", "status", "txid", "mode", "holdtime", "addr", "cmd"],
    },
    ProtocolMeta {
        protocol: Protocol::Fins, keyword: "fins", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(9600),
        modifiers: &["read", "write", "response", "isresponse", "cmd", "icf", "dna", "da1", "da2", "sna", "sa1", "sa2", "sid", "area", "addr", "count", "value", "errcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Melsec, keyword: "melsec", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(5000),
        modifiers: &["read", "write", "response", "isresponse", "cmd", "subcmd", "network", "pc", "io", "station", "timer", "device", "addr", "count", "value", "endcode", "errcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Someip, keyword: "someip", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(30490),
        modifiers: &["findservice", "offerservice", "subscribe", "subscribeack", "request", "requestnoreply", "notification", "response", "error", "msgtype", "serviceid", "methodid", "clientid", "sessionid", "protover", "ifacever", "returncode", "flags", "sdservice", "instanceid", "majorver", "sdttl", "minorver", "endpointip", "endpointport"],
    },
    ProtocolMeta {
        protocol: Protocol::Doip, keyword: "doip", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(13400),
        modifiers: &["routingreq", "routingresp", "diagnostic", "diagack", "diagnack", "vehicleid", "vehicleeid", "vehiclevin", "announcement", "alivecheckreq", "alivecheckresp", "nack", "msgtype", "version", "invversion", "src", "dst", "code", "vin", "eid", "gid"],
    },
    ProtocolMeta {
        protocol: Protocol::C1222, keyword: "c1222", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(1153),
        modifiers: &["read", "write", "identify", "logon", "logoff", "terminate", "response", "ok", "service", "callingap", "calledap", "callingid", "calledid", "epsemctrl", "edclass", "tableid", "value", "errcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Gesrtp, keyword: "gesrtp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(18245),
        modifiers: &["init", "initack", "request", "response", "type", "read", "write", "func", "seqnum", "area", "addr", "count", "value", "status"],
    },
    ProtocolMeta {
        protocol: Protocol::Rocplus, keyword: "rocplus", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(4000),
        modifiers: &["read", "write", "error", "opcode", "func", "dst", "group", "src", "type", "addr", "param", "value", "isresponse", "crc"],
    },
    ProtocolMeta {
        protocol: Protocol::Bsap, keyword: "bsap", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(1234),
        modifiers: &["read", "write", "poll", "func", "dst", "src", "seqnum", "addr", "count", "value", "isresponse"],
    },
    ProtocolMeta {
        protocol: Protocol::Knxnetip, keyword: "knxnetip", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(3671),
        modifiers: &["connect", "connack", "disconnect", "service", "channel", "seqnum", "status", "src", "dst", "read", "write", "value"],
    },
    ProtocolMeta {
        protocol: Protocol::Rocev2, keyword: "rocev2", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(4791),
        modifiers: &["read", "write", "opcode", "pkey", "destqp", "ackreq", "seqnum", "addr", "key", "count", "status", "msgid", "crc"],
    },
    ProtocolMeta {
        protocol: Protocol::Ipmi, keyword: "ipmi", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(623),
        modifiers: &["ping", "pong", "msgtype", "version", "request", "response", "netfn", "cmd", "lun", "rqseq", "sessionid", "seqnum", "status"],
    },
    ProtocolMeta {
        protocol: Protocol::Twamp, keyword: "twamp", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(862),
        modifiers: &["sender", "reflector", "greeting", "setupresponse", "serverstart", "requestsession", "acceptsession", "startsessions", "startack", "stopsessions", "msgtype", "seqnum", "timestamp", "errorestimate", "senderttl", "mode", "count", "status", "port", "padding", "stamp", "ssid", "tlvtype", "tlvflags", "tlvvalue"],
    },
    ProtocolMeta {
        protocol: Protocol::Netconf, keyword: "netconf", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(830),
        modifiers: &["hello", "rpc", "rpcreply", "reply", "notification", "msgtype", "msgid", "sessionid", "operation", "capability", "chunked", "body"],
    },
    ProtocolMeta {
        protocol: Protocol::Gtpc, keyword: "gtpc", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(2123),
        modifiers: &["echorequest", "echoreply", "echoresponse", "createsessionrequest", "createsessionresponse", "modifybearerrequest", "modifybearerresponse", "deletesessionrequest", "deletesessionresponse", "msgtype", "teid", "seqnum", "cause", "imsi", "apn", "rat", "recovery", "addr"],
    },
    ProtocolMeta {
        protocol: Protocol::Pfcp, keyword: "pfcp", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(8805),
        modifiers: &["heartbeatrequest", "heartbeatresponse", "associationsetuprequest", "associationsetupresponse", "sessionestablishmentrequest", "sessionestablishmentresponse", "sessionmodificationrequest", "sessionmodificationresponse", "sessiondeletionrequest", "sessiondeletionresponse", "msgtype", "seid", "seqnum", "cause", "nodeid", "recovery"],
    },
    ProtocolMeta {
        protocol: Protocol::Diameter, keyword: "diameter", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(3868),
        modifiers: &["cer", "cea", "dwr", "dwa", "ccr", "cca", "request", "response", "cmd", "command", "flags", "appid", "hopid", "endid", "originhost", "realm", "dsthost", "dstrealm", "sessionid", "resultcode", "user"],
    },
    ProtocolMeta {
        protocol: Protocol::Ngap, keyword: "ngap", layer: OsiLayer::L7, transport: TransportClass::L7Sctp,
        default_tcp: false, default_port: Some(38412),
        modifiers: &["ngsetuprequest", "ngsetupresponse", "ngsetupfailure", "initialuemessage", "downlinknastransport", "uplinknastransport", "uecontextreleasecommand", "uecontextreleasecomplete", "errorindication", "msgtype", "proccode", "criticality", "amfueid", "ranueid", "plmn", "gnbid", "tac", "ranname", "naspdu"],
    },
    ProtocolMeta {
        protocol: Protocol::S1ap, keyword: "s1ap", layer: OsiLayer::L7, transport: TransportClass::L7Sctp,
        default_tcp: false, default_port: Some(36412),
        modifiers: &["s1setuprequest", "s1setupresponse", "s1setupfailure", "initialuemessage", "downlinknastransport", "uplinknastransport", "uecontextreleasecommand", "uecontextreleasecomplete", "errorindication", "msgtype", "proccode", "criticality", "mmeueid", "enbueid", "plmn", "enbid", "tac", "enbname", "naspdu"],
    },
    ProtocolMeta {
        protocol: Protocol::Mssql, keyword: "mssql", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(1433),
        modifiers: &["prelogin", "login", "query", "ok", "err", "attention", "response", "pkttype", "user", "db", "sql", "errcode", "spid", "pktid"],
    },
    ProtocolMeta {
        protocol: Protocol::Kafka, keyword: "kafka", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(9092),
        modifiers: &["apiversions", "metadata", "produce", "fetch", "heartbeat", "response", "apikey", "version", "correlationid", "clientid", "group", "acks", "topic", "partition", "offset", "key", "value", "errcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Mongodb, keyword: "mongodb", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(27017),
        modifiers: &["ping", "query", "response", "ok", "err", "cmd", "collection", "db", "filter", "reqid", "responseto", "flags", "errcode", "errmsg"],
    },
    ProtocolMeta {
        protocol: Protocol::Tns, keyword: "tns", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(1521),
        modifiers: &["connect", "accept", "refuse", "redirect", "data", "marker", "msgtype", "version", "service", "sid", "sql", "flags", "errcode"],
    },
    ProtocolMeta {
        protocol: Protocol::Iscsi, keyword: "iscsi", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(3260),
        modifiers: &["login", "logout", "read", "write", "nop", "response", "data", "text", "cmd", "opcode", "initiator", "target", "lun", "itt", "cmdsn", "statsn", "status", "flags", "offset"],
    },
    ProtocolMeta {
        protocol: Protocol::Nvmetcp, keyword: "nvmetcp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(4420),
        modifiers: &["icreq", "icresp", "read", "write", "response", "h2cdata", "c2hdata", "r2t", "msgtype", "cmd", "opcode", "nsid", "qid", "reqid", "flags", "status", "offset", "count"],
    },
    ProtocolMeta {
        protocol: Protocol::Rtcp, keyword: "rtcp", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(5005),
        modifiers: &["sr", "rr", "sdes", "bye", "pt", "ssrc", "timestamp", "packets", "octets", "fraction", "lost", "jitter", "seqnum", "cname", "reason", "app"],
    },
    ProtocolMeta {
        protocol: Protocol::Turn, keyword: "turn", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(3478),
        modifiers: &["allocate", "refresh", "createpermission", "channelbind", "channeldata", "sendindication", "dataindication", "msgtype", "request", "response", "error", "txid", "channel", "lifetime", "requestedtransport", "xormappedaddr", "xorrelayedaddr", "xorpeeraddr", "errcode", "software"],
    },
    ProtocolMeta {
        protocol: Protocol::H323, keyword: "h323", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(1720),
        modifiers: &["setup", "callproceeding", "alerting", "connect", "releasecomplete", "grq", "gcf", "rrq", "rcf", "drq", "dcf", "msgtype", "callref", "callingparty", "calledparty", "cause", "seqnum", "rasaddr"],
    },
    ProtocolMeta {
        protocol: Protocol::Sccp, keyword: "sccp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(2000),
        modifiers: &["register", "registerack", "keepalive", "keepaliveack", "offhook", "onhook", "keypadbutton", "callstate", "starttone", "stoptone", "openreceivechannel", "openreceivechannelack", "msgtype", "version", "devicename", "line", "callid", "state", "button", "tone", "addr", "mediaport"],
    },
    ProtocolMeta {
        protocol: Protocol::Mgcp, keyword: "mgcp", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(2427),
        modifiers: &["crcx", "mdcx", "dlcx", "rqnt", "ntfy", "auep", "aucx", "rsip", "method", "txid", "endpoint", "status", "reason", "callid", "connid", "localopts", "mode", "body"],
    },
    ProtocolMeta {
        protocol: Protocol::Ocsp, keyword: "ocsp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(80),
        modifiers: &["request", "response", "certstatus", "serial", "issuerkeyhash", "uri", "hosthdr"],
    },
    ProtocolMeta {
        protocol: Protocol::Portmap, keyword: "portmap", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(111),
        modifiers: &["nullval", "null", "set", "unset", "getport", "dump", "reply", "xid", "prog", "vers", "prot", "port"],
    },
    ProtocolMeta {
        protocol: Protocol::Bittorrent, keyword: "bittorrent", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(6881),
        modifiers: &["handshake", "keepalive", "choke", "unchoke", "interested", "have", "request", "piece", "infohash", "peerid", "pieceindex"],
    },
    ProtocolMeta {
        protocol: Protocol::Zabbix, keyword: "zabbix", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(10050),
        modifiers: &["request", "response", "activechecks", "senderdata", "key", "hostname", "value"],
    },
    ProtocolMeta {
        protocol: Protocol::Dtls, keyword: "dtls", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(4433),
        modifiers: &["clienthello", "helloverifyrequest", "serverhello", "certificate", "finished", "appdata", "alert", "epoch", "seqnum", "cookie", "sni", "ciphersuite", "alpn"],
    },
    ProtocolMeta {
        protocol: Protocol::Icap, keyword: "icap", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(1344),
        modifiers: &["options", "reqmod", "respmod", "response", "status", "uri", "service", "istag"],
    },
    ProtocolMeta {
        protocol: Protocol::Hsr, keyword: "hsr", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["pathid", "seqnum", "netid", "innerethertype"],
    },
    ProtocolMeta {
        protocol: Protocol::Prp, keyword: "prp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["duplicateaccept", "duplicatediscard", "seqnum", "macaddress"],
    },
    ProtocolMeta {
        protocol: Protocol::Mrp, keyword: "mrp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["test", "topologychange", "linkdown", "linkup", "prio", "sa", "portrole", "ringstate", "seqid"],
    },
    ProtocolMeta {
        protocol: Protocol::Epl, keyword: "epl", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["soc", "preq", "pres", "soa", "asnd", "dstnode", "srcnode"],
    },
    ProtocolMeta {
        protocol: Protocol::Sercosiii, keyword: "sercosiii", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["mst", "mdt", "at", "phase", "cyclecnt"],
    },
    ProtocolMeta {
        protocol: Protocol::Gptp, keyword: "gptp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["sync", "followup", "pdelayreq", "pdelayresp", "announce", "domain", "seqid", "clockid"],
    },
    ProtocolMeta {
        protocol: Protocol::Rtag, keyword: "rtag", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["seqnum", "innerethertype"],
    },
    ProtocolMeta {
        protocol: Protocol::Avtp, keyword: "avtp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["aaf", "iec61883", "cvf", "ntcf", "tscfa", "maap", "streamid", "seqnum", "avtptime"],
    },
    ProtocolMeta {
        protocol: Protocol::Mka, keyword: "mka", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["prio", "ckn", "mi", "mn"],
    },
    ProtocolMeta {
        protocol: Protocol::Efmoam, keyword: "efmoam", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["info", "event", "varreq", "varresp", "loopback", "flags", "revision"],
    },
    ProtocolMeta {
        protocol: Protocol::Fcoe, keyword: "fcoe", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["sof", "eof", "did", "sid", "oxid"],
    },
    ProtocolMeta {
        protocol: Protocol::Fip, keyword: "fip", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["vlanreq", "vlanrep", "sol", "adv", "flogi", "fcfmac", "vlanid"],
    },
    ProtocolMeta {
        protocol: Protocol::Udld, keyword: "udld", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["probe", "echo", "flush", "deviceid", "portid"],
    },
    ProtocolMeta {
        protocol: Protocol::Vtp, keyword: "vtp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["summaryadv", "subsetadv", "advreq", "join", "domain", "revision"],
    },
    ProtocolMeta {
        protocol: Protocol::Dtp, keyword: "dtp", layer: OsiLayer::L2, transport: TransportClass::L2MacOnly,
        default_tcp: false, default_port: None,
        modifiers: &["domain", "trunkstatus", "trunktype", "neighbor"],
    },
    ProtocolMeta {
        protocol: Protocol::Lspping, keyword: "lspping", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(3503),
        modifiers: &["request", "reply", "replymode", "returncode", "handle", "seqnum", "fec"],
    },
    ProtocolMeta {
        protocol: Protocol::Teredo, keyword: "teredo", layer: OsiLayer::L3, transport: TransportClass::L3Udp,
        default_tcp: false, default_port: Some(3544),
        modifiers: &["auth", "origin", "clientport", "clientip", "inneripv6"],
    },
    ProtocolMeta {
        protocol: Protocol::Ams, keyword: "ams", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(48898),
        modifiers: &["readdeviceinfo", "read", "write", "readstate", "writectrl", "readwrite", "response", "targetnetid", "srcnetid", "dstamsport", "srcamsport", "indexgroup", "indexoffset", "invokeid"],
    },
    ProtocolMeta {
        protocol: Protocol::Rtps, keyword: "rtps", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(7400),
        modifiers: &["data", "heartbeat", "acknack", "gap", "infots", "infodst", "guidprefix", "readerid", "writerid", "seqnum"],
    },
    ProtocolMeta {
        protocol: Protocol::Dlms, keyword: "dlms", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(4059),
        modifiers: &["aarq", "aare", "getrequest", "getresponse", "setrequest", "actionrequest", "clientwport", "serverwport", "invokeid", "obis"],
    },
    ProtocolMeta {
        protocol: Protocol::Rgoose, keyword: "rgoose", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(102),
        modifiers: &["sv", "spduid", "gocbref", "datset", "goid", "stnum", "sqnum"],
    },
    ProtocolMeta {
        protocol: Protocol::Pcom, keyword: "pcom", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(20256),
        modifiers: &["ascii", "binary", "transid", "unitid", "command"],
    },
    ProtocolMeta {
        protocol: Protocol::Lon, keyword: "lon", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(1628),
        modifiers: &["data", "config", "statusreq", "statusresp", "sessionid", "subnet", "node"],
    },
    ProtocolMeta {
        protocol: Protocol::Asterix, keyword: "asterix", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(8600),
        modifiers: &["cat", "sac", "sic"],
    },
    ProtocolMeta {
        protocol: Protocol::Nbss, keyword: "nbss", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(139),
        modifiers: &["sessionreq", "posresp", "negresp", "retarget", "keepalive", "message", "calledname", "callingname"],
    },
    ProtocolMeta {
        protocol: Protocol::Nbdgm, keyword: "nbdgm", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(138),
        modifiers: &["directunique", "directgroup", "broadcast", "error", "queryreq", "dgmid", "srcname", "dstname"],
    },
    ProtocolMeta {
        protocol: Protocol::Smb1, keyword: "smb1", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(445),
        modifiers: &["negotiate", "sessionsetup", "treeconnect", "echo", "trans2", "response", "ntstatus", "tid", "uid", "mid", "dialect"],
    },
    ProtocolMeta {
        protocol: Protocol::Collectd, keyword: "collectd", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(25826),
        modifiers: &["hostname", "plugin", "type", "gauge", "counter", "value", "interval"],
    },
    ProtocolMeta {
        protocol: Protocol::Agentx, keyword: "agentx", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(705),
        modifiers: &["open", "close", "register", "notify", "ping", "response", "sessionid", "transid", "pktid", "oid"],
    },
    ProtocolMeta {
        protocol: Protocol::Kpasswd, keyword: "kpasswd", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(464),
        modifiers: &["request", "reply", "version", "resultcode"],
    },
    ProtocolMeta {
        protocol: Protocol::M3ua, keyword: "m3ua", layer: OsiLayer::L7, transport: TransportClass::L7Sctp,
        default_tcp: false, default_port: Some(2905),
        modifiers: &["aspup", "aspupack", "aspactive", "aspactiveack", "beat", "beatack", "data", "routingctx", "opc", "dpc"],
    },
    ProtocolMeta {
        protocol: Protocol::Smpp, keyword: "smpp", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(2775),
        modifiers: &["bindtransceiver", "submitsm", "deliversm", "enquirelink", "unbind", "response", "status", "seqnum", "systemid", "srcaddr", "dstaddr", "message"],
    },
    ProtocolMeta {
        protocol: Protocol::Xnap, keyword: "xnap", layer: OsiLayer::L7, transport: TransportClass::L7Sctp,
        default_tcp: false, default_port: Some(38422),
        modifiers: &["xnsetupreq", "xnsetupresp", "handoverreq", "ngreset", "gnbid", "mcc", "mnc"],
    },
    ProtocolMeta {
        protocol: Protocol::F1ap, keyword: "f1ap", layer: OsiLayer::L7, transport: TransportClass::L7Sctp,
        default_tcp: false, default_port: Some(38472),
        modifiers: &["f1setupreq", "f1setupresp", "reset", "gnbduconfigupd", "transid", "gnbduid", "gnbduname"],
    },
    ProtocolMeta {
        protocol: Protocol::E1ap, keyword: "e1ap", layer: OsiLayer::L7, transport: TransportClass::L7Sctp,
        default_tcp: false, default_port: Some(38462),
        modifiers: &["e1setupreq", "e1setupresp", "reset", "bearerctxsetupreq", "transid", "gnbcuupname"],
    },
    ProtocolMeta {
        protocol: Protocol::X2ap, keyword: "x2ap", layer: OsiLayer::L7, transport: TransportClass::L7Sctp,
        default_tcp: false, default_port: Some(36422),
        modifiers: &["x2setupreq", "x2setupresp", "handoverreq", "reset", "enbid", "mcc", "mnc"],
    },
    ProtocolMeta {
        protocol: Protocol::Cql, keyword: "cql", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(9042),
        modifiers: &["options", "supported", "startup", "ready", "result", "authresponse", "streamid", "query"],
    },
    ProtocolMeta {
        protocol: Protocol::Drda, keyword: "drda", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(446),
        modifiers: &["excsat", "excsatrd", "accsec", "secchk", "accrdb", "correlid", "srvnam", "rdbnam"],
    },
    ProtocolMeta {
        protocol: Protocol::P9, keyword: "p9", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(564),
        modifiers: &["tversion", "rversion", "tattach", "rattach", "twalk", "rwalk", "treaddir", "tag", "fid", "msize", "version", "uname"],
    },
    ProtocolMeta {
        protocol: Protocol::Isns, keyword: "isns", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: true, default_port: Some(3205),
        modifiers: &["devattrreg", "devattrqry", "devgetnext", "scn", "response", "txid", "iscsiname"],
    },
    ProtocolMeta {
        protocol: Protocol::Srt, keyword: "srt", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(4200),
        modifiers: &["handshake", "data", "ack", "nak", "keepalive", "shutdown", "sockid", "seqnum", "ts", "streamid"],
    },
    ProtocolMeta {
        protocol: Protocol::Proxyproto, keyword: "proxyproto", layer: OsiLayer::L7, transport: TransportClass::L7Tcp,
        default_tcp: true, default_port: Some(10080),
        modifiers: &["v1", "v2", "local", "clientip", "serverip", "clientport", "serverport"],
    },
    ProtocolMeta {
        protocol: Protocol::Slp, keyword: "slp", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(427),
        modifiers: &["srvrqst", "srvrply", "srvreg", "attrrqst", "srvtyperqst", "xid", "srvtype", "url", "scopelist"],
    },
    ProtocolMeta {
        protocol: Protocol::Zep, keyword: "zep", layer: OsiLayer::L7, transport: TransportClass::L7Udp,
        default_tcp: false, default_port: Some(17754),
        modifiers: &["ack", "channel", "deviceid", "lqi", "seqnum", "panid"],
    },
    ProtocolMeta {
        protocol: Protocol::Matter, keyword: "matter", layer: OsiLayer::L7, transport: TransportClass::L7DualTcpUdp,
        default_tcp: false, default_port: Some(5540),
        modifiers: &["pbkdfparamreq", "pbkdfparamresp", "pasepake1", "mrpack", "exchangeid", "msgcounter", "srcnodeid"],
    },
];

/// Returns the canonical [`ProtocolMeta`] for `protocol` in O(1) time.
#[must_use]
pub const fn protocol_meta(protocol: Protocol) -> &'static ProtocolMeta {
    &ALL_PROTOCOLS[protocol as usize]
}

/// Looks up a [`ProtocolMeta`] by exact lowercase `.frasm` protocol keyword.
#[must_use]
pub fn protocol_by_keyword(keyword: &str) -> Option<&'static ProtocolMeta> {
    ALL_PROTOCOLS.iter().find(|meta| meta.keyword == keyword)
}

/// Returns `true` when `keyword` is a protocol-scoped modifier for `protocol`.
#[must_use]
pub fn protocol_has_modifier(protocol: Protocol, keyword: &str) -> bool {
    protocol_meta(protocol).has_modifier(keyword)
}

/// Returns `true` when `keyword` is a universal frame modifier.
#[must_use]
pub fn is_universal_modifier(keyword: &str) -> bool {
    UNIVERSAL_MODIFIERS.contains(&keyword)
}

/// Returns up to `limit` protocol keywords whose `modifiers` slice contains `keyword`.
#[must_use]
pub fn protocols_accepting_modifier(keyword: &str, limit: usize) -> Vec<&'static str> {
    ALL_PROTOCOLS
        .iter()
        .filter(|p| p.has_modifier(keyword))
        .map(|p| p.keyword)
        .take(limit)
        .collect()
}

/// Returns `true` when `keyword` matches any built-in `.frasm` keyword registered in this module.
#[must_use]
pub fn is_known_builtin_keyword(keyword: &str) -> bool {
    STRUCTURAL_KEYWORDS.contains(&keyword)
        || TIME_UNITS.contains(&keyword)
        || SNMP_VALUE_KEYWORDS.contains(&keyword)
        || is_universal_modifier(keyword)
        || ALL_PROTOCOLS
            .iter()
            .any(|p| p.keyword == keyword || p.has_modifier(keyword))
}

/// Collects a deduplicated, lexicographically sorted list of every built-in `.frasm` keyword.
#[must_use]
pub fn collect_all_registry_keywords() -> Vec<&'static str> {
    let mut kws: Vec<&'static str> = Vec::with_capacity(1600);
    kws.extend_from_slice(STRUCTURAL_KEYWORDS);
    kws.extend_from_slice(TIME_UNITS);
    kws.extend_from_slice(SNMP_VALUE_KEYWORDS);
    kws.extend_from_slice(UNIVERSAL_MODIFIERS);
    for proto in ALL_PROTOCOLS {
        kws.push(proto.keyword);
        kws.extend_from_slice(proto.modifiers);
    }
    kws.sort_unstable();
    kws.dedup();
    kws
}

/// Formats the comma-separated list of all dual-transport (`tcp|udp`) protocols for diagnostics.
#[must_use]
pub fn dual_transport_protocol_list() -> String {
    let mut out = String::new();
    for proto in ALL_PROTOCOLS {
        if matches!(
            proto.transport,
            TransportClass::L3DualTcpUdp | TransportClass::L7DualTcpUdp
        ) {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(proto.keyword);
        }
    }
    out
}

/// Formats the comma-separated list of all Layer 2 MAC-only protocols for diagnostics.
#[must_use]
pub fn l2_protocol_list() -> String {
    let mut out = String::new();
    for proto in ALL_PROTOCOLS {
        if matches!(proto.layer, OsiLayer::L2) {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str(proto.keyword);
        }
    }
    out
}
