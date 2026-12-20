//! Protocol-scoped field representations and modifier dispatch for FrameAssembly statements.
//!
//! This module defines the [`ParsedField`] intermediate representation produced by all Layer 2
//! through Layer 7 combinator parsers, along with [`parse_universal_field`],
//! [`parse_protocol_keyword`], [`dispatch_protocol_field`], and [`parse_fallback_field`]. By
//! matching explicit protocol keywords when no protocol has been selected yet and dispatching to
//! the active protocol's field parser before falling back to cross-layer combinators, shared
//! keywords (`whois`, `hellotime`, `cookie`, `data`, `value`, `version`, `status`, `token`,
//! `msgid`, `get`, `set`, `response`, `reqid`, `echoreply`, `query`, `report`, `request`,
//! `reply`, `keepalive`) never shadow one another across protocol boundaries.

use alloc::string::String;
use alloc::vec::Vec;
use core::net::IpAddr;

use winnow::ModalResult as PResult;
use winnow::combinator::{alt, cut_err};
use winnow::prelude::*;
use winnow::token::any;

use crate::ast::*;
use crate::lexer::Token;

use super::{
    Stream, l2, l3, l4, l7, parse_hex_payload, parse_mac, parse_u8, parse_u16, parse_u32,
    parse_u64, tag,
};

/// Internal field representation parsed from a frame statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParsedField<'a> {
    /// Source port override.
    SrcPort(u16, (usize, usize)),
    /// Destination port override.
    DstPort(u16, (usize, usize)),
    /// TCP sequence number.
    Seq(u32, (usize, usize)),
    /// TCP acknowledgment number.
    AckNum(u32, (usize, usize)),
    /// TCP window size.
    Win(u16, (usize, usize)),
    /// Decoded string payload and raw wire octets.
    Payload(String, Vec<u8>, (usize, usize)),
    /// Raw binary hex payload.
    HexPayload(Vec<u8>, (usize, usize)),
    /// Community string.
    Community(&'a str, (usize, usize)),
    /// User name.
    User(&'a str, (usize, usize)),
    /// System uptime.
    SysUpTime(u32, (usize, usize)),
    /// PDU Type.
    PduType(SnmpPduType, (usize, usize)),
    /// Delay duration.
    Wait(u64, (usize, usize)),
    /// Object Identifier.
    Oid(&'a str, (usize, usize)),
    /// TCP flag.
    Flag(TcpFlag, (usize, usize)),
    /// Enterprise OID.
    Enterprise(&'a str, (usize, usize)),
    /// Agent IP address.
    AgentIp(IpAddr, (usize, usize)),
    /// Generic trap code.
    GenTrap(u32, (usize, usize)),
    /// Specific trap code.
    SpecTrap(u32, (usize, usize)),
    /// Engine ID.
    EngineId(&'a str, (usize, usize)),
    /// Engine boots.
    EngineBoots(u32, (usize, usize)),
    /// Engine time.
    EngineTime(u32, (usize, usize)),
    /// Context name.
    ContextName(&'a str, (usize, usize)),
    /// Authentication parameters.
    Auth(SnmpAuthType, &'a str, (usize, usize)),
    /// Privacy parameters.
    Priv(SnmpPrivType, &'a str, (usize, usize)),
    /// Variable binding.
    VarBind(VarBindAst<'a>, (usize, usize)),
    /// Non-Repeaters for GETBULK.
    NonRepeaters(u32, (usize, usize)),
    /// Max-Repetitions for GETBULK.
    MaxRepetitions(u32, (usize, usize)),
    /// Request ID.
    ReqId(u32, (usize, usize)),
    /// VLAN ID.
    Vlan(u32, (usize, usize)),
    /// DSCP value.
    Dscp(u32, (usize, usize)),
    /// ECN value.
    Ecn(u32, (usize, usize)),
    /// TTL value.
    Ttl(u32, (usize, usize)),
    /// Flow label value.
    FlowLabel(u32, (usize, usize)),
    /// Protocol token.
    Protocol(Protocol, (usize, usize)),
    /// Priority Code Point.
    Pcp(u8, (usize, usize)),
    /// Drop Eligible Indicator.
    Dei(u8, (usize, usize)),
    /// QinQ outer VLAN.
    Qinq(u16, (usize, usize)),
    /// QinQ inner VLAN.
    InnerVlan(u16, (usize, usize)),
    /// MPLS label.
    Mpls(u32, (usize, usize)),
    /// MPLS EXP / TC.
    Exp(u8, (usize, usize)),
    /// MPLS Bottom-of-Stack.
    Bos(u8, (usize, usize)),
    /// MPLS TTL.
    MplsTtl(u8, (usize, usize)),
    /// Source MAC override.
    SrcMac([u8; 6], (usize, usize)),
    /// Destination MAC override.
    DstMac([u8; 6], (usize, usize)),
    /// Custom EtherType override.
    EtherType(u16, (usize, usize)),
    /// IPv4 Identification.
    IpId(u16, (usize, usize)),
    /// IPv4 Don't Fragment flag.
    Df((usize, usize)),
    /// IPv4 More Fragments flag.
    Mf((usize, usize)),
    /// IPv4 Fragment offset.
    FragOffset(u16, (usize, usize)),
    /// Transport protocol.
    Transport(TransportProto, (usize, usize)),
    /// TCP Urgent pointer.
    Urgent(u16, (usize, usize)),
    /// TCP MSS option.
    Mss(u16, (usize, usize)),
    /// TCP Window Scale option.
    Wscale(u8, (usize, usize)),
    /// TCP SACK Permitted option.
    SackPerm((usize, usize)),
    /// TCP Timestamp Value option.
    Tsval(u32, (usize, usize)),
    /// TCP Timestamp Echo Reply option.
    Tsecr(u32, (usize, usize)),
    /// SCTP Verification Tag.
    Vtag(u32, (usize, usize)),
    /// SCTP Stream Identifier.
    Stream(u16, (usize, usize)),
    /// SCTP Stream Sequence Number.
    Ssn(u16, (usize, usize)),
    /// SCTP Payload Protocol Identifier.
    Ppid(u32, (usize, usize)),
    /// SCTP Transmission Sequence Number (`tsn <u32>`).
    Tsn(u32, (usize, usize)),
    /// SCTP Chunk type.
    Chunk(String, (usize, usize)),
    /// ARP Opcode.
    ArpOpcode(ArpOpcode, (usize, usize)),
    /// Gratuitous ARP flag.
    Gratuitous((usize, usize)),
    /// Sender Hardware Address (MAC).
    Sha([u8; 6], (usize, usize)),
    /// Sender Protocol Address (IP).
    Spa(IpAddr, (usize, usize)),
    /// Target Hardware Address (MAC).
    Tha([u8; 6], (usize, usize)),
    /// Target Protocol Address (IP).
    Tpa(IpAddr, (usize, usize)),
    /// LLDP Chassis ID.
    ChassisId(&'a str, (usize, usize)),
    /// LLDP / STP Port ID.
    PortIdVal(Option<&'a str>, Option<u16>, (usize, usize)),
    /// LLDP System Name.
    SysName(&'a str, (usize, usize)),
    /// LLDP System Description.
    SysDesc(&'a str, (usize, usize)),
    /// STP Root Bridge ID.
    RootId(&'a str, (usize, usize)),
    /// STP Bridge ID.
    BridgeId(&'a str, (usize, usize)),
    /// STP Root Cost.
    Cost(u32, (usize, usize)),
    /// STP Max Age.
    MaxAge(u16, (usize, usize)),
    /// STP Hello Time.
    HelloTime(u16, (usize, usize)),
    /// STP Forward Delay.
    ForwardDelay(u16, (usize, usize)),
    /// STP RSTP flag.
    Rstp((usize, usize)),
    /// Flags byte.
    FlagsByte(u8, (usize, usize)),
    /// LACP Actor System.
    ActorSys([u8; 6], (usize, usize)),
    /// LACP Actor Key.
    ActorKey(u16, (usize, usize)),
    /// LACP Actor Port.
    ActorPort(u16, (usize, usize)),
    /// LACP Partner System.
    PartnerSys([u8; 6], (usize, usize)),
    /// LACP Partner Key.
    PartnerKey(u16, (usize, usize)),
    /// LACP Partner Port.
    PartnerPort(u16, (usize, usize)),
    /// LACP Actor State.
    ActorState(u8, (usize, usize)),
    /// LACP Partner State.
    PartnerState(u8, (usize, usize)),
    /// Protocol Version byte.
    VersionByte(u8, (usize, usize)),
    /// EAPOL Packet Type.
    EapolType(EapolType, (usize, usize)),
    /// EAP Code.
    EapCode(u8, (usize, usize)),
    /// EAP Identifier.
    EapId(u8, (usize, usize)),
    /// EAP Method.
    EapMethod(u8, (usize, usize)),
    /// Identity string.
    Identity(&'a str, (usize, usize)),
    /// ICMP message type choice.
    IcmpTypeChoice(IcmpTypeChoice, (usize, usize)),
    /// ICMP ID.
    IcmpId(u16, (usize, usize)),
    /// Gateway IP address.
    Gateway(IpAddr, (usize, usize)),
    /// NDP Message Type.
    NdpType(NdpType, (usize, usize)),
    /// Target IP or MAC address.
    TargetVal(Option<IpAddr>, Option<[u8; 6]>, (usize, usize)),
    /// Source Link-Layer Address option.
    Slla([u8; 6], (usize, usize)),
    /// Target Link-Layer Address option.
    Tlla([u8; 6], (usize, usize)),
    /// Router Lifetime.
    RouterLifetime(u16, (usize, usize)),
    /// IGMP message type.
    IgmpType(IgmpType, (usize, usize)),
    /// Multicast Group IP address or HSRP group number.
    GroupVal(Option<IpAddr>, Option<u8>, (usize, usize)),
    /// IGMP Max Response time.
    MaxResp(u8, (usize, usize)),
    /// MLD message type.
    MldType(MldType, (usize, usize)),
    /// Multicast IPv6 address.
    MulticastAddr(IpAddr, (usize, usize)),
    /// MLD Max Response Delay.
    MaxRespDelay(u16, (usize, usize)),
    /// GRE Key.
    GreKey(u32, (usize, usize)),
    /// GRE Sequence Number.
    GreSeq(u32, (usize, usize)),
    /// GRE Protocol type.
    GreProto(u16, (usize, usize)),
    /// Checksum flag.
    ChecksumFlag((usize, usize)),
    /// VXLAN / GENEVE VNI.
    Vni(u32, (usize, usize)),
    /// GENEVE Option Class.
    OptClass(u16, (usize, usize)),
    /// GENEVE Option Type.
    OptType(u8, (usize, usize)),
    /// GENEVE Protocol Type.
    ProtocolType(u16, (usize, usize)),
    /// IPsec SPI.
    Spi(u32, (usize, usize)),
    /// IPsec Initialization Vector.
    Iv(Vec<u8>, (usize, usize)),
    /// IPsec Integrity Check Value.
    Icv(Vec<u8>, (usize, usize)),
    /// Next Header protocol number.
    NextHeader(u8, (usize, usize)),
    /// IKEv2 Initiator SPI.
    InitiatorSpi(u64, (usize, usize)),
    /// IKEv2 Responder SPI.
    ResponderSpi(u64, (usize, usize)),
    /// IKEv2 Exchange type.
    IkeExchange(IkeExchange, (usize, usize)),
    /// IKEv2 Message ID.
    MsgId(u32, (usize, usize)),
    /// IKEv2 Next Payload.
    NextPayload(u8, (usize, usize)),
    /// WireGuard packet type.
    WireguardType(WireguardType, (usize, usize)),
    /// WireGuard Sender index.
    Sender(u32, (usize, usize)),
    /// WireGuard Receiver index.
    Receiver(u32, (usize, usize)),
    /// WireGuard Counter.
    Counter(u64, (usize, usize)),
    /// OSPF packet type.
    OspfType(OspfType, (usize, usize)),
    /// HELLO keyword (shared between OSPF, PIM, and OpenFlow).
    HelloWord((usize, usize)),
    /// OSPF Router ID.
    RouterId(IpAddr, (usize, usize)),
    /// OSPF Area ID.
    AreaId(u32, (usize, usize)),
    /// OSPF Hello Interval.
    HelloInterval(u16, (usize, usize)),
    /// OSPF Dead Interval.
    DeadInterval(u32, (usize, usize)),
    /// Priority value (u16).
    PriorityVal(u16, (usize, usize)),
    /// BGP message type.
    BgpType(BgpType, (usize, usize)),
    /// BGP ASN.
    Asn(u32, (usize, usize)),
    /// BGP / PIM Hold Time.
    HoldTime(u16, (usize, usize)),
    /// BGP ID.
    BgpId(IpAddr, (usize, usize)),
    /// Prefix IP or String value.
    PrefixVal(Option<IpAddr>, Option<&'a str>, (usize, usize)),
    /// Next Hop IP address.
    NextHop(IpAddr, (usize, usize)),
    /// RIP metric.
    Metric(u32, (usize, usize)),
    /// Protocol tag (RIP u16 or IMAP/NFS string).
    TagVal(Option<u16>, Option<&'a str>, (usize, usize)),
    /// VRRP VRID.
    Vrid(u8, (usize, usize)),
    /// VRRP Advertisement Interval.
    AdvInt(u16, (usize, usize)),
    /// Virtual IP address.
    Vip(IpAddr, (usize, usize)),
    /// HSRP State.
    HsrpState(u8, (usize, usize)),
    /// PIM Join/Prune flag.
    PimJoinPrune((usize, usize)),
    /// PIM Register flag.
    PimRegister((usize, usize)),
    /// Source IP.
    SourceIp(IpAddr, (usize, usize)),
    /// Rendezvous Point IP.
    Rp(IpAddr, (usize, usize)),
    /// PIM DR Priority.
    DrPriority(u32, (usize, usize)),
    /// BFD Diag code.
    Diag(u8, (usize, usize)),
    /// BFD My Discriminator.
    MyDisc(u32, (usize, usize)),
    /// BFD Your Discriminator.
    YourDisc(u32, (usize, usize)),
    /// BFD Min TX interval.
    MinTx(u32, (usize, usize)),
    /// BFD Min RX interval.
    MinRx(u32, (usize, usize)),
    /// BFD Multiplier.
    Mult(u8, (usize, usize)),
    /// OpenFlow message type.
    OpenflowType(OpenflowType, (usize, usize)),
    /// OpenFlow Transaction ID.
    Xid(u32, (usize, usize)),
    /// OpenFlow Datapath ID.
    Dpid(u64, (usize, usize)),
    /// OpenFlow Table ID.
    TableId(u8, (usize, usize)),
    /// Generic L7 string-valued attribute.
    L7StringField(&'static str, &'a str, (usize, usize)),
    /// Generic L7 u32-valued attribute.
    L7U32Field(&'static str, u32, (usize, usize)),
    /// Generic L7 u64-valued attribute.
    L7U64Field(&'static str, u64, (usize, usize)),
    /// Generic L7 IP-valued attribute.
    L7IpField(&'static str, IpAddr, (usize, usize)),
    /// Generic L7 MAC-valued attribute.
    L7MacField(&'static str, [u8; 6], (usize, usize)),
    /// Generic L7 standalone flag attribute.
    L7Flag(&'static str, (usize, usize)),
    /// Generic L7 signed 32-bit integer attribute.
    L7I32Field(&'static str, i32, (usize, usize)),
    /// Generic L7 raw byte-slice attribute.
    L7BytesField(&'static str, Vec<u8>, (usize, usize)),
    /// STUN XOR-MAPPED-ADDRESS IP and optional port attribute.
    StunXorMapped(IpAddr, Option<u32>, (usize, usize)),
    /// L7 HTTP header pair attribute.
    L7Header(&'a str, &'a str, (usize, usize)),
    /// PCAPNG per-frame comment (`comment <str>`).
    Comment(String, (usize, usize)),
    /// Append valid IEEE 802.3 FCS trailer (`fcs`).
    Fcs((usize, usize)),
    /// Append invalid IEEE 802.3 FCS trailer (`badfcs`).
    BadFcs((usize, usize)),
    /// Emit IPv4/IPv6 Router Alert option/extension header (`routeralert`).
    RouterAlert((usize, usize)),
    /// Intentionally corrupt IPv4 header checksum (`badipchecksum`).
    BadIpChecksum((usize, usize)),
    /// Intentionally corrupt Layer 4 checksum (`badchecksum`).
    BadChecksum((usize, usize)),
    /// Zero IPv4 UDP checksum (`nochecksum`).
    NoChecksum((usize, usize)),
    /// TCP SACK block range (`sackblock <left> <right>`).
    SackBlock(u32, u32, (usize, usize)),
    /// TCP MD5 signature digest (`tcpmd5 <hex>`).
    TcpMd5(Vec<u8>, (usize, usize)),
    /// TCP Fast Open cookie (`tfo <hex>`).
    Tfo(Vec<u8>, (usize, usize)),
    /// TCP Authentication Option payload (`tcpao <hex>`).
    TcpAo(Vec<u8>, (usize, usize)),
    /// Multipath TCP option payload (`mptcp <hex>`).
    Mptcp(Vec<u8>, (usize, usize)),
    /// DCCP packet type (`request`..`syncack`).
    DccpType(DccpType, (usize, usize)),
    /// DCCP 32-bit service code (`servicecode <u32>`).
    DccpServiceCode(u32, (usize, usize)),
    /// DCCP 48-bit sequence number (`seq <u64>`).
    DccpSeq(u64, (usize, usize)),
    /// DCCP 48-bit acknowledgement number (`acknum <u64>`).
    DccpAckNum(u64, (usize, usize)),
    /// DCCP 4-bit CCVal (`ccval <0..=15>`).
    DccpCcVal(u8, (usize, usize)),
    /// DCCP 4-bit checksum coverage (`cscov <0..=15>`).
    DccpCsCov(u8, (usize, usize)),
    /// DCCP 8-bit reset code (`resetcode <u8>`).
    DccpResetCode(u8, (usize, usize)),
    /// UDP-Lite checksum coverage (`coverage <u16>`).
    UdpliteCoverage(u16, (usize, usize)),
}

/// Parses a `wait <u64><unit>` modifier with checked nanosecond scaling.
pub(crate) fn parse_wait<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, wait_kw_span) = tag(Token::Wait).parse_next(input)?;
    let num_saved = *input;
    let val = cut_err(parse_u64).parse_next(input)?;
    let (suffix, unit_span) = cut_err(alt((
        tag(Token::Ns).map(|(_, s)| (1_u64, s)),
        tag(Token::Us).map(|(_, s)| (1_000_u64, s)),
        tag(Token::Ms).map(|(_, s)| (1_000_000_u64, s)),
        tag(Token::Sec).map(|(_, s)| (1_000_000_000_u64, s)),
        tag(Token::Min).map(|(_, s)| (60_000_000_000_u64, s)),
    )))
    .parse_next(input)?;

    let Some(total_ns) = val.checked_mul(suffix) else {
        *input = num_saved;
        return Err(winnow::error::ErrMode::Cut(
            winnow::error::ContextError::new(),
        ));
    };

    Ok(ParsedField::Wait(
        total_ns,
        (
            wait_kw_span.start,
            unit_span.end.saturating_sub(wait_kw_span.start),
        ),
    ))
}

/// Parses a `qinq [<outer_vid>]` modifier, requiring a valid `u16` when a numeric argument is given.
fn parse_qinq_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Qinq).parse_next(input)?;
    let vlan_id = if input
        .first()
        .is_some_and(|(token, _, _)| matches!(token, Token::Number(_)))
    {
        cut_err(parse_u16).parse_next(input)?
    } else {
        1
    };
    Ok(ParsedField::Qinq(
        vlan_id,
        (span.start, span.end - span.start),
    ))
}

/// Parses a `vlan [<vid>]` modifier, requiring a valid `u32` when a numeric argument is given.
fn parse_vlan_tag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Vlan).parse_next(input)?;
    let vlan_id = if input
        .first()
        .is_some_and(|(token, _, _)| matches!(token, Token::Number(_)))
    {
        cut_err(parse_u32).parse_next(input)?
    } else {
        1
    };
    Ok(ParsedField::Vlan(
        vlan_id,
        (span.start, span.end - span.start),
    ))
}

/// Parses an `mpls [<label>]` modifier, requiring a valid `u32` when a numeric argument is given.
fn parse_mpls_tag_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, span) = tag(Token::Mpls).parse_next(input)?;
    let label = if input
        .first()
        .is_some_and(|(token, _, _)| matches!(token, Token::Number(_)))
    {
        cut_err(parse_u32).parse_next(input)?
    } else {
        0
    };
    Ok(ParsedField::Mpls(
        label,
        (span.start, span.end - span.start),
    ))
}

/// Parses a `PAYLOAD <string>` modifier into both UTF-8 text and raw byte escapes in a single pass.
pub(crate) fn parse_payload<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let ((_, s), raw) =
        (tag(Token::Payload), cut_err(super::parse_raw_string_lit)).parse_next(input)?;
    let (v_str, v_bytes) = super::ident::unescape_string_and_bytes(raw)
        .map_err(|_| winnow::error::ErrMode::Cut(winnow::error::ContextError::new()))?;
    Ok(ParsedField::Payload(
        v_str,
        v_bytes,
        (s.start, s.end - s.start),
    ))
}

/// Parses a `HEXPAYLOAD <string>` modifier.
pub(crate) fn parse_hex_payload_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    let ((_, s), v) = (tag(Token::HexPayload), cut_err(parse_hex_payload)).parse_next(input)?;
    Ok(ParsedField::HexPayload(v, (s.start, s.end - s.start)))
}

/// Parses a `comment <string>` modifier into an unescaped UTF-8 string.
pub(crate) fn parse_comment_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    let (_, s) = tag(Token::Comment).parse_next(input)?;
    let raw = cut_err(super::parse_raw_string_lit).parse_next(input)?;
    let unescaped = super::unescape_string(raw)
        .map_err(|_| winnow::error::ErrMode::Cut(winnow::error::ContextError::new()))?;
    Ok(ParsedField::Comment(unescaped, (s.start, s.end - s.start)))
}

/// Parses universal frame modifiers (timing, payload, L2/L3/L4 header fields, and universal L4 carriers)
/// using O(1) leading-token jump dispatch.
pub(crate) fn parse_universal_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    current_protocol: Option<&Protocol>,
    transport_dccp: bool,
) -> PResult<ParsedField<'a>> {
    let Some((tok, _, _)) = input.first() else {
        return Err(winnow::error::ErrMode::Backtrack(
            winnow::error::ContextError::new(),
        ));
    };

    // Yield tokens that have protocol-specific meanings when those protocols are active.
    match (current_protocol, tok) {
        (
            Some(
                Protocol::Coap | Protocol::Dhcp | Protocol::Tftp | Protocol::Sip | Protocol::Eigrp,
            ),
            Token::Ack | Token::Rst,
        )
        | (Some(Protocol::Srt | Protocol::Zep), Token::Ack)
        | (Some(Protocol::Tacacs), Token::Seq)
        | (Some(Protocol::Dccp), Token::Seq | Token::AckNum | Token::Ack)
        | (Some(Protocol::Eigrp), Token::Seq | Token::AckNum)
        | (Some(Protocol::Ikev2), Token::NextHeader) => {
            return Err(winnow::error::ErrMode::Backtrack(
                winnow::error::ContextError::new(),
            ));
        }
        _ => {}
    }

    match tok {
        Token::Wait => parse_wait(input),
        Token::Payload => parse_payload(input),
        Token::HexPayload => parse_hex_payload_field(input),
        Token::Comment => parse_comment_field(input),
        Token::Fcs => tag(Token::Fcs)
            .map(|(_, s)| ParsedField::Fcs((s.start, s.len())))
            .parse_next(input),
        Token::BadFcs => tag(Token::BadFcs)
            .map(|(_, s)| ParsedField::BadFcs((s.start, s.len())))
            .parse_next(input),
        Token::SrcMac => (tag(Token::SrcMac), cut_err(parse_mac))
            .map(|((_, s), v)| ParsedField::SrcMac(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::DstMac => (tag(Token::DstMac), cut_err(parse_mac))
            .map(|((_, s), v)| ParsedField::DstMac(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::EtherType => (tag(Token::EtherType), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::EtherType(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Vlan => parse_vlan_tag_field(input),
        Token::Pcp => (tag(Token::Pcp), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::Pcp(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Dei => (tag(Token::Dei), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::Dei(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Qinq => parse_qinq_field(input),
        Token::InnerVlan => (tag(Token::InnerVlan), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::InnerVlan(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Mpls => parse_mpls_tag_field(input),
        Token::Exp => (tag(Token::Exp), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::Exp(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Bos => (tag(Token::Bos), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::Bos(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::MplsTtl => (tag(Token::MplsTtl), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::MplsTtl(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Dscp => (tag(Token::Dscp), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Dscp(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Ecn => (tag(Token::Ecn), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Ecn(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Ttl => (tag(Token::Ttl), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Ttl(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::FlowLabel => (tag(Token::FlowLabel), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::FlowLabel(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::IpId => (tag(Token::IpId), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::IpId(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Df => tag(Token::Df)
            .map(|(_, s)| ParsedField::Df((s.start, s.len())))
            .parse_next(input),
        Token::Mf => tag(Token::Mf)
            .map(|(_, s)| ParsedField::Mf((s.start, s.len())))
            .parse_next(input),
        Token::FragOffset => (tag(Token::FragOffset), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::FragOffset(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::RouterAlert => tag(Token::RouterAlert)
            .map(|(_, s)| ParsedField::RouterAlert((s.start, s.len())))
            .parse_next(input),
        Token::BadIpChecksum => tag(Token::BadIpChecksum)
            .map(|(_, s)| ParsedField::BadIpChecksum((s.start, s.len())))
            .parse_next(input),
        Token::NextHeader => (tag(Token::NextHeader), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::NextHeader(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::SrcPort => (tag(Token::SrcPort), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::SrcPort(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::DstPort => (tag(Token::DstPort), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::DstPort(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Transport => (
            tag(Token::Transport),
            cut_err(alt((
                tag(Token::Tcp).value(TransportProto::Tcp),
                tag(Token::Udp).value(TransportProto::Udp),
                tag(Token::Sctp).value(TransportProto::Sctp),
                tag(Token::Dccp).value(TransportProto::Dccp),
                tag(Token::Udplite).value(TransportProto::Udplite),
            ))),
        )
            .map(|((_, s), v)| ParsedField::Transport(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::BadChecksum => tag(Token::BadChecksum)
            .map(|(_, s)| ParsedField::BadChecksum((s.start, s.len())))
            .parse_next(input),
        Token::NoChecksum => tag(Token::NoChecksum)
            .map(|(_, s)| ParsedField::NoChecksum((s.start, s.len())))
            .parse_next(input),
        Token::Seq if transport_dccp => (tag(Token::Seq), cut_err(parse_u64))
            .map(|((_, s), v)| ParsedField::DccpSeq(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Seq => (tag(Token::Seq), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Seq(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::AckNum if transport_dccp => (tag(Token::AckNum), cut_err(parse_u64))
            .map(|((_, s), v)| ParsedField::DccpAckNum(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::AckNum => (tag(Token::AckNum), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::AckNum(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Win => (tag(Token::Win), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::Win(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Window => (tag(Token::Window), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::Win(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Urgent => (tag(Token::Urgent), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::Urgent(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Mss => (tag(Token::Mss), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::Mss(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Wscale => (tag(Token::Wscale), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::Wscale(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::SackPerm => tag(Token::SackPerm)
            .map(|(_, s)| ParsedField::SackPerm((s.start, s.len())))
            .parse_next(input),
        Token::SackBlock => (
            tag(Token::SackBlock),
            cut_err(parse_u32),
            cut_err(parse_u32),
        )
            .map(|((_, s), l, r)| ParsedField::SackBlock(l, r, (s.start, s.len())))
            .parse_next(input),
        Token::Tsval => (tag(Token::Tsval), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Tsval(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Tsecr => (tag(Token::Tsecr), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Tsecr(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::TcpMd5 => (tag(Token::TcpMd5), cut_err(parse_hex_payload))
            .map(|((_, s), v)| ParsedField::TcpMd5(v, (s.start, s.len())))
            .parse_next(input),
        Token::Tfo => (tag(Token::Tfo), cut_err(parse_hex_payload))
            .map(|((_, s), v)| ParsedField::Tfo(v, (s.start, s.len())))
            .parse_next(input),
        Token::TcpAo => (tag(Token::TcpAo), cut_err(parse_hex_payload))
            .map(|((_, s), v)| ParsedField::TcpAo(v, (s.start, s.len())))
            .parse_next(input),
        Token::Mptcp => (tag(Token::Mptcp), cut_err(parse_hex_payload))
            .map(|((_, s), v)| ParsedField::Mptcp(v, (s.start, s.len())))
            .parse_next(input),
        Token::Syn => tag(Token::Syn)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Syn, (s.start, s.len())))
            .parse_next(input),
        Token::Ack => tag(Token::Ack)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Ack, (s.start, s.len())))
            .parse_next(input),
        Token::Fin => tag(Token::Fin)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Fin, (s.start, s.len())))
            .parse_next(input),
        Token::Rst => tag(Token::Rst)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Rst, (s.start, s.len())))
            .parse_next(input),
        Token::Psh => tag(Token::Psh)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Psh, (s.start, s.len())))
            .parse_next(input),
        Token::Urg => tag(Token::Urg)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Urg, (s.start, s.len())))
            .parse_next(input),
        Token::Ece => tag(Token::Ece)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Ece, (s.start, s.len())))
            .parse_next(input),
        Token::Cwr => tag(Token::Cwr)
            .map(|(_, s)| ParsedField::Flag(TcpFlag::Cwr, (s.start, s.len())))
            .parse_next(input),
        // Universal L4 carrier modifiers (SCTP, UDP-Lite, DCCP) accepted naturally in post-protocol position.
        Token::Vtag => (tag(Token::Vtag), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Vtag(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Stream => (tag(Token::Stream), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::Stream(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Ssn => (tag(Token::Ssn), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::Ssn(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Ppid => (tag(Token::Ppid), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Ppid(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Tsn => (tag(Token::Tsn), cut_err(parse_u32))
            .map(|((_, s), v)| ParsedField::Tsn(v, (s.start, s.end - s.start)))
            .parse_next(input),
        Token::Coverage => (tag(Token::Coverage), cut_err(parse_u16))
            .map(|((_, s), v)| ParsedField::UdpliteCoverage(v, (s.start, s.len())))
            .parse_next(input),
        Token::CcVal => (tag(Token::CcVal), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::DccpCcVal(v, (s.start, s.len())))
            .parse_next(input),
        Token::CsCov => (tag(Token::CsCov), cut_err(parse_u8))
            .map(|((_, s), v)| ParsedField::DccpCsCov(v, (s.start, s.len())))
            .parse_next(input),
        _ => Err(winnow::error::ErrMode::Backtrack(
            winnow::error::ContextError::new(),
        )),
    }
}

/// Matches an explicit protocol keyword token (excluding L2 wrapper tags `vlan`, `qinq`, `mpls`
/// handled in [`parse_universal_field`]) so protocol declarations are never shadowed by
/// identically named sub-keywords of earlier protocols (such as `bacnet` `whois`).
pub(crate) fn parse_protocol_keyword<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    any.verify_map(|(t, s, _): (Token<'a>, core::ops::Range<usize>, &'a str)| {
        let proto = match t {
            Token::Arp => Protocol::Arp,
            Token::Lldp => Protocol::Lldp,
            Token::Stp => Protocol::Stp,
            Token::Lacp => Protocol::Lacp,
            Token::Eapol => Protocol::Eapol,
            Token::Cdp => Protocol::Cdp,
            Token::Isis => Protocol::Isis,
            Token::Macsec => Protocol::Macsec,
            Token::Pfc => Protocol::Pfc,
            Token::Pppoe => Protocol::Pppoe,
            Token::Nsh => Protocol::Nsh,
            Token::Profinet => Protocol::Profinet,
            Token::Goose => Protocol::Goose,
            Token::Sv => Protocol::Sv,
            Token::Ethercat => Protocol::Ethercat,
            Token::Cfm => Protocol::Cfm,
            Token::Icmp => Protocol::Icmp,
            Token::Ndp => Protocol::Ndp,
            Token::Igmp => Protocol::Igmp,
            Token::Mld => Protocol::Mld,
            Token::Gre => Protocol::Gre,
            Token::Vxlan => Protocol::Vxlan,
            Token::Geneve => Protocol::Geneve,
            Token::Ipsec => Protocol::Ipsec,
            Token::Esp => Protocol::Esp,
            Token::Ah => Protocol::Ah,
            Token::Ikev2 => Protocol::Ikev2,
            Token::Wireguard => Protocol::Wireguard,
            Token::Ospf => Protocol::Ospf,
            Token::Bgp => Protocol::Bgp,
            Token::Rip => Protocol::Rip,
            Token::Vrrp => Protocol::Vrrp,
            Token::Hsrp => Protocol::Hsrp,
            Token::Pim => Protocol::Pim,
            Token::Bfd => Protocol::Bfd,
            Token::Openflow => Protocol::Openflow,
            Token::Ipip => Protocol::Ipip,
            Token::Srv6 => Protocol::Srv6,
            Token::Erspan => Protocol::Erspan,
            Token::Rsvp => Protocol::Rsvp,
            Token::Ldp => Protocol::Ldp,
            Token::Bmp => Protocol::Bmp,
            Token::Rpkirtr => Protocol::Rpkirtr,
            Token::L2tp => Protocol::L2tp,
            Token::Lisp => Protocol::Lisp,
            Token::Glbp => Protocol::Glbp,
            Token::Gtpu => Protocol::Gtpu,
            Token::Eigrp => Protocol::Eigrp,
            Token::Pcep => Protocol::Pcep,
            Token::Nhrp => Protocol::Nhrp,
            Token::Babel => Protocol::Babel,
            Token::Capwap => Protocol::Capwap,
            Token::Openvpn => Protocol::Openvpn,
            Token::Tcp => Protocol::Tcp,
            Token::Udp => Protocol::Udp,
            Token::Sctp => Protocol::Sctp,
            Token::Dccp => Protocol::Dccp,
            Token::Udplite => Protocol::Udplite,
            Token::Snmp1 => Protocol::Snmp1,
            Token::Snmp2 => Protocol::Snmp2,
            Token::Snmp3 => Protocol::Snmp3,
            Token::Dns => Protocol::Dns,
            Token::Mdns => Protocol::Mdns,
            Token::Dhcp => Protocol::Dhcp,
            Token::Ntp => Protocol::Ntp,
            Token::Ptp => Protocol::Ptp,
            Token::Radius => Protocol::Radius,
            Token::Tacacs => Protocol::Tacacs,
            Token::Syslog => Protocol::Syslog,
            Token::Netflow => Protocol::Netflow,
            Token::Ipfix => Protocol::Ipfix,
            Token::Sflow => Protocol::Sflow,
            Token::Tftp => Protocol::Tftp,
            Token::Ftp => Protocol::Ftp,
            Token::Ssh => Protocol::Ssh,
            Token::Telnet => Protocol::Telnet,
            Token::Http => Protocol::Http,
            Token::Http2 => Protocol::Http2,
            Token::Grpc => Protocol::Grpc,
            Token::Websocket => Protocol::Websocket,
            Token::Tls => Protocol::Tls,
            Token::Quic => Protocol::Quic,
            Token::Stun => Protocol::Stun,
            Token::Sip => Protocol::Sip,
            Token::Rtp => Protocol::Rtp,
            Token::Rtsp => Protocol::Rtsp,
            Token::Smtp => Protocol::Smtp,
            Token::Imap => Protocol::Imap,
            Token::Pop3 => Protocol::Pop3,
            Token::Kerberos => Protocol::Kerberos,
            Token::Ldap => Protocol::Ldap,
            Token::Smb => Protocol::Smb,
            Token::Nfs => Protocol::Nfs,
            Token::Redis => Protocol::Redis,
            Token::Memcached => Protocol::Memcached,
            Token::Mysql => Protocol::Mysql,
            Token::Postgres => Protocol::Postgres,
            Token::Mqtt => Protocol::Mqtt,
            Token::Coap => Protocol::Coap,
            Token::Amqp => Protocol::Amqp,
            Token::Ssdp => Protocol::Ssdp,
            Token::Whois => Protocol::Whois,
            Token::Modbus => Protocol::Modbus,
            Token::Bacnet => Protocol::Bacnet,
            Token::Dnp3 => Protocol::Dnp3,
            Token::S7comm => Protocol::S7comm,
            Token::Ethernetip => Protocol::Ethernetip,
            Token::Opcua => Protocol::Opcua,
            Token::Dcerpc => Protocol::Dcerpc,
            Token::Ntlm => Protocol::Ntlm,
            Token::Rdp => Protocol::Rdp,
            Token::Llmnr => Protocol::Llmnr,
            Token::Nbns => Protocol::Nbns,
            Token::Socks => Protocol::Socks,
            Token::Vnc => Protocol::Vnc,
            Token::Doh => Protocol::Doh,
            Token::Wsdiscovery => Protocol::Wsdiscovery,
            Token::Irc => Protocol::Irc,
            Token::Iec104 => Protocol::Iec104,
            Token::Mms => Protocol::Mms,
            Token::S7commplus => Protocol::S7commplus,
            Token::Synchrophasor => Protocol::Synchrophasor,
            Token::Hartip => Protocol::Hartip,
            Token::Fins => Protocol::Fins,
            Token::Melsec => Protocol::Melsec,
            Token::Someip => Protocol::Someip,
            Token::Doip => Protocol::Doip,
            Token::C1222 => Protocol::C1222,
            Token::Gesrtp => Protocol::Gesrtp,
            Token::Rocplus => Protocol::Rocplus,
            Token::Bsap => Protocol::Bsap,
            Token::Knxnetip => Protocol::Knxnetip,
            Token::Rocev2 => Protocol::Rocev2,
            Token::Ipmi => Protocol::Ipmi,
            Token::Twamp => Protocol::Twamp,
            Token::Netconf => Protocol::Netconf,
            Token::Gtpc => Protocol::Gtpc,
            Token::Pfcp => Protocol::Pfcp,
            Token::Diameter => Protocol::Diameter,
            Token::Ngap => Protocol::Ngap,
            Token::S1ap => Protocol::S1ap,
            Token::Mssql => Protocol::Mssql,
            Token::Kafka => Protocol::Kafka,
            Token::Mongodb => Protocol::Mongodb,
            Token::Tns => Protocol::Tns,
            Token::Iscsi => Protocol::Iscsi,
            Token::Nvmetcp => Protocol::Nvmetcp,
            Token::Rtcp => Protocol::Rtcp,
            Token::Turn => Protocol::Turn,
            Token::H323 => Protocol::H323,
            Token::Sccp => Protocol::Sccp,
            Token::Mgcp => Protocol::Mgcp,
            Token::Ocsp => Protocol::Ocsp,
            Token::Portmap => Protocol::Portmap,
            Token::Bittorrent => Protocol::Bittorrent,
            Token::Zabbix => Protocol::Zabbix,
            Token::Dtls => Protocol::Dtls,
            Token::Icap => Protocol::Icap,
            Token::Hsr => Protocol::Hsr,
            Token::Prp => Protocol::Prp,
            Token::Mrp => Protocol::Mrp,
            Token::Epl => Protocol::Epl,
            Token::Sercosiii => Protocol::Sercosiii,
            Token::Gptp => Protocol::Gptp,
            Token::Rtag => Protocol::Rtag,
            Token::Avtp => Protocol::Avtp,
            Token::Mka => Protocol::Mka,
            Token::Efmoam => Protocol::Efmoam,
            Token::Fcoe => Protocol::Fcoe,
            Token::Fip => Protocol::Fip,
            Token::Udld => Protocol::Udld,
            Token::Vtp => Protocol::Vtp,
            Token::Dtp => Protocol::Dtp,
            Token::Lspping => Protocol::Lspping,
            Token::Teredo => Protocol::Teredo,
            Token::Ams => Protocol::Ams,
            Token::Rtps => Protocol::Rtps,
            Token::Dlms => Protocol::Dlms,
            Token::Rgoose => Protocol::Rgoose,
            Token::Pcom => Protocol::Pcom,
            Token::Lon => Protocol::Lon,
            Token::Asterix => Protocol::Asterix,
            Token::Nbss => Protocol::Nbss,
            Token::Nbdgm => Protocol::Nbdgm,
            Token::Smb1 => Protocol::Smb1,
            Token::Collectd => Protocol::Collectd,
            Token::Agentx => Protocol::Agentx,
            Token::Kpasswd => Protocol::Kpasswd,
            Token::M3ua => Protocol::M3ua,
            Token::Smpp => Protocol::Smpp,
            Token::Xnap => Protocol::Xnap,
            Token::F1ap => Protocol::F1ap,
            Token::E1ap => Protocol::E1ap,
            Token::X2ap => Protocol::X2ap,
            Token::Cql => Protocol::Cql,
            Token::Drda => Protocol::Drda,
            Token::P9 => Protocol::P9,
            Token::Isns => Protocol::Isns,
            Token::Srt => Protocol::Srt,
            Token::Proxyproto => Protocol::Proxyproto,
            Token::Slp => Protocol::Slp,
            Token::Zep => Protocol::Zep,
            Token::Matter => Protocol::Matter,
            _ => return None,
        };
        Some(ParsedField::Protocol(proto, (s.start, s.len())))
    })
    .parse_next(input)
}

/// Dispatches directly to the active protocol's combinator parser to prevent cross-protocol shadowing.
pub(crate) fn dispatch_protocol_field<'i, 'a>(
    proto: &Protocol,
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    match proto {
        Protocol::Arp => l2::parse_arp_field(input),
        Protocol::Vlan => l2::parse_vlan_field(input),
        Protocol::Qinq => l2::parse_qinq_field(input),
        Protocol::Mpls => l2::parse_mpls_field(input),
        Protocol::Lldp => l2::parse_lldp_field(input),
        Protocol::Stp => l2::parse_stp_field(input),
        Protocol::Lacp => l2::parse_lacp_field(input),
        Protocol::Eapol => l2::parse_eapol_field(input),
        Protocol::Cdp => l2::parse_cdp_field(input),
        Protocol::Isis => l2::parse_isis_field(input),
        Protocol::Macsec => l2::parse_macsec_field(input),
        Protocol::Pfc => l2::parse_pfc_field(input),
        Protocol::Pppoe => l2::parse_pppoe_field(input),
        Protocol::Nsh => l2::parse_nsh_field(input),
        Protocol::Profinet => l2::parse_profinet_field(input),
        Protocol::Goose => l2::parse_goose_field(input),
        Protocol::Sv => l2::parse_sv_field(input),
        Protocol::Ethercat => l2::parse_ethercat_field(input),
        Protocol::Cfm => l2::parse_cfm_field(input),

        Protocol::Icmp => l3::parse_icmp_field(input),
        Protocol::Ndp => l3::parse_ndp_field(input),
        Protocol::Igmp => l3::parse_igmp_field(input),
        Protocol::Mld => l3::parse_mld_field(input),
        Protocol::Gre => l3::parse_gre_field(input),
        Protocol::Vxlan => l3::parse_vxlan_field(input),
        Protocol::Geneve => l3::parse_geneve_field(input),
        Protocol::Ipsec => l3::parse_ipsec_field(input),
        Protocol::Esp => alt((l3::parse_esp_field, l3::parse_ipsec_field)).parse_next(input),
        Protocol::Ah => alt((l3::parse_ah_field, l3::parse_ipsec_field)).parse_next(input),
        Protocol::Ikev2 => l3::parse_ikev2_scoped_field(input),
        Protocol::Wireguard => l3::parse_wireguard_field(input),
        Protocol::Ospf => l3::parse_ospf_field(input),
        Protocol::Bgp => l3::parse_bgp_field(input),
        Protocol::Rip => l3::parse_rip_field(input),
        Protocol::Vrrp => l3::parse_vrrp_field(input),
        Protocol::Hsrp => l3::parse_hsrp_field(input),
        Protocol::Pim => l3::parse_pim_field(input),
        Protocol::Bfd => l3::parse_bfd_field(input),
        Protocol::Openflow => l3::parse_openflow_field(input),
        Protocol::Ipip => l3::parse_ipip_field(input),
        Protocol::Srv6 => l3::parse_srv6_field(input),
        Protocol::Erspan => l3::parse_erspan_field(input),
        Protocol::Rsvp => l3::parse_rsvp_field(input),
        Protocol::Ldp => l3::parse_ldp_field(input),
        Protocol::Bmp => l3::parse_bmp_field(input),
        Protocol::Rpkirtr => l3::parse_rpkirtr_field(input),
        Protocol::L2tp => l3::parse_l2tp_field(input),
        Protocol::Lisp => l3::parse_lisp_field(input),
        Protocol::Glbp => l3::parse_glbp_field(input),
        Protocol::Gtpu => l3::parse_gtpu_field(input),
        Protocol::Eigrp => l3::parse_eigrp_field(input),
        Protocol::Pcep => l3::parse_pcep_field(input),
        Protocol::Nhrp => l3::parse_nhrp_field(input),
        Protocol::Babel => l3::parse_babel_field(input),
        Protocol::Capwap => l3::parse_capwap_field(input),
        Protocol::Openvpn => l3::parse_openvpn_field(input),

        Protocol::Tcp => l4::parse_tcp_field(input),
        Protocol::Udp => l4::parse_udp_field(input),
        Protocol::Sctp => l4::parse_sctp_field(input),
        Protocol::Dccp => l4::parse_dccp_field(input),
        Protocol::Udplite => l4::parse_udplite_field(input),

        Protocol::Snmp1 | Protocol::Snmp2 | Protocol::Snmp3 => l7::snmp::parse_snmp_field(input),

        Protocol::Amqp => l7::parse_amqp_field(input),
        Protocol::Bacnet => l7::parse_bacnet_field(input),
        Protocol::Coap => l7::parse_coap_field(input),
        Protocol::Dhcp => l7::parse_dhcp_field(input),
        Protocol::Dnp3 => l7::parse_dnp3_field(input),
        Protocol::Dns => l7::parse_dns_field(input),
        Protocol::Ethernetip => l7::parse_ethernetip_field(input),
        Protocol::Ftp => l7::parse_ftp_field(input),
        Protocol::Grpc => l7::parse_grpc_field(input),
        Protocol::Http => l7::parse_http_field(input),
        Protocol::Http2 => l7::parse_http2_field(input),
        Protocol::Imap => l7::parse_imap_field(input),
        Protocol::Ipfix => l7::parse_ipfix_field(input),
        Protocol::Kerberos => l7::parse_kerberos_field(input),
        Protocol::Ldap => l7::parse_ldap_field(input),
        Protocol::Mdns => l7::parse_mdns_field(input),
        Protocol::Memcached => l7::parse_memcached_field(input),
        Protocol::Modbus => l7::parse_modbus_field(input),
        Protocol::Mqtt => l7::parse_mqtt_field(input),
        Protocol::Mysql => l7::parse_mysql_field(input),
        Protocol::Netflow => l7::parse_netflow_field(input),
        Protocol::Nfs => l7::parse_nfs_field(input),
        Protocol::Ntp => l7::parse_ntp_field(input),
        Protocol::Opcua => l7::parse_opcua_field(input),
        Protocol::Pop3 => l7::parse_pop3_field(input),
        Protocol::Postgres => l7::parse_postgres_field(input),
        Protocol::Ptp => l7::parse_ptp_field(input),
        Protocol::Quic => l7::parse_quic_field(input),
        Protocol::Radius => l7::parse_radius_field(input),
        Protocol::Redis => l7::parse_redis_field(input),
        Protocol::Rtp => l7::parse_rtp_field(input),
        Protocol::Rtsp => l7::parse_rtsp_field(input),
        Protocol::S7comm => l7::parse_s7comm_field(input),
        Protocol::Sflow => l7::parse_sflow_field(input),
        Protocol::Sip => l7::parse_sip_field(input),
        Protocol::Smb => l7::parse_smb_field(input),
        Protocol::Smtp => l7::parse_smtp_field(input),
        Protocol::Ssdp => l7::parse_ssdp_field(input),
        Protocol::Ssh => l7::parse_ssh_field(input),
        Protocol::Stun => l7::parse_stun_field(input),
        Protocol::Syslog => l7::parse_syslog_field(input),
        Protocol::Tacacs => l7::parse_tacacs_field(input),
        Protocol::Telnet => l7::parse_telnet_field(input),
        Protocol::Tftp => l7::parse_tftp_field(input),
        Protocol::Tls => l7::parse_tls_field(input),
        Protocol::Websocket => l7::parse_websocket_field(input),
        Protocol::Whois => l7::parse_whois_field(input),
        Protocol::Dcerpc => l7::parse_dcerpc_field(input),
        Protocol::Ntlm => l7::parse_ntlm_field(input),
        Protocol::Rdp => l7::parse_rdp_field(input),
        Protocol::Llmnr => l7::parse_llmnr_field(input),
        Protocol::Nbns => l7::parse_nbns_field(input),
        Protocol::Socks => l7::parse_socks_field(input),
        Protocol::Vnc => l7::parse_vnc_field(input),
        Protocol::Doh => l7::parse_doh_field(input),
        Protocol::Wsdiscovery => l7::parse_wsdiscovery_field(input),
        Protocol::Irc => l7::parse_irc_field(input),
        Protocol::Iec104 => l7::parse_iec104_field(input),
        Protocol::Mms => l7::parse_mms_field(input),
        Protocol::S7commplus => l7::parse_s7commplus_field(input),
        Protocol::Synchrophasor => l7::parse_synchrophasor_field(input),
        Protocol::Hartip => l7::parse_hartip_field(input),
        Protocol::Fins => l7::parse_fins_field(input),
        Protocol::Melsec => l7::parse_melsec_field(input),
        Protocol::Someip => l7::parse_someip_field(input),
        Protocol::Doip => l7::parse_doip_field(input),
        Protocol::C1222 => l7::parse_c1222_field(input),
        Protocol::Gesrtp => l7::parse_gesrtp_field(input),
        Protocol::Rocplus => l7::parse_rocplus_field(input),
        Protocol::Bsap => l7::parse_bsap_field(input),
        Protocol::Knxnetip => l7::parse_knxnetip_field(input),
        Protocol::Rocev2 => l7::parse_rocev2_field(input),
        Protocol::Ipmi => l7::parse_ipmi_field(input),
        Protocol::Twamp => l7::parse_twamp_field(input),
        Protocol::Netconf => l7::parse_netconf_field(input),
        Protocol::Gtpc => l7::parse_gtpc_field(input),
        Protocol::Pfcp => l7::parse_pfcp_field(input),
        Protocol::Diameter => l7::parse_diameter_field(input),
        Protocol::Ngap => l7::parse_ngap_field(input),
        Protocol::S1ap => l7::parse_s1ap_field(input),
        Protocol::Mssql => l7::parse_mssql_field(input),
        Protocol::Kafka => l7::parse_kafka_field(input),
        Protocol::Mongodb => l7::parse_mongodb_field(input),
        Protocol::Tns => l7::parse_tns_field(input),
        Protocol::Iscsi => l7::parse_iscsi_field(input),
        Protocol::Nvmetcp => l7::parse_nvmetcp_field(input),
        Protocol::Rtcp => l7::parse_rtcp_field(input),
        Protocol::Turn => l7::parse_turn_field(input),
        Protocol::H323 => l7::parse_h323_field(input),
        Protocol::Sccp => l7::parse_sccp_field(input),
        Protocol::Mgcp => l7::parse_mgcp_field(input),
        Protocol::Ocsp => l7::parse_ocsp_field(input),
        Protocol::Portmap => l7::parse_portmap_field(input),
        Protocol::Bittorrent => l7::parse_bittorrent_field(input),
        Protocol::Zabbix => l7::parse_zabbix_field(input),
        Protocol::Dtls => l7::parse_dtls_field(input),
        Protocol::Icap => l7::parse_icap_field(input),
        Protocol::Hsr => l2::parse_hsr_field(input),
        Protocol::Prp => l2::parse_prp_field(input),
        Protocol::Mrp => l2::parse_mrp_field(input),
        Protocol::Epl => l2::parse_epl_field(input),
        Protocol::Sercosiii => l2::parse_sercosiii_field(input),
        Protocol::Gptp => l2::parse_gptp_field(input),
        Protocol::Rtag => l2::parse_rtag_field(input),
        Protocol::Avtp => l2::parse_avtp_field(input),
        Protocol::Mka => l2::parse_mka_field(input),
        Protocol::Efmoam => l2::parse_efmoam_field(input),
        Protocol::Fcoe => l2::parse_fcoe_field(input),
        Protocol::Fip => l2::parse_fip_field(input),
        Protocol::Udld => l2::parse_udld_field(input),
        Protocol::Vtp => l2::parse_vtp_field(input),
        Protocol::Dtp => l2::parse_dtp_field(input),
        Protocol::Lspping => l3::parse_lspping_field(input),
        Protocol::Teredo => l3::parse_teredo_field(input),
        Protocol::Ams => l7::parse_ams_field(input),
        Protocol::Rtps => l7::parse_rtps_field(input),
        Protocol::Dlms => l7::parse_dlms_field(input),
        Protocol::Rgoose => l7::parse_rgoose_field(input),
        Protocol::Pcom => l7::parse_pcom_field(input),
        Protocol::Lon => l7::parse_lon_field(input),
        Protocol::Asterix => l7::parse_asterix_field(input),
        Protocol::Nbss => l7::parse_nbss_field(input),
        Protocol::Nbdgm => l7::parse_nbdgm_field(input),
        Protocol::Smb1 => l7::parse_smb1_field(input),
        Protocol::Collectd => l7::parse_collectd_field(input),
        Protocol::Agentx => l7::parse_agentx_field(input),
        Protocol::Kpasswd => l7::parse_kpasswd_field(input),
        Protocol::M3ua => l7::parse_m3ua_field(input),
        Protocol::Smpp => l7::parse_smpp_field(input),
        Protocol::Xnap => l7::parse_xnap_field(input),
        Protocol::F1ap => l7::parse_f1ap_field(input),
        Protocol::E1ap => l7::parse_e1ap_field(input),
        Protocol::X2ap => l7::parse_x2ap_field(input),
        Protocol::Cql => l7::parse_cql_field(input),
        Protocol::Drda => l7::parse_drda_field(input),
        Protocol::P9 => l7::parse_p9_field(input),
        Protocol::Isns => l7::parse_isns_field(input),
        Protocol::Srt => l7::parse_srt_field(input),
        Protocol::Proxyproto => l7::parse_proxyproto_field(input),
        Protocol::Slp => l7::parse_slp_field(input),
        Protocol::Zep => l7::parse_zep_field(input),
        Protocol::Matter => l7::parse_matter_field(input),
    }
}

/// Fallback parser across all L2, L3, L4, and L7 protocol and field parsers.
///
/// Legacy parsers run before extended protocol combinators so protocol-scoped `cut_err` modifiers
/// inside extended leaf modules cannot shadow pre-protocol fields on legacy statements.
pub(crate) fn parse_fallback_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        l2::parse_legacy_l2_field,
        l3::parse_legacy_l3_field,
        l4::parse_l4_field,
        l7::parse_legacy_l7_field,
        l2::parse_ext_l2_field,
        l3::parse_ext_l3_field,
        l7::parse_ext_l7_field,
    ))
    .parse_next(input)
}
