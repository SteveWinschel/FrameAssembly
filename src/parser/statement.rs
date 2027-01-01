//! Frame statement parser, field state accumulator, and [`FrameStatement`] synthesizer.
//!
//! This module implements [`FrameBuilder`] (including [`FrameBuilder::has_explicit_protocol`] and
//! [`FrameBuilder::finish`]) and [`parse_frame_statement`], which parse a single directional
//! packet transmission statement (`<caller> -> <callee> <protocol> [modifiers...]`) inside a
//! `flow` or `compile` block. It maintains protocol-scoped field dispatch via
//! [`parse_protocol_keyword`] and [`dispatch_protocol_field`] so shared modifier tokens resolve
//! cleanly to the active protocol, tracks duplicate modifiers and deferred numeric bounds,
//! resolves default transport and encapsulation protocols, and constructs the final strongly typed
//! [`FrameStatement`] AST node across all 206 supported protocols.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;
use std::collections::HashSet;

use winnow::ModalResult as PResult;
use winnow::combinator::cut_err;
use winnow::error::ErrMode;
use winnow::prelude::*;

use crate::ast::*;
use crate::lexer::Token;

use super::fields::{
    dispatch_protocol_field, parse_fallback_field, parse_protocol_keyword, parse_universal_field,
};
use super::{ParsedField, Stream, parse_direction, parse_spanned_ident};

/// Raw MPLS label stack entry `(label, exp, bos, ttl, span)`.
type RawMplsEntry = (u32, Option<u8>, Option<u8>, Option<u8>, (usize, usize));

/// Accumulator state for constructing a [`FrameStatement`] from parsed modifier fields.
pub(crate) struct FrameBuilder<'a> {
    /// Active protocol for the statement.
    pub(crate) protocol: Option<Protocol>,
    /// TCP flags list.
    pub(crate) flags: Vec<TcpFlag>,
    /// TCP / ICMP / IPsec / SCTP sequence number.
    pub(crate) seq: Option<u32>,
    /// TCP acknowledgment number.
    pub(crate) ack_num: Option<u32>,
    /// TCP window size.
    pub(crate) win: Option<u16>,
    /// Decoded string payload.
    pub(crate) payload: Option<String>,
    /// Decoded raw byte payload (preserving `\x80`..`\xff` as raw octets).
    pub(crate) payload_bytes: Option<Vec<u8>>,
    /// Decoded binary hex payload.
    pub(crate) hex_payload: Option<Vec<u8>>,
    /// Optional per-frame PCAPNG comment (`comment <str>`).
    pub(crate) comment: Option<String>,
    /// Inter-packet delay in nanoseconds.
    pub(crate) wait: Option<u64>,
    /// Optional packet-level source IP override (distinct from payload `srcip` modifiers).
    pub(crate) src_ip_override: Option<IpAddr>,
    /// Optional packet-level destination IP override (distinct from payload `dstip` modifiers).
    pub(crate) dst_ip_override: Option<IpAddr>,
    /// Whether `wait random` was specified on this statement.
    pub(crate) wait_random: bool,
    /// Whether `payload random` was specified on this statement.
    pub(crate) payload_random: bool,
    /// Symbolic parameter, `random`, and inclusive range bindings attached to modifier slots.
    pub(crate) bindings: Vec<FieldBinding<'a>>,
    /// Optional dynamic `protocol` parameter name supplying the statement protocol keyword.
    pub(crate) protocol_param: Option<&'a str>,
    /// Optional dynamic `transport <param>` parameter name.
    pub(crate) transport_param: Option<&'a str>,
    /// Source port override.
    pub(crate) src_port: Option<u16>,
    /// Destination port override.
    pub(crate) dst_port: Option<u16>,
    /// SNMPv1/v2c community string.
    pub(crate) community: Option<&'a str>,
    /// SNMPv3 / RADIUS / TACACS+ user string.
    pub(crate) user: Option<&'a str>,
    /// SNMP OID string.
    pub(crate) oid: Option<&'a str>,
    /// SNMP system uptime.
    pub(crate) sys_up_time: Option<u32>,
    /// SNMP PDU type.
    pub(crate) pdu_type: Option<SnmpPduType>,
    /// SNMPv1 enterprise OID.
    pub(crate) enterprise: Option<&'a str>,
    /// SNMPv1 agent IP.
    pub(crate) agent_ip: Option<IpAddr>,
    /// SNMPv1 generic trap ID.
    pub(crate) gen_trap: Option<u32>,
    /// SNMPv1 specific trap ID.
    pub(crate) spec_trap: Option<u32>,
    /// SNMPv3 engine ID.
    pub(crate) engine_id: Option<&'a str>,
    /// SNMPv3 engine boots.
    pub(crate) engine_boots: Option<u32>,
    /// SNMPv3 engine time.
    pub(crate) engine_time: Option<u32>,
    /// SNMPv3 context name.
    pub(crate) context_name: Option<&'a str>,
    /// SNMPv3 authentication type and passphrase.
    pub(crate) auth: Option<(SnmpAuthType, &'a str)>,
    /// SNMPv3 privacy type and passphrase.
    pub(crate) priv_param: Option<(SnmpPrivType, &'a str)>,
    /// SNMP variable bindings list.
    pub(crate) varbinds: Vec<VarBindAst<'a>>,
    /// SNMPv2c/v3 non-repeaters count.
    pub(crate) non_repeaters: Option<u32>,
    /// SNMPv2c/v3 max-repetitions count.
    pub(crate) max_repetitions: Option<u32>,
    /// SNMPv2c/v3 request ID.
    pub(crate) req_id: Option<u32>,
    /// Raw VLAN ID and span.
    pub(crate) vlan_val: Option<(u32, (usize, usize))>,
    /// Raw DSCP value and span.
    pub(crate) dscp_val: Option<(u32, (usize, usize))>,
    /// Raw ECN value and span.
    pub(crate) ecn_val: Option<(u32, (usize, usize))>,
    /// Raw TTL value and span.
    pub(crate) ttl_val: Option<(u32, (usize, usize))>,
    /// Raw IPv6 Flow Label and span.
    pub(crate) flowlabel_val: Option<(u32, (usize, usize))>,
    /// Raw 802.1p PCP and span.
    pub(crate) pcp_val: Option<(u8, (usize, usize))>,
    /// Raw 802.1Q DEI and span.
    pub(crate) dei_val: Option<(u8, (usize, usize))>,
    /// Raw 802.1ad QinQ outer VLAN ID and span.
    pub(crate) qinq_val: Option<(u16, (usize, usize))>,
    /// Raw 802.1ad QinQ inner VLAN ID and span.
    pub(crate) inner_vlan_val: Option<(u16, (usize, usize))>,
    /// Raw MPLS label stack entries `(label, exp, bos, ttl, span)`.
    pub(crate) mpls_entries: Vec<RawMplsEntry>,
    /// Append valid Ethernet FCS trailer (`fcs`).
    pub(crate) fcs: bool,
    /// Append corrupted Ethernet FCS trailer (`badfcs`).
    pub(crate) bad_fcs: bool,
    /// Raw source MAC and span.
    pub(crate) src_mac_val: Option<([u8; 6], (usize, usize))>,
    /// Raw destination MAC and span.
    pub(crate) dst_mac_val: Option<([u8; 6], (usize, usize))>,
    /// Raw EtherType override and span.
    pub(crate) ethertype_val: Option<(u16, (usize, usize))>,
    /// Raw IPv4 16-bit / IPv6 32-bit Identification and span.
    pub(crate) ipid_val: Option<(u32, (usize, usize))>,
    /// IPv4 Don't Fragment flag.
    pub(crate) df_val: bool,
    /// IPv4 More Fragments flag.
    pub(crate) mf_val: bool,
    /// Raw IPv4 Fragment Offset and span.
    pub(crate) frag_offset_val: Option<(u16, (usize, usize))>,
    /// IPv4/IPv6 Router Alert flag.
    pub(crate) router_alert: bool,
    /// Corrupt IPv4 header checksum flag.
    pub(crate) bad_ip_checksum: bool,
    /// Explicit L4 transport protocol override.
    pub(crate) transport_val: Option<TransportProto>,
    /// Corrupt L4 checksum flag.
    pub(crate) bad_checksum: bool,
    /// Zero UDP checksum flag.
    pub(crate) no_checksum: bool,
    /// Raw TCP Urgent pointer and span.
    pub(crate) urgent_val: Option<(u16, (usize, usize))>,
    /// Raw TCP MSS option and span.
    pub(crate) mss_val: Option<(u16, (usize, usize))>,
    /// Raw TCP Window Scale option and span.
    pub(crate) wscale_val: Option<(u8, (usize, usize))>,
    /// TCP SACK Permitted option flag.
    pub(crate) sack_perm_val: bool,
    /// TCP SACK blocks `(left, right)`.
    pub(crate) sack_blocks: Vec<(u32, u32)>,
    /// Raw TCP TSval option and span.
    pub(crate) tsval_val: Option<(u32, (usize, usize))>,
    /// Raw TCP TSecr option and span.
    pub(crate) tsecr_val: Option<(u32, (usize, usize))>,
    /// TCP MD5 digest bytes (`tcpmd5 <hex>`).
    pub(crate) tcp_md5: Option<Vec<u8>>,
    /// TCP Fast Open cookie bytes (`tfo <hex>`).
    pub(crate) tfo: Option<Vec<u8>>,
    /// TCP Authentication Option payload bytes (`tcpao <hex>`).
    pub(crate) tcp_ao: Option<Vec<u8>>,
    /// Multipath TCP option payload bytes (`mptcp <hex>`).
    pub(crate) mptcp: Option<Vec<u8>>,
    /// DCCP specification fields.
    pub(crate) dccp_spec: DccpSpec,
    /// UDP-Lite specification fields.
    pub(crate) udplite_spec: UdpliteSpec,
    /// Raw SCTP Verification Tag and span.
    pub(crate) vtag_val: Option<(u32, (usize, usize))>,
    /// Raw SCTP Stream ID and span.
    pub(crate) stream_val: Option<(u16, (usize, usize))>,
    /// Raw SCTP Stream Sequence Number and span.
    pub(crate) ssn_val: Option<(u16, (usize, usize))>,
    /// Raw SCTP Payload Protocol Identifier and span.
    pub(crate) ppid_val: Option<(u32, (usize, usize))>,
    /// Raw SCTP Chunk type and span.
    pub(crate) chunk_val: Option<(String, (usize, usize))>,
    /// ARP operation code.
    pub(crate) arp_opcode: Option<ArpOpcode>,
    /// Gratuitous ARP flag.
    pub(crate) is_gratuitous: bool,
    /// ARP Sender Hardware Address.
    pub(crate) sha: Option<[u8; 6]>,
    /// ARP Sender Protocol Address.
    pub(crate) spa: Option<IpAddr>,
    /// ARP Target Hardware Address.
    pub(crate) tha: Option<[u8; 6]>,
    /// ARP Target Protocol Address.
    pub(crate) tpa: Option<IpAddr>,
    /// LLDP Chassis ID.
    pub(crate) chassis_id: Option<&'a str>,
    /// LLDP Port ID string.
    pub(crate) port_id_str: Option<&'a str>,
    /// LLDP System Name.
    pub(crate) sysname: Option<&'a str>,
    /// LLDP System Description.
    pub(crate) sysdesc: Option<&'a str>,
    /// LLDP Management Address IP (`addr <ip>`).
    pub(crate) lldp_addr: Option<IpAddr>,
    /// STP Root Bridge ID.
    pub(crate) root_id: Option<&'a str>,
    /// STP Bridge ID.
    pub(crate) bridge_id: Option<&'a str>,
    /// STP numeric Port ID.
    pub(crate) port_id_u16: Option<u16>,
    /// STP Root Path Cost.
    pub(crate) stp_cost: Option<u32>,
    /// STP Max Age.
    pub(crate) max_age: Option<u16>,
    /// STP Hello Time.
    pub(crate) hello_time: Option<u16>,
    /// STP Forward Delay.
    pub(crate) forward_delay: Option<u16>,
    /// RSTP mode flag.
    pub(crate) is_rstp: bool,
    /// STP BPDU flags byte.
    pub(crate) stp_flags: Option<u8>,
    /// LACP Actor System MAC.
    pub(crate) actor_sys: Option<[u8; 6]>,
    /// LACP Actor Key.
    pub(crate) actor_key: Option<u16>,
    /// LACP Actor Port.
    pub(crate) actor_port: Option<u16>,
    /// LACP Partner System MAC.
    pub(crate) partner_sys: Option<[u8; 6]>,
    /// LACP Partner Key.
    pub(crate) partner_key: Option<u16>,
    /// LACP Partner Port.
    pub(crate) partner_port: Option<u16>,
    /// LACP Actor State byte.
    pub(crate) actor_state: Option<u8>,
    /// LACP Partner State byte.
    pub(crate) partner_state: Option<u8>,
    /// Protocol version byte (EAPOL, IGMP, VRRP, OpenFlow).
    pub(crate) version_byte: Option<u8>,
    /// EAPOL packet type.
    pub(crate) eapol_type: Option<EapolType>,
    /// EAP code byte.
    pub(crate) eap_code: Option<u8>,
    /// EAP identifier byte.
    pub(crate) eap_id: Option<u8>,
    /// EAP authentication method byte.
    pub(crate) eap_method: Option<u8>,
    /// EAP identity string.
    pub(crate) identity_str: Option<&'a str>,
    /// ICMP message type choice.
    pub(crate) icmp_type_choice: Option<IcmpTypeChoice>,
    /// ICMP numeric type override.
    pub(crate) icmp_type_val: Option<u8>,
    /// ICMP numeric code override.
    pub(crate) icmp_code_val: Option<u8>,
    /// ICMP echo identifier.
    pub(crate) icmp_id_val: Option<u16>,
    /// ICMP redirect gateway IP.
    pub(crate) gateway_ip: Option<IpAddr>,
    /// NDP message type.
    pub(crate) ndp_type: Option<NdpType>,
    /// NDP target IPv6 address.
    pub(crate) target_ip: Option<IpAddr>,
    /// NDP source link-layer address MAC.
    pub(crate) slla_mac: Option<[u8; 6]>,
    /// NDP target link-layer address MAC.
    pub(crate) tlla_mac: Option<[u8; 6]>,
    /// NDP router lifetime.
    pub(crate) router_lifetime: Option<u16>,
    /// IGMP message type.
    pub(crate) igmp_type: Option<IgmpType>,
    /// IGMP / PIM multicast group IP.
    pub(crate) group_ip: Option<IpAddr>,
    /// IGMP max response time.
    pub(crate) max_resp: Option<u8>,
    /// MLD message type.
    pub(crate) mld_type: Option<MldType>,
    /// MLD multicast IPv6 address.
    pub(crate) multicast_addr: Option<IpAddr>,
    /// MLD max response delay.
    pub(crate) max_resp_delay: Option<u16>,
    /// GRE key value.
    pub(crate) gre_key: Option<u32>,
    /// GRE sequence number.
    pub(crate) gre_seq: Option<u32>,
    /// GRE encapsulated protocol EtherType.
    pub(crate) gre_proto: Option<u16>,
    /// GRE checksum present flag.
    pub(crate) gre_checksum: bool,
    /// VXLAN / GENEVE Virtual Network Identifier.
    pub(crate) vni_val: Option<u32>,
    /// GENEVE option class.
    pub(crate) opt_class: Option<u16>,
    /// GENEVE option type.
    pub(crate) opt_type: Option<u8>,
    /// GENEVE inner protocol EtherType.
    pub(crate) protocol_type: Option<u16>,
    /// IPsec ESP/AH Security Parameters Index.
    pub(crate) spi_val: Option<u32>,
    /// IPsec ESP Initialization Vector bytes.
    pub(crate) iv_val: Option<Vec<u8>>,
    /// IPsec ESP/AH Integrity Check Value bytes.
    pub(crate) icv_val: Option<Vec<u8>>,
    /// IPsec / IPv6 Next Header protocol number.
    pub(crate) next_header_val: Option<u8>,
    /// IKEv2 Initiator SPI.
    pub(crate) initiator_spi: Option<u64>,
    /// IKEv2 Responder SPI.
    pub(crate) responder_spi: Option<u64>,
    /// IKEv2 Exchange mode.
    pub(crate) ike_exchange: Option<IkeExchange>,
    /// IKEv2 Message ID.
    pub(crate) ike_msgid: Option<u32>,
    /// IKEv2 header flags byte.
    pub(crate) ike_flags: Option<u8>,
    /// IKEv2 Next Payload type byte.
    pub(crate) next_payload: Option<u8>,
    /// WireGuard message type.
    pub(crate) wireguard_type: Option<WireguardType>,
    /// WireGuard sender index.
    pub(crate) wg_sender: Option<u32>,
    /// WireGuard receiver index.
    pub(crate) wg_receiver: Option<u32>,
    /// WireGuard packet counter.
    pub(crate) wg_counter: Option<u64>,
    /// OSPF packet type.
    pub(crate) ospf_type: Option<OspfType>,
    /// OSPF Router ID.
    pub(crate) router_id_ip: Option<IpAddr>,
    /// OSPF Area ID.
    pub(crate) area_id_val: Option<u32>,
    /// OSPF Hello interval.
    pub(crate) hello_interval: Option<u16>,
    /// OSPF Router Dead interval.
    pub(crate) dead_interval: Option<u32>,
    /// OSPF / VRRP / HSRP / OpenFlow priority value and span.
    pub(crate) priority_val: Option<(u16, (usize, usize))>,
    /// BGP message type.
    pub(crate) bgp_type: Option<BgpType>,
    /// BGP Autonomous System Number.
    pub(crate) asn_val: Option<u32>,
    /// BGP / PIM / HSRP Hold Time and span.
    pub(crate) holdtime_val: Option<(u16, (usize, usize))>,
    /// BGP Identifier IP.
    pub(crate) bgpid_ip: Option<IpAddr>,
    /// BGP CIDR prefix string.
    pub(crate) prefix_str: Option<&'a str>,
    /// BGP / RIP Next Hop IP.
    pub(crate) nexthop_ip: Option<IpAddr>,
    /// BGP withdrawn CIDR prefix (`withdraw "<cidr>"`).
    pub(crate) bgp_withdraw: Option<&'a str>,
    /// BGP community tags and spans (`community "<asn:val>"`).
    pub(crate) bgp_communities: Vec<(&'a str, (usize, usize))>,
    /// RIP command type.
    pub(crate) rip_cmd: Option<RipCommand>,
    /// RIP route prefix IP.
    pub(crate) rip_prefix: Option<IpAddr>,
    /// RIP hop count metric.
    pub(crate) rip_metric: Option<u32>,
    /// RIP route tag.
    pub(crate) rip_tag: Option<u16>,
    /// VRRP Virtual Router ID.
    pub(crate) vrid_val: Option<u8>,
    /// VRRP Advertisement Interval.
    pub(crate) adv_int_val: Option<u16>,
    /// VRRP / HSRP Virtual IP.
    pub(crate) vip_ip: Option<IpAddr>,
    /// HSRP router state.
    pub(crate) hsrp_state: Option<u8>,
    /// HSRP standby group number.
    pub(crate) hsrp_group: Option<u8>,
    /// HSRP authentication string.
    pub(crate) hsrp_auth: Option<&'a str>,
    /// HSRP hello time.
    pub(crate) hsrp_hellotime: Option<u8>,
    /// Raw `hellotime` value and span for HSRP semantic range validation (`0..=255`).
    pub(crate) raw_hellotime: Option<(u16, (usize, usize))>,
    /// PIM Hello message flag.
    pub(crate) pim_is_hello: bool,
    /// PIM Join/Prune message flag.
    pub(crate) pim_is_join_prune: bool,
    /// PIM Register message flag.
    pub(crate) pim_is_register: bool,
    /// PIM multicast source IP.
    pub(crate) pim_source: Option<IpAddr>,
    /// PIM Rendezvous Point IP.
    pub(crate) pim_rp: Option<IpAddr>,
    /// PIM Designated Router priority.
    pub(crate) pim_dr_priority: Option<u32>,
    /// BFD session state.
    pub(crate) bfd_state: Option<u8>,
    /// BFD diagnostic code.
    pub(crate) bfd_diag: Option<u8>,
    /// BFD My Discriminator.
    pub(crate) bfd_my_disc: Option<u32>,
    /// BFD Your Discriminator.
    pub(crate) bfd_your_disc: Option<u32>,
    /// BFD Desired Min TX Interval.
    pub(crate) bfd_min_tx: Option<u32>,
    /// BFD Required Min RX Interval.
    pub(crate) bfd_min_rx: Option<u32>,
    /// BFD Detect Multiplier.
    pub(crate) bfd_mult: Option<u8>,
    /// Seamless BFD (RFC 7880) flag.
    pub(crate) bfd_sbfd: bool,
    /// Explicit BFD/S-BFD flags byte.
    pub(crate) bfd_flags: Option<u8>,
    /// OpenFlow message type.
    pub(crate) openflow_type: Option<OpenflowType>,
    /// OpenFlow Transaction ID.
    pub(crate) of_xid: Option<u32>,
    /// OpenFlow Datapath ID.
    pub(crate) of_dpid: Option<u64>,
    /// OpenFlow Table ID.
    pub(crate) of_table_id: Option<u8>,
    /// OpenFlow flow priority.
    pub(crate) of_priority: Option<u16>,
    /// DNS / mDNS specification.
    pub(crate) dns_spec: DnsSpec<'a>,
    /// DHCP / DHCPv6 specification.
    pub(crate) dhcp_spec: DhcpSpec<'a>,
    /// NTP specification.
    pub(crate) ntp_spec: NtpSpec<'a>,
    /// PTP specification.
    pub(crate) ptp_spec: PtpSpec<'a>,
    /// RADIUS specification.
    pub(crate) radius_spec: RadiusSpec<'a>,
    /// TACACS+ specification.
    pub(crate) tacacs_spec: TacacsSpec<'a>,
    /// Syslog specification.
    pub(crate) syslog_spec: SyslogSpec<'a>,
    /// NetFlow specification.
    pub(crate) netflow_spec: NetflowSpec<'a>,
    /// IPFIX specification.
    pub(crate) ipfix_spec: IpfixSpec<'a>,
    /// sFlow specification.
    pub(crate) sflow_spec: SflowSpec<'a>,
    /// TFTP specification.
    pub(crate) tftp_spec: TftpSpec<'a>,
    /// FTP specification.
    pub(crate) ftp_spec: FtpSpec<'a>,
    /// SSH specification.
    pub(crate) ssh_spec: SshSpec<'a>,
    /// Telnet specification.
    pub(crate) telnet_spec: TelnetSpec<'a>,
    /// HTTP/1.1 specification.
    pub(crate) http_spec: HttpSpec<'a>,
    /// HTTP/2 specification.
    pub(crate) http2_spec: Http2Spec<'a>,
    /// gRPC specification.
    pub(crate) grpc_spec: GrpcSpec<'a>,
    /// WebSocket specification.
    pub(crate) websocket_spec: WebsocketSpec<'a>,
    /// TLS specification.
    pub(crate) tls_spec: TlsSpec<'a>,
    /// QUIC specification.
    pub(crate) quic_spec: QuicSpec<'a>,
    /// STUN specification.
    pub(crate) stun_spec: StunSpec<'a>,
    /// SIP specification.
    pub(crate) sip_spec: SipSpec<'a>,
    /// RTP specification.
    pub(crate) rtp_spec: RtpSpec<'a>,
    /// RTSP specification.
    pub(crate) rtsp_spec: RtspSpec<'a>,
    /// SMTP specification.
    pub(crate) smtp_spec: SmtpSpec<'a>,
    /// IMAP specification.
    pub(crate) imap_spec: ImapSpec<'a>,
    /// POP3 specification.
    pub(crate) pop3_spec: Pop3Spec<'a>,
    /// Kerberos specification.
    pub(crate) kerberos_spec: KerberosSpec<'a>,
    /// LDAP specification.
    pub(crate) ldap_spec: LdapSpec<'a>,
    /// SMB2/3 specification.
    pub(crate) smb_spec: SmbSpec<'a>,
    /// NFSv4 specification.
    pub(crate) nfs_spec: NfsSpec<'a>,
    /// Redis RESP specification.
    pub(crate) redis_spec: RedisSpec<'a>,
    /// Memcached specification.
    pub(crate) memcached_spec: MemcachedSpec<'a>,
    /// MySQL specification.
    pub(crate) mysql_spec: MysqlSpec<'a>,
    /// PostgreSQL specification.
    pub(crate) postgres_spec: PostgresSpec<'a>,
    /// MQTT specification.
    pub(crate) mqtt_spec: MqttSpec<'a>,
    /// CoAP specification.
    pub(crate) coap_spec: CoapSpec<'a>,
    /// AMQP specification.
    pub(crate) amqp_spec: AmqpSpec<'a>,
    /// SSDP specification.
    pub(crate) ssdp_spec: SsdpSpec<'a>,
    /// WHOIS specification.
    pub(crate) whois_spec: WhoisSpec<'a>,
    /// Modbus TCP specification.
    pub(crate) modbus_spec: ModbusSpec<'a>,
    /// BACnet/IP specification.
    pub(crate) bacnet_spec: BacnetSpec<'a>,
    /// DNP3 specification.
    pub(crate) dnp3_spec: DNP3SpecAlias<'a>,
    /// S7comm specification.
    pub(crate) s7comm_spec: S7commSpec<'a>,
    /// EtherNet/IP specification.
    pub(crate) ethernetip_spec: EthernetipSpec<'a>,
    /// OPC UA specification.
    pub(crate) opcua_spec: OpcuaSpec<'a>,
    /// Cisco Discovery Protocol (`cdp`) specification.
    pub(crate) cdp_spec: CdpSpec<'a>,
    /// IS-IS (`isis`) specification.
    pub(crate) isis_spec: IsisSpec<'a>,
    /// MACsec (`macsec`) specification.
    pub(crate) macsec_spec: MacsecSpec,
    /// IEEE 802.1Qbb PFC (`pfc`) specification.
    pub(crate) pfc_spec: PfcSpec,
    /// PPPoE (`pppoe`) specification.
    pub(crate) pppoe_spec: PppoeSpec<'a>,
    /// Network Service Header (`nsh`) specification.
    pub(crate) nsh_spec: NshSpec,
    /// PROFINET IO (`profinet`) specification.
    pub(crate) profinet_spec: ProfinetSpec<'a>,
    /// IEC 61850 GOOSE (`goose`) specification.
    pub(crate) goose_spec: GooseSpec<'a>,
    /// IEC 61850 Sampled Values (`sv`) specification.
    pub(crate) sv_spec: SvSpec<'a>,
    /// EtherCAT (`ethercat`) specification.
    pub(crate) ethercat_spec: EthercatSpec<'a>,
    /// IP-in-IP (`ipip`) specification.
    pub(crate) ipip_spec: IpipSpec<'a>,
    /// Segment Routing over IPv6 (`srv6`) specification.
    pub(crate) srv6_spec: Srv6Spec<'a>,
    /// ERSPAN (`erspan`) specification.
    pub(crate) erspan_spec: ErspanSpec<'a>,
    /// RSVP / RSVP-TE (`rsvp`) specification.
    pub(crate) rsvp_spec: RsvpSpec<'a>,
    /// Label Distribution Protocol (`ldp`) specification.
    pub(crate) ldp_spec: LdpSpec<'a>,
    /// BGP Monitoring Protocol (`bmp`) specification.
    pub(crate) bmp_spec: BmpSpec<'a>,
    /// RPKI-to-Router (`rpkirtr`) specification.
    pub(crate) rpkirtr_spec: RpkirtrSpec<'a>,
    /// Layer 2 Tunneling Protocol (`l2tp`) specification.
    pub(crate) l2tp_spec: L2tpSpec<'a>,
    /// LISP (`lisp`) specification.
    pub(crate) lisp_spec: LispSpec<'a>,
    /// Cisco GLBP (`glbp`) specification.
    pub(crate) glbp_spec: GlbpSpec<'a>,
    /// GTPv1-U (`gtpu`) specification.
    pub(crate) gtpu_spec: GtpuSpec<'a>,
    /// DCE/RPC (`dcerpc`) specification.
    pub(crate) dcerpc_spec: DcerpcSpec<'a>,
    /// NTLM / HTTP-NTLM (`ntlm`) specification.
    pub(crate) ntlm_spec: NtlmSpec<'a>,
    /// RDP / X.224 (`rdp`) specification.
    pub(crate) rdp_spec: RdpSpec<'a>,
    /// LLMNR (`llmnr`) specification.
    pub(crate) llmnr_spec: LlmnrSpec<'a>,
    /// NetBIOS Name Service (`nbns`) specification.
    pub(crate) nbns_spec: NbnsSpec<'a>,
    /// SOCKS4/5 (`socks`) specification.
    pub(crate) socks_spec: SocksSpec<'a>,
    /// VNC / RFB (`vnc`) specification.
    pub(crate) vnc_spec: VncSpec<'a>,
    /// DNS over HTTPS (`doh`) specification.
    pub(crate) doh_spec: DohSpec<'a>,
    /// WS-Discovery (`wsdiscovery`) specification.
    pub(crate) wsdiscovery_spec: WsdiscoverySpec<'a>,
    /// IRC (`irc`) specification.
    pub(crate) irc_spec: IrcSpec<'a>,
    /// IEC 60870-5-104 (`iec104`) specification.
    pub(crate) iec104_spec: Iec104Spec<'a>,
    /// ISO 9506 / IEC 61850 MMS (`mms`) specification.
    pub(crate) mms_spec: MmsSpec<'a>,
    /// Siemens S7commPlus (`s7commplus`) specification.
    pub(crate) s7commplus_spec: S7commplusSpec<'a>,
    /// IEEE C37.118 Synchrophasor (`synchrophasor`) specification.
    pub(crate) synchrophasor_spec: SynchrophasorSpec<'a>,
    /// HART-IP (`hartip`) specification.
    pub(crate) hartip_spec: HartipSpec<'a>,
    /// Omron FINS (`fins`) specification.
    pub(crate) fins_spec: FinsSpec<'a>,
    /// Mitsubishi MELSEC MC (`melsec`) specification.
    pub(crate) melsec_spec: MelsecSpec<'a>,
    /// AUTOSAR SOME/IP (`someip`) specification.
    pub(crate) someip_spec: SomeipSpec<'a>,
    /// ISO 13400 DoIP (`doip`) specification.
    pub(crate) doip_spec: DoipSpec<'a>,
    /// ANSI C12.22 (`c1222`) specification.
    pub(crate) c1222_spec: C1222Spec<'a>,
    /// GE-SRTP (`gesrtp`) specification.
    pub(crate) gesrtp_spec: GesrtpSpec<'a>,
    /// Emerson ROC Plus (`rocplus`) specification.
    pub(crate) rocplus_spec: RocplusSpec<'a>,
    /// Bristol BSAP (`bsap`) specification.
    pub(crate) bsap_spec: BsapSpec<'a>,
    /// KNXnet/IP (`knxnetip`) specification.
    pub(crate) knxnetip_spec: KnxnetipSpec<'a>,
    /// RDMA over Converged Ethernet v2 (`rocev2`) specification.
    pub(crate) rocev2_spec: Rocev2Spec<'a>,
    /// IPMI / RMCP+ (`ipmi`) specification.
    pub(crate) ipmi_spec: IpmiSpec<'a>,
    /// TWAMP (`twamp`) specification.
    pub(crate) twamp_spec: TwampSpec<'a>,
    /// NETCONF (`netconf`) specification.
    pub(crate) netconf_spec: NetconfSpec<'a>,
    /// GTPv2-C (`gtpc`) specification.
    pub(crate) gtpc_spec: GtpcSpec<'a>,
    /// 5G PFCP (`pfcp`) specification.
    pub(crate) pfcp_spec: PfcpSpec<'a>,
    /// Diameter (`diameter`) specification.
    pub(crate) diameter_spec: DiameterSpec<'a>,
    /// 5G NGAP (`ngap`) specification.
    pub(crate) ngap_spec: NgapSpec<'a>,
    /// 4G S1AP (`s1ap`) specification.
    pub(crate) s1ap_spec: S1apSpec<'a>,
    /// Microsoft SQL Server TDS (`mssql`) specification.
    pub(crate) mssql_spec: MssqlSpec<'a>,
    /// Apache Kafka (`kafka`) specification.
    pub(crate) kafka_spec: KafkaSpec<'a>,
    /// MongoDB Wire (`mongodb`) specification.
    pub(crate) mongodb_spec: MongodbSpec<'a>,
    /// Oracle TNS (`tns`) specification.
    pub(crate) tns_spec: TnsSpec<'a>,
    /// iSCSI (`iscsi`) specification.
    pub(crate) iscsi_spec: IscsiSpec<'a>,
    /// NVMe/TCP (`nvmetcp`) specification.
    pub(crate) nvmetcp_spec: NvmetcpSpec<'a>,
    /// RTCP (`rtcp`) specification.
    pub(crate) rtcp_spec: RtcpSpec<'a>,
    /// TURN (`turn`) specification.
    pub(crate) turn_spec: TurnSpec<'a>,
    /// ITU-T H.323 (`h323`) specification.
    pub(crate) h323_spec: H323Spec<'a>,
    /// Cisco SCCP (`sccp`) specification.
    pub(crate) sccp_spec: SccpSpec<'a>,
    /// MGCP (`mgcp`) specification.
    pub(crate) mgcp_spec: MgcpSpec<'a>,
    /// OCSP over HTTP (`ocsp`) specification.
    pub(crate) ocsp_spec: OcspSpec<'a>,
    /// ONC-RPC Portmapper (`portmap`) specification.
    pub(crate) portmap_spec: PortmapSpec<'a>,
    /// BitTorrent Peer Wire (`bittorrent`) specification.
    pub(crate) bittorrent_spec: BittorrentSpec<'a>,
    /// Zabbix (`zabbix`) specification.
    pub(crate) zabbix_spec: ZabbixSpec<'a>,
    /// DTLS (`dtls`) specification.
    pub(crate) dtls_spec: DtlsSpec<'a>,
    /// ICAP (`icap`) specification.
    pub(crate) icap_spec: IcapSpec<'a>,
    /// IEEE 802.1ag CFM (`cfm`) specification.
    pub(crate) cfm_spec: CfmSpec<'a>,
    /// EIGRP (`eigrp`) specification.
    pub(crate) eigrp_spec: EigrpSpec<'a>,
    /// PCEP (`pcep`) specification.
    pub(crate) pcep_spec: PcepSpec<'a>,
    /// NHRP (`nhrp`) specification.
    pub(crate) nhrp_spec: NhrpSpec<'a>,
    /// Babel (`babel`) specification.
    pub(crate) babel_spec: BabelSpec<'a>,
    /// CAPWAP (`capwap`) specification.
    pub(crate) capwap_spec: CapwapSpec<'a>,
    /// OpenVPN (`openvpn`) specification.
    pub(crate) openvpn_spec: OpenvpnSpec<'a>,
    /// HSR (`hsr`) specification.
    pub(crate) hsr_spec: HsrSpec,
    /// PRP (`prp`) specification.
    pub(crate) prp_spec: PrpSpec,
    /// MRP (`mrp`) specification.
    pub(crate) mrp_spec: MrpSpec<'a>,
    /// EPL (`epl`) specification.
    pub(crate) epl_spec: EplSpec<'a>,
    /// SERCOS III (`sercosiii`) specification.
    pub(crate) sercosiii_spec: SercosiiiSpec<'a>,
    /// gPTP (`gptp`) specification.
    pub(crate) gptp_spec: GptpSpec<'a>,
    /// R-TAG (`rtag`) specification.
    pub(crate) rtag_spec: RtagSpec,
    /// AVTP (`avtp`) specification.
    pub(crate) avtp_spec: AvtpSpec<'a>,
    /// MKA (`mka`) specification.
    pub(crate) mka_spec: MkaSpec,
    /// EFM OAM (`efmoam`) specification.
    pub(crate) efmoam_spec: EfmoamSpec<'a>,
    /// FCoE (`fcoe`) specification.
    pub(crate) fcoe_spec: FcoeSpec,
    /// FIP (`fip`) specification.
    pub(crate) fip_spec: FipSpec<'a>,
    /// UDLD (`udld`) specification.
    pub(crate) udld_spec: UdldSpec<'a>,
    /// VTP (`vtp`) specification.
    pub(crate) vtp_spec: VtpSpec<'a>,
    /// DTP (`dtp`) specification.
    pub(crate) dtp_spec: DtpSpec<'a>,
    /// LSP Ping (`lspping`) specification.
    pub(crate) lspping_spec: LsppingSpec<'a>,
    /// Teredo (`teredo`) specification.
    pub(crate) teredo_spec: TeredoSpec,
    /// AMS/ADS (`ams`) specification.
    pub(crate) ams_spec: AmsSpec<'a>,
    /// RTPS (`rtps`) specification.
    pub(crate) rtps_spec: RtpsSpec<'a>,
    /// DLMS/COSEM (`dlms`) specification.
    pub(crate) dlms_spec: DlmsSpec<'a>,
    /// R-GOOSE (`rgoose`) specification.
    pub(crate) rgoose_spec: RgooseSpec<'a>,
    /// Unitronics PCOM (`pcom`) specification.
    pub(crate) pcom_spec: PcomSpec<'a>,
    /// LonWorks/IP (`lon`) specification.
    pub(crate) lon_spec: LonSpec<'a>,
    /// ASTERIX (`asterix`) specification.
    pub(crate) asterix_spec: AsterixSpec,
    /// NetBIOS Session Service (`nbss`) specification.
    pub(crate) nbss_spec: NbssSpec<'a>,
    /// NetBIOS Datagram Service (`nbdgm`) specification.
    pub(crate) nbdgm_spec: NbdgmSpec<'a>,
    /// SMB1/CIFS (`smb1`) specification.
    pub(crate) smb1_spec: Smb1Spec<'a>,
    /// collectd (`collectd`) specification.
    pub(crate) collectd_spec: CollectdSpec<'a>,
    /// AgentX (`agentx`) specification.
    pub(crate) agentx_spec: AgentxSpec<'a>,
    /// Kerberos kpasswd (`kpasswd`) specification.
    pub(crate) kpasswd_spec: KpasswdSpec<'a>,
    /// M3UA (`m3ua`) specification.
    pub(crate) m3ua_spec: M3uaSpec,
    /// SMPP (`smpp`) specification.
    pub(crate) smpp_spec: SmppSpec<'a>,
    /// XnAP (`xnap`) specification.
    pub(crate) xnap_spec: XnapSpec<'a>,
    /// F1AP (`f1ap`) specification.
    pub(crate) f1ap_spec: F1apSpec<'a>,
    /// E1AP (`e1ap`) specification.
    pub(crate) e1ap_spec: E1apSpec<'a>,
    /// X2AP (`x2ap`) specification.
    pub(crate) x2ap_spec: X2apSpec<'a>,
    /// CQL (`cql`) specification.
    pub(crate) cql_spec: CqlSpec<'a>,
    /// DRDA (`drda`) specification.
    pub(crate) drda_spec: DrdaSpec<'a>,
    /// Plan 9 9P (`p9`) specification.
    pub(crate) p9_spec: P9Spec<'a>,
    /// iSNS (`isns`) specification.
    pub(crate) isns_spec: IsnsSpec<'a>,
    /// SRT (`srt`) specification.
    pub(crate) srt_spec: SrtSpec<'a>,
    /// PROXY protocol (`proxyproto`) specification.
    pub(crate) proxyproto_spec: ProxyprotoSpec,
    /// SLP (`slp`) specification.
    pub(crate) slp_spec: SlpSpec<'a>,
    /// ZEP (`zep`) specification.
    pub(crate) zep_spec: ZepSpec,
    /// Matter (`matter`) specification.
    pub(crate) matter_spec: MatterSpec,
    /// Boxed specification for any extended `v3.8.0` protocol.
    pub(crate) ext_spec: Option<alloc::boxed::Box<ProtocolSpec<'a>>>,
    /// Recorded duplicate modifiers and their source spans.
    pub(crate) duplicate_modifiers: Vec<(String, (usize, usize))>,
    /// Set of modifier keys already encountered in the statement.
    pub(crate) seen_modifier_keys: HashSet<&'static str>,
    /// Source span of GENTRAP modifier if present.
    pub(crate) gentrap_span: Option<(usize, usize)>,
    /// Recorded out-of-range numeric values `(label, value, min, max, span)`.
    pub(crate) raw_bounds: Vec<RawBoundEntry>,
    /// Deferred protocol-sensitive numeric checks `(key, value, span)` evaluated once `protocol` is finalized.
    pub(crate) deferred_u32_fields: Vec<(&'static str, u32, (usize, usize))>,
    /// Deferred protocol-sensitive `u64` checks `(key, value, span)` evaluated once `protocol` is finalized.
    pub(crate) deferred_u64_fields: Vec<(&'static str, u64, (usize, usize))>,
    /// Source span of a bare `nop` modifier if encountered.
    pub(crate) raw_nop_span: Option<(usize, usize)>,
    /// Source span of an explicit `tsn` modifier if encountered.
    pub(crate) raw_tsn_span: Option<(usize, usize)>,
    /// Source span of `qinq` modifier if encountered.
    pub(crate) raw_qinq_span: Option<(usize, usize)>,
    /// Source span of `innervlan` modifier if encountered.
    pub(crate) raw_inner_vlan_span: Option<(usize, usize)>,
    /// Source span of `pcp` modifier if encountered.
    pub(crate) raw_pcp_span: Option<(usize, usize)>,
    /// Source span of `dei` modifier if encountered.
    pub(crate) raw_dei_span: Option<(usize, usize)>,
    /// Source span of an orphan `exp`/`bos`/`mplsttl` modifier if encountered before `mpls`.
    pub(crate) raw_mpls_sub_span: Option<(usize, usize)>,
    /// Source span of `df` modifier if encountered.
    pub(crate) raw_df_span: Option<(usize, usize)>,
    /// Source span of `nochecksum` modifier if encountered.
    pub(crate) raw_no_checksum_span: Option<(usize, usize)>,
    /// Source span of `badipchecksum` modifier if encountered.
    pub(crate) raw_bad_ip_checksum_span: Option<(usize, usize)>,
    /// End byte offset of the statement.
    pub(crate) stmt_end_offset: usize,
}

/// Type alias for `Dnp3Spec`.
type DNP3SpecAlias<'a> = Dnp3Spec<'a>;

impl<'a> FrameBuilder<'a> {
    /// Creates a new `FrameBuilder` initialized at the given callee span end offset.
    pub(crate) fn new(callee_end: usize) -> Self {
        Self {
            protocol: None,
            flags: Vec::new(),
            seq: None,
            ack_num: None,
            win: None,
            payload: None,
            payload_bytes: None,
            hex_payload: None,
            comment: None,
            wait: None,
            src_ip_override: None,
            dst_ip_override: None,
            wait_random: false,
            payload_random: false,
            bindings: Vec::new(),
            protocol_param: None,
            transport_param: None,
            src_port: None,
            dst_port: None,
            community: None,
            user: None,
            oid: None,
            sys_up_time: None,
            pdu_type: None,
            enterprise: None,
            agent_ip: None,
            gen_trap: None,
            spec_trap: None,
            engine_id: None,
            engine_boots: None,
            engine_time: None,
            context_name: None,
            auth: None,
            priv_param: None,
            varbinds: Vec::new(),
            non_repeaters: None,
            max_repetitions: None,
            req_id: None,
            vlan_val: None,
            dscp_val: None,
            ecn_val: None,
            ttl_val: None,
            flowlabel_val: None,
            pcp_val: None,
            dei_val: None,
            qinq_val: None,
            inner_vlan_val: None,
            mpls_entries: Vec::new(),
            fcs: false,
            bad_fcs: false,
            src_mac_val: None,
            dst_mac_val: None,
            ethertype_val: None,
            ipid_val: None,
            df_val: false,
            mf_val: false,
            frag_offset_val: None,
            router_alert: false,
            bad_ip_checksum: false,
            transport_val: None,
            bad_checksum: false,
            no_checksum: false,
            urgent_val: None,
            mss_val: None,
            wscale_val: None,
            sack_perm_val: false,
            sack_blocks: Vec::new(),
            tsval_val: None,
            tsecr_val: None,
            tcp_md5: None,
            tfo: None,
            tcp_ao: None,
            mptcp: None,
            dccp_spec: DccpSpec::default(),
            udplite_spec: UdpliteSpec::default(),
            vtag_val: None,
            stream_val: None,
            ssn_val: None,
            ppid_val: None,
            chunk_val: None,
            arp_opcode: None,
            is_gratuitous: false,
            sha: None,
            spa: None,
            tha: None,
            tpa: None,
            chassis_id: None,
            port_id_str: None,
            sysname: None,
            sysdesc: None,
            lldp_addr: None,
            root_id: None,
            bridge_id: None,
            port_id_u16: None,
            stp_cost: None,
            max_age: None,
            hello_time: None,
            forward_delay: None,
            is_rstp: false,
            stp_flags: None,
            actor_sys: None,
            actor_key: None,
            actor_port: None,
            partner_sys: None,
            partner_key: None,
            partner_port: None,
            actor_state: None,
            partner_state: None,
            version_byte: None,
            eapol_type: None,
            eap_code: None,
            eap_id: None,
            eap_method: None,
            identity_str: None,
            icmp_type_choice: None,
            icmp_type_val: None,
            icmp_code_val: None,
            icmp_id_val: None,
            gateway_ip: None,
            ndp_type: None,
            target_ip: None,
            slla_mac: None,
            tlla_mac: None,
            router_lifetime: None,
            igmp_type: None,
            group_ip: None,
            max_resp: None,
            mld_type: None,
            multicast_addr: None,
            max_resp_delay: None,
            gre_key: None,
            gre_seq: None,
            gre_proto: None,
            gre_checksum: false,
            vni_val: None,
            opt_class: None,
            opt_type: None,
            protocol_type: None,
            spi_val: None,
            iv_val: None,
            icv_val: None,
            next_header_val: None,
            initiator_spi: None,
            responder_spi: None,
            ike_exchange: None,
            ike_msgid: None,
            ike_flags: None,
            next_payload: None,
            wireguard_type: None,
            wg_sender: None,
            wg_receiver: None,
            wg_counter: None,
            ospf_type: None,
            router_id_ip: None,
            area_id_val: None,
            hello_interval: None,
            dead_interval: None,
            priority_val: None,
            bgp_type: None,
            asn_val: None,
            holdtime_val: None,
            bgpid_ip: None,
            prefix_str: None,
            nexthop_ip: None,
            bgp_withdraw: None,
            bgp_communities: Vec::new(),
            rip_cmd: None,
            rip_prefix: None,
            rip_metric: None,
            rip_tag: None,
            vrid_val: None,
            adv_int_val: None,
            vip_ip: None,
            hsrp_state: None,
            hsrp_group: None,
            hsrp_auth: None,
            hsrp_hellotime: None,
            raw_hellotime: None,
            pim_is_hello: false,
            pim_is_join_prune: false,
            pim_is_register: false,
            pim_source: None,
            pim_rp: None,
            pim_dr_priority: None,
            bfd_state: None,
            bfd_diag: None,
            bfd_my_disc: None,
            bfd_your_disc: None,
            bfd_min_tx: None,
            bfd_min_rx: None,
            bfd_mult: None,
            bfd_sbfd: false,
            bfd_flags: None,
            openflow_type: None,
            of_xid: None,
            of_dpid: None,
            of_table_id: None,
            of_priority: None,
            dns_spec: DnsSpec::default(),
            dhcp_spec: DhcpSpec::default(),
            ntp_spec: NtpSpec::default(),
            ptp_spec: PtpSpec::default(),
            radius_spec: RadiusSpec::default(),
            tacacs_spec: TacacsSpec::default(),
            syslog_spec: SyslogSpec::default(),
            netflow_spec: NetflowSpec::default(),
            ipfix_spec: IpfixSpec::default(),
            sflow_spec: SflowSpec::default(),
            tftp_spec: TftpSpec::default(),
            ftp_spec: FtpSpec::default(),
            ssh_spec: SshSpec::default(),
            telnet_spec: TelnetSpec::default(),
            http_spec: HttpSpec::default(),
            http2_spec: Http2Spec::default(),
            grpc_spec: GrpcSpec::default(),
            websocket_spec: WebsocketSpec::default(),
            tls_spec: TlsSpec::default(),
            quic_spec: QuicSpec::default(),
            stun_spec: StunSpec::default(),
            sip_spec: SipSpec::default(),
            rtp_spec: RtpSpec::default(),
            rtsp_spec: RtspSpec::default(),
            smtp_spec: SmtpSpec::default(),
            imap_spec: ImapSpec::default(),
            pop3_spec: Pop3Spec::default(),
            kerberos_spec: KerberosSpec::default(),
            ldap_spec: LdapSpec::default(),
            smb_spec: SmbSpec::default(),
            nfs_spec: NfsSpec::default(),
            redis_spec: RedisSpec::default(),
            memcached_spec: MemcachedSpec::default(),
            mysql_spec: MysqlSpec::default(),
            postgres_spec: PostgresSpec::default(),
            mqtt_spec: MqttSpec::default(),
            coap_spec: CoapSpec::default(),
            amqp_spec: AmqpSpec::default(),
            ssdp_spec: SsdpSpec::default(),
            whois_spec: WhoisSpec::default(),
            modbus_spec: ModbusSpec::default(),
            bacnet_spec: BacnetSpec::default(),
            dnp3_spec: Dnp3Spec::default(),
            s7comm_spec: S7commSpec::default(),
            ethernetip_spec: EthernetipSpec::default(),
            opcua_spec: OpcuaSpec::default(),
            cdp_spec: CdpSpec::default(),
            isis_spec: IsisSpec::default(),
            macsec_spec: MacsecSpec::default(),
            pfc_spec: PfcSpec::default(),
            pppoe_spec: PppoeSpec::default(),
            nsh_spec: NshSpec::default(),
            profinet_spec: ProfinetSpec::default(),
            goose_spec: GooseSpec::default(),
            sv_spec: SvSpec::default(),
            ethercat_spec: EthercatSpec::default(),
            ipip_spec: IpipSpec::default(),
            srv6_spec: Srv6Spec::default(),
            erspan_spec: ErspanSpec::default(),
            rsvp_spec: RsvpSpec::default(),
            ldp_spec: LdpSpec::default(),
            bmp_spec: BmpSpec::default(),
            rpkirtr_spec: RpkirtrSpec::default(),
            l2tp_spec: L2tpSpec::default(),
            lisp_spec: LispSpec::default(),
            glbp_spec: GlbpSpec::default(),
            gtpu_spec: GtpuSpec::default(),
            dcerpc_spec: DcerpcSpec::default(),
            ntlm_spec: NtlmSpec::default(),
            rdp_spec: RdpSpec::default(),
            llmnr_spec: LlmnrSpec::default(),
            nbns_spec: NbnsSpec::default(),
            socks_spec: SocksSpec::default(),
            vnc_spec: VncSpec::default(),
            doh_spec: DohSpec::default(),
            wsdiscovery_spec: WsdiscoverySpec::default(),
            irc_spec: IrcSpec::default(),
            iec104_spec: Iec104Spec::default(),
            mms_spec: MmsSpec::default(),
            s7commplus_spec: S7commplusSpec::default(),
            synchrophasor_spec: SynchrophasorSpec::default(),
            hartip_spec: HartipSpec::default(),
            fins_spec: FinsSpec::default(),
            melsec_spec: MelsecSpec::default(),
            someip_spec: SomeipSpec::default(),
            doip_spec: DoipSpec::default(),
            c1222_spec: C1222Spec::default(),
            gesrtp_spec: GesrtpSpec::default(),
            rocplus_spec: RocplusSpec::default(),
            bsap_spec: BsapSpec::default(),
            knxnetip_spec: KnxnetipSpec::default(),
            rocev2_spec: Rocev2Spec::default(),
            ipmi_spec: IpmiSpec::default(),
            twamp_spec: TwampSpec::default(),
            netconf_spec: NetconfSpec::default(),
            gtpc_spec: GtpcSpec::default(),
            pfcp_spec: PfcpSpec::default(),
            diameter_spec: DiameterSpec::default(),
            ngap_spec: NgapSpec::default(),
            s1ap_spec: S1apSpec::default(),
            mssql_spec: MssqlSpec::default(),
            kafka_spec: KafkaSpec::default(),
            mongodb_spec: MongodbSpec::default(),
            tns_spec: TnsSpec::default(),
            iscsi_spec: IscsiSpec::default(),
            nvmetcp_spec: NvmetcpSpec::default(),
            rtcp_spec: RtcpSpec::default(),
            turn_spec: TurnSpec::default(),
            h323_spec: H323Spec::default(),
            sccp_spec: SccpSpec::default(),
            mgcp_spec: MgcpSpec::default(),
            ocsp_spec: OcspSpec::default(),
            portmap_spec: PortmapSpec::default(),
            bittorrent_spec: BittorrentSpec::default(),
            zabbix_spec: ZabbixSpec::default(),
            dtls_spec: DtlsSpec::default(),
            icap_spec: IcapSpec::default(),
            cfm_spec: CfmSpec::default(),
            eigrp_spec: EigrpSpec::default(),
            pcep_spec: PcepSpec::default(),
            nhrp_spec: NhrpSpec::default(),
            babel_spec: BabelSpec::default(),
            capwap_spec: CapwapSpec::default(),
            openvpn_spec: OpenvpnSpec::default(),
            hsr_spec: HsrSpec::default(),
            prp_spec: PrpSpec::default(),
            mrp_spec: MrpSpec::default(),
            epl_spec: EplSpec::default(),
            sercosiii_spec: SercosiiiSpec::default(),
            gptp_spec: GptpSpec::default(),
            rtag_spec: RtagSpec::default(),
            avtp_spec: AvtpSpec::default(),
            mka_spec: MkaSpec::default(),
            efmoam_spec: EfmoamSpec::default(),
            fcoe_spec: FcoeSpec::default(),
            fip_spec: FipSpec::default(),
            udld_spec: UdldSpec::default(),
            vtp_spec: VtpSpec::default(),
            dtp_spec: DtpSpec::default(),
            lspping_spec: LsppingSpec::default(),
            teredo_spec: TeredoSpec::default(),
            ams_spec: AmsSpec::default(),
            rtps_spec: RtpsSpec::default(),
            dlms_spec: DlmsSpec::default(),
            rgoose_spec: RgooseSpec::default(),
            pcom_spec: PcomSpec::default(),
            lon_spec: LonSpec::default(),
            asterix_spec: AsterixSpec::default(),
            nbss_spec: NbssSpec::default(),
            nbdgm_spec: NbdgmSpec::default(),
            smb1_spec: Smb1Spec::default(),
            collectd_spec: CollectdSpec::default(),
            agentx_spec: AgentxSpec::default(),
            kpasswd_spec: KpasswdSpec::default(),
            m3ua_spec: M3uaSpec::default(),
            smpp_spec: SmppSpec::default(),
            xnap_spec: XnapSpec::default(),
            f1ap_spec: F1apSpec::default(),
            e1ap_spec: E1apSpec::default(),
            x2ap_spec: X2apSpec::default(),
            cql_spec: CqlSpec::default(),
            drda_spec: DrdaSpec::default(),
            p9_spec: P9Spec::default(),
            isns_spec: IsnsSpec::default(),
            srt_spec: SrtSpec::default(),
            proxyproto_spec: ProxyprotoSpec::default(),
            slp_spec: SlpSpec::default(),
            zep_spec: ZepSpec::default(),
            matter_spec: MatterSpec::default(),
            ext_spec: None,
            duplicate_modifiers: Vec::new(),
            seen_modifier_keys: HashSet::new(),
            gentrap_span: None,
            raw_bounds: Vec::new(),
            deferred_u32_fields: Vec::new(),
            deferred_u64_fields: Vec::new(),
            raw_nop_span: None,
            raw_tsn_span: None,
            raw_qinq_span: None,
            raw_inner_vlan_span: None,
            raw_pcp_span: None,
            raw_dei_span: None,
            raw_mpls_sub_span: None,
            raw_df_span: None,
            raw_no_checksum_span: None,
            raw_bad_ip_checksum_span: None,
            stmt_end_offset: callee_end,
        }
    }

    /// Records a modifier key and tracks duplicates for semantic validation.
    pub(crate) fn record_mod(&mut self, key: &'static str, span: (usize, usize)) {
        if key != "ARGS" && !self.seen_modifier_keys.insert(key) {
            self.duplicate_modifiers.push((key.to_string(), span));
        }
    }

    /// Records a modifier key, tracks duplicates, and advances `stmt_end_offset`.
    pub(crate) fn touch_mod(&mut self, key: &'static str, span: (usize, usize)) {
        self.record_mod(key, span);
        self.stmt_end_offset = self.stmt_end_offset.max(span.0 + span.1);
    }

    /// Records an out-of-range numeric field violation if `val < min || val > max`.
    pub(crate) fn check_bound(
        &mut self,
        label: &'static str,
        val: u64,
        min: u64,
        max: u64,
        span: (usize, usize),
    ) {
        if val < min || val > max {
            self.raw_bounds.push((label, val, min, max, span));
        }
    }

    /// Returns `true` if an explicit protocol keyword, dynamic protocol parameter, or standalone L2 tag (`vlan`, `qinq`, `mpls`) was specified.
    pub(crate) fn has_explicit_protocol(&self) -> bool {
        self.protocol.is_some()
            || self.protocol_param.is_some()
            || self.transport_param.is_some()
            || self.vlan_val.is_some()
            || self.qinq_val.is_some()
            || !self.mpls_entries.is_empty()
            || self
                .bindings
                .iter()
                .any(|binding| matches!(binding.slot, "vlan" | "qinq" | "mpls"))
    }

    /// Finalizes the [`FrameBuilder`] and produces a complete [`FrameStatement`] AST node.
    pub(crate) fn finish(
        mut self,
        caller: Spanned<&'a str>,
        dir: Direction,
        callee: Spanned<&'a str>,
    ) -> FrameStatement<'a> {
        let protocol = match (self.protocol.take(), self.transport_val) {
            (Some(p), _) => p,
            (None, Some(TransportProto::Udp)) => Protocol::Udp,
            (None, Some(TransportProto::Tcp)) => Protocol::Tcp,
            (None, Some(TransportProto::Sctp)) => Protocol::Sctp,
            (None, Some(TransportProto::Dccp)) => Protocol::Dccp,
            (None, Some(TransportProto::Udplite)) => Protocol::Udplite,
            (None, None) => {
                if self.vlan_val.is_some() {
                    Protocol::Vlan
                } else if self.qinq_val.is_some() {
                    Protocol::Qinq
                } else if !self.mpls_entries.is_empty() {
                    Protocol::Mpls
                } else {
                    Protocol::Tcp
                }
            }
        };

        if protocol == Protocol::Rip {
            if self.arp_opcode == Some(ArpOpcode::Request) {
                self.rip_cmd = Some(RipCommand::Request);
            } else if self.arp_opcode == Some(ArpOpcode::Reply)
                || self.pdu_type == Some(SnmpPduType::Response)
            {
                self.rip_cmd = Some(RipCommand::Response);
            }
        }

        if protocol == Protocol::Memcached {
            if let Some(ref pt) = self.pdu_type {
                match pt {
                    SnmpPduType::Get => self.memcached_spec.cmd = Some("GET"),
                    SnmpPduType::Set => self.memcached_spec.cmd = Some("SET"),
                    _ => {}
                }
                self.pdu_type = None;
            }
            if self.memcached_spec.cmd.is_none() {
                self.memcached_spec.cmd = self.http_spec.method;
            }
        }

        if protocol == Protocol::Tcp && self.protocol_param.is_none() && self.flags.is_empty() {
            if self.payload.is_some()
                || self.payload_bytes.is_some()
                || self.hex_payload.is_some()
                || self.payload_random
            {
                self.flags.push(TcpFlag::Psh);
                self.flags.push(TcpFlag::Ack);
            } else {
                self.flags.push(TcpFlag::Syn);
            }
        }

        if let Some((p, span)) = self.priority_val
            && matches!(
                protocol,
                Protocol::Ospf | Protocol::Vrrp | Protocol::Hsrp | Protocol::Lisp | Protocol::Glbp
            )
        {
            self.check_bound("priority", p as u64, 0, 255, span);
        }
        if let Some((ht, span)) = self.holdtime_val
            && protocol == Protocol::Hsrp
        {
            self.check_bound("HSRP holdtime", ht as u64, 0, 255, span);
        }
        if let Some((v, _)) = self.ttl_val {
            if self.cdp_spec.ttl.is_none() && v <= 255 {
                self.cdp_spec.ttl = Some(v as u8);
            }
            if self.nsh_spec.ttl.is_none() && v <= 63 {
                self.nsh_spec.ttl = Some(v as u8);
            }
        }
        if self.srv6_spec.next_header.is_none() {
            self.srv6_spec.next_header = self.next_header_val;
        }
        if protocol != Protocol::Bgp && self.bgp_communities.len() > 1 {
            let (_, dup_span) = self.bgp_communities[1];
            self.duplicate_modifiers
                .push((alloc::string::String::from("COMMUNITY"), dup_span));
        }

        let deferred = core::mem::take(&mut self.deferred_u32_fields);
        for (key, val, span) in deferred {
            match key {
                "BFD_STATE" if protocol == Protocol::Bfd => {
                    self.check_bound("BFD state", val as u64, 0, 3, span);
                }
                "PT" if protocol == Protocol::Rtp => {
                    self.check_bound("RTP pt", val as u64, 0, 127, span);
                }
                "PT" if protocol == Protocol::Rtcp => {
                    self.check_bound("RTCP pt", val as u64, 0, 255, span);
                }
                "SEQ" if matches!(protocol, Protocol::Icmp | Protocol::Rtp) => {
                    self.check_bound("seq", val as u64, 0, 65535, span);
                }
                "SEQ"
                    if protocol == Protocol::Mavlink
                        && !matches!(
                            self.transport_val,
                            Some(TransportProto::Tcp | TransportProto::Dccp | TransportProto::Sctp)
                        ) =>
                {
                    self.check_bound("seq", val as u64, 0, 255, span);
                }
                "ICMP_ID" if protocol == Protocol::Radius => {
                    self.check_bound("RADIUS id", val as u64, 0, 255, span);
                }
                "VRID" if protocol == Protocol::Vrrp => {
                    self.check_bound("VRRP vrid", val as u64, 1, 255, span);
                }
                "TXID"
                    if matches!(
                        protocol,
                        Protocol::Dns
                            | Protocol::Mdns
                            | Protocol::Modbus
                            | Protocol::Doh
                            | Protocol::Hartip
                    ) =>
                {
                    self.check_bound("txid", val as u64, 0, 65535, span);
                }
                "CODE" if protocol == Protocol::Icmp => {
                    self.check_bound("ICMP code", val as u64, 0, 255, span);
                }
                "CODE" if matches!(protocol, Protocol::Ftp | Protocol::Smtp) => {
                    self.check_bound("code", val as u64, 0, 65535, span);
                }
                "MSGID" if protocol == Protocol::Coap => {
                    self.check_bound("CoAP msgid", val as u64, 0, 65535, span);
                }
                "STATUS"
                    if matches!(
                        protocol,
                        Protocol::Http
                            | Protocol::Sip
                            | Protocol::Rtsp
                            | Protocol::Doh
                            | Protocol::Mgcp
                            | Protocol::Nvmetcp
                            | Protocol::Gesrtp
                            | Protocol::Icap
                    ) =>
                {
                    self.check_bound("status", val as u64, 0, 65535, span);
                }
                "STATUS"
                    if matches!(protocol, Protocol::Iscsi | Protocol::Ipmi | Protocol::Twamp) =>
                {
                    self.check_bound("status", val as u64, 0, 255, span);
                }
                "FLAGS"
                    if matches!(
                        protocol,
                        Protocol::Stp
                            | Protocol::Ikev2
                            | Protocol::Tacacs
                            | Protocol::S7commplus
                            | Protocol::Iscsi
                            | Protocol::Nvmetcp
                    ) =>
                {
                    self.check_bound("flags", val as u64, 0, 255, span);
                }
                "FLAGS"
                    if matches!(
                        protocol,
                        Protocol::Tns | Protocol::Dns | Protocol::Mdns | Protocol::Doh
                    ) =>
                {
                    self.check_bound("flags", val as u64, 0, 65535, span);
                }
                "VALUE" if protocol == Protocol::Modbus => {
                    self.check_bound("Modbus value", val as u64, 0, 65535, span);
                }
                "VALUE"
                    if matches!(
                        protocol,
                        Protocol::Fins | Protocol::Melsec | Protocol::C1222
                    ) =>
                {
                    self.check_bound("value", val as u64, 0, 65535, span);
                }
                "VERSION" if protocol == Protocol::Ipmi => {
                    self.check_bound("version", val as u64, 0, 255, span);
                }
                "VERSION" if protocol == Protocol::Tns => {
                    self.check_bound("version", val as u64, 0, 65535, span);
                }
                "SEQ_NUM" if matches!(protocol, Protocol::Gesrtp | Protocol::H323) => {
                    self.check_bound("seqnum", val as u64, 0, 65535, span);
                }
                "REQ_ID" if protocol == Protocol::Nvmetcp => {
                    self.check_bound("reqid", val as u64, 0, 65535, span);
                }
                "RECOVERY" if protocol == Protocol::Gtpc => {
                    self.check_bound("recovery", val as u64, 0, 255, span);
                }
                "LUN" if protocol == Protocol::Ipmi => {
                    self.check_bound("lun", val as u64, 0, 255, span);
                }
                "LUN" if protocol == Protocol::Iscsi => {
                    self.check_bound("lun", val as u64, 0, 65535, span);
                }
                "tac" if protocol == Protocol::S1ap => {
                    self.check_bound("tac", val as u64, 0, 65535, span);
                }
                "tac" if protocol == Protocol::Ngap => {
                    self.check_bound("tac", val as u64, 0, 0xFF_FFFF, span);
                }
                _ => {}
            }
        }
        let deferred_u64 = core::mem::take(&mut self.deferred_u64_fields);
        for (key, val, span) in deferred_u64 {
            if key == "SESSION_ID"
                && matches!(
                    protocol,
                    Protocol::Tacacs | Protocol::Ipmi | Protocol::Netconf | Protocol::S7commplus
                )
            {
                self.check_bound("sessionid", val, 0, u64::from(u32::MAX), span);
            } else if key == "DTLS_SEQ_NUM" && protocol == Protocol::Dtls {
                self.check_bound("seqnum", val, 0, 0xFFFF_FFFF_FFFF, span);
            }
        }

        let pcp = self.pcp_val.map(|(p, _)| p);
        let dei = self.dei_val.map(|(d, _)| d);
        let vlan = self.vlan_val.map(|(v, _)| VlanSpec {
            vid: v as u16,
            pcp,
            dei,
        });
        let qinq = self.qinq_val.map(|(v, _)| QinqSpec {
            outer_vid: v,
            inner_vid: self.inner_vlan_val.map(|(iv, _)| iv),
            pcp,
            dei,
        });
        let mpls_len = self.mpls_entries.len();
        let mpls_stack: Vec<MplsSpec> = self
            .mpls_entries
            .iter()
            .enumerate()
            .map(|(i, &(label, exp, bos, ttl, _))| MplsSpec {
                label,
                exp,
                bos: bos.or(Some(if i + 1 < mpls_len { 0 } else { 1 })),
                ttl,
            })
            .collect();
        let mpls = mpls_stack.first().cloned();
        let l2 = L2Modifiers {
            src_mac: self.src_mac_val.map(|(m, _)| m),
            dst_mac: self.dst_mac_val.map(|(m, _)| m),
            ethertype: self.ethertype_val.map(|(e, _)| e),
            vlan: vlan.clone(),
            qinq: qinq.clone(),
            mpls: mpls.clone(),
            mpls_stack,
            fcs: self.fcs,
            bad_fcs: self.bad_fcs,
        };

        let l3 = L3Modifiers {
            ttl: self
                .ttl_val
                .and_then(|(v, _)| if v <= 255 { Some(v as u8) } else { None }),
            dscp: self
                .dscp_val
                .and_then(|(v, _)| if v <= 63 { Some(v as u8) } else { None }),
            ecn: self
                .ecn_val
                .and_then(|(v, _)| if v <= 3 { Some(v as u8) } else { None }),
            flowlabel: self.flowlabel_val.map(|(v, _)| v),
            ipid: self.ipid_val.map(|(v, _)| v),
            df: self.df_val,
            mf: self.mf_val,
            frag_offset: self.frag_offset_val.map(|(v, _)| v),
            router_alert: self.router_alert,
            bad_ip_checksum: self.bad_ip_checksum,
        };

        let tcp_options = if self.mss_val.is_some()
            || self.wscale_val.is_some()
            || self.sack_perm_val
            || !self.sack_blocks.is_empty()
            || self.tsval_val.is_some()
            || self.tsecr_val.is_some()
            || self.tcp_md5.is_some()
            || self.tfo.is_some()
            || self.tcp_ao.is_some()
            || self.mptcp.is_some()
        {
            Some(TcpOptions {
                mss: self.mss_val.map(|(v, _)| v),
                wscale: self.wscale_val.map(|(v, _)| v),
                sack_perm: self.sack_perm_val,
                tsval: self.tsval_val.map(|(v, _)| v),
                tsecr: self.tsecr_val.map(|(v, _)| v),
                sack_blocks: self.sack_blocks,
                tcp_md5: self.tcp_md5,
                tfo: self.tfo,
                tcp_ao: self.tcp_ao,
                mptcp: self.mptcp,
            })
        } else {
            None
        };

        let sctp_params = if self.vtag_val.is_some()
            || self.stream_val.is_some()
            || self.ssn_val.is_some()
            || self.ppid_val.is_some()
            || self.chunk_val.is_some()
        {
            Some(SctpParams {
                vtag: self.vtag_val.map(|(v, _)| v),
                stream: self.stream_val.map(|(v, _)| v),
                ssn: self.ssn_val.map(|(v, _)| v),
                ppid: self.ppid_val.map(|(v, _)| v),
                chunk: self.chunk_val.map(|(v, _)| v),
            })
        } else {
            None
        };

        let is_dccp =
            protocol == Protocol::Dccp || self.transport_val == Some(TransportProto::Dccp);
        let dccp_seq48 = if is_dccp {
            self.dccp_spec.seq.or_else(|| self.seq.map(u64::from))
        } else {
            self.dccp_spec.seq
        };
        let dccp_ack48 = if is_dccp {
            self.dccp_spec
                .ack_num
                .or_else(|| self.ack_num.map(u64::from))
        } else {
            self.dccp_spec.ack_num
        };

        let l4 = L4Modifiers {
            src_port: self.src_port,
            dst_port: self.dst_port,
            transport: self.transport_val,
            tcp_flags: self.flags.clone(),
            urgent: self.urgent_val.map(|(v, _)| v),
            tcp_options,
            sctp_params: sctp_params.clone(),
            coverage: self.udplite_spec.coverage,
            ccval: self.dccp_spec.ccval,
            cscov: self.dccp_spec.cscov,
            dccp_seq48,
            dccp_ack48,
            bad_checksum: self.bad_checksum,
            no_checksum: self.no_checksum,
        };

        let protocol_spec = match protocol {
            Protocol::Tcp => Some(ProtocolSpec::Tcp),
            Protocol::Udp => Some(ProtocolSpec::Udp),
            Protocol::Sctp => Some(ProtocolSpec::Sctp(sctp_params.unwrap_or_default())),
            Protocol::Dccp => {
                if self.dccp_spec.seq.is_none() {
                    self.dccp_spec.seq = self.seq.map(u64::from);
                }
                if self.dccp_spec.ack_num.is_none() {
                    self.dccp_spec.ack_num = self.ack_num.map(u64::from);
                }
                Some(ProtocolSpec::Dccp(self.dccp_spec))
            }
            Protocol::Udplite => Some(ProtocolSpec::Udplite(self.udplite_spec)),
            Protocol::Snmp1 => Some(ProtocolSpec::Snmp1(Snmp1Spec {
                community: self.community,
                enterprise: self.enterprise,
                agent_ip: self.agent_ip,
                gen_trap: self.gen_trap,
                spec_trap: self.spec_trap,
                sys_up_time: self.sys_up_time,
                varbinds: self.varbinds.clone(),
                pdu_type: self.pdu_type.clone(),
            })),
            Protocol::Snmp2 => Some(ProtocolSpec::Snmp2(Snmp2Spec {
                community: self.community,
                varbinds: self.varbinds.clone(),
                pdu_type: self.pdu_type.clone(),
                non_repeaters: self.non_repeaters,
                max_repetitions: self.max_repetitions,
                req_id: self.req_id,
            })),
            Protocol::Snmp3 => Some(ProtocolSpec::Snmp3(Snmp3Spec {
                user: self.user,
                engine_id: self.engine_id,
                engine_boots: self.engine_boots,
                engine_time: self.engine_time,
                context_name: self.context_name,
                auth: self.auth.clone(),
                priv_param: self.priv_param.clone(),
                varbinds: self.varbinds.clone(),
                pdu_type: self.pdu_type.clone(),
                non_repeaters: self.non_repeaters,
                max_repetitions: self.max_repetitions,
                req_id: self.req_id,
            })),
            Protocol::Arp => Some(ProtocolSpec::Arp(ArpSpec {
                opcode: self.arp_opcode,
                is_gratuitous: self.is_gratuitous,
                sha: self.sha,
                spa: self.spa,
                tha: self.tha,
                tpa: self.tpa,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Vlan => Some(ProtocolSpec::Vlan(vlan.unwrap_or(VlanSpec {
                vid: 1,
                pcp,
                dei,
            }))),
            Protocol::Qinq => Some(ProtocolSpec::Qinq(qinq.unwrap_or(QinqSpec {
                outer_vid: 1,
                inner_vid: self.inner_vlan_val.map(|(iv, _)| iv),
                pcp,
                dei,
            }))),
            Protocol::Mpls => Some(ProtocolSpec::Mpls(mpls.unwrap_or_default())),
            Protocol::Lldp => Some(ProtocolSpec::Lldp(LldpSpec {
                chassis_id: self.chassis_id,
                port_id: self.port_id_str,
                ttl: self.ttl_val.map(|(t, _)| t as u16),
                sysname: self.sysname,
                sysdesc: self.sysdesc,
                addr: self.lldp_addr,
            })),
            Protocol::Stp => Some(ProtocolSpec::Stp(StpSpec {
                root_id: self.root_id,
                bridge_id: self.bridge_id,
                port_id: self.port_id_u16,
                cost: self.stp_cost,
                max_age: self.max_age,
                hello_time: self.hello_time,
                forward_delay: self.forward_delay,
                flags: self.stp_flags,
                is_rstp: self.is_rstp,
            })),
            Protocol::Lacp => Some(ProtocolSpec::Lacp(LacpSpec {
                actor_sys: self.actor_sys,
                actor_key: self.actor_key,
                actor_port: self.actor_port,
                partner_sys: self.partner_sys,
                partner_key: self.partner_key,
                partner_port: self.partner_port,
                actor_state: self.actor_state,
                partner_state: self.partner_state,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Eapol => Some(ProtocolSpec::Eapol(EapolSpec {
                version: self.version_byte,
                packet_type: self.eapol_type,
                eap_code: self.eap_code,
                eap_id: self.eap_id,
                eap_method: self.eap_method,
                identity: self.identity_str,
            })),
            Protocol::Icmp => Some(ProtocolSpec::Icmp(IcmpSpec {
                type_choice: self.icmp_type_choice,
                icmp_type: self.icmp_type_val,
                icmp_code: self.icmp_code_val,
                id: self.icmp_id_val,
                seq: self.seq.map(|s| s as u16),
                gateway: self.gateway_ip,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Ndp => Some(ProtocolSpec::Ndp(NdpSpec {
                ndp_type: self.ndp_type,
                target: self.target_ip,
                slla: self.slla_mac,
                tlla: self.tlla_mac,
                router_lifetime: self.router_lifetime,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Igmp => Some(ProtocolSpec::Igmp(IgmpSpec {
                igmp_type: self.igmp_type,
                group: self.group_ip,
                max_resp: self.max_resp,
                version: self.version_byte,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Mld => Some(ProtocolSpec::Mld(MldSpec {
                mld_type: self.mld_type.or(match self.igmp_type {
                    Some(IgmpType::Query) => Some(MldType::Query),
                    Some(IgmpType::Report) => Some(MldType::Report),
                    Some(IgmpType::Leave) => Some(MldType::Done),
                    None => None,
                }),
                multicast_addr: self.multicast_addr.or(self.group_ip),
                max_resp_delay: self.max_resp_delay.or_else(|| self.max_resp.map(u16::from)),
                _marker: core::marker::PhantomData,
            })),
            Protocol::Gre => Some(ProtocolSpec::Gre(GreSpec {
                key: self.gre_key,
                seq: self.gre_seq.or(self.seq),
                proto: self.gre_proto,
                checksum: self.gre_checksum,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Vxlan => Some(ProtocolSpec::Vxlan(VxlanSpec {
                vni: self.vni_val,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Geneve => Some(ProtocolSpec::Geneve(GeneveSpec {
                vni: self.vni_val,
                opt_class: self.opt_class,
                opt_type: self.opt_type,
                protocol_type: self.protocol_type,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Ipsec => Some(ProtocolSpec::Ipsec(IpsecSpec {
                spi: self.spi_val,
                seq: self.seq,
                iv: self.iv_val,
                icv: self.icv_val,
                next_header: self.next_header_val,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Esp => Some(ProtocolSpec::Esp(IpsecSpec {
                spi: self.spi_val,
                seq: self.seq,
                iv: self.iv_val,
                icv: self.icv_val,
                next_header: self.next_header_val,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Ah => Some(ProtocolSpec::Ah(AhSpec {
                spi: self.spi_val,
                seq: self.seq,
                icv: self.icv_val,
                next_header: self.next_header_val,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Ikev2 => Some(ProtocolSpec::Ikev2(Ikev2Spec {
                initiator_spi: self.initiator_spi,
                responder_spi: self.responder_spi,
                exchange: self.ike_exchange,
                msgid: self.ike_msgid,
                flags: self.ike_flags,
                next_payload: self.next_payload.or(self.next_header_val),
                _marker: core::marker::PhantomData,
            })),
            Protocol::Wireguard => Some(ProtocolSpec::Wireguard(WireguardSpec {
                msg_type: self.wireguard_type,
                sender: self.wg_sender,
                receiver: self.wg_receiver,
                counter: self.wg_counter,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Ospf => Some(ProtocolSpec::Ospf(OspfSpec {
                ospf_type: self.ospf_type,
                router_id: self.router_id_ip,
                area_id: self.area_id_val,
                hello_interval: self.hello_interval,
                dead_interval: self.dead_interval,
                priority: self.priority_val.map(|(p, _)| p as u8),
                _marker: core::marker::PhantomData,
            })),
            Protocol::Bgp => Some(ProtocolSpec::Bgp(BgpSpec {
                bgp_type: self.bgp_type,
                asn: self.asn_val,
                holdtime: self.holdtime_val.map(|(h, _)| h),
                bgpid: self.bgpid_ip,
                prefix: self.prefix_str,
                nexthop: self.nexthop_ip,
                withdraw: self.bgp_withdraw,
                communities: self.bgp_communities.iter().map(|(c, _)| *c).collect(),
            })),
            Protocol::Rip => Some(ProtocolSpec::Rip(RipSpec {
                command: self.rip_cmd,
                prefix: self.rip_prefix,
                metric: self.rip_metric,
                nexthop: self.nexthop_ip,
                tag: self.rip_tag,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Vrrp => Some(ProtocolSpec::Vrrp(VrrpSpec {
                vrid: self.vrid_val,
                priority: self.priority_val.map(|(p, _)| p as u8),
                adv_int: self.adv_int_val,
                vip: self.vip_ip,
                version: self.version_byte,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Hsrp => Some(ProtocolSpec::Hsrp(HsrpSpec {
                group: self.hsrp_group,
                priority: self.priority_val.map(|(p, _)| p as u8),
                state: self.hsrp_state,
                auth: self.hsrp_auth,
                vip: self.vip_ip,
                hellotime: self.hsrp_hellotime,
                holdtime: self.holdtime_val.map(|(h, _)| h as u8),
            })),
            Protocol::Pim => Some(ProtocolSpec::Pim(PimSpec {
                is_hello: self.pim_is_hello,
                is_join_prune: self.pim_is_join_prune,
                is_register: self.pim_is_register,
                group: self.group_ip,
                source: self.pim_source,
                rp: self.pim_rp,
                holdtime: self.holdtime_val.map(|(h, _)| h),
                dr_priority: self.pim_dr_priority,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Bfd => Some(ProtocolSpec::Bfd(BfdSpec {
                state: self.bfd_state,
                diag: self.bfd_diag,
                my_disc: self.bfd_my_disc,
                your_disc: self.bfd_your_disc,
                min_tx: self.bfd_min_tx,
                min_rx: self.bfd_min_rx,
                mult: self.bfd_mult,
                sbfd: self.bfd_sbfd,
                flags: self.bfd_flags,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Openflow => Some(ProtocolSpec::Openflow(OpenflowSpec {
                version: self.version_byte,
                of_type: self.openflow_type,
                xid: self.of_xid,
                dpid: self.of_dpid,
                table_id: self.of_table_id,
                priority: self.of_priority,
                _marker: core::marker::PhantomData,
            })),
            Protocol::Dns => Some(ProtocolSpec::Dns(self.dns_spec)),
            Protocol::Mdns => Some(ProtocolSpec::Mdns(self.dns_spec)),
            Protocol::Dhcp => Some(ProtocolSpec::Dhcp(self.dhcp_spec)),
            Protocol::Ntp => Some(ProtocolSpec::Ntp(self.ntp_spec)),
            Protocol::Ptp => Some(ProtocolSpec::Ptp(self.ptp_spec)),
            Protocol::Radius => Some(ProtocolSpec::Radius(self.radius_spec)),
            Protocol::Tacacs => Some(ProtocolSpec::Tacacs(self.tacacs_spec)),
            Protocol::Syslog => Some(ProtocolSpec::Syslog(self.syslog_spec)),
            Protocol::Netflow => Some(ProtocolSpec::Netflow(self.netflow_spec)),
            Protocol::Ipfix => Some(ProtocolSpec::Ipfix(self.ipfix_spec)),
            Protocol::Sflow => Some(ProtocolSpec::Sflow(self.sflow_spec)),
            Protocol::Tftp => Some(ProtocolSpec::Tftp(self.tftp_spec)),
            Protocol::Ftp => Some(ProtocolSpec::Ftp(self.ftp_spec)),
            Protocol::Ssh => Some(ProtocolSpec::Ssh(self.ssh_spec)),
            Protocol::Telnet => Some(ProtocolSpec::Telnet(self.telnet_spec)),
            Protocol::Http => Some(ProtocolSpec::Http(self.http_spec)),
            Protocol::Http2 => Some(ProtocolSpec::Http2(self.http2_spec)),
            Protocol::Grpc => Some(ProtocolSpec::Grpc(self.grpc_spec)),
            Protocol::Websocket => {
                let mut ws = self.websocket_spec;
                let has_empty_explicit = self.payload.as_deref() == Some("")
                    || matches!(self.hex_payload.as_deref(), Some([]));
                if ws.payload.is_none() && has_empty_explicit {
                    ws.payload = Some("");
                }
                Some(ProtocolSpec::Websocket(ws))
            }
            Protocol::Tls => Some(ProtocolSpec::Tls(self.tls_spec)),
            Protocol::Quic => Some(ProtocolSpec::Quic(self.quic_spec)),
            Protocol::Stun => Some(ProtocolSpec::Stun(self.stun_spec)),
            Protocol::Sip => Some(ProtocolSpec::Sip(self.sip_spec)),
            Protocol::Rtp => Some(ProtocolSpec::Rtp(self.rtp_spec)),
            Protocol::Rtsp => Some(ProtocolSpec::Rtsp(self.rtsp_spec)),
            Protocol::Smtp => Some(ProtocolSpec::Smtp(self.smtp_spec)),
            Protocol::Imap => Some(ProtocolSpec::Imap(self.imap_spec)),
            Protocol::Pop3 => Some(ProtocolSpec::Pop3(self.pop3_spec)),
            Protocol::Kerberos => Some(ProtocolSpec::Kerberos(self.kerberos_spec)),
            Protocol::Ldap => Some(ProtocolSpec::Ldap(self.ldap_spec)),
            Protocol::Smb => Some(ProtocolSpec::Smb(self.smb_spec)),
            Protocol::Nfs => Some(ProtocolSpec::Nfs(self.nfs_spec)),
            Protocol::Redis => Some(ProtocolSpec::Redis(self.redis_spec)),
            Protocol::Memcached => Some(ProtocolSpec::Memcached(self.memcached_spec)),
            Protocol::Mysql => Some(ProtocolSpec::Mysql(self.mysql_spec)),
            Protocol::Postgres => Some(ProtocolSpec::Postgres(self.postgres_spec)),
            Protocol::Mqtt => {
                let mut mqtt = self.mqtt_spec;
                let has_empty_explicit = self.payload.as_deref() == Some("")
                    || matches!(self.hex_payload.as_deref(), Some([]));
                if mqtt.payload.is_none() && has_empty_explicit {
                    mqtt.payload = Some("");
                }
                Some(ProtocolSpec::Mqtt(mqtt))
            }
            Protocol::Coap => Some(ProtocolSpec::Coap(self.coap_spec)),
            Protocol::Amqp => Some(ProtocolSpec::Amqp(self.amqp_spec)),
            Protocol::Ssdp => Some(ProtocolSpec::Ssdp(self.ssdp_spec)),
            Protocol::Whois => Some(ProtocolSpec::Whois(self.whois_spec)),
            Protocol::Modbus => Some(ProtocolSpec::Modbus(self.modbus_spec)),
            Protocol::Bacnet => Some(ProtocolSpec::Bacnet(self.bacnet_spec)),
            Protocol::Dnp3 => Some(ProtocolSpec::Dnp3(self.dnp3_spec)),
            Protocol::S7comm => Some(ProtocolSpec::S7comm(self.s7comm_spec)),
            Protocol::Ethernetip => Some(ProtocolSpec::Ethernetip(self.ethernetip_spec)),
            Protocol::Opcua => Some(ProtocolSpec::Opcua(self.opcua_spec)),
            Protocol::Cdp => Some(ProtocolSpec::Cdp(self.cdp_spec)),
            Protocol::Isis => Some(ProtocolSpec::Isis(self.isis_spec)),
            Protocol::Macsec => Some(ProtocolSpec::Macsec(self.macsec_spec)),
            Protocol::Pfc => Some(ProtocolSpec::Pfc(self.pfc_spec)),
            Protocol::Pppoe => Some(ProtocolSpec::Pppoe(self.pppoe_spec)),
            Protocol::Nsh => Some(ProtocolSpec::Nsh(self.nsh_spec)),
            Protocol::Profinet => Some(ProtocolSpec::Profinet(self.profinet_spec)),
            Protocol::Goose => Some(ProtocolSpec::Goose(self.goose_spec)),
            Protocol::Sv => Some(ProtocolSpec::Sv(self.sv_spec)),
            Protocol::Ethercat => Some(ProtocolSpec::Ethercat(self.ethercat_spec)),
            Protocol::Ipip => Some(ProtocolSpec::Ipip(self.ipip_spec)),
            Protocol::Srv6 => Some(ProtocolSpec::Srv6(self.srv6_spec)),
            Protocol::Erspan => Some(ProtocolSpec::Erspan(self.erspan_spec)),
            Protocol::Rsvp => Some(ProtocolSpec::Rsvp(self.rsvp_spec)),
            Protocol::Ldp => Some(ProtocolSpec::Ldp(self.ldp_spec)),
            Protocol::Bmp => Some(ProtocolSpec::Bmp(self.bmp_spec)),
            Protocol::Rpkirtr => Some(ProtocolSpec::Rpkirtr(self.rpkirtr_spec)),
            Protocol::L2tp => Some(ProtocolSpec::L2tp(self.l2tp_spec)),
            Protocol::Lisp => Some(ProtocolSpec::Lisp(self.lisp_spec)),
            Protocol::Glbp => Some(ProtocolSpec::Glbp(self.glbp_spec)),
            Protocol::Gtpu => Some(ProtocolSpec::Gtpu(self.gtpu_spec)),
            Protocol::Dcerpc => Some(ProtocolSpec::Dcerpc(self.dcerpc_spec)),
            Protocol::Ntlm => Some(ProtocolSpec::Ntlm(self.ntlm_spec)),
            Protocol::Rdp => Some(ProtocolSpec::Rdp(self.rdp_spec)),
            Protocol::Llmnr => Some(ProtocolSpec::Llmnr(self.llmnr_spec)),
            Protocol::Nbns => Some(ProtocolSpec::Nbns(self.nbns_spec)),
            Protocol::Socks => Some(ProtocolSpec::Socks(self.socks_spec)),
            Protocol::Vnc => Some(ProtocolSpec::Vnc(self.vnc_spec)),
            Protocol::Doh => Some(ProtocolSpec::Doh(self.doh_spec)),
            Protocol::Wsdiscovery => Some(ProtocolSpec::Wsdiscovery(self.wsdiscovery_spec)),
            Protocol::Irc => Some(ProtocolSpec::Irc(self.irc_spec)),
            Protocol::Iec104 => Some(ProtocolSpec::Iec104(self.iec104_spec)),
            Protocol::Mms => Some(ProtocolSpec::Mms(self.mms_spec)),
            Protocol::S7commplus => Some(ProtocolSpec::S7commplus(self.s7commplus_spec)),
            Protocol::Synchrophasor => Some(ProtocolSpec::Synchrophasor(self.synchrophasor_spec)),
            Protocol::Hartip => Some(ProtocolSpec::Hartip(self.hartip_spec)),
            Protocol::Fins => Some(ProtocolSpec::Fins(self.fins_spec)),
            Protocol::Melsec => Some(ProtocolSpec::Melsec(self.melsec_spec)),
            Protocol::Someip => Some(ProtocolSpec::Someip(self.someip_spec)),
            Protocol::Doip => Some(ProtocolSpec::Doip(self.doip_spec)),
            Protocol::C1222 => Some(ProtocolSpec::C1222(self.c1222_spec)),
            Protocol::Gesrtp => Some(ProtocolSpec::Gesrtp(self.gesrtp_spec)),
            Protocol::Rocplus => Some(ProtocolSpec::Rocplus(self.rocplus_spec)),
            Protocol::Bsap => Some(ProtocolSpec::Bsap(self.bsap_spec)),
            Protocol::Knxnetip => Some(ProtocolSpec::Knxnetip(self.knxnetip_spec)),
            Protocol::Rocev2 => Some(ProtocolSpec::Rocev2(self.rocev2_spec)),
            Protocol::Ipmi => Some(ProtocolSpec::Ipmi(self.ipmi_spec)),
            Protocol::Twamp => Some(ProtocolSpec::Twamp(self.twamp_spec)),
            Protocol::Netconf => Some(ProtocolSpec::Netconf(self.netconf_spec)),
            Protocol::Gtpc => Some(ProtocolSpec::Gtpc(self.gtpc_spec)),
            Protocol::Pfcp => Some(ProtocolSpec::Pfcp(self.pfcp_spec)),
            Protocol::Diameter => Some(ProtocolSpec::Diameter(self.diameter_spec)),
            Protocol::Ngap => Some(ProtocolSpec::Ngap(self.ngap_spec)),
            Protocol::S1ap => Some(ProtocolSpec::S1ap(self.s1ap_spec)),
            Protocol::Mssql => Some(ProtocolSpec::Mssql(self.mssql_spec)),
            Protocol::Kafka => Some(ProtocolSpec::Kafka(self.kafka_spec)),
            Protocol::Mongodb => Some(ProtocolSpec::Mongodb(self.mongodb_spec)),
            Protocol::Tns => Some(ProtocolSpec::Tns(self.tns_spec)),
            Protocol::Iscsi => Some(ProtocolSpec::Iscsi(self.iscsi_spec)),
            Protocol::Nvmetcp => Some(ProtocolSpec::Nvmetcp(self.nvmetcp_spec)),
            Protocol::Rtcp => Some(ProtocolSpec::Rtcp(self.rtcp_spec)),
            Protocol::Turn => Some(ProtocolSpec::Turn(self.turn_spec)),
            Protocol::H323 => Some(ProtocolSpec::H323(self.h323_spec)),
            Protocol::Sccp => Some(ProtocolSpec::Sccp(self.sccp_spec)),
            Protocol::Mgcp => Some(ProtocolSpec::Mgcp(self.mgcp_spec)),
            Protocol::Ocsp => Some(ProtocolSpec::Ocsp(self.ocsp_spec)),
            Protocol::Portmap => Some(ProtocolSpec::Portmap(self.portmap_spec)),
            Protocol::Bittorrent => Some(ProtocolSpec::Bittorrent(self.bittorrent_spec)),
            Protocol::Zabbix => Some(ProtocolSpec::Zabbix(self.zabbix_spec)),
            Protocol::Dtls => Some(ProtocolSpec::Dtls(self.dtls_spec)),
            Protocol::Icap => Some(ProtocolSpec::Icap(self.icap_spec)),
            Protocol::Cfm => Some(ProtocolSpec::Cfm(self.cfm_spec)),
            Protocol::Eigrp => Some(ProtocolSpec::Eigrp(self.eigrp_spec)),
            Protocol::Pcep => Some(ProtocolSpec::Pcep(self.pcep_spec)),
            Protocol::Nhrp => Some(ProtocolSpec::Nhrp(self.nhrp_spec)),
            Protocol::Babel => Some(ProtocolSpec::Babel(self.babel_spec)),
            Protocol::Capwap => Some(ProtocolSpec::Capwap(self.capwap_spec)),
            Protocol::Openvpn => Some(ProtocolSpec::Openvpn(self.openvpn_spec)),
            Protocol::Hsr => Some(ProtocolSpec::Hsr(self.hsr_spec)),
            Protocol::Prp => Some(ProtocolSpec::Prp(self.prp_spec)),
            Protocol::Mrp => Some(ProtocolSpec::Mrp(self.mrp_spec)),
            Protocol::Epl => Some(ProtocolSpec::Epl(self.epl_spec)),
            Protocol::Sercosiii => Some(ProtocolSpec::Sercosiii(self.sercosiii_spec)),
            Protocol::Gptp => Some(ProtocolSpec::Gptp(self.gptp_spec)),
            Protocol::Rtag => Some(ProtocolSpec::Rtag(self.rtag_spec)),
            Protocol::Avtp => Some(ProtocolSpec::Avtp(self.avtp_spec)),
            Protocol::Mka => Some(ProtocolSpec::Mka(self.mka_spec)),
            Protocol::Efmoam => Some(ProtocolSpec::Efmoam(self.efmoam_spec)),
            Protocol::Fcoe => Some(ProtocolSpec::Fcoe(self.fcoe_spec)),
            Protocol::Fip => Some(ProtocolSpec::Fip(self.fip_spec)),
            Protocol::Udld => Some(ProtocolSpec::Udld(self.udld_spec)),
            Protocol::Vtp => Some(ProtocolSpec::Vtp(self.vtp_spec)),
            Protocol::Dtp => Some(ProtocolSpec::Dtp(self.dtp_spec)),
            Protocol::Lspping => Some(ProtocolSpec::Lspping(self.lspping_spec)),
            Protocol::Teredo => Some(ProtocolSpec::Teredo(self.teredo_spec)),
            Protocol::Ams => Some(ProtocolSpec::Ams(self.ams_spec)),
            Protocol::Rtps => Some(ProtocolSpec::Rtps(self.rtps_spec)),
            Protocol::Dlms => Some(ProtocolSpec::Dlms(self.dlms_spec)),
            Protocol::Rgoose => Some(ProtocolSpec::Rgoose(self.rgoose_spec)),
            Protocol::Pcom => Some(ProtocolSpec::Pcom(self.pcom_spec)),
            Protocol::Lon => Some(ProtocolSpec::Lon(self.lon_spec)),
            Protocol::Asterix => Some(ProtocolSpec::Asterix(self.asterix_spec)),
            Protocol::Nbss => Some(ProtocolSpec::Nbss(self.nbss_spec)),
            Protocol::Nbdgm => Some(ProtocolSpec::Nbdgm(self.nbdgm_spec)),
            Protocol::Smb1 => Some(ProtocolSpec::Smb1(self.smb1_spec)),
            Protocol::Collectd => Some(ProtocolSpec::Collectd(self.collectd_spec)),
            Protocol::Agentx => Some(ProtocolSpec::Agentx(self.agentx_spec)),
            Protocol::Kpasswd => Some(ProtocolSpec::Kpasswd(self.kpasswd_spec)),
            Protocol::M3ua => Some(ProtocolSpec::M3ua(self.m3ua_spec)),
            Protocol::Smpp => Some(ProtocolSpec::Smpp(self.smpp_spec)),
            Protocol::Xnap => Some(ProtocolSpec::Xnap(self.xnap_spec)),
            Protocol::F1ap => Some(ProtocolSpec::F1ap(self.f1ap_spec)),
            Protocol::E1ap => Some(ProtocolSpec::E1ap(self.e1ap_spec)),
            Protocol::X2ap => Some(ProtocolSpec::X2ap(self.x2ap_spec)),
            Protocol::Cql => Some(ProtocolSpec::Cql(self.cql_spec)),
            Protocol::Drda => Some(ProtocolSpec::Drda(self.drda_spec)),
            Protocol::P9 => Some(ProtocolSpec::P9(self.p9_spec)),
            Protocol::Isns => Some(ProtocolSpec::Isns(self.isns_spec)),
            Protocol::Srt => Some(ProtocolSpec::Srt(self.srt_spec)),
            Protocol::Proxyproto => Some(ProtocolSpec::Proxyproto(self.proxyproto_spec)),
            Protocol::Slp => Some(ProtocolSpec::Slp(self.slp_spec)),
            Protocol::Zep => Some(ProtocolSpec::Zep(self.zep_spec)),
            Protocol::Matter => Some(ProtocolSpec::Matter(self.matter_spec)),
            other => {
                let mut spec = self
                    .ext_spec
                    .map(|boxed| *boxed)
                    .or_else(|| crate::ast::field_bag::default_spec(other));
                if other == Protocol::Mavlink
                    && let Some(seq_val) = self.seq
                    && !matches!(
                        self.transport_val,
                        Some(TransportProto::Tcp | TransportProto::Dccp | TransportProto::Sctp)
                    )
                    && let Some(ProtocolSpec::Mavlink(ref mut mav)) = spec
                    && let Ok(seq_u8) = u8::try_from(seq_val)
                {
                    mav.seq = Some(seq_u8);
                } else if other == Protocol::Udpencap
                    && let Some(seq_val) = self.seq
                    && let Some(ProtocolSpec::Udpencap(ref mut uenc)) = spec
                {
                    uenc.seq = Some(seq_val);
                }
                spec
            }
        };

        let statement_span = (caller.span.0, self.stmt_end_offset - caller.span.0);

        FrameStatement {
            caller,
            dir,
            arrow: dir,
            callee,
            protocol,
            protocol_spec,
            l2,
            l3,
            l4,
            payload: self.payload,
            payload_bytes: self.payload_bytes,
            hex_payload: self.hex_payload,
            comment: self.comment,
            wait: self.wait,
            src_ip_override: self.src_ip_override,
            dst_ip_override: self.dst_ip_override,
            wait_random: self.wait_random,
            payload_random: self.payload_random,
            bindings: self.bindings,
            protocol_param: self.protocol_param,
            transport_param: self.transport_param,
            span: statement_span,
            raw_vlan: self.vlan_val,
            raw_qinq_span: self.raw_qinq_span,
            raw_inner_vlan_span: self.raw_inner_vlan_span,
            raw_pcp_span: self.raw_pcp_span,
            raw_dei_span: self.raw_dei_span,
            raw_mpls_sub_span: self.raw_mpls_sub_span,
            raw_dscp: self.dscp_val,
            raw_ecn: self.ecn_val,
            raw_ttl: self.ttl_val,
            raw_flowlabel: self.flowlabel_val,
            raw_df_span: self.raw_df_span,
            raw_frag_offset: self.frag_offset_val.map(|(v, s)| (v as u32, s)),
            raw_no_checksum_span: self.raw_no_checksum_span,
            raw_bad_ip_checksum_span: self.raw_bad_ip_checksum_span,
            raw_gentrap_span: self.gentrap_span,
            raw_hellotime: self.raw_hellotime,
            raw_bounds: self.raw_bounds,
            raw_nop_span: self.raw_nop_span,
            raw_tsn_span: self.raw_tsn_span,
            duplicate_modifiers: self.duplicate_modifiers,
            src_port: self.src_port,
            dst_port: self.dst_port,
            flags: self.flags,
            seq: self.seq,
            ack_num: self.ack_num,
            win: self.win,
            urgent: self.urgent_val.map(|(v, _)| v),
            community: self.community,
            user: self.user,
            oid: self.oid,
            sys_up_time: self.sys_up_time,
            pdu_type: self.pdu_type,
            enterprise: self.enterprise,
            agent_ip: self.agent_ip,
            gen_trap: self.gen_trap,
            spec_trap: self.spec_trap,
            engine_id: self.engine_id,
            engine_boots: self.engine_boots,
            engine_time: self.engine_time,
            context_name: self.context_name,
            auth: self.auth,
            priv_param: self.priv_param,
            varbinds: self.varbinds,
            non_repeaters: self.non_repeaters,
            max_repetitions: self.max_repetitions,
            req_id: self.req_id,
        }
    }
}

/// Scans the upcoming tokens of the current frame statement (stopping at the next statement boundary)
/// to detect whether `transport dccp` is specified anywhere on this line.
fn statement_has_transport_dccp(tokens: Stream<'_, '_>) -> bool {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(
            tokens[index].0,
            Token::RBrace | Token::Copies | Token::Iterations
        ) || (index > 0
            && index + 1 < tokens.len()
            && matches!(
                tokens[index + 1].0,
                Token::RightArrow | Token::LeftArrow | Token::LParen
            ))
        {
            break;
        }
        if tokens[index].0 == Token::Transport {
            return tokens
                .get(index + 1)
                .is_some_and(|(token, _, _)| *token == Token::Kw("dccp"));
        }
        index += 1;
    }
    false
}

/// Attempts to parse an unquoted CIDR literal (`<ip>/<len>`) for `bgp`/`ldp`/`rpkirtr` prefix slots.
fn try_parse_prefix_cidr<'i, 'a>(
    current_protocol: Option<&Protocol>,
    full_src: &'a str,
    input: &mut Stream<'i, 'a>,
) -> PResult<Option<ParsedField<'a>>> {
    let Some(proto) = current_protocol else {
        return Ok(None);
    };
    if !matches!(proto, Protocol::Bgp | Protocol::Ldp | Protocol::Rpkirtr) || input.len() < 4 {
        return Ok(None);
    }
    let (kw_tok, kw_span, _) = &input[0];
    let is_prefix = *kw_tok == Token::Kw("prefix")
        || (*proto == Protocol::Bgp && matches!(kw_tok, Token::Kw("nlri") | Token::Kw("withdraw")));
    if !is_prefix || !super::config::is_cidr_triple(&input[1..]) {
        return Ok(None);
    }
    let (_, ip_span, ip_slice) = &input[1];
    let (_, _, len_slice) = &input[3];
    let len_end = input[3].1.end;
    let Ok(addr) = ip_slice.parse::<IpAddr>() else {
        return Ok(None);
    };
    let Ok(prefix_len) = len_slice.parse::<u8>() else {
        return Err(ErrMode::Cut(winnow::error::ContextError::new()));
    };
    if super::config::mask_cidr(addr, prefix_len).is_none() {
        *input = &input[1..];
        return Err(ErrMode::Cut(winnow::error::ContextError::new()));
    }
    let Some(cidr_slice) = full_src.get(ip_span.start..len_end) else {
        return Ok(None);
    };
    let span = (kw_span.start, len_end.saturating_sub(kw_span.start));
    let field = if *proto == Protocol::Bgp && *kw_tok == Token::Kw("withdraw") {
        ParsedField::L7StringField("BGP_WITHDRAW", cidr_slice, span)
    } else if *proto == Protocol::Ldp {
        ParsedField::L7StringField("LDP_PREFIX", cidr_slice, span)
    } else {
        ParsedField::PrefixVal(None, Some(cidr_slice), span)
    };
    *input = &input[4..];
    Ok(Some(field))
}

/// Attempts to parse `wait random`, `payload random`, or a bindable modifier (`random`, `a..b`,
/// or a reference to an enclosing `flow` parameter).
fn try_parse_dynamic_binding<'i, 'a>(
    current_protocol: Option<&Protocol>,
    is_protocol_param: bool,
    flow_params: &[&'a str],
    input: &mut Stream<'i, 'a>,
) -> PResult<Option<(Option<ParsedField<'a>>, FieldBinding<'a>)>> {
    if input.len() < 2 {
        return Ok(None);
    }
    let (tok0, span0, slice0) = input[0].clone();
    // Reject duration ranges such as `wait 1ms..10ms`, `wait 1h..2h`, or `wait 1d..2d`.
    if input.len() >= 5
        && matches!(input[1].0, Token::Number(_))
        && super::config::is_duration_unit(input[2].0)
        && input[3].0 == Token::DotDot
    {
        *input = &input[1..];
        return Err(ErrMode::Cut(winnow::error::ContextError::new()));
    }
    // `wait random` and `payload random`
    if matches!(tok0, Token::Wait | Token::Payload) && input[1].0 == Token::Kw("random") {
        if input.get(2).is_some_and(|(t, _, _)| *t == Token::DotDot) {
            *input = &input[1..];
            return Err(ErrMode::Cut(winnow::error::ContextError::new()));
        }
        let span = (span0.start, input[1].1.end.saturating_sub(span0.start));
        let (slot, marker) = if tok0 == Token::Wait {
            ("wait", ParsedField::WaitRandom(span))
        } else {
            ("payload", ParsedField::PayloadRandom(span))
        };
        *input = &input[2..];
        return Ok(Some((
            Some(marker),
            FieldBinding {
                slot,
                value: FieldBindingValue::Random,
                span,
            },
        )));
    }

    let Some(kw) = tok0.as_keyword() else {
        let _ = slice0;
        return Ok(None);
    };
    if matches!(kw, "srcip" | "dstip")
        && super::config::is_srcip_dstip_payload_protocol(current_protocol, kw)
    {
        return Ok(None);
    }
    let Some(slot) = super::config::canonical_bindable_slot(kw) else {
        return Ok(None);
    };
    if is_protocol_param && !super::config::is_universal_protocol_param_slot(slot) {
        return Ok(None);
    }

    // `<modifier> random` (rejecting `random..*`)
    if input[1].0 == Token::Kw("random") {
        if input.get(2).is_some_and(|(t, _, _)| *t == Token::DotDot) {
            *input = &input[1..];
            return Err(ErrMode::Cut(winnow::error::ContextError::new()));
        }
        let span = (span0.start, input[1].1.end.saturating_sub(span0.start));
        *input = &input[2..];
        return Ok(Some((
            None,
            FieldBinding {
                slot,
                value: FieldBindingValue::Random,
                span,
            },
        )));
    }

    // `<modifier> <start>..<end>` inclusive sweep range
    if input.len() >= 4 && input[2].0 == Token::DotDot {
        let after_kw = &input[1..];
        let mut cursor = after_kw;
        let Ok(start) = super::config::parse_range_bound(&mut cursor) else {
            *input = &input[1..];
            return Err(ErrMode::Cut(winnow::error::ContextError::new()));
        };
        if !matches!(cursor.first().map(|(t, _, _)| t), Some(Token::DotDot)) {
            *input = cursor;
            return Err(ErrMode::Cut(winnow::error::ContextError::new()));
        }
        cursor = &cursor[1..];
        let end_before = cursor;
        let Ok(end) = super::config::parse_range_bound(&mut cursor) else {
            *input = end_before;
            return Err(ErrMode::Cut(winnow::error::ContextError::new()));
        };
        let end_offset = end_before[0].1.end;
        let span = (span0.start, end_offset.saturating_sub(span0.start));
        *input = cursor;
        return Ok(Some((
            None,
            FieldBinding {
                slot,
                value: FieldBindingValue::Range {
                    start: alloc::boxed::Box::new(start),
                    end: alloc::boxed::Box::new(end),
                },
                span,
            },
        )));
    }

    // `<modifier> <flow_param>` reference (guarded so `mpls y\n y -> x` is never swallowed).
    let (arg_tok, arg_span, arg_slice) = input[1].clone();
    if (arg_tok.is_keyword() || matches!(arg_tok, Token::Ident(_)))
        && !input.get(2).is_some_and(|(next, _, _)| {
            matches!(next, Token::RightArrow | Token::LeftArrow | Token::LParen)
        })
        && flow_params
            .iter()
            .any(|param| param.eq_ignore_ascii_case(arg_slice))
    {
        let span = (span0.start, arg_span.end.saturating_sub(span0.start));
        *input = &input[2..];
        return Ok(Some((
            None,
            FieldBinding {
                slot,
                value: FieldBindingValue::Param(arg_slice),
                span,
            },
        )));
    }

    Ok(None)
}

/// Parses a single frame statement within a flow or compile block using the full source slice
/// (for unquoted CIDR slices) and enclosing flow parameter names (for symbolic bindings).
pub(crate) fn parse_frame_statement_with_context<'i, 'a>(
    input: &mut Stream<'i, 'a>,
    full_src: &'a str,
    flow_params: &[&'a str],
) -> PResult<FrameStatement<'a>> {
    let stmt_start_input = *input;
    let caller = parse_spanned_ident(input)?;
    let dir = parse_direction(input)?;

    // Commit to frame statement parsing once arrow is encountered
    let callee = cut_err(parse_spanned_ident).parse_next(input)?;

    let mut parsed_fields: Vec<ParsedField<'a>> = Vec::new();
    let mut current_protocol: Option<Protocol> = None;
    let mut protocol_param: Option<&'a str> = None;
    let mut transport_dccp = statement_has_transport_dccp(input);
    let mut has_wait = false;
    let mut has_range = false;
    let mut broke_for_wait = false;
    let mut last_end: usize = callee.span.0 + callee.span.1;

    while !input.is_empty() {
        // Stop if we reached the closing brace of the flow/capture/copies/iterations block or the next statement
        if super::config::is_stmt_boundary(input) {
            break;
        }
        // Standalone `wait` starts a new statement when a wait was already parsed on this line,
        // or when a range statement is followed by `wait` on a new line.
        if input[0].0 == Token::Wait {
            if has_wait {
                broke_for_wait = true;
                break;
            }
            if has_range
                && full_src
                    .get(last_end..input[0].1.start)
                    .is_some_and(|gap| gap.contains('\n'))
            {
                broke_for_wait = true;
                break;
            }
        }

        let saved = *input;
        let advance_end = |before: &Stream<'i, 'a>, after: &Stream<'i, 'a>, end_ref: &mut usize| {
            let consumed = before.len().saturating_sub(after.len());
            if consumed > 0 {
                *end_ref = (*end_ref).max(before[consumed - 1].1.end);
            }
        };

        // 0. Check `wait random`, `payload random`, and bindable modifier slots (`random`, `a..b`, params)
        match try_parse_dynamic_binding(
            current_protocol.as_ref(),
            protocol_param.is_some(),
            flow_params,
            input,
        ) {
            Ok(Some((opt_marker, binding))) => {
                advance_end(&saved, input, &mut last_end);
                if binding.slot == "wait" {
                    has_wait = true;
                }
                if matches!(binding.value, FieldBindingValue::Range { .. }) {
                    has_range = true;
                }
                if let Some(marker) = opt_marker {
                    parsed_fields.push(marker);
                }
                parsed_fields.push(ParsedField::Binding(binding));
                continue;
            }
            Ok(None) => {}
            Err(ErrMode::Cut(e)) => return Err(ErrMode::Cut(e)),
            Err(_) => {
                *input = saved;
            }
        }

        // 0a. Check dynamic `transport <flow_param>` binding
        if input.len() >= 2 && input[0].0 == Token::Transport {
            let (arg_tok, arg_span, arg_slice) = input[1].clone();
            if (arg_tok.is_keyword() || matches!(arg_tok, Token::Ident(_)))
                && !matches!(arg_slice, "tcp" | "udp" | "sctp" | "dccp" | "udplite")
                && !input.get(2).is_some_and(|(next, _, _)| {
                    matches!(next, Token::RightArrow | Token::LeftArrow | Token::LParen)
                })
                && flow_params
                    .iter()
                    .any(|param| param.eq_ignore_ascii_case(arg_slice))
            {
                let span = (
                    input[0].1.start,
                    arg_span.end.saturating_sub(input[0].1.start),
                );
                parsed_fields.push(ParsedField::TransportParam(arg_slice, span));
                last_end = last_end.max(arg_span.end);
                *input = &input[2..];
                continue;
            }
        }

        // 0b. Accept unquoted CIDR literals (`<ip>/<len>`) for `bgp`/`ldp`/`rpkirtr` prefix fields
        match try_parse_prefix_cidr(current_protocol.as_ref(), full_src, input) {
            Ok(Some(field)) => {
                advance_end(&saved, input, &mut last_end);
                parsed_fields.push(field);
                continue;
            }
            Ok(None) => {}
            Err(ErrMode::Cut(e)) => return Err(ErrMode::Cut(e)),
            Err(_) => {
                *input = saved;
            }
        }

        // 1. Try universal modifiers (wait, payload, hexpayload, comment, L2/L3/L4 header fields).
        //    When a dynamic `protocol` parameter is active, disallow L4-protocol-specific flags/options.
        if protocol_param.is_some()
            && matches!(
                input[0].0.as_keyword(),
                Some(
                    "seq"
                        | "acknum"
                        | "win"
                        | "window"
                        | "urgent"
                        | "mss"
                        | "wscale"
                        | "sackperm"
                        | "sackblock"
                        | "tsval"
                        | "tsecr"
                        | "tcpmd5"
                        | "tfo"
                        | "tcpao"
                        | "mptcp"
                        | "syn"
                        | "ack"
                        | "fin"
                        | "rst"
                        | "psh"
                        | "urg"
                        | "ece"
                        | "cwr"
                        | "vtag"
                        | "stream"
                        | "ssn"
                        | "ppid"
                        | "tsn"
                        | "coverage"
                        | "ccval"
                        | "cscov"
                )
            )
        {
            return Err(ErrMode::Cut(winnow::error::ContextError::new()));
        }
        match parse_universal_field(input, current_protocol.as_ref(), transport_dccp) {
            Ok(field) => {
                advance_end(&saved, input, &mut last_end);
                match field {
                    ParsedField::Protocol(p, _) => current_protocol = Some(p),
                    ParsedField::Transport(tp, _) => {
                        transport_dccp = tp == TransportProto::Dccp;
                    }
                    ParsedField::Wait(_, _) => has_wait = true,
                    _ => {}
                }
                parsed_fields.push(field);
                continue;
            }
            Err(ErrMode::Cut(e)) => return Err(ErrMode::Cut(e)),
            Err(_) => {
                *input = saved;
            }
        }

        // 2. Fail-closed post-protocol dispatch: once a protocol keyword (or `protocol` parameter)
        //    is active, ONLY universal modifiers, that active protocol's fields, or another explicit
        //    protocol keyword (flagged as Multiple protocols in semantic validation) are permitted.
        if let Some(ref proto) = current_protocol {
            match dispatch_protocol_field(proto, input) {
                Ok(field) => {
                    advance_end(&saved, input, &mut last_end);
                    if let ParsedField::Protocol(p, _) = field {
                        current_protocol = Some(p);
                    }
                    parsed_fields.push(field);
                    continue;
                }
                Err(ErrMode::Cut(e)) => return Err(ErrMode::Cut(e)),
                Err(_) => {
                    *input = saved;
                }
            }

            match parse_protocol_keyword(input) {
                Ok(field) => {
                    advance_end(&saved, input, &mut last_end);
                    if let ParsedField::Protocol(p, _) = field {
                        current_protocol = Some(p);
                    }
                    parsed_fields.push(field);
                    continue;
                }
                Err(ErrMode::Cut(e)) => return Err(ErrMode::Cut(e)),
                Err(_) => {
                    *input = saved;
                    return Err(ErrMode::Cut(winnow::error::ContextError::new()));
                }
            }
        } else if protocol_param.is_some() {
            return Err(ErrMode::Cut(winnow::error::ContextError::new()));
        }

        // 3. Before any protocol keyword is active, try explicit protocol keywords first
        //    (preventing `bacnet` `whois` from shadowing `whois`), then dynamic `protocol`
        //    parameters (so a parameter named `proto` is never swallowed by `ipip`/`netflow`'s
        //    pre-protocol `proto <u32>` fallback), then pre-protocol fallback fields.
        match parse_protocol_keyword(input) {
            Ok(field) => {
                advance_end(&saved, input, &mut last_end);
                if let ParsedField::Protocol(p, _) = field {
                    current_protocol = Some(p);
                }
                parsed_fields.push(field);
                continue;
            }
            Err(ErrMode::Cut(e)) => return Err(ErrMode::Cut(e)),
            Err(_) => {
                *input = saved;
            }
        }

        let (tok0, span0, slice0) = input[0].clone();
        if (tok0.is_keyword() || matches!(tok0, Token::Ident(_)))
            && !input.get(1).is_some_and(|(next, _, _)| {
                matches!(next, Token::RightArrow | Token::LeftArrow | Token::LParen)
            })
            && flow_params
                .iter()
                .any(|param| param.eq_ignore_ascii_case(slice0))
        {
            let span = (span0.start, span0.end.saturating_sub(span0.start));
            protocol_param = Some(slice0);
            parsed_fields.push(ParsedField::ProtocolParam(slice0, span));
            last_end = last_end.max(span0.end);
            *input = &input[1..];
            continue;
        }

        match parse_fallback_field(input) {
            Ok(field) => {
                advance_end(&saved, input, &mut last_end);
                if let ParsedField::Protocol(p, _) = field {
                    current_protocol = Some(p);
                }
                parsed_fields.push(field);
                continue;
            }
            Err(ErrMode::Cut(e)) => return Err(ErrMode::Cut(e)),
            Err(_) => {
                *input = saved;
                break;
            }
        }
    }

    let mut builder = FrameBuilder::new(last_end);
    for f in &parsed_fields {
        builder.apply_field(f);
    }

    let stopped_at_stmt_boundary = super::config::is_stmt_boundary(input) || broke_for_wait;
    if !stopped_at_stmt_boundary {
        return Err(ErrMode::Cut(winnow::error::ContextError::new()));
    }
    if !builder.has_explicit_protocol() {
        *input = stmt_start_input;
        return Err(ErrMode::Cut(winnow::error::ContextError::new()));
    }

    Ok(builder.finish(caller, dir, callee))
}

/// Parses a single frame statement without flow parameter context or raw source slicing.
#[allow(
    dead_code,
    reason = "retained for direct parser unit tests and internal callers"
)]
pub(crate) fn parse_frame_statement<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<FrameStatement<'a>> {
    parse_frame_statement_with_context(input, "", &[])
}
