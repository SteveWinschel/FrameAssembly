//! Reverse PCAP/PCAPNG-to-`.frasm` decompiler round-trip and edge-case test suite.
//!
//! Covers all 206 native protocols (`frasm -> pcapng -> reverse -> frasm -> pcapng`), shadow-state
//! elision, classic `.pcap` endian/precision variants, `.pcapng` `IfTsResol`/`SimplePacketBlock`,
//! 8 linktype normalizations, Ethernet padding/FCS stripping, lossless encrypted fallbacks, and
//! truncated/corrupted L2–L7 fuzz safety.

use std::borrow::Cow;
use std::fs;
use std::io::{Cursor, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use frameassembly::ast::registry::ALL_PROTOCOLS;
use frameassembly::backend::compile_program;
use frameassembly::parser::{parse_program, validate_semantics};
use frameassembly::pcap::{serialize_classic_pcap, serialize_pcapng};
use frameassembly::reverse::confidential::{
    ConfidentialOptions, apply_confidential_redaction, scan_confidential_inventory,
};
use frameassembly::reverse::{reverse_pcap_bytes, reverse_pcap_file, reverse_pcap_reader};
use pcap_file::DataLink;
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::pcapng::blocks::Block;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use pcap_file::pcapng::blocks::simple_packet::SimplePacketBlock;

use super::common::{TempPath, compile_frames, contains_subslice};

/// Compiles `frasm_src`, serializes via [`serialize_pcapng`], decompiles via
/// [`reverse_pcap_bytes`], verifies inline lowercase formatting without `hexpayload` fallback,
/// and checks byte-for-byte frame and relative timestamp equality upon recompilation.
fn assert_protocol_roundtrip(label: &str, frasm_src: &str, expected_kw: &str) -> String {
    let orig_prog =
        parse_program(frasm_src).unwrap_or_else(|e| panic!("[{label}] parse failed: {e}"));
    let (compiled_frames, hosts) =
        frameassembly::backend::compile_program_with_metadata(&orig_prog)
            .unwrap_or_else(|e| panic!("[{label}] compile failed: {e}"));
    let orig_frames: Vec<(Vec<u8>, u64)> = compiled_frames
        .iter()
        .map(|f| (f.data.clone(), f.timestamp_ns))
        .collect();
    assert!(
        !orig_frames.is_empty(),
        "[{label}] original program produced zero frames"
    );

    let raw_meta: Vec<(Vec<u8>, u64, Option<String>, u32)> = compiled_frames
        .into_iter()
        .map(|f| (f.data, f.timestamp_ns, f.comment, f.linktype))
        .collect();
    let pcap_bytes = frameassembly::pcap::serialize_pcapng_with_linktypes(&raw_meta, &hosts)
        .unwrap_or_else(|e| panic!("[{label}] serialize_pcapng failed: {e}"));
    let reversed = reverse_pcap_bytes(&pcap_bytes)
        .unwrap_or_else(|e| panic!("[{label}] reverse_pcap_bytes failed: {e}"));

    assert_eq!(
        reversed.packet_count,
        orig_frames.len(),
        "[{label}] reversed packet_count mismatch"
    );
    assert!(
        reversed.host_count >= 2,
        "[{label}] expected at least 2 discovered hosts"
    );
    assert!(
        reversed.frasm.contains("host host1") && reversed.frasm.contains("host host2"),
        "[{label}] reversed .frasm must declare host1 and host2:\n{}",
        reversed.frasm
    );
    assert!(
        !reversed.frasm.contains("\nflow ") && !reversed.frasm.contains("loop "),
        "[{label}] reversed .frasm must not emit flow or loop blocks:\n{}",
        reversed.frasm
    );
    assert!(
        reversed.frasm.contains("capture {\n"),
        "[{label}] reversed .frasm must contain inline capture block:\n{}",
        reversed.frasm
    );
    if matches!(expected_kw, "vxlan" | "geneve") {
        assert!(
            reversed.frasm.contains(&format!("-> host2 {expected_kw}")),
            "[{label}] overlay protocol '{expected_kw}' stepped down to raw UDP fallback:\n{}",
            reversed.frasm
        );
    } else {
        assert!(
            !reversed.frasm.contains("hexpayload"),
            "[{label}] native protocol dissector stepped down to hexpayload:\n{}",
            reversed.frasm
        );
    }
    assert!(
        reversed.frasm.contains(expected_kw),
        "[{label}] expected keyword '{expected_kw}' in reversed .frasm:\n{}",
        reversed.frasm
    );

    let reprog = parse_program(&reversed.frasm).unwrap_or_else(|e| {
        panic!(
            "[{label}] failed to re-parse decompiled .frasm: {e:?}\n{}",
            reversed.frasm
        )
    });
    validate_semantics(&reprog, &reversed.frasm).unwrap_or_else(|e| {
        panic!(
            "[{label}] failed semantic validation: {e:?}\n{}",
            reversed.frasm
        )
    });
    let reframes = compile_program(&reprog)
        .unwrap_or_else(|e| panic!("[{label}] failed to re-compile: {e}\n{}", reversed.frasm));

    assert_eq!(
        orig_frames.len(),
        reframes.len(),
        "[{label}] frame count mismatch"
    );

    let orig_base = orig_frames[0].1;
    let re_base = reframes[0].1;
    for (idx, ((orig_b, orig_ts), (re_b, re_ts))) in
        orig_frames.iter().zip(reframes.iter()).enumerate()
    {
        assert_eq!(
            orig_b,
            re_b,
            "[{label}] frame #{} wire bytes mismatch!\n--- Decompiled FASM ---\n{}",
            idx + 1,
            reversed.frasm
        );
        assert_eq!(
            orig_ts.saturating_sub(orig_base),
            re_ts.saturating_sub(re_base),
            "[{label}] frame #{} relative timestamp mismatch",
            idx + 1
        );
    }

    reversed.frasm
}

/// Runs a dual-stack (IPv4 and IPv6) round-trip test for a protocol statement body.
fn assert_dual_stack_roundtrip(label: &str, stmt_body: &str, expected_kw: &str) {
    let v4_src = format!(
        "host h1 {{ ip 10.10.1.1 mac 00:11:22:33:44:01 }}\n\
         host h2 {{ ip 10.10.1.2 mac 00:11:22:33:44:02 }}\n\
         flow f(a, b) {{ a -> b {stmt_body} }}\n\
         capture {{ f(h1, h2) }}\n"
    );
    assert_protocol_roundtrip(&format!("{label}_ipv4"), &v4_src, expected_kw);

    let v6_src = format!(
        "host h1 {{ ip 2001:db8:10::1 mac 00:11:22:33:44:01 }}\n\
         host h2 {{ ip 2001:db8:10::2 mac 00:11:22:33:44:02 }}\n\
         flow f(a, b) {{ a -> b {stmt_body} }}\n\
         capture {{ f(h1, h2) }}\n"
    );
    assert_protocol_roundtrip(&format!("{label}_ipv6"), &v6_src, expected_kw);
}

/// Builds a raw classic `.pcap` buffer with configurable endianness, precision, and `linktype`.
fn build_legacy_pcap(
    is_be: bool,
    is_nanos: bool,
    linktype: u32,
    packets: &[(u32, u32, Vec<u8>)],
) -> Vec<u8> {
    let mut buf = Vec::new();
    let u16_bytes = |v: u16| -> [u8; 2] {
        if is_be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let u32_bytes = |v: u32| -> [u8; 4] {
        if is_be {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };

    let magic: u32 = if is_nanos { 0xa1b2_3c4d } else { 0xa1b2_c3d4 };
    buf.extend_from_slice(&u32_bytes(magic));
    buf.extend_from_slice(&u16_bytes(2));
    buf.extend_from_slice(&u16_bytes(4));
    buf.extend_from_slice(&u32_bytes(0));
    buf.extend_from_slice(&u32_bytes(0));
    buf.extend_from_slice(&u32_bytes(65535));
    buf.extend_from_slice(&u32_bytes(linktype));

    for (sec, subsec, data) in packets {
        let len = data.len() as u32;
        buf.extend_from_slice(&u32_bytes(*sec));
        buf.extend_from_slice(&u32_bytes(*subsec));
        buf.extend_from_slice(&u32_bytes(len));
        buf.extend_from_slice(&u32_bytes(len));
        buf.extend_from_slice(data);
    }
    buf
}

/// Serializes `(frame_bytes, raw_ticks)` pairs into a PCAPNG buffer with custom `idb_options`.
fn build_pcapng_with_options(
    linktype: DataLink,
    idb_options: Vec<InterfaceDescriptionOption<'static>>,
    packets: &[(Vec<u8>, u64)],
) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut writer = PcapNgWriter::new(&mut buf).expect("create PcapNgWriter");
    let idb = InterfaceDescriptionBlock {
        linktype,
        snaplen: 65535,
        options: idb_options,
    };
    writer
        .write_block(&Block::InterfaceDescription(idb))
        .expect("write IDB");
    for (data, raw_ticks) in packets {
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_nanos(*raw_ticks),
            original_len: data.len() as u32,
            data: Cow::Borrowed(data),
            options: Vec::new(),
        };
        writer
            .write_block(&Block::EnhancedPacket(epb))
            .expect("write EPB");
    }
    buf
}

/// Synthesizes an IPv4 UDP Ethernet II frame with arbitrary payload bytes for fuzz testing.
fn craft_ipv4_udp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut f = Vec::with_capacity(14 + ip_len as usize);
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x02]);
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x01]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.push(0x45);
    f.push(0x00);
    f.extend_from_slice(&ip_len.to_be_bytes());
    f.extend_from_slice(&0x1234u16.to_be_bytes());
    f.extend_from_slice(&0x0000u16.to_be_bytes());
    f.push(64);
    f.push(17);
    f.extend_from_slice(&[0x00, 0x00]);
    f.extend_from_slice(&[10, 0, 0, 1]);
    f.extend_from_slice(&[10, 0, 0, 2]);
    f.extend_from_slice(&src_port.to_be_bytes());
    f.extend_from_slice(&dst_port.to_be_bytes());
    f.extend_from_slice(&udp_len.to_be_bytes());
    f.extend_from_slice(&[0x00, 0x00]);
    f.extend_from_slice(payload);
    f
}

/// Synthesizes an IPv4 TCP Ethernet II frame with arbitrary payload bytes for fuzz testing.
fn craft_ipv4_tcp_frame(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let tcp_len = (20 + payload.len()) as u16;
    let ip_len = 20 + tcp_len;
    let mut f = Vec::with_capacity(14 + ip_len as usize);
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x02]);
    f.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x01]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.push(0x45);
    f.push(0x00);
    f.extend_from_slice(&ip_len.to_be_bytes());
    f.extend_from_slice(&0x1234u16.to_be_bytes());
    f.extend_from_slice(&0x0000u16.to_be_bytes());
    f.push(64);
    f.push(6);
    f.extend_from_slice(&[0x00, 0x00]);
    f.extend_from_slice(&[10, 0, 0, 1]);
    f.extend_from_slice(&[10, 0, 0, 2]);
    f.extend_from_slice(&src_port.to_be_bytes());
    f.extend_from_slice(&dst_port.to_be_bytes());
    f.extend_from_slice(&1000u32.to_be_bytes());
    f.extend_from_slice(&1000u32.to_be_bytes());
    f.push(0x50);
    f.push(0x18);
    f.extend_from_slice(&64240u16.to_be_bytes());
    f.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    f.extend_from_slice(payload);
    f
}

// ============================================================================
// 1. All-206 Protocol & Per-Layer Round-Trip Verification
// ============================================================================

/// Verifies all 206 zero-keyword RFC-default protocol statements round-trip without `hexpayload`.
#[test]
fn test_all_206_protocols_zero_keyword_roundtrip_without_hexpayload() {
    let ipv4_203: &[(&str, &str)] = &[
        ("arp", "arp"),
        ("vlan 100 icmp", "vlan 100"),
        ("qinq 200 innervlan 50 icmp", "qinq 200 innervlan 50"),
        ("lldp", "lldp"),
        ("stp", "stp"),
        ("lacp", "lacp"),
        ("eapol", "eapol"),
        ("mpls 1000 icmp", "mpls 1000"),
        ("cdp", "cdp"),
        ("isis", "isis"),
        ("macsec", "macsec"),
        ("pfc", "pfc"),
        ("pppoe", "pppoe"),
        ("nsh", "nsh"),
        ("profinet", "profinet"),
        ("goose", "goose"),
        ("sv", "sv"),
        ("ethercat", "ethercat"),
        ("cfm", "cfm"),
        ("hsr", "hsr"),
        ("prp", "prp"),
        ("mrp", "mrp"),
        ("epl", "epl"),
        ("sercosiii", "sercosiii"),
        ("gptp", "gptp"),
        ("rtag", "rtag"),
        ("avtp", "avtp"),
        ("mka", "mka"),
        ("efmoam", "efmoam"),
        ("fcoe", "fcoe"),
        ("fip", "fip"),
        ("udld", "udld"),
        ("vtp", "vtp"),
        ("dtp", "dtp"),
        ("icmp", "icmp"),
        ("igmp", "igmp"),
        ("gre", "gre"),
        ("vxlan", "vxlan"),
        ("geneve", "geneve"),
        ("ipsec", "esp"),
        ("esp", "esp"),
        ("ah", "ah"),
        ("ikev2", "ikev2"),
        ("wireguard", "wireguard"),
        ("ospf", "ospf"),
        ("bgp", "bgp"),
        ("rip", "rip"),
        ("vrrp", "vrrp"),
        ("hsrp", "hsrp"),
        ("pim", "pim"),
        ("bfd", "bfd"),
        ("openflow", "openflow"),
        ("ipip", "ipip"),
        ("erspan", "erspan"),
        ("rsvp", "rsvp"),
        ("ldp", "ldp"),
        ("bmp", "bmp"),
        ("rpkirtr", "rpkirtr"),
        ("l2tp", "l2tp"),
        ("lisp", "lisp"),
        ("glbp", "glbp"),
        ("gtpu", "gtpu"),
        ("eigrp", "eigrp"),
        ("pcep", "pcep"),
        ("nhrp", "nhrp"),
        ("babel", "babel"),
        ("capwap", "capwap"),
        ("openvpn", "openvpn"),
        ("lspping", "lspping"),
        ("teredo", "teredo"),
        ("tcp", "tcp"),
        ("udp", "udp"),
        ("sctp", "sctp"),
        ("dccp", "dccp"),
        ("udplite", "udplite"),
        ("snmp1", "snmp1"),
        ("snmp2", "snmp2"),
        ("snmp3", "snmp3"),
        ("dns", "dns"),
        ("mdns", "mdns"),
        ("dhcp", "dhcp"),
        ("ntp", "ntp"),
        ("ptp", "ptp"),
        ("radius", "radius"),
        ("tacacs", "tacacs"),
        ("syslog", "syslog"),
        ("netflow", "netflow"),
        ("ipfix", "ipfix"),
        ("sflow", "sflow"),
        ("tftp", "tftp"),
        ("ftp", "ftp"),
        ("ssh", "ssh"),
        ("telnet", "telnet"),
        ("http", "http"),
        ("http2", "http2"),
        ("grpc", "grpc"),
        ("websocket", "websocket"),
        ("tls", "tls"),
        ("quic", "quic"),
        ("stun", "stun"),
        ("sip", "sip"),
        ("rtp", "rtp"),
        ("rtsp", "rtsp"),
        ("smtp", "smtp"),
        ("imap", "imap"),
        ("pop3", "pop3"),
        ("kerberos", "kerberos"),
        ("ldap", "ldap"),
        ("smb", "smb"),
        ("nfs", "nfs"),
        ("redis", "redis"),
        ("memcached", "memcached"),
        ("mysql", "mysql"),
        ("postgres", "postgres"),
        ("mqtt", "mqtt"),
        ("coap", "coap"),
        ("amqp", "amqp"),
        ("ssdp", "ssdp"),
        ("whois", "whois"),
        ("modbus", "modbus"),
        ("bacnet", "bacnet"),
        ("dnp3", "dnp3"),
        ("s7comm", "s7comm"),
        ("ethernetip", "ethernetip"),
        ("opcua", "opcua"),
        ("dcerpc", "dcerpc"),
        ("ntlm", "ntlm"),
        ("rdp", "rdp"),
        ("llmnr", "llmnr"),
        ("nbns", "nbns"),
        ("socks", "socks"),
        ("vnc", "vnc"),
        ("doh", "doh"),
        ("wsdiscovery", "wsdiscovery"),
        ("irc", "irc"),
        ("iec104", "iec104"),
        ("mms", "mms"),
        ("s7commplus", "s7commplus"),
        ("synchrophasor", "synchrophasor"),
        ("hartip", "hartip"),
        ("fins", "fins"),
        ("melsec", "melsec"),
        ("someip", "someip"),
        ("doip", "doip"),
        ("c1222", "c1222"),
        ("gesrtp", "gesrtp"),
        ("rocplus", "rocplus"),
        ("bsap", "bsap"),
        ("knxnetip", "knxnetip"),
        ("rocev2", "rocev2"),
        ("ipmi", "ipmi"),
        ("twamp", "twamp"),
        ("netconf", "netconf"),
        ("gtpc", "gtpc"),
        ("pfcp", "pfcp"),
        ("diameter", "diameter"),
        ("ngap", "ngap"),
        ("s1ap", "s1ap"),
        ("mssql", "mssql"),
        ("kafka", "kafka"),
        ("mongodb", "mongodb"),
        ("tns", "tns"),
        ("iscsi", "iscsi"),
        ("nvmetcp", "nvmetcp"),
        ("rtcp", "rtcp"),
        ("turn", "turn"),
        ("h323", "h323"),
        ("sccp", "sccp"),
        ("mgcp", "mgcp"),
        ("ocsp", "ocsp"),
        ("portmap", "portmap"),
        ("bittorrent", "bittorrent"),
        ("zabbix", "zabbix"),
        ("dtls", "dtls"),
        ("icap", "icap"),
        ("ams", "ams"),
        ("rtps", "rtps"),
        ("dlms", "dlms"),
        ("rgoose", "rgoose"),
        ("pcom", "pcom"),
        ("lon", "lon"),
        ("asterix", "asterix"),
        ("nbss", "nbss"),
        ("nbdgm", "nbdgm"),
        ("smb1", "smb1"),
        ("collectd", "collectd"),
        ("agentx", "agentx"),
        ("kpasswd", "kpasswd"),
        ("m3ua", "m3ua"),
        ("smpp", "smpp"),
        ("xnap", "xnap"),
        ("f1ap", "f1ap"),
        ("e1ap", "e1ap"),
        ("x2ap", "x2ap"),
        ("cql", "cql"),
        ("drda", "drda"),
        ("p9", "p9"),
        ("isns", "isns"),
        ("srt", "srt"),
        ("proxyproto", "proxyproto"),
        ("slp", "slp"),
        ("zep", "zep"),
        ("matter", "matter"),
    ];
    assert_eq!(ipv4_203.len(), 203);

    let mut stepped_down_or_hex = Vec::new();
    for &(stmt, expected_kw) in ipv4_203 {
        let src = format!(
            "host h1 {{ ip 10.99.0.1 mac 00:11:22:33:44:01 }}\n\
             host h2 {{ ip 10.99.0.2 mac 00:11:22:33:44:02 }}\n\
             capture {{ h1 -> h2 {stmt} }}\n"
        );
        let frasm = assert_protocol_roundtrip(&format!("zero_kw_{stmt}"), &src, expected_kw);
        if !matches!(stmt, "vxlan" | "geneve") && frasm.contains("hexpayload") {
            stepped_down_or_hex.push((stmt, frasm));
        }
    }

    for kw in [
        "cfm",
        "hsr",
        "prp",
        "mrp",
        "epl",
        "sercosiii",
        "gptp",
        "rtag",
        "avtp",
        "mka",
        "efmoam",
        "fcoe",
        "fip",
        "udld",
        "vtp",
        "dtp",
    ] {
        let l2_mac_only_src = format!(
            "host s1 {{ mac 00:11:22:33:44:01 }}\n\
             host s2 {{ mac 00:11:22:33:44:02 }}\n\
             capture {{ s1 -> s2 {kw} }}\n"
        );
        let l2_frasm =
            assert_protocol_roundtrip(&format!("zero_kw_{kw}_mac_only"), &l2_mac_only_src, kw);
        if l2_frasm.contains("hexpayload") {
            stepped_down_or_hex.push((kw, l2_frasm));
        }
    }

    for &(stmt, expected_kw) in &[("ndp", "ndp"), ("mld", "mld"), ("srv6", "srv6")] {
        let src = format!(
            "host h1 {{ ip 2001:db8:99::1 mac 00:11:22:33:44:01 }}\n\
             host h2 {{ ip 2001:db8:99::2 mac 00:11:22:33:44:02 }}\n\
             capture {{ h1 -> h2 {stmt} }}\n"
        );
        let frasm = assert_protocol_roundtrip(&format!("zero_kw_{stmt}"), &src, expected_kw);
        if !matches!(stmt, "vxlan" | "geneve") && frasm.contains("hexpayload") {
            stepped_down_or_hex.push((stmt, frasm));
        }
    }

    assert!(
        stepped_down_or_hex.is_empty(),
        "Unexpected hexpayload: {stepped_down_or_hex:#?}"
    );
}

/// Verifies round-trip decompilation across the core 8 Layer 2 protocols.
#[test]
fn test_roundtrip_all_8_l2_protocols() {
    let arp_v4 = r#"
        host a { ip 192.168.1.10 mac 00:11:22:33:44:01 }
        host b { ip 192.168.1.20 mac 00:11:22:33:44:02 }
        flow f(x, y) {
            x -> y arp request wait 5ms
            x <- y arp reply wait 5ms
            x -> y arp request gratuitous wait 5ms
        }
        capture { f(a, b) }
    "#;
    let frasm = assert_protocol_roundtrip("l2_arp_ipv4", arp_v4, "arp request");
    assert!(frasm.contains("arp reply") && frasm.contains("gratuitous"));

    let l2_cases: &[(&str, &str, &str)] = &[
        (
            "l2_vlan",
            "vlan 150 pcp 5 dei 1 ethertype 0x88b5 payload \"vlan-l2\"",
            "vlan 150",
        ),
        (
            "l2_qinq",
            "qinq 200 innervlan 50 pcp 3 ethertype 0x88b5 payload \"qinq-l2\"",
            "qinq 200 innervlan 50",
        ),
        (
            "l2_mpls",
            "mpls 1048 exp 4 bos 1 mplsttl 32 payload \"mpls-l2\"",
            "mpls 1048",
        ),
        (
            "l2_lldp",
            "lldp chassisid \"core-01\" portid \"Gi0/1\" sysname \"core01.local\" sysdesc \"FrameAssembly Switch\"",
            "lldp",
        ),
        ("l2_stp", "stp rstp", "stp"),
        ("l2_lacp", "lacp actorkey 10 partnerkey 10", "lacp"),
        ("l2_eapol", "eapol type start", "eapol"),
    ];

    for &(label, stmt, kw) in l2_cases {
        let src = format!(
            "host s1 {{ mac 00:11:22:33:44:01 }}\n\
             host s2 {{ mac 00:11:22:33:44:02 }}\n\
             flow f(a, b) {{ a -> b {stmt} }}\n\
             capture {{ f(s1, s2) }}\n"
        );
        assert_protocol_roundtrip(label, &src, kw);
    }
}

/// Verifies round-trip decompilation across the core 20 Layer 3 protocols.
#[test]
fn test_roundtrip_all_20_l3_protocols() {
    let dual_stack_l3: &[(&str, &str, &str)] = &[
        (
            "l3_icmp",
            "icmp echorequest id 0x4321 seq 9 payload \"ping-data\"",
            "icmp echorequest",
        ),
        ("l3_gre", "gre grekey 1234 payload \"inner_ip\"", "gre"),
        ("l3_vxlan", "vxlan vni 50010", "vxlan"),
        ("l3_geneve", "geneve vni 60020", "geneve"),
        (
            "l3_ipsec",
            "ipsec spi 0x2000 seq 5 payload \"ciphertext\"",
            "esp spi 0x2000 seq 5",
        ),
        (
            "l3_esp",
            "esp spi 0x3000 seq 7 payload \"ciphertext\"",
            "esp spi 0x3000 seq 7",
        ),
        (
            "l3_ah",
            "ah spi 0x4000 seq 11 payload \"ah_payload\"",
            "ah spi 0x4000 seq 11",
        ),
        ("l3_ikev2", "ikev2 exchange sainit msgid 0", "ikev2"),
        (
            "l3_wireguard",
            "wireguard type initiation sender 0x01020304",
            "wireguard",
        ),
        (
            "l3_ospf",
            "ospf hello routerid 10.0.0.1 areaid 0",
            "ospf hello",
        ),
        (
            "l3_bgp",
            "bgp open asn 65001 holdtime 180 bgpid 10.0.0.1",
            "bgp open",
        ),
        (
            "l3_rip",
            "rip response prefix 10.0.0.0 metric 2",
            "rip reply",
        ),
        ("l3_vrrp", "vrrp vrid 10 priority 120", "vrrp"),
        (
            "l3_hsrp",
            "hsrp group 10 priority 110 vip 10.10.1.254",
            "hsrp",
        ),
        ("l3_pim", "pim hello", "pim hello"),
        ("l3_bfd", "bfd state 3 mydisc 100 yourdisc 200", "bfd"),
        (
            "l3_openflow",
            "openflow type hello xid 0x00000010",
            "openflow",
        ),
    ];

    for &(label, stmt, kw) in dual_stack_l3 {
        assert_dual_stack_roundtrip(label, stmt, kw);
    }

    let igmp_src = r#"
        host h1 { ip 10.10.1.1 mac 00:11:22:33:44:01 }
        host h2 { ip 10.10.1.2 mac 00:11:22:33:44:02 }
        flow f(a, b) {
            a -> b igmp query group 224.0.0.1
            a <- b igmp report group 239.1.2.3
        }
        capture { f(h1, h2) }
    "#;
    assert_protocol_roundtrip("l3_igmp_ipv4", igmp_src, "igmp query");

    let ndp_src = r#"
        host h1 { ip 2001:db8:10::1 mac 00:11:22:33:44:01 }
        host h2 { ip 2001:db8:10::2 mac 00:11:22:33:44:02 }
        flow f(a, b) {
            a -> b ndp neighborsolicit target 2001:db8:10::2
            a <- b ndp neighboradvert target 2001:db8:10::2
        }
        capture { f(h1, h2) }
    "#;
    assert_protocol_roundtrip("l3_ndp_ipv6", ndp_src, "ndp neighborsolicit");

    let mld_src = r#"
        host h1 { ip 2001:db8:10::1 mac 00:11:22:33:44:01 }
        host h2 { ip 2001:db8:10::2 mac 00:11:22:33:44:02 }
        flow f(a, b) {
            a -> b mld query multicastaddr ff02::1
            a <- b mld report multicastaddr ff02::1:ff00:1
        }
        capture { f(h1, h2) }
    "#;
    assert_protocol_roundtrip("l3_mld_ipv6", mld_src, "mld query");
}

/// Verifies round-trip decompilation across the core Layer 4 protocols (`tcp`, `udp`, `sctp`).
#[test]
fn test_roundtrip_all_3_l4_protocols() {
    assert_dual_stack_roundtrip(
        "l4_tcp",
        "tcp syn seq 2500 srcport 54321 dstport 8080 win 65535 mss 1460 wscale 7 sackperm tsval 1000 tsecr 0",
        "tcp syn",
    );
    assert_dual_stack_roundtrip(
        "l4_udp",
        "udp srcport 53000 dstport 9999 payload \"udp-datagram\"",
        "udp",
    );
    assert_dual_stack_roundtrip(
        "l4_sctp",
        "sctp chunk data srcport 2905 dstport 2905 vtag 0x12345678 tsn 100 stream 1 ssn 0 ppid 60 payload \"sigtran\"",
        "sctp",
    );
}

/// Verifies round-trip decompilation across L7 infrastructure, SNMP, naming, DHCP, time, AAA, and telemetry.
#[test]
fn test_roundtrip_l7_infra_snmp_and_telemetry_protocols() {
    let dual_stack_infra: &[(&str, &str, &str)] = &[
        (
            "l7_snmp1",
            "snmp1 get community \"public\" reqid 10 oid 1.3.6.1.2.1.1.1.0",
            "snmp1 get",
        ),
        (
            "l7_snmp2",
            "snmp2 trap community \"public\" reqid 20 oid 1.3.6.1.6.3.1.1.5.3 varbind 1.3.6.1.2.1.1.5.0 string \"core-rtr\"",
            "snmp2 trap",
        ),
        (
            "l7_snmp3_cleartext",
            "snmp3 get user \"admin\" engineid \"8000000001\" engineboots 2 enginetime 500 reqid 30 oid 1.3.6.1.2.1.1.1.0",
            "snmp3 get",
        ),
        (
            "l7_dns_udp",
            "dns query txid 0x1a2b qname \"example.com\" qtype \"a\"",
            "dns query",
        ),
        (
            "l7_dns_tcp",
            "dns query transport tcp txid 0x2b3c qname \"example.com\" qtype \"aaaa\"",
            "dns query",
        ),
        (
            "l7_mdns",
            "mdns query qname \"printer.local\" qtype \"a\"",
            "mdns query",
        ),
        (
            "l7_ntp",
            "ntp vn 4 mode 3 stratum 2 poll 6 precision -20 refid \"GPS\"",
            "ntp",
        ),
        ("l7_ptp", "ptp sync domain 0 seqid 42", "ptp sync"),
        (
            "l7_radius",
            "radius accessrequest id 5 user \"alice\" servicetype 2",
            "radius accessrequest",
        ),
        (
            "l7_tacacs",
            "tacacs authen seq 1 sessionid 0x11223344 user \"netadmin\"",
            "tacacs",
        ),
        (
            "l7_syslog_udp",
            "syslog facility 4 severity 2 hostname \"fw01\" app \"sshd\" msg \"Accepted publickey\"",
            "syslog",
        ),
        (
            "l7_syslog_tcp",
            "syslog transport tcp facility 1 severity 6 hostname \"web01\" app \"nginx\" msg \"GET /ok\"",
            "syslog",
        ),
        (
            "l7_netflow",
            "netflow srcip 10.0.0.10 dstip 10.0.0.20 proto 6 packets 12 octets 1440",
            "netflow",
        ),
        (
            "l7_ipfix",
            "ipfix domainid 100 srcip 10.0.0.10 dstip 10.0.0.20 proto 6 packets 5 octets 500",
            "ipfix",
        ),
        (
            "l7_sflow",
            "sflow subagentid 1 seq 10 uptime 5000 samples 1",
            "sflow",
        ),
    ];

    for &(label, stmt, kw) in dual_stack_infra {
        assert_dual_stack_roundtrip(label, stmt, kw);
    }

    let dhcpv4_src = r#"
        host client { ip 10.10.1.10 mac 00:11:22:33:44:01 }
        host server { ip 10.10.1.1  mac 00:11:22:33:44:02 }
        flow f(c, s) {
            c -> s dhcp discover xid 0x11223344 hostname "laptop01"
            c <- s dhcp offer xid 0x11223344 yiaddr 10.10.1.50 siaddr 10.10.1.1 subnetmask 255.255.255.0 router 10.10.1.1 dnsserver 8.8.8.8 leasetime 3600
        }
        capture { f(client, server) }
    "#;
    assert_protocol_roundtrip("l7_dhcp_ipv4", dhcpv4_src, "dhcp discover");

    let dhcpv6_src = r#"
        host client { ip 2001:db8:10::10 mac 00:11:22:33:44:01 }
        host server { ip 2001:db8:10::1  mac 00:11:22:33:44:02 }
        flow f(c, s) {
            c -> s dhcp solicit xid 0x123456
            c <- s dhcp advertise xid 0x123456
        }
        capture { f(client, server) }
    "#;
    assert_protocol_roundtrip("l7_dhcp_ipv6", dhcpv6_src, "dhcp solicit");
}

/// Verifies round-trip decompilation across L7 web, cloud-native, security, VoIP, and remote access.
#[test]
fn test_roundtrip_l7_web_cloud_voip_and_access_protocols() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "l7_http",
            "http get uri \"/api/v1/status\" hosthdr \"example.local\" useragent \"FrameAssembly/2.0\"",
            "http get",
        ),
        ("l7_http2", "http2 settings", "http2"),
        (
            "l7_grpc",
            "grpc service \"OrderService\" method \"GetOrder\"",
            "grpc",
        ),
        (
            "l7_websocket",
            "websocket opcode text payload \"ping\"",
            "websocket",
        ),
        (
            "l7_tls",
            "tls clienthello sni \"secure.example.com\"",
            "tls clienthello",
        ),
        (
            "l7_quic",
            "quic initial dcid 0x01020304 scid 0x05060708",
            "quic initial",
        ),
        (
            "l7_tftp",
            "tftp rrq filename \"boot.img\" mode \"octet\"",
            "tftp rrq",
        ),
        ("l7_ftp", "ftp cmd \"USER\" arg \"anonymous\"", "ftp"),
        ("l7_ssh", "ssh banner \"SSH-2.0-OpenSSH_9.0\"", "ssh"),
        ("l7_telnet", "telnet do 1", "telnet"),
        ("l7_whois", "whois query domain \"example.com\"", "whois"),
        (
            "l7_sip_udp",
            "sip invite from \"sip:alice@pbx\" to \"sip:bob@pbx\" callid \"call123\"",
            "sip invite",
        ),
        (
            "l7_sip_tcp",
            "sip invite transport tcp from \"sip:alice@pbx\" to \"sip:bob@pbx\" callid \"call123\"",
            "sip invite",
        ),
        ("l7_rtp", "rtp pt 0 seq 100 ssrc 0x12345678", "rtp"),
        (
            "l7_rtsp",
            "rtsp options uri \"rtsp://cam/live\" cseq 1",
            "rtsp options",
        ),
        ("l7_stun", "stun bindingrequest txid 0x11223344", "stun"),
        ("l7_ssdp", "ssdp msearch st \"upnp:rootdevice\"", "ssdp"),
    ];

    for &(label, stmt, kw) in cases {
        assert_dual_stack_roundtrip(label, stmt, kw);
    }
}

/// Verifies round-trip decompilation across L7 mail, auth, storage, database, messaging, and OT protocols.
#[test]
fn test_roundtrip_l7_data_storage_messaging_and_ot_protocols() {
    let cases: &[(&str, &str, &str)] = &[
        ("l7_smtp", "smtp ehlo \"mail.source.org\"", "smtp"),
        (
            "l7_imap",
            "imap tag \"A01\" cmd \"LOGIN\" arg \"user pass\"",
            "imap",
        ),
        ("l7_pop3", "pop3 cmd \"USER\" arg \"bob\"", "pop3"),
        (
            "l7_kerberos_udp",
            "kerberos asreq realm \"CORP.LOCAL\"",
            "kerberos",
        ),
        (
            "l7_kerberos_tcp",
            "kerberos asreq transport tcp realm \"CORP.LOCAL\"",
            "kerberos",
        ),
        (
            "l7_ldap",
            "ldap bindreq msgid 1 basedn \"dc=corp,dc=local\"",
            "ldap",
        ),
        ("l7_smb", "smb command negotiate", "smb"),
        (
            "l7_nfs_tcp",
            "nfs proc lookup path \"/exports/data\"",
            "nfs",
        ),
        (
            "l7_nfs_udp",
            "nfs transport udp proc lookup path \"/exports/data\"",
            "nfs",
        ),
        ("l7_redis", "redis cmd \"PING\"", "redis"),
        (
            "l7_memcached_tcp",
            "memcached get key \"session:123\"",
            "memcached",
        ),
        (
            "l7_memcached_udp",
            "memcached get transport udp key \"session:123\"",
            "memcached",
        ),
        ("l7_mysql", "mysql query sql \"SELECT 1\"", "mysql"),
        (
            "l7_postgres",
            "postgres query sql \"SELECT version()\"",
            "postgres",
        ),
        ("l7_mqtt", "mqtt connect clientid \"sensor-01\"", "mqtt"),
        ("l7_coap", "coap con get uripath \"/telemetry\"", "coap"),
        ("l7_amqp", "amqp protocolheader", "amqp"),
        (
            "l7_modbus_tcp",
            "modbus func readholdingregisters addr 100 count 5",
            "modbus",
        ),
        (
            "l7_modbus_udp",
            "modbus transport udp func readholdingregisters addr 100 count 5",
            "modbus",
        ),
        ("l7_bacnet", "bacnet whois", "bacnet"),
        ("l7_dnp3_tcp", "dnp3 func read", "dnp3"),
        ("l7_dnp3_udp", "dnp3 transport udp func read", "dnp3"),
        ("l7_s7comm", "s7comm func readvar", "s7comm"),
        (
            "l7_ethernetip_tcp",
            "ethernetip cmd listidentity",
            "ethernetip",
        ),
        (
            "l7_ethernetip_udp",
            "ethernetip transport udp cmd listidentity",
            "ethernetip",
        ),
        ("l7_opcua", "opcua msgtype hel", "opcua"),
    ];

    for &(label, stmt, kw) in cases {
        assert_dual_stack_roundtrip(label, stmt, kw);
    }
}

/// Verifies shadow-state elision across a multi-packet TCP + HTTP session + FIN teardown.
#[test]
fn test_shadow_state_elision_and_wait_quantization_tcp_http_session() {
    let session_src = r#"
        host client { ip 192.168.50.10 mac 00:11:22:33:44:10 }
        host server { ip 192.168.50.80 mac 00:11:22:33:44:80 }
        flow web_lifecycle(c, s) {
            c -> s tcp syn seq 5000 srcport 51234 dstport 80
            c <- s tcp syn ack seq 9000 wait 500ns
            c -> s tcp ack wait 250us
            c -> s http get uri "/api/status" hosthdr "status.local" wait 5ms
            c <- s http status 200 reason "OK" body "healthy" wait 2s
            c -> s tcp fin ack wait 1m
            c <- s tcp fin ack wait 10ms
        }
        capture { web_lifecycle(client, server) }
    "#;

    let frasm = assert_protocol_roundtrip("tcp_http_shadow_session", session_src, "http get");
    let stmt_lines: Vec<&str> = frasm
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("host1 "))
        .collect();
    assert_eq!(stmt_lines.len(), 7);
    assert_eq!(
        stmt_lines[0],
        "host1 -> host2 tcp syn srcport 51234 seq 5000"
    );
    assert_eq!(
        stmt_lines[1],
        "host1 <- host2 tcp syn ack seq 9000 wait 500ns"
    );
    assert_eq!(stmt_lines[2], "host1 -> host2 tcp ack wait 250us");
    assert_eq!(
        stmt_lines[3],
        "host1 -> host2 http get uri \"/api/status\" hosthdr \"status.local\" wait 5ms"
    );
    assert_eq!(
        stmt_lines[4],
        "host1 <- host2 http status 200 body \"healthy\" wait 2s"
    );
    assert_eq!(stmt_lines[5], "host1 -> host2 tcp fin ack wait 1m");
    assert_eq!(stmt_lines[6], "host1 <- host2 tcp fin ack");
}

/// Verifies `reverse_pcap_reader` and `reverse_pcap_file` entry points using RAII cleanup.
#[test]
fn test_reverse_pcap_reader_and_file_entrypoints() {
    let temp_path = TempPath::new("rev_entry", "pcap");
    let src = r#"
        host a { ip 10.20.30.1 mac 00:11:22:33:44:01 }
        host b { ip 10.20.30.2 mac 00:11:22:33:44:02 }
        flow f(x, y) {
            x -> y dns query txid 0x1234 qname "example.org" qtype "a" wait 5ms
            x <- y dns response txid 0x1234 qname "example.org" qtype "a" rdata "93.184.216.34" wait 5ms
        }
        capture { f(a, b) }
    "#;
    let orig_frames = compile_frames(src);
    let pcap_bytes = serialize_pcapng(&orig_frames).expect("serialize pcapng");

    fs::write(&temp_path, &pcap_bytes).expect("write temp pcap");
    let from_file = reverse_pcap_file(temp_path.as_path()).expect("reverse_pcap_file must succeed");
    let from_reader =
        reverse_pcap_reader(Cursor::new(&pcap_bytes)).expect("reverse_pcap_reader must succeed");
    let from_bytes = reverse_pcap_bytes(&pcap_bytes).expect("reverse_pcap_bytes must succeed");

    assert_eq!(from_file, from_reader);
    assert_eq!(from_reader, from_bytes);
    assert_eq!((from_file.packet_count, from_file.host_count), (2, 2));
}

/// Verifies rich modifier round-trip decompilation across v3.3.0 L2 protocols.
#[test]
fn test_roundtrip_10_new_l2_protocols() {
    let l2_cases: &[(&str, &str, &str)] = &[
        (
            "l2_cdp",
            "cdp version 2 ttl 120 deviceid \"core-rtr1\" portid \"Eth1/1\" capabilities 0x28 platform \"CSR1000v\" nativevlan 42",
            "cdp",
        ),
        (
            "l2_isis",
            "isis l2iih hostname \"edge01\" holdtime 45 priority 80",
            "isis l2iih",
        ),
        (
            "l2_macsec",
            "macsec an 2 sl 16 pn 42 icv \"0102030405060708090a0b0c0d0e0f10\"",
            "macsec",
        ),
        ("l2_pfc", "pfc enable 0x00ff quanta 200", "pfc"),
        (
            "l2_pppoe_pado",
            "pppoe pado servicename \"isp-fiber\" acname \"bng01\" hostuniq \"11223344\"",
            "pppoe pado",
        ),
        (
            "l2_pppoe_session",
            "pppoe session sessionid 99 pppproto 0x0021",
            "pppoe session",
        ),
        (
            "l2_nsh",
            "nsh oam ttl 16 spi 42 si 200 context \"00000001000000020000000300000004\"",
            "nsh oam",
        ),
        (
            "l2_profinet_rt",
            "profinet frameid 0x8001 cycle 500 datastatus 0x25",
            "profinet",
        ),
        (
            "l2_goose",
            "goose appid 0x0002 gocbref \"IED1/LLN0$GO$gcb01\" timetolive 4000 datset \"IED1/LLN0$ds01\" goid \"GO_TRIP\" stnum 5 sqnum 12",
            "goose",
        ),
        (
            "l2_sv",
            "sv appid 0x4005 svid \"MU01\" smpcnt 42 confrev 3 smpsynch 2",
            "sv",
        ),
        (
            "l2_ethercat",
            "ethercat write adp 0x0001 ado 0x1000 wkc 2",
            "ethercat",
        ),
    ];

    for &(label, stmt, kw) in l2_cases {
        let src = format!(
            "host s1 {{ mac 00:11:22:33:44:01 }}\n\
             host s2 {{ mac 00:11:22:33:44:02 }}\n\
             capture {{ s1 -> s2 {stmt} }}\n"
        );
        assert_protocol_roundtrip(label, &src, kw);
    }

    assert_dual_stack_roundtrip(
        "l2_profinet_udp",
        "profinet transport udp service \"connect\" xid 77",
        "profinet",
    );
    assert_dual_stack_roundtrip(
        "l2_ethercat_udp",
        "ethercat transport udp read adp 0x0002 ado 0x0120 wkc 1",
        "ethercat",
    );
}

/// Verifies rich modifier round-trip decompilation across v3.3.0 L3 protocols (`ipip`, `srv6`, `l2tp`, etc.).
#[test]
fn test_roundtrip_11_new_l3_protocols() {
    let dual_stack_l3: &[(&str, &str, &str)] = &[
        (
            "l3_ipip",
            "ipip v4 srcip 198.51.100.10 dstip 198.51.100.20 innerttl 32 innerdscp 10 proto 17",
            "ipip",
        ),
        (
            "l3_erspan",
            "erspan v3 sessionid 12 vid 100 cos 5 greseq 77 timestamp 12345 direction 1",
            "erspan v3",
        ),
        (
            "l3_rsvp",
            "rsvp path tunnelid 42 lspid 7 label 1001 refresh 60000",
            "rsvp",
        ),
        (
            "l3_ldp_tcp",
            "ldp labelmapping lsrid 10.1.1.1 labelspace 0 msgid 99 label 500 prefix \"10.20.0.0/16\"",
            "ldp",
        ),
        ("l3_ldp_udp", "ldp transport udp hello holdtime 30", "ldp"),
        (
            "l3_bmp",
            "bmp peerup peertype 1 peerip 192.0.2.10 asn 65100 bgpid 192.0.2.10",
            "bmp peerup",
        ),
        (
            "l3_rpkirtr",
            "rpkirtr ipv4prefix version 1 flags 1 prefix \"203.0.113.0/24\" maxlen 24 asn 64512",
            "rpkirtr ipv4prefix",
        ),
        (
            "l3_l2tp_ip",
            "l2tp v3 sccrq tunnelid 400 sessionid 800 ns 1 nr 2",
            "l2tp",
        ),
        (
            "l3_l2tp_udp",
            "l2tp transport udp v2 sccrq tunnelid 42 sessionid 7 ns 3 nr 1",
            "l2tp",
        ),
        (
            "l3_lisp",
            "lisp maprequest iid 100 nonce 0x0102030405060708 eid \"10.50.0.0/16\"",
            "lisp maprequest",
        ),
        (
            "l3_glbp",
            "glbp hello version 1 group 10 priority 150 hellotime 2000 holdtime 8000 auth \"cisco123\"",
            "glbp",
        ),
        (
            "l3_gtpu",
            "gtpu gpdu teid 0x11223344 seqnum 55 npdu 1 qfi 9",
            "gtpu",
        ),
    ];

    for &(label, stmt, kw) in dual_stack_l3 {
        assert_dual_stack_roundtrip(label, stmt, kw);
    }

    let srv6_src = r#"
        host r1 { ip 2001:db8:20::1 mac 00:11:22:33:44:01 }
        host r2 { ip 2001:db8:20::2 mac 00:11:22:33:44:02 }
        capture {
            r1 -> r2 srv6 nextheader 58 segleft 1 tag 0x1234 sid 2001:db8:20::10 sid 2001:db8:20::20
        }
    "#;
    let srv6_frasm = assert_protocol_roundtrip("l3_srv6_ipv6", srv6_src, "srv6");
    assert!(srv6_frasm.contains("2001:db8:20::10") && srv6_frasm.contains("2001:db8:20::20"));
}

/// Verifies rich modifier round-trip decompilation across v3.3.0 L7 protocols.
#[test]
fn test_roundtrip_44_new_l7_protocols() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "l7_dcerpc",
            "dcerpc altercontext uuid \"4b324fc8-1670-01d3-1278-5a47bf6ee188\" vers \"3.0\" callid 42 ctxid 1",
            "dcerpc altercontext",
        ),
        (
            "l7_ntlm",
            "ntlm challenge domain \"CORP\" workstation \"DC01\" nonce \"0102030405060708\"",
            "ntlm challenge",
        ),
        (
            "l7_rdp",
            "rdp x224cr cookie \"mstshash=admin\" proto 2",
            "rdp",
        ),
        (
            "l7_llmnr_udp",
            "llmnr query txid 0x5566 qname \"filesrv\" qtype \"a\"",
            "llmnr",
        ),
        (
            "l7_llmnr_tcp",
            "llmnr transport tcp response txid 0x5567 qname \"filesrv\" qtype \"aaaa\" rdata \"2001:db8::9\"",
            "llmnr",
        ),
        (
            "l7_nbns",
            "nbns register txid 0x2233 qname \"SQL01\" rdata \"10.20.30.40\" ansttl 600",
            "nbns register",
        ),
        (
            "l7_socks",
            "socks connect addr \"93.184.216.34\" targetport 443",
            "socks connect",
        ),
        (
            "l7_vnc",
            "vnc msgtype \"serverinit\" width 1920 height 1080 desktop \"prod-vm\"",
            "vnc",
        ),
        (
            "l7_doh",
            "doh post uri \"/dns-query\" hosthdr \"dns.example\" txid 0x7788 qname \"api.example.com\" qtype \"a\"",
            "doh",
        ),
        (
            "l7_wsdiscovery",
            "wsdiscovery hello msgid \"urn:uuid:11111111-1111-1111-1111-111111111111\" xaddrs \"http://10.0.0.5:5357/ws\"",
            "wsdiscovery hello",
        ),
        (
            "l7_irc",
            "irc privmsg target \"#ops\" msg \"deploy ready\"",
            "irc privmsg",
        ),
        (
            "l7_iec104",
            "iec104 txseq 4 rxseq 2 typeid 45 cot 6 ca 1 ioa 1001 value 1",
            "iec104",
        ),
        (
            "l7_mms",
            "mms read invokeid 7 domain \"IED1\" item \"Measurements\"",
            "mms read",
        ),
        (
            "l7_s7commplus",
            "s7commplus opcode 0x31 seqnum 12 sessionid 0x10203040",
            "s7commplus",
        ),
        (
            "l7_synchrophasor",
            "synchrophasor msgtype \"cfg2\" id 10 station \"SUB_EAST\"",
            "synchrophasor",
        ),
        (
            "l7_hartip",
            "hartip msgtype \"publish\" txid 55 cmd 1 addr 2",
            "hartip",
        ),
        (
            "l7_fins",
            "fins read da1 10 sa1 20 sid 3 area \"dm\" addr 100 count 4",
            "fins",
        ),
        (
            "l7_melsec",
            "melsec read network 1 station 2 io 0x03ff device \"d\" addr 100 count 5",
            "melsec",
        ),
        (
            "l7_someip",
            "someip request serviceid 0x1234 methodid 0x0001 clientid 0x0010 sessionid 0x0002",
            "someip",
        ),
        (
            "l7_doip",
            "doip diagnostic src 0x0e80 dst 0x1001",
            "doip diagnostic",
        ),
        (
            "l7_c1222",
            "c1222 write callingap \"2.16.840.1.114416.3\" tableid 10 value 42",
            "c1222 write",
        ),
        (
            "l7_gesrtp",
            "gesrtp read seqnum 5 area \"r\" addr 100 count 4",
            "gesrtp",
        ),
        (
            "l7_rocplus",
            "rocplus read dst 2 group 1 src 1 type 98 param 0",
            "rocplus",
        ),
        (
            "l7_bsap",
            "bsap read dst 10 src 1 seqnum 7 addr 200 count 2",
            "bsap",
        ),
        (
            "l7_knxnetip",
            "knxnetip connect channel 3 seqnum 9",
            "knxnetip",
        ),
        (
            "l7_rocev2",
            "rocev2 read pkey 0xffff destqp 0x000100 seqnum 42 addr 0x10002000 key 0xabcdef01 count 64",
            "rocev2",
        ),
        (
            "l7_ipmi",
            "ipmi request version 2 netfn 6 cmd 1 rqseq 5 sessionid 0x11223344 seqnum 7",
            "ipmi",
        ),
        (
            "l7_twamp_udp",
            "twamp sender seqnum 15 senderttl 128 errorestimate 0x8001",
            "twamp",
        ),
        (
            "l7_twamp_tcp",
            "twamp transport tcp greeting mode 1 count 2048",
            "twamp",
        ),
        (
            "l7_netconf_rpc",
            "netconf rpc msgid \"105\" operation \"get-config\" chunked",
            "netconf",
        ),
        ("l7_netconf_hello", "netconf hello sessionid 42", "netconf"),
        (
            "l7_gtpc",
            "gtpc createsessionrequest teid 0x12345678 seqnum 101 cause 16 imsi \"310410123456789\" apn \"internet\"",
            "gtpc createsessionrequest",
        ),
        (
            "l7_pfcp",
            "pfcp associationsetuprequest seid 0 seqnum 42 cause 1 nodeid 10.10.1.1 recovery 100",
            "pfcp associationsetuprequest",
        ),
        (
            "l7_diameter_tcp",
            "diameter ccr appid 4 hopid 0x11112222 endid 0x33334444 originhost \"hss1.example.com\" realm \"example.com\" sessionid \"hss1;1;2\"",
            "diameter ccr",
        ),
        (
            "l7_diameter_sctp",
            "diameter transport sctp dwa hopid 10 endid 20 resultcode 2001",
            "diameter dwa",
        ),
        (
            "l7_ngap",
            "ngap initialuemessage criticality \"ignore\" amfueid 101 ranueid 202 plmn \"310410\" tac 0x010203 ranname \"gnb-01\"",
            "ngap initialuemessage",
        ),
        (
            "l7_s1ap",
            "s1ap initialuemessage criticality \"ignore\" mmeueid 11 enbueid 22 plmn \"310410\" tac 0x1234 enbname \"enb-01\"",
            "s1ap initialuemessage",
        ),
        (
            "l7_mssql",
            "mssql query sql \"SELECT @@VERSION\" pktid 1",
            "mssql",
        ),
        (
            "l7_kafka",
            "kafka produce clientid \"producer-1\" correlationid 7 topic \"events\" partition 0",
            "kafka produce",
        ),
        (
            "l7_mongodb",
            "mongodb query db \"appdb\" collection \"users\" reqid 42",
            "mongodb query",
        ),
        (
            "l7_tns",
            "tns connect version 319 service \"ORCLPDB1\" sid \"ORCL\"",
            "tns",
        ),
        (
            "l7_iscsi",
            "iscsi login initiator \"iqn.2026-01.com.example:init1\" target \"iqn.2026-01.com.example:tgt1\" itt 0x10 cmdsn 2",
            "iscsi",
        ),
        (
            "l7_nvmetcp",
            "nvmetcp read nsid 1 qid 1 reqid 5 offset 0 count 4096",
            "nvmetcp read",
        ),
        (
            "l7_rtcp",
            "rtcp sr ssrc 0x11223344 packets 100 octets 64000 fraction 5",
            "rtcp sr",
        ),
        (
            "l7_turn",
            "turn allocate txid 0x10203040 lifetime 600 requestedtransport udp",
            "turn",
        ),
        (
            "l7_h323_tcp",
            "h323 connect callref 0x0042 callingparty \"1001\" calledparty \"2002\"",
            "h323 connect",
        ),
        (
            "l7_h323_udp",
            "h323 grq seqnum 12 rasaddr 10.10.1.1 1719",
            "h323 grq",
        ),
        (
            "l7_sccp",
            "sccp register devicename \"SEP001122334455\" addr 10.10.1.1 version 22",
            "sccp",
        ),
        (
            "l7_mgcp",
            "mgcp crcx txid 1001 endpoint \"aaln/1@gw1\" callid \"A1B2\" mode \"sendrecv\"",
            "mgcp",
        ),
    ];

    for &(label, stmt, kw) in cases {
        assert_dual_stack_roundtrip(label, stmt, kw);
    }
}

/// Verifies rich modifier, transport-override, and upgrade round-trip decompilation across Waves 2-4.
#[test]
fn test_roundtrip_waves2_4_protocols_with_modifiers_and_upgrades() {
    let l2_cases: &[(&str, &str, &str)] = &[
        ("w2_hsr", "hsr pathid 1 seqnum 42 netid 3", "hsr"),
        (
            "w2_prp",
            "prp duplicatediscard seqnum 9 macaddress 00:11:22:33:44:55",
            "prp",
        ),
        (
            "w2_mrp",
            "mrp linkdown prio 0x9000 portrole 1 ringstate 0 seqid 7",
            "mrp linkdown",
        ),
        ("w2_epl", "epl preq dstnode 5 srcnode 240", "epl preq"),
        (
            "w2_sercosiii",
            "sercosiii at phase 4 cyclecnt 12",
            "sercosiii at",
        ),
        (
            "w2_gptp",
            "gptp followup domain 2 seqid 99",
            "gptp followup",
        ),
        ("w2_rtag", "rtag seqnum 77 innerethertype 0x88b5", "rtag"),
        (
            "w2_avtp",
            "avtp iec61883 seqnum 9 avtptime 1000",
            "avtp iec61883",
        ),
        ("w3_mka", "mka prio 32 ckn \"aabbccdd\" mn 9", "mka"),
        (
            "w3_efmoam",
            "efmoam event flags 0x0010 revision 5",
            "efmoam event",
        ),
        (
            "w3_fcoe",
            "fcoe did 0x112233 sid 0x445566 oxid 0x1234",
            "fcoe",
        ),
        ("w3_fip", "fip flogi vlanid 200", "fip flogi"),
        (
            "w3_udld",
            "udld echo deviceid \"SW1\" portid \"Gi0/2\"",
            "udld echo",
        ),
        (
            "w3_vtp",
            "vtp subsetadv domain \"corp\" revision 42",
            "vtp subsetadv",
        ),
        (
            "w3_dtp",
            "dtp domain \"corp\" trunkstatus 0x81 trunktype 0x45",
            "dtp",
        ),
    ];
    for &(label, stmt, kw) in l2_cases {
        let src = format!(
            "host s1 {{ mac 00:11:22:33:44:01 }}\n\
             host s2 {{ mac 00:11:22:33:44:02 }}\n\
             capture {{ s1 -> s2 {stmt} }}\n"
        );
        assert_protocol_roundtrip(label, &src, kw);
    }

    let dual_stack_cases: &[(&str, &str, &str)] = &[
        (
            "w3_lspping",
            "lspping reply replymode 2 returncode 3 seqnum 9 fec 10.20.30.0",
            "lspping reply",
        ),
        (
            "w3_teredo",
            "teredo auth origin clientport 40000 clientip 198.51.100.5 inneripv6 2001:db8::99",
            "teredo",
        ),
        (
            "w2_ams",
            "ams write response indexgroup 0x4020 indexoffset 12 invokeid 9",
            "ams write response",
        ),
        (
            "w2_ams_udp",
            "ams transport udp read indexgroup 0x4020 invokeid 7",
            "ams",
        ),
        (
            "w2_rtps",
            "rtps heartbeat guidprefix \"0102030405060708090a0b0c\" readerid 0x00000104 writerid 0x00000103 seqnum 5",
            "rtps heartbeat",
        ),
        (
            "w2_dlms",
            "dlms getrequest clientwport 1 serverwport 16 invokeid 0xc2 obis \"1.0.1.8.0.255\"",
            "dlms",
        ),
        ("w2_dlms_udp", "dlms transport udp aare", "dlms aare"),
        (
            "w2_rgoose",
            "rgoose sv spduid 77 gocbref \"IED2/LLN0$MS$sv01\" datset \"IED2/LLN0$ds01\" goid \"SV_01\" stnum 3 sqnum 9",
            "rgoose sv",
        ),
        (
            "w2_pcom",
            "pcom ascii transid 5 unitid 2 command \"ID\"",
            "pcom",
        ),
        ("w2_lon", "lon config sessionid 99", "lon config"),
        ("w2_asterix", "asterix cat 62 sac 12 sic 34", "asterix"),
        (
            "w2_asterix_tcp",
            "asterix transport tcp cat 21 sac 1 sic 2",
            "asterix",
        ),
        (
            "w3_nbss",
            "nbss sessionreq calledname \"FILESRV\" callingname \"WORKSTN\"",
            "nbss",
        ),
        (
            "w3_nbdgm",
            "nbdgm directgroup dgmid 42 srcname \"CLIENT1\" dstname \"DOMAIN\"",
            "nbdgm directgroup",
        ),
        (
            "w3_smb1",
            "smb1 sessionsetup response tid 2 uid 3 mid 4",
            "smb1",
        ),
        (
            "w3_collectd",
            "collectd hostname \"node1.lab\" plugin \"cpu\" type \"gauge\" gauge value \"42.5\" interval 10",
            "collectd",
        ),
        (
            "w3_agentx_tcp",
            "agentx open sessionid 7 transid 8 pktid 9",
            "agentx",
        ),
        ("w3_agentx_udp", "agentx transport udp ping", "agentx ping"),
        (
            "w3_kpasswd_udp",
            "kpasswd reply resultcode 0",
            "kpasswd reply",
        ),
        ("w3_kpasswd_tcp", "kpasswd transport tcp request", "kpasswd"),
        (
            "w4_m3ua",
            "m3ua data routingctx 7 opc 100 dpc 200",
            "m3ua data",
        ),
        (
            "w4_smpp",
            "smpp submitsm seqnum 12 srcaddr \"12345\" dstaddr \"67890\" message \"hello\"",
            "smpp submitsm",
        ),
        (
            "w4_xnap",
            "xnap xnsetupresp gnbid 42 mcc \"310\" mnc \"410\"",
            "xnap xnsetupresp",
        ),
        (
            "w4_f1ap",
            "f1ap f1setupresp transid 3 gnbduid 9 gnbduname \"du-1\"",
            "f1ap f1setupresp",
        ),
        (
            "w4_e1ap",
            "e1ap e1setupresp transid 4 gnbcuupname \"cu-up-1\"",
            "e1ap e1setupresp",
        ),
        (
            "w4_x2ap",
            "x2ap x2setupresp enbid 55 mcc \"310\" mnc \"260\"",
            "x2ap x2setupresp",
        ),
        (
            "w4_cql",
            "cql query \"SELECT key FROM system.local\" streamid 7",
            "cql query",
        ),
        (
            "w4_drda",
            "drda secchk correlid 5 srvnam \"DB2SRV\" rdbnam \"SAMPLE\"",
            "drda secchk",
        ),
        ("w4_p9", "p9 treaddir tag 7 fid 3 msize 2048", "p9 treaddir"),
        (
            "w4_isns_tcp",
            "isns devattrqry txid 7 iscsiname \"iqn.2026-01.org.example:init1\"",
            "isns devattrqry",
        ),
        ("w4_isns_udp", "isns transport udp scn", "isns scn"),
        (
            "w4_srt_handshake",
            "srt handshake sockid 77 seqnum 500 ts 2000 streamid \"live/cam1\"",
            "srt",
        ),
        (
            "w4_srt_ack",
            "srt ack sockid 12 seqnum 44 ts 3000",
            "srt ack",
        ),
        (
            "w4_proxyproto_v1",
            "proxyproto v1 clientip 198.51.100.1 serverip 198.51.100.2 clientport 40000 serverport 8443",
            "proxyproto v1",
        ),
        (
            "w4_proxyproto_local",
            "proxyproto v2 local",
            "proxyproto local",
        ),
        (
            "w4_slp_udp",
            "slp srvrply xid 99 url \"service:ldap://10.0.0.1\"",
            "slp srvrply",
        ),
        ("w4_slp_tcp", "slp transport tcp srvrqst xid 12", "slp"),
        (
            "w4_zep_data",
            "zep channel 15 deviceid 0x1234 lqi 200 panid 0xBEEF seqnum 9",
            "zep",
        ),
        ("w4_zep_ack", "zep ack seqnum 9", "zep ack"),
        (
            "w4_matter_udp",
            "matter mrpack exchangeid 77 msgcounter 42",
            "matter mrpack",
        ),
        (
            "w4_matter_tcp",
            "matter transport tcp pbkdfparamresp",
            "matter pbkdfparamresp",
        ),
        (
            "upg_socks4",
            "socks version 4 connect addr \"198.51.100.7\" targetport 8080 user \"ops\"",
            "socks version 4",
        ),
        (
            "upg_socks4a",
            "socks version 4 connect addr \"api.internal\" targetport 443 user \"ops\"",
            "socks version 4",
        ),
        (
            "upg_radius_coa_req",
            "radius coarequest id 9 user \"alice\" nasip 10.1.1.1",
            "radius coarequest",
        ),
        (
            "upg_radius_disc_ack",
            "radius disconnectack id 9",
            "radius disconnectack",
        ),
        ("upg_amqp_v1_hdr", "amqp version 1", "amqp version 1"),
        (
            "upg_amqp_v1_hb",
            "amqp version 1 heartbeat",
            "amqp version 1 heartbeat",
        ),
    ];

    for &(label, stmt, kw) in dual_stack_cases {
        assert_dual_stack_roundtrip(label, stmt, kw);
    }
}

// ============================================================================
// 2. Container Variants, LinkType Normalization, Padding/FCS & Fuzz Safety
// ============================================================================

/// Verifies all four classic `.pcap` magic headers and `.pcapng` `IfTsResol`/`IfTsOffset`/`SimplePacketBlock`.
#[test]
fn test_classic_pcap_all_4_magic_variants_and_pcapng_tsresol() {
    let frames = compile_frames(
        r#"
        host a { ip 10.0.0.1 mac 00:11:22:33:44:01 }
        host b { ip 10.0.0.2 mac 00:11:22:33:44:02 }
        flow f(x, y) {
            x -> y icmp echorequest id 1 seq 1
            x <- y icmp echoreply id 1 seq 1
        }
        capture { f(a, b) }
        "#,
    );
    let f0 = frames[0].0.clone();
    let f1 = frames[1].0.clone();

    let pcap_le_us = build_legacy_pcap(
        false,
        false,
        1,
        &[(100, 5_000, f0.clone()), (100, 8_000, f1.clone())],
    );
    assert_eq!(&pcap_le_us[0..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
    let out_le_us = reverse_pcap_bytes(&pcap_le_us).expect("reverse LE microsecond .pcap");
    assert!(
        out_le_us.frasm.contains("host host1")
            && out_le_us.frasm.contains("icmp echoreply")
            && out_le_us.frasm.contains("wait 3ms")
    );

    let pcap_be_us = build_legacy_pcap(
        true,
        false,
        1,
        &[(100, 1_000, f0.clone()), (100, 1_250, f1.clone())],
    );
    assert_eq!(&pcap_be_us[0..4], &[0xa1, 0xb2, 0xc3, 0xd4]);
    let out_be_us = reverse_pcap_bytes(&pcap_be_us).expect("reverse BE microsecond .pcap");
    assert!(out_be_us.frasm.contains("icmp echoreply") && out_be_us.frasm.contains("wait 250us"));

    let pcap_le_ns = build_legacy_pcap(
        false,
        true,
        1,
        &[(100, 1_000, f0.clone()), (100, 1_750, f1.clone())],
    );
    assert_eq!(&pcap_le_ns[0..4], &[0x4d, 0x3c, 0xb2, 0xa1]);
    let out_le_ns = reverse_pcap_bytes(&pcap_le_ns).expect("reverse LE nanosecond .pcap");
    assert!(out_le_ns.frasm.contains("icmp echoreply") && out_le_ns.frasm.contains("wait 750ns"));

    let pcap_be_ns = build_legacy_pcap(
        true,
        true,
        1,
        &[(100, 2_000, f0.clone()), (100, 2_500, f1.clone())],
    );
    assert_eq!(&pcap_be_ns[0..4], &[0xa1, 0xb2, 0x3c, 0x4d]);
    let out_be_ns = reverse_pcap_bytes(&pcap_be_ns).expect("reverse BE nanosecond .pcap");
    assert!(out_be_ns.frasm.contains("icmp echoreply") && out_be_ns.frasm.contains("wait 500ns"));

    let ng_ms = build_pcapng_with_options(
        DataLink::ETHERNET,
        vec![
            InterfaceDescriptionOption::IfTsResol(
                pcap_file::pcapng::blocks::interface_description::InterfaceTsResolution::MILLI,
            ),
            InterfaceDescriptionOption::IfTsOffset(100),
        ],
        &[(f0.clone(), 100_010_000_000), (f1.clone(), 100_015_000_000)],
    );
    assert!(
        reverse_pcap_bytes(&ng_ms)
            .expect("reverse PCAPNG IfTsResol(3)")
            .frasm
            .contains("wait 5ms")
    );

    let ng_bin = build_pcapng_with_options(
        DataLink::ETHERNET,
        vec![InterfaceDescriptionOption::IfTsResol(
            pcap_file::pcapng::blocks::interface_description::InterfaceTsResolution::new(true, 10)
                .expect("valid binary ts resolution"),
        )],
        &[(f0.clone(), 1_000_000_000), (f1.clone(), 3_000_000_000)],
    );
    assert!(
        reverse_pcap_bytes(&ng_bin)
            .expect("reverse PCAPNG binary IfTsResol")
            .frasm
            .contains("wait 2s")
    );

    let mut ng_spb_buf = Vec::new();
    {
        let mut writer = PcapNgWriter::new(&mut ng_spb_buf).expect("create PcapNgWriter");
        let idb = InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 65535,
            options: vec![InterfaceDescriptionOption::IfTsResol(
                pcap_file::pcapng::blocks::interface_description::InterfaceTsResolution::NANO,
            )],
        };
        writer
            .write_block(&Block::InterfaceDescription(idb))
            .expect("write IDB");
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_nanos(1_000_000),
            original_len: f0.len() as u32,
            data: Cow::Borrowed(&f0),
            options: Vec::new(),
        };
        writer
            .write_block(&Block::EnhancedPacket(epb))
            .expect("write EPB");
        let spb = SimplePacketBlock {
            original_len: f1.len() as u32,
            data: Cow::Borrowed(&f1),
        };
        writer
            .write_block(&Block::SimplePacket(spb))
            .expect("write SPB");
    }
    let out_spb = reverse_pcap_bytes(&ng_spb_buf).expect("reverse PCAPNG SimplePacketBlock");
    assert_eq!(out_spb.packet_count, 2);
    assert!(out_spb.frasm.contains("wait 0ms"));

    assert!(reverse_pcap_bytes(&[0x01, 0x02]).is_err());
    assert!(reverse_pcap_bytes(b"NOT_A_PCAP_FILE").is_err());
}

/// Verifies LinkType normalization across `ETHERNET`, `RAW`, `IPV4`, `IPV6`, `LINUX_SLL`, `LINUX_SLL2`, `NULL`, and `LOOP`.
#[test]
fn test_linktype_normalization_all_8_encapsulations() {
    let v4_eth = compile_frames(
        r#"
        host a { ip 10.1.1.1 mac 00:11:22:33:44:01 }
        host b { ip 10.1.1.2 mac 00:11:22:33:44:02 }
        flow f(x, y) { x -> y dns query txid 0x2222 qname "norm.example" qtype "a" }
        capture { f(a, b) }
        "#,
    )[0]
    .0
    .clone();
    let v4_l3 = v4_eth[14..].to_vec();

    let v6_eth = compile_frames(
        r#"
        host a { ip 2001:db8::1 mac 00:11:22:33:44:01 }
        host b { ip 2001:db8::2 mac 00:11:22:33:44:02 }
        flow f(x, y) { x -> y icmp echorequest id 99 seq 3 }
        capture { f(a, b) }
        "#,
    )[0]
    .0
    .clone();
    let v6_l3 = v6_eth[14..].to_vec();

    let out_eth =
        reverse_pcap_bytes(&build_legacy_pcap(false, false, 1, &[(1, 0, v4_eth)])).unwrap();
    assert!(out_eth.frasm.contains("dns query") && out_eth.frasm.contains("mac 00:11:22:33:44:01"));
    assert!(compile_program(&parse_program(&out_eth.frasm).unwrap()).is_ok());

    let out_raw = reverse_pcap_bytes(&build_legacy_pcap(
        false,
        false,
        101,
        &[(1, 0, v4_l3.clone())],
    ))
    .unwrap();
    assert!(out_raw.frasm.contains("dns query") && !out_raw.frasm.contains("mac "));
    assert!(compile_program(&parse_program(&out_raw.frasm).unwrap()).is_ok());

    let out_ipv4 = reverse_pcap_bytes(&build_legacy_pcap(
        false,
        false,
        228,
        &[(1, 0, v4_l3.clone())],
    ))
    .unwrap();
    assert!(out_ipv4.frasm.contains("dns query") && !out_ipv4.frasm.contains("mac "));
    assert!(compile_program(&parse_program(&out_ipv4.frasm).unwrap()).is_ok());

    let out_ipv6 = reverse_pcap_bytes(&build_legacy_pcap(
        false,
        false,
        229,
        &[(1, 0, v6_l3.clone())],
    ))
    .unwrap();
    assert!(out_ipv6.frasm.contains("icmp echorequest") && !out_ipv6.frasm.contains("mac "));
    assert!(compile_program(&parse_program(&out_ipv6.frasm).unwrap()).is_ok());

    let mut sll1 = Vec::with_capacity(16 + v4_l3.len());
    sll1.extend_from_slice(&0u16.to_be_bytes());
    sll1.extend_from_slice(&1u16.to_be_bytes());
    sll1.extend_from_slice(&6u16.to_be_bytes());
    sll1.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00]);
    sll1.extend_from_slice(&0x0800u16.to_be_bytes());
    sll1.extend_from_slice(&v4_l3);
    let out_sll1 =
        reverse_pcap_bytes(&build_legacy_pcap(false, false, 113, &[(1, 0, sll1)])).unwrap();
    assert!(out_sll1.frasm.contains("dns query") && out_sll1.frasm.contains("00:11:22:33:44:55"));
    assert!(compile_program(&parse_program(&out_sll1.frasm).unwrap()).is_ok());

    let mut sll2 = vec![0u8; 20];
    sll2[0..2].copy_from_slice(&0x86DDu16.to_be_bytes());
    sll2[8..10].copy_from_slice(&1u16.to_be_bytes());
    sll2[11] = 6;
    sll2[12..18].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    sll2.extend_from_slice(&v6_l3);
    let out_sll2 =
        reverse_pcap_bytes(&build_legacy_pcap(false, false, 276, &[(1, 0, sll2)])).unwrap();
    assert!(
        out_sll2.frasm.contains("icmp echorequest") && out_sll2.frasm.contains("aa:bb:cc:dd:ee:ff")
    );
    assert!(compile_program(&parse_program(&out_sll2.frasm).unwrap()).is_ok());

    let mut bsd_null = Vec::with_capacity(4 + v4_l3.len());
    bsd_null.extend_from_slice(&2u32.to_le_bytes());
    bsd_null.extend_from_slice(&v4_l3);
    let out_null =
        reverse_pcap_bytes(&build_legacy_pcap(false, false, 0, &[(1, 0, bsd_null)])).unwrap();
    assert!(out_null.frasm.contains("dns query") && !out_null.frasm.contains("mac "));
    assert!(compile_program(&parse_program(&out_null.frasm).unwrap()).is_ok());

    let mut obsd_loop = Vec::with_capacity(4 + v6_l3.len());
    obsd_loop.extend_from_slice(&24u32.to_be_bytes());
    obsd_loop.extend_from_slice(&v6_l3);
    let out_loop =
        reverse_pcap_bytes(&build_legacy_pcap(false, false, 108, &[(1, 0, obsd_loop)])).unwrap();
    assert!(out_loop.frasm.contains("icmp echorequest") && !out_loop.frasm.contains("mac "));
    assert!(compile_program(&parse_program(&out_loop.frasm).unwrap()).is_ok());
}

/// Verifies that 60-byte Ethernet minimum padding and 4-byte FCS trailers are stripped cleanly.
#[test]
fn test_ethernet_padding_and_fcs_trailer_stripping() {
    let frames = compile_frames(
        r#"
        host a { ip 192.168.10.1 mac 00:11:22:33:44:01 }
        host b { ip 192.168.10.2 mac 00:11:22:33:44:02 }
        flow f(x, y) {
            x -> y tcp syn seq 1000 srcport 50000 dstport 80
            x -> y arp request
            x -> y vlan 100 icmp echorequest id 10 seq 1
        }
        capture { f(a, b) }
        "#,
    );
    let ipv4_tcp_syn = frames[0].0.clone();
    let arp_req = frames[1].0.clone();
    let vlan_icmp = frames[2].0.clone();

    let mut ipv4_padded_fcs = ipv4_tcp_syn.clone();
    ipv4_padded_fcs.resize(60, 0x00);
    ipv4_padded_fcs.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

    let mut arp_padded_60 = arp_req.clone();
    arp_padded_60.resize(60, 0x00);
    let mut arp_padded_64 = arp_padded_60.clone();
    arp_padded_64.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe]);

    let mut vlan_padded_64 = vlan_icmp.clone();
    vlan_padded_64.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);

    let v6_udp = compile_frames(
        r#"
        host a { ip 2001:db8::1 mac 00:11:22:33:44:01 }
        host b { ip 2001:db8::2 mac 00:11:22:33:44:02 }
        flow f(x, y) { x -> y ntp vn 4 mode 3 }
        capture { f(a, b) }
        "#,
    )[0]
    .0
    .clone();
    let mut v6_with_fcs = v6_udp.clone();
    v6_with_fcs.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);

    let eapol_raw = compile_frames(
        r#"
        host a { mac 00:11:22:33:44:01 }
        host b { mac 00:11:22:33:44:02 }
        flow f(x, y) { x -> y eapol type start }
        capture { f(a, b) }
        "#,
    )[0]
    .0
    .clone();
    let mut eapol_padded_64 = eapol_raw.clone();
    eapol_padded_64.resize(60, 0x00);
    eapol_padded_64.extend_from_slice(&[0xfe, 0xed, 0xfa, 0xce]);

    for (label, padded, orig_unpadded, expected_kw) in [
        ("ipv4_tcp_fcs", ipv4_padded_fcs, ipv4_tcp_syn, "tcp syn"),
        ("arp_pad_60", arp_padded_60, arp_req.clone(), "arp request"),
        ("arp_fcs_64", arp_padded_64, arp_req, "arp request"),
        (
            "vlan_icmp_fcs",
            vlan_padded_64,
            vlan_icmp,
            "icmp echorequest",
        ),
        ("ipv6_ntp_fcs", v6_with_fcs, v6_udp, "ntp"),
        ("eapol_fcs_64", eapol_padded_64, eapol_raw, "eapol"),
    ] {
        let pcap = build_legacy_pcap(false, false, 1, &[(1, 0, padded)]);
        let reversed = reverse_pcap_bytes(&pcap)
            .unwrap_or_else(|e| panic!("[{label}] failed to reverse padded frame: {e}"));
        assert!(reversed.frasm.contains(expected_kw) && !reversed.frasm.contains("hexpayload"));
        let reframes = compile_frames(&reversed.frasm);
        assert_eq!(reframes[0].0, orig_unpadded);
    }
}

/// Verifies lossless `udp`/`tcp` + `hexpayload` fallback on encrypted SNMPv3, TLS, SSH, and WireGuard/QUIC.
#[test]
fn test_encrypted_traffic_lossless_fallback_without_decryption() {
    let snmp3_encrypted_src = r#"
        host agent { ip 10.151.0.1   mac 00:11:22:33:44:01 }
        host nms   { ip 10.151.0.250 mac 00:11:22:33:44:02 }
        flow f(a, n) {
            a -> n snmp3 trap user "secops" engineid "80001f8880510001" engineboots 5 enginetime 1200 auth sha256 "authpass123" priv aes "privpass123" oid 1.3.6.1.6.3.1.1.5.3 wait 5ms
            a -> n snmp3 get user "legacy" engineid "80001f8880510002" engineboots 1 enginetime 99 auth md5 "md5secret123" priv des "dessecret123" oid 1.3.6.1.2.1.1.1.0 wait 5ms
            a -> n snmp3 trap user "authonly" engineid "80001f8880510003" auth sha512 "sha512secret" oid 1.3.6.1.2.1.1.3.0 wait 5ms
        }
        capture { f(agent, nms) }
    "#;
    let orig_snmp = compile_frames(snmp3_encrypted_src);
    let pcap_snmp = serialize_pcapng(&orig_snmp).expect("serialize snmp3 pcapng");
    let rev_snmp = reverse_pcap_bytes(&pcap_snmp).expect("reverse encrypted SNMPv3");
    assert!(rev_snmp.frasm.contains("udp") && rev_snmp.frasm.contains("hexpayload"));
    let re_snmp = compile_frames(&rev_snmp.frasm);
    assert_eq!(orig_snmp.len(), re_snmp.len());
    for ((ob, _), (rb, _)) in orig_snmp.iter().zip(re_snmp.iter()) {
        assert_eq!(ob, rb);
    }

    let encrypted_mix_src = r#"
        host client { ip 10.200.0.10 mac 00:11:22:33:44:10 }
        host server { ip 10.200.0.20 mac 00:11:22:33:44:20 }
        flow f(c, s) {
            c -> s tls appdata hexpayload "9f8e7d6c5b4a39281706f5e4d3c2b1a0" wait 2ms
            c <- s tcp psh ack srcport 443 dstport 12345 hexpayload "1703030004aabbccdd170303000411223344" wait 2ms
            c -> s tcp psh ack srcport 12345 dstport 22 hexpayload "e491a75c82094b11d033fe87412299ab" wait 2ms
            c -> s udp srcport 51820 dstport 51820 hexpayload "04000000778899aabbccddeeff00112233445566778899" wait 2ms
        }
        capture { f(client, server) }
    "#;
    let orig_mix = compile_frames(encrypted_mix_src);
    let pcap_mix = serialize_pcapng(&orig_mix).expect("serialize encrypted mix pcapng");
    let rev_mix = reverse_pcap_bytes(&pcap_mix).expect("reverse encrypted TLS/SSH/UDP mix");
    let re_mix = compile_frames(&rev_mix.frasm);
    assert_eq!(orig_mix.len(), 4);
    assert_eq!(re_mix.len(), 5);
    assert_eq!(orig_mix[0].0, re_mix[0].0);
    assert_eq!(orig_mix[2].0, re_mix[3].0);
    assert_eq!(orig_mix[3].0, re_mix[4].0);
    let tls_rec_1 = &re_mix[1].0[54..];
    let tls_rec_2 = &re_mix[2].0[54..];
    assert_eq!(
        tls_rec_1,
        &[0x17, 0x03, 0x03, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd]
    );
    assert_eq!(
        tls_rec_2,
        &[0x17, 0x03, 0x03, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44]
    );
    let seq1 = u32::from_be_bytes(re_mix[1].0[38..42].try_into().unwrap());
    let seq2 = u32::from_be_bytes(re_mix[2].0[38..42].try_into().unwrap());
    assert_eq!(seq2, seq1.wrapping_add(9));
}

/// Verifies fuzz safety (zero panics and 100% compilable `.frasm` output) on truncated/corrupted frames.
#[test]
fn test_malformed_and_truncated_headers_and_corrupted_l7_ports_fuzz_safety() {
    let sub_14_pcap = build_legacy_pcap(false, false, 1, &[(1, 0, vec![0u8; 10])]);
    assert!(reverse_pcap_bytes(&sub_14_pcap).is_err());

    let mut fuzz_frames: Vec<(u32, u32, Vec<u8>)> = Vec::new();
    let dst_src = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x02, 0x00, 0x11, 0x22, 0x33, 0x44, 0x01,
    ];

    let mut trunc_vlan = dst_src.to_vec();
    trunc_vlan.extend_from_slice(&[0x81, 0x00, 0x00]);
    fuzz_frames.push((1, 0, trunc_vlan));

    let mut trunc_qinq = dst_src.to_vec();
    trunc_qinq.extend_from_slice(&[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x01]);
    fuzz_frames.push((1, 1000, trunc_qinq));

    let mut trunc_mpls = dst_src.to_vec();
    trunc_mpls.extend_from_slice(&[0x88, 0x47, 0x00, 0x01, 0x00, 0x40]);
    fuzz_frames.push((1, 2000, trunc_mpls));

    let mut trunc_ipv4 = dst_src.to_vec();
    trunc_ipv4.extend_from_slice(&[0x08, 0x00, 0x42, 0x00, 0x00, 0x14, 0x12, 0x34]);
    fuzz_frames.push((1, 3000, trunc_ipv4));

    let mut trunc_ipv6 = dst_src.to_vec();
    trunc_ipv6.extend_from_slice(&[0x86, 0xdd, 0x60, 0x00, 0x00, 0x00, 0x00, 0x10, 17, 64]);
    fuzz_frames.push((1, 4000, trunc_ipv6));

    for (proto, bad_l4) in [
        (6u8, vec![0x00, 0x50, 0x1f, 0x90, 0x00]),
        (17u8, vec![0x00, 0x35, 0x00]),
        (132u8, vec![0x0b, 0x59, 0x0b, 0x59, 0x01, 0x02]),
    ] {
        let mut f = dst_src.to_vec();
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        let ip_len = (20 + bad_l4.len()) as u16;
        f.extend_from_slice(&[0x45, 0x00]);
        f.extend_from_slice(&ip_len.to_be_bytes());
        f.extend_from_slice(&[0x12, 0x34, 0x00, 0x00, 64, proto, 0x00, 0x00]);
        f.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        f.extend_from_slice(&bad_l4);
        fuzz_frames.push((2, u32::from(proto) * 1000, f));
    }

    let ports: &[u16] = &[
        53, 67, 80, 123, 161, 162, 389, 443, 445, 502, 514, 1812, 3306, 5060, 5432, 6379, 20000,
        47808, 4840,
    ];
    let corrupted_payloads: &[&[u8]] = &[
        &[0xff],
        &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
        ],
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0x7f, 0x02, 0x01, 0x03],
        b"GET / HTTP/1.1\r\nHost: \xff\xfe\x00\r\n\r\n",
        b"\x16\x03\x03\x00\xff\x01\x00\x00\xfb\x03\x03",
        b"\x05\x64\x05\xc0\x01\x00\x00\x04\xff\xff",
        b"HEL\x46\xff\xff\x00\x00",
    ];

    let mut ts_counter = 10_000u32;
    for &port in ports {
        for sample in corrupted_payloads {
            ts_counter += 100;
            fuzz_frames.push((3, ts_counter, craft_ipv4_udp_frame(49152, port, sample)));
            ts_counter += 100;
            fuzz_frames.push((3, ts_counter, craft_ipv4_tcp_frame(49152, port, sample)));
        }
    }

    let fuzz_pcap = build_legacy_pcap(false, false, 1, &fuzz_frames);
    let reversed = reverse_pcap_bytes(&fuzz_pcap)
        .expect("reverse_pcap_bytes must never panic or fail on surviving malformed frames");
    assert_eq!(reversed.packet_count, fuzz_frames.len());

    let recompiled = compile_frames(&reversed.frasm);
    assert_eq!(recompiled.len(), fuzz_frames.len());
}

/// Verifies bidirectional `LINUX_SLL` (`tcpdump -i any`, linktype `113`) and `LINUX_SLL2` (`276`)
/// captures preserve a 2-host topology instead of splitting each IP into send/receive host pairs.
#[test]
fn test_linux_sll_bidirectional_two_host_preservation() {
    let eth_frames = compile_frames(
        r#"
        host cli { ip 10.55.0.10 mac 00:11:22:33:44:10 }
        host srv { ip 10.55.0.20 mac 00:11:22:33:44:20 }
        capture {
            cli -> srv dns query txid 0x1234 qname "any.example" qtype "a" wait 1ms
            cli <- srv dns response txid 0x1234 qname "any.example" qtype "a" rdata "10.55.0.99" wait 2ms
        }
        "#,
    );
    let req_l3 = &eth_frames[0].0[14..];
    let resp_l3 = &eth_frames[1].0[14..];

    let wrap_sll1 = |pkttype: u16, mac: [u8; 6], l3: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + l3.len());
        out.extend_from_slice(&pkttype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&6u16.to_be_bytes());
        out.extend_from_slice(&mac);
        out.extend_from_slice(&[0x00, 0x00]);
        out.extend_from_slice(&0x0800u16.to_be_bytes());
        out.extend_from_slice(l3);
        out
    };
    let sll1_pcap = build_legacy_pcap(
        false,
        false,
        113,
        &[
            (
                1,
                0,
                wrap_sll1(4, [0x00, 0x11, 0x22, 0x33, 0x44, 0x10], req_l3),
            ),
            (
                1,
                2_000,
                wrap_sll1(0, [0x00, 0x11, 0x22, 0x33, 0x44, 0x20], resp_l3),
            ),
        ],
    );
    let rev_sll1 = reverse_pcap_bytes(&sll1_pcap).expect("reverse bidirectional LINUX_SLL");
    assert_eq!(
        rev_sll1.host_count, 2,
        "LINUX_SLL 2-host dialog must not split into 4 hosts:\n{}",
        rev_sll1.frasm
    );
    assert!(!rev_sll1.frasm.contains("host3"));
    assert_eq!(compile_frames(&rev_sll1.frasm).len(), 2);

    let wrap_sll2 = |pkttype: u8, mac: [u8; 6], l3: &[u8]| -> Vec<u8> {
        let mut out = vec![0u8; 20];
        out[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
        out[8..10].copy_from_slice(&1u16.to_be_bytes());
        out[10] = pkttype;
        out[11] = 6;
        out[12..18].copy_from_slice(&mac);
        out.extend_from_slice(l3);
        out
    };
    let sll2_pcap = build_legacy_pcap(
        false,
        false,
        276,
        &[
            (
                1,
                0,
                wrap_sll2(4, [0x00, 0x11, 0x22, 0x33, 0x44, 0x10], req_l3),
            ),
            (
                1,
                2_000,
                wrap_sll2(0, [0x00, 0x11, 0x22, 0x33, 0x44, 0x20], resp_l3),
            ),
        ],
    );
    let rev_sll2 = reverse_pcap_bytes(&sll2_pcap).expect("reverse bidirectional LINUX_SLL2");
    assert_eq!(
        rev_sll2.host_count, 2,
        "LINUX_SLL2 2-host dialog must not split into 4 hosts:\n{}",
        rev_sll2.frasm
    );
    assert_eq!(compile_frames(&rev_sll2.frasm).len(), 2);
}

/// Verifies end-to-end PCAP confidentiality sanitization (`reverse` -> edit `host1`/`host2` MAC/IP,
/// VLAN, and L2–L7 strings -> recompile to `.pcap`/`.pcapng`) leaves zero original identifiers.
#[test]
fn test_multi_host_pcap_confidentiality_redact_and_recompile() {
    let sensitive_src = r#"
        host corp_cli { ip 172.29.88.14  mac d4:be:d9:77:88:14 }
        host corp_srv { ip 172.29.88.200 mac 00:50:56:99:88:c8 }
        capture {
            corp_cli -> corp_srv vlan 777 lldp chassisid "core-sw-hq.secretcorp.internal" portid "Gi1/0/1" addr 172.29.88.200 comment "INC-99421" wait 1ms
            corp_cli <- corp_srv vlan 777 dns response txid 0x7777 flags 0x8580 qname "payroll-db.secretcorp.internal" qtype "a" rdata "172.29.88.200" wait 1ms
            corp_cli -> corp_srv vlan 777 tls clienthello sni "sso.secretcorp.internal" alpn "h2" wait 1ms
            corp_cli -> corp_srv vlan 777 quic initial dcid 0x1122334455667788 scid 0x8877665544332211 sni "quic.secretcorp.internal" alpn "h3" wait 1ms
            corp_cli -> corp_srv vlan 777 http get uri "/v1/login" hosthdr "sso.secretcorp.internal" header "X-Tenant" "SecretCorpProd" wait 1ms
            corp_cli -> corp_srv vlan 777 sip invite uri "sip:ceo@secretcorp.internal" from "sip:ceo@secretcorp.internal" to "sip:ops@secretcorp.internal" callid "sec-77" header "P-Asserted-Identity" "sip:ceo@secretcorp.internal" wait 1ms
            corp_cli -> corp_srv vlan 777 radius accessrequest id 3 user "jdoe@secretcorp.internal" nasip 172.29.88.14 callingid "D4-BE-D9-77-88-14" hostname "wlc-hq.secretcorp.internal"
        }
    "#;
    let orig_frames = compile_frames(sensitive_src);
    let raw_pcapng = serialize_pcapng(&orig_frames).expect("serialize sensitive pcapng");
    let reversed = reverse_pcap_bytes(&raw_pcapng).expect("reverse sensitive pcapng");
    assert!(
        !reversed.frasm.contains("hexpayload"),
        "All L2-L7 confidential identifiers must decompile into editable .frasm fields:\n{}",
        reversed.frasm
    );

    let redacted_frasm = reversed
        .frasm
        .replace("172.29.88.14", "192.0.2.10")
        .replace("172.29.88.200", "192.0.2.20")
        .replace("d4:be:d9:77:88:14", "00:00:5e:00:53:10")
        .replace("00:50:56:99:88:c8", "00:00:5e:00:53:20")
        .replace("D4-BE-D9-77-88-14", "00-00-5E-00-53-10")
        .replace("vlan 777", "vlan 100")
        .replace("secretcorp.internal", "example.test")
        .replace("SecretCorpProd", "RedactedLab")
        .replace("INC-99421", "REDACTED")
        .replace("payroll-db", "db-lab")
        .replace("core-sw-hq", "sw-lab")
        .replace("wlc-hq", "nas-lab")
        .replace("jdoe", "user1")
        .replace("ceo", "user2");

    let clean_frames = compile_frames(&redacted_frasm);
    assert_eq!(clean_frames.len(), orig_frames.len());
    let clean_pcap = serialize_classic_pcap(&clean_frames).expect("serialize sanitized .pcap");
    let clean_pcapng = serialize_pcapng(&clean_frames).expect("serialize sanitized .pcapng");

    for (fmt_label, out_bytes) in [("pcap", &clean_pcap), ("pcapng", &clean_pcapng)] {
        for forbidden in [
            &[172, 29, 88, 14][..],
            &[172, 29, 88, 200][..],
            &[0xd4, 0xbe, 0xd9, 0x77, 0x88, 0x14][..],
            &[0x00, 0x50, 0x56, 0x99, 0x88, 0xc8][..],
            b"secretcorp",
            b"SecretCorp",
            b"payroll-db",
            b"jdoe",
            b"INC-99421",
        ] {
            assert!(
                !contains_subslice(out_bytes, forbidden),
                "Sanitized {fmt_label} leaked sensitive bytes {forbidden:?}"
            );
        }
    }
}

/// Runs a deterministic Xorshift64 container-truncation and frame-byte-mutation loop against
/// [`reverse_pcap_bytes`], asserting zero panics and valid recompilation of surviving outputs.
#[test]
fn test_xorshift64_deterministic_reverse_truncation_and_mutation_no_panic() {
    let seed_frames = compile_frames(
        r#"
        host a { ip 10.77.0.1 mac 00:11:22:33:44:01 }
        host b { ip 10.77.0.2 mac 00:11:22:33:44:02 }
        host a6 { ip 2001:db8::1 mac 00:11:22:33:44:11 }
        host b6 { ip 2001:db8::2 mac 00:11:22:33:44:12 }
        capture {
            a -> b vlan 10 dns query qname "fuzz.example" wait 1ms
            a -> b qinq 20 innervlan 30 tls clienthello sni "fuzz.example" wait 1ms
            a -> b mpls 500 bgp update nlri "10.0.0.0/8" wait 1ms
            a -> b quic initial sni "fuzz.example" wait 1ms
            a -> b kerberos asreq realm "EXAMPLE.COM" cname "alice" wait 1ms
            a -> b ipfix domainid 7 packets 2 octets 128 wait 1ms
            a -> b snmp3 get user "ops" auth sha256 "authsecret12" priv aes "privsecret12" oid 1.3.6.1.2.1.1.1.0 wait 1ms
            a6 -> b6 srv6
        }
        "#,
    );
    let pcap_seed = serialize_classic_pcap(&seed_frames).unwrap();
    let pcapng_seed = serialize_pcapng(&seed_frames).unwrap();

    for cut in (0..pcap_seed.len()).step_by(7) {
        let _ = reverse_pcap_bytes(&pcap_seed[..cut]);
    }
    for cut in (0..pcapng_seed.len()).step_by(9) {
        let _ = reverse_pcap_bytes(&pcapng_seed[..cut]);
    }

    let mut state = 0x5EED_CAFE_2026_1217u64;
    let mut next_u64 = || -> u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for iter in 0..192usize {
        let mut mutated: Vec<(u32, u32, Vec<u8>)> = seed_frames
            .iter()
            .enumerate()
            .map(|(i, (raw, _))| (1, (i as u32) * 1000, raw.clone()))
            .collect();
        let target_idx = (next_u64() as usize) % mutated.len();
        let buf = &mut mutated[target_idx].2;
        let flips = 1 + ((next_u64() as usize) % 4);
        for _ in 0..flips {
            let pos = (next_u64() as usize) % buf.len();
            buf[pos] ^= (next_u64() as u8) | 1;
        }
        if iter.is_multiple_of(3) && buf.len() > 15 {
            let new_len = 14 + ((next_u64() as usize) % (buf.len() - 14));
            buf.truncate(new_len);
        }
        let raw_cap = build_legacy_pcap(false, false, 1, &mutated);
        if let Ok(reversed) = reverse_pcap_bytes(&raw_cap)
            && reversed.packet_count > 0
        {
            let prog = parse_program(&reversed.frasm).expect("mutated reverse output must parse");
            validate_semantics(&prog, &reversed.frasm)
                .expect("mutated reverse output must validate");
            assert!(
                compile_program(&prog).is_ok(),
                "mutated reverse output must recompile"
            );
        }
    }
}

/// Auto-detects `sharkd` (`/usr/bin/sharkd` or `PATH`) and verifies all `1,175` zero-argument native
/// protocols synthesize `0` Wireshark `_ws.malformed` frames using isolated endpoints per protocol
/// (preventing conversation-hijack cross-talk from protocols such as `dof` or `applemidi`).
#[test]
fn test_sharkd_all_519_zero_arg_protocols_zero_malformed() {
    let sharkd_bin = if Path::new("/usr/bin/sharkd").exists() {
        "/usr/bin/sharkd"
    } else {
        "sharkd"
    };
    if Command::new(sharkd_bin)
        .arg("-v")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        return;
    }

    assert_eq!(ALL_PROTOCOLS.len(), 1175);
    let mut src = String::new();
    for (idx, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let hi = idx / 250;
        let lo = (idx % 250) + 1;
        let mac_hi = (idx >> 8) & 0xFF;
        let mac_lo = idx & 0xFF;
        if matches!(
            meta.keyword,
            "ndp"
                | "mld"
                | "srv6"
                | "mipv6"
                | "shim6"
                | "hopopt"
                | "ilnp"
                | "ipv6frag"
                | "ipv6nonxt"
                | "ipv6opts"
                | "ipv6route"
        ) {
            src.push_str(&format!(
                "host ha{idx} {{ ip 2001:db8:99:{idx:x}::1 mac 02:11:{mac_hi:02x}:{mac_lo:02x}:00:01 }}\n\
                 host hb{idx} {{ ip 2001:db8:99:{idx:x}::2 mac 02:11:{mac_hi:02x}:{mac_lo:02x}:00:02 }}\n"
            ));
        } else {
            src.push_str(&format!(
                "host ha{idx} {{ ip 10.100.{hi}.{lo} mac 02:11:{mac_hi:02x}:{mac_lo:02x}:00:01 }}\n\
                 host hb{idx} {{ ip 10.101.{hi}.{lo} mac 02:11:{mac_hi:02x}:{mac_lo:02x}:00:02 }}\n"
            ));
        }
    }
    src.push_str("capture {\n");
    let mut labels = Vec::with_capacity(ALL_PROTOCOLS.len());
    for (idx, meta) in ALL_PROTOCOLS.iter().enumerate() {
        if meta.keyword == "dof" {
            src.push_str(&format!(
                "    ha{idx} -> hb{idx} dof srcport 45678 wait 1ms\n"
            ));
        } else {
            src.push_str(&format!(
                "    ha{idx} -> hb{idx} {} wait 1ms\n",
                meta.keyword
            ));
        }
        labels.push(meta.keyword);
    }
    src.push_str("}\n");

    let (compiled_frames, hosts) =
        frameassembly::backend::compile_program_with_metadata(&parse_program(&src).unwrap())
            .unwrap();
    assert_eq!(compiled_frames.len(), 1175);
    let raw_meta: Vec<(Vec<u8>, u64, Option<String>, u32)> = compiled_frames
        .into_iter()
        .map(|f| (f.data, f.timestamp_ns, f.comment, f.linktype))
        .collect();
    let cap_guard = TempPath::new("sharkd_all1175", "pcapng");
    fs::write(
        cap_guard.as_path(),
        frameassembly::pcap::serialize_pcapng_with_linktypes(&raw_meta, &hosts).unwrap(),
    )
    .unwrap();

    let mut child = Command::new(sharkd_bin)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sharkd -");
    let rpc = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"load\",\"params\":{{\"file\":\"{}\"}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"frames\",\"params\":{{\"filter\":\"_ws.malformed\"}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"bye\"}}\n",
        cap_guard
            .as_str()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(rpc.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait for sharkd -");
    assert!(
        out.status.success(),
        "sharkd exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let id2_line = stdout
        .lines()
        .find(|l| l.contains("\"id\":2"))
        .unwrap_or_else(|| panic!("missing sharkd id:2 response in:\n{stdout}"));
    assert!(
        id2_line.contains("\"result\":[]"),
        "Wireshark sharkd flagged _ws.malformed frames across 1,175 protocols (labels={labels:?}):\n{id2_line}"
    );
}

/// Extracts the declared `ip` address from a `host <host_name> { ... }` line in `.frasm` output.
fn find_host_ip(frasm_source: &str, host_name: &str) -> Option<String> {
    let prefix = format!("host {host_name} {{");
    for line in frasm_source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(&prefix) {
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            for pair in tokens.windows(2) {
                if pair[0] == "ip" {
                    return Some(pair[1].to_string());
                }
            }
        }
    }
    None
}

/// Maps each original host IP in `original_frasm` to its redacted IP in `redacted_frasm` by
/// matching `host1..hostN` declarations in order.
fn extract_host_ip_map(
    original_frasm: &str,
    redacted_frasm: &str,
) -> std::collections::BTreeMap<String, String> {
    let mut mapping = std::collections::BTreeMap::new();
    for line in original_frasm.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("host ")
            && let Some(host_name) = rest.split_whitespace().next()
            && let (Some(orig_ip), Some(new_ip)) = (
                find_host_ip(original_frasm, host_name),
                find_host_ip(redacted_frasm, host_name),
            )
        {
            mapping.insert(orig_ip, new_ip);
        }
    }
    mapping
}

/// Extracts every `mac <addr>` value from `host` lines in `.frasm` output.
fn collect_host_macs(frasm_source: &str) -> Vec<String> {
    let mut macs = Vec::new();
    for line in frasm_source.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("host ") {
            let tokens: Vec<&str> = trimmed.split_whitespace().collect();
            for pair in tokens.windows(2) {
                if pair[0] == "mac" {
                    macs.push(pair[1].trim_end_matches('}').to_string());
                }
            }
        }
    }
    macs
}

/// Verifies end-to-end PCAPNG decompilation and all 5 confidentiality redaction categories across
/// multi-subnet IPv4/IPv6, multicast, `dhcp subnetmask`, vendor MACs + `lldp`/`cdp`, DNS/MX/SNI,
/// HTTP auth headers/bodies, SNMPv3 `authPriv`, PCAPNG comments, and raw `hexpayload`, ensuring
/// zero leaked originals, valid `/24` & `/64` prefix preservation, and clean recompilation.
#[test]
fn test_confidential_redaction_reverse_roundtrip_all_five_categories() {
    use std::net::{Ipv4Addr, Ipv6Addr};

    let source = r#"
        host client_a  { ip 10.42.7.10       mac 00:1c:73:aa:bb:10 }
        host server_a  { ip 10.42.7.20       mac 00:50:56:cc:dd:20 }
        host remote_b  { ip 172.19.88.5      mac 00:1b:21:ee:ff:05 }
        host mcast_v4  { ip 224.0.0.251 }
        host v6_node_a { ip 2001:db8:42:7::10 mac 00:1c:73:11:22:10 }
        host v6_node_b { ip 2001:db8:42:7::20 mac 00:50:56:33:44:20 }
        host sw_a      { mac 00:0e:8c:aa:11:01 }
        host sw_b      { mac 01:80:c2:00:00:0e }

        capture {
            sw_a -> sw_b lldp chassisid "core-dc1-sw01" sysname "core-dc1-sw01.internal.corp" portid "Gi1/0/48" wait 1ms
            sw_a -> sw_b cdp deviceid "edge-dc1-rtr01.internal.corp" portid "Eth0/1" wait 1ms
            client_a -> mcast_v4 mdns query qname "printer.internal.corp" qtype "a" wait 1ms
            client_a -> server_a dhcp offer yiaddr 10.42.7.50 subnetmask 255.255.255.0 wait 1ms
            client_a -> server_a dns query txid 0x3101 qname "mail.internal.corp" qtype "mx" wait 1ms
            client_a <- server_a dns response txid 0x3101 qname "mail.internal.corp" qtype "mx" rdata "10 mx.internal.corp" wait 1ms
            client_a <- server_a dns response txid 0x3102 qname "mcast.internal.corp" qtype "a" rdata "224.0.0.251" wait 1ms
            client_a -> server_a tls clienthello sni "secret-portal.internal.corp" ciphersuite 4865 alpn "h2" wait 1ms
            client_a -> server_a http get uri "/api/export?token=supersecret42" hosthdr "secret-portal.internal.corp" header "Authorization" "Bearer TopSecretJwtValue" body "customer-ssn-123-45-6789" comment "ticket-INC998877" wait 1ms
            client_a -> remote_b snmp3 trap user "netops_admin" engineid "80001f888011223344" engineboots 5 enginetime 3600 auth sha256 "AuthSecret99!" priv aes "PrivSecret88!" oid 1.3.6.1.6.3.1.1.5.3 wait 1ms
            client_a -> remote_b udp srcport 45000 dstport 9999 hexpayload "deadbeefcafebabe" wait 1ms
            v6_node_a -> v6_node_b icmp echorequest id 7 seq 1
        }
    "#;

    let original_frames = compile_frames(source);
    let pcapng_bytes = serialize_pcapng(&original_frames).expect("serialize multi-protocol pcapng");
    let reversed = reverse_pcap_bytes(&pcapng_bytes).expect("reverse multi-protocol pcapng");
    assert_eq!(reversed.packet_count, original_frames.len());

    let inventory =
        scan_confidential_inventory(&reversed.frasm).expect("scan confidential inventory");
    assert!(
        inventory.has_any(),
        "inventory must detect confidential items"
    );
    assert!(
        inventory.ip_count > 0,
        "expected IP occurrences in inventory"
    );
    assert!(
        inventory.mac_and_l2_count > 0,
        "expected MAC/L2 occurrences in inventory"
    );
    assert!(
        inventory.names_and_ids_count > 0,
        "expected hostname/SNI/URI occurrences in inventory"
    );
    assert!(
        inventory.credentials_count > 0,
        "expected HTTP auth header credential in inventory"
    );
    assert!(
        inventory.payloads_and_bodies_count > 0,
        "expected comment/body/hexpayload in inventory"
    );

    let options = ConfidentialOptions {
        key: [0x5Au8; 32],
        obfuscate_ips: true,
        obfuscate_macs_and_l2: true,
        obfuscate_names_and_ids: true,
        redact_credentials: true,
        cut_payloads_and_bodies: true,
    };
    let redacted = apply_confidential_redaction(&reversed.frasm, &options)
        .expect("apply confidential redaction");

    // Verify all 5 categories scrubbed original confidential values
    for leaked in [
        "10.42.7.10",
        "10.42.7.20",
        "10.42.7.50",
        "172.19.88.5",
        "2001:db8:42:7::10",
        "2001:db8:42:7::20",
        "00:1c:73:aa:bb:10",
        "00:50:56:cc:dd:20",
        "00:1b:21:ee:ff:05",
        "00:0e:8c:aa:11:01",
        "core-dc1-sw01",
        "edge-dc1-rtr01",
        "printer.internal.corp",
        "mail.internal.corp",
        "mcast.internal.corp",
        "mx.internal.corp",
        "secret-portal.internal.corp",
        "supersecret42",
        "TopSecretJwtValue",
        "customer-ssn-123-45-6789",
        "ticket-INC998877",
        "deadbeefcafebabe",
    ] {
        assert!(
            !redacted.contains(leaked),
            "redacted .frasm leaked '{leaked}':\n{redacted}"
        );
    }

    // Verify reserved multicast, subnet mask, and Crypto-PAn /24 + /64 prefix preservation
    assert!(
        redacted.contains("224.0.0.251"),
        "multicast IPv4 must be preserved:\n{redacted}"
    );
    assert!(
        redacted.contains("subnetmask 255.255.255.0"),
        "dhcp subnetmask must be preserved:\n{redacted}"
    );
    assert!(
        !redacted.contains("comment ") && !redacted.contains("hexpayload "),
        "comments and hexpayload must be stripped:\n{redacted}"
    );

    let ip_map = extract_host_ip_map(&reversed.frasm, &redacted);
    let mapped_a: Ipv4Addr = ip_map
        .get("10.42.7.10")
        .expect("10.42.7.10 mapped")
        .parse()
        .expect("valid redacted IPv4");
    let mapped_b: Ipv4Addr = ip_map
        .get("10.42.7.20")
        .expect("10.42.7.20 mapped")
        .parse()
        .expect("valid redacted IPv4");
    assert_eq!(
        &mapped_a.octets()[..3],
        &mapped_b.octets()[..3],
        "Crypto-PAn must preserve IPv4 /24 prefix: {mapped_a} vs {mapped_b}"
    );
    assert_ne!(mapped_a, mapped_b, "distinct hosts must remain distinct");

    let mapped_v6_a: Ipv6Addr = ip_map
        .get("2001:db8:42:7::10")
        .expect("v6_a mapped")
        .parse()
        .expect("valid redacted IPv6");
    let mapped_v6_b: Ipv6Addr = ip_map
        .get("2001:db8:42:7::20")
        .expect("v6_b mapped")
        .parse()
        .expect("valid redacted IPv6");
    assert_eq!(
        &mapped_v6_a.octets()[..8],
        &mapped_v6_b.octets()[..8],
        "Crypto-PAn must preserve IPv6 /64 prefix: {mapped_v6_a} vs {mapped_v6_b}"
    );
    assert_ne!(mapped_v6_a, mapped_v6_b);

    for mac in collect_host_macs(&redacted) {
        let first_octet = u8::from_str_radix(&mac[0..2], 16).expect("valid MAC hex octet");
        let is_multicast = (first_octet & 0x01) == 0x01;
        if !is_multicast {
            assert_eq!(
                first_octet & 0x03,
                0x02,
                "redacted unicast MAC must be locally administered: {mac}"
            );
        }
    }

    let reparsed = parse_program(&redacted).expect("redacted .frasm must parse cleanly");
    validate_semantics(&reparsed, &redacted).expect("redacted .frasm must pass validation");
    let recompiled = compile_program(&reparsed).expect("redacted .frasm must recompile");
    assert_eq!(recompiled.len(), original_frames.len());
}

/// Verifies confidential redaction on direct `.frasm` sources containing encrypted SNMPv3 USM
/// `authPriv` credentials and hex `engineid`, SNMPv2 string varbinds, DNS MX priority prefixes,
/// `doip vin`, `gtpc imsi`, multicast L2 MAC preservation, and free-text payloads.
#[test]
fn test_confidential_redaction_snmp3_usm_and_structured_identifiers() {
    let source = r#"
        host mgr      { ip 10.55.1.10 mac 00:1a:2b:3c:4d:10 }
        host dev      { ip 10.55.1.20 mac 00:1a:2b:3c:4d:20 }
        host mcast_l2 { mac 01:80:c2:00:00:0e }
        capture {
            mgr -> dev snmp3 trap user "priv_ops" engineid "80001f888011223344" engineboots 2 enginetime 500 auth sha256 "AuthSecret99!" priv aes "PrivSecret88!" oid 1.3.6.1.6.3.1.1.5.3 varbind 1.3.6.1.2.1.1.5.0 string "prod-core-sw01" wait 1ms
            mgr -> dev dns response txid 0x1001 qname "mail.acme.internal" qtype "mx" rdata "10 mx.acme.internal" wait 1ms
            mgr -> dev doip vin "1HGCM82633A004352" wait 1ms
            mgr -> dev gtpc createsessionrequest teid 0x10 seqnum 1 imsi "310410123456789" apn "corp.internal" wait 1ms
            mgr -> dev dhcp offer yiaddr 10.55.1.99 subnetmask 255.255.255.0 payload "raw-secret" hexpayload "01020304" comment "note-secret" wait 1ms
            dev -> mcast_l2 lldp chassisid "sw-internal" portid "Eth1"
        }
    "#;

    let inventory = scan_confidential_inventory(source).expect("scan direct .frasm inventory");
    assert!(
        inventory.ip_count > 0
            && inventory.mac_and_l2_count > 0
            && inventory.names_and_ids_count > 0
            && inventory.credentials_count > 0
            && inventory.payloads_and_bodies_count > 0
    );

    let options = ConfidentialOptions {
        key: [0xA7u8; 32],
        obfuscate_ips: true,
        obfuscate_macs_and_l2: true,
        obfuscate_names_and_ids: true,
        redact_credentials: true,
        cut_payloads_and_bodies: true,
    };
    let redacted = apply_confidential_redaction(source, &options).expect("redact direct .frasm");

    for leaked in [
        "priv_ops",
        "80001f888011223344",
        "AuthSecret99!",
        "PrivSecret88!",
        "prod-core-sw01",
        "mail.acme.internal",
        "mx.acme.internal",
        "1HGCM82633A004352",
        "310410123456789",
        "corp.internal",
        "raw-secret",
        "01020304",
        "note-secret",
    ] {
        assert!(
            !redacted.contains(leaked),
            "redacted direct .frasm leaked '{leaked}':\n{redacted}"
        );
    }

    assert!(
        redacted.contains("auth sha256 \"REDACTED1234\"")
            && redacted.contains("priv aes \"REDACTED1234\""),
        "snmp3 algorithms must remain intact with redacted passwords:\n{redacted}"
    );
    assert!(
        redacted.contains("subnetmask 255.255.255.0"),
        "dhcp subnetmask must be preserved:\n{redacted}"
    );
    assert!(
        redacted.contains("01:80:c2:00:00:0e"),
        "multicast L2 MAC must be preserved:\n{redacted}"
    );
    assert!(
        !redacted.contains("sw-internal"),
        "LLDP chassisid must be pseudonymized:\n{redacted}"
    );
    assert!(
        redacted.contains("rdata \"10 "),
        "DNS MX numeric preference prefix must be preserved:\n{redacted}"
    );

    let tokens: Vec<&str> = redacted.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "engineid" {
            let value = pair[1].trim_matches('"');
            assert_eq!(value.len(), 18, "engineid must preserve exact hex length");
            assert!(value.chars().all(|ch| ch.is_ascii_hexdigit()));
        } else if pair[0] == "vin" {
            let value = pair[1].trim_matches('"');
            assert_eq!(value.len(), 17, "doip vin must stay 17 chars");
            assert!(
                value
                    .chars()
                    .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit())
            );
        } else if pair[0] == "imsi" {
            let value = pair[1].trim_matches('"');
            assert_eq!(value.len(), 15, "gtpc imsi must stay 15 digits");
            assert!(value.chars().all(|ch| ch.is_ascii_digit()));
        }
    }

    let reparsed = parse_program(&redacted).expect("redacted direct .frasm must parse");
    validate_semantics(&reparsed, &redacted).expect("redacted direct .frasm must validate");
    assert_eq!(compile_program(&reparsed).expect("must recompile").len(), 6);
}

/// Verifies all `313` extended `v3.8.0` zero-argument protocols compile and reverse round-trip cleanly.
#[test]
fn test_all_313_extended_protocols_zero_arg_roundtrip() {
    assert_eq!(ALL_PROTOCOLS.len(), 1175);
    for meta in ALL_PROTOCOLS.iter().skip(206) {
        let (ip_a, ip_b) = if matches!(
            meta.keyword,
            "mipv6"
                | "shim6"
                | "hopopt"
                | "ilnp"
                | "ipv6frag"
                | "ipv6nonxt"
                | "ipv6opts"
                | "ipv6route"
        ) {
            ("2001:db8:99::1", "2001:db8:99::2")
        } else {
            ("10.99.0.1", "10.99.0.2")
        };
        let src = format!(
            "host h1 {{ ip {ip_a} mac 02:11:22:33:44:01 }}\n\
             host h2 {{ ip {ip_b} mac 02:11:22:33:44:02 }}\n\
             capture {{ h1 -> h2 {} }}\n",
            meta.keyword
        );
        let _ =
            assert_protocol_roundtrip(&format!("ext_zero_{}", meta.keyword), &src, meta.keyword);
    }
}

/// Verifies 5-category `confidential.rs` redaction on representative extended `v3.8.0` L2/L3/L7 protocols.
#[test]
fn test_confidential_redaction_extended_v380_protocols() {
    let source = r#"
host h1 { ip 10.42.1.10 mac 00:50:56:11:22:33 }
host h2 { ip 10.42.1.20 mac 00:50:56:44:55:66 }
capture {
    h1 -> h2 edp display "core-edge-1" info "rack-42" vlanname "prod-net"
    h1 -> h2 msnlb clusterip "10.42.1.99" hostip "10.42.1.10"
    h1 -> h2 fdp deviceid "foundry-core" portid "e1/1" software "08.0" platform "ICX"
    h1 -> h2 ulp imsi "310410123456789" msisdn "15551234567"
    h1 -> h2 pkixtsp hosthdr "ts.corp.local" uripath "/api/ts?tok=secret" statusstr "ok"
    h1 -> h2 ipp targethost "print.corp.local:631" printeruri "ipp://print.corp.local:631/ipp/lp1" username "alice"
    h1 -> h2 git targethost "git.corp.local" repo "/secret/app.git" oid "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
    h1 -> h2 wol password "010203040506"
    h1 -> h2 icq password "hunter2" msgtext "private chat"
    h1 -> h2 msrp topath "msrp://bob.corp.local:2855/s;tcp" body "secret message"
    h1 -> h2 cldap basedn "dc=corp,dc=local" filter "(uid=alice)"
    h1 -> h2 rsh clientuser "alice" serveruser "root" command "cat /etc/shadow"
}
"#;
    let inv = frameassembly::reverse::confidential::scan_confidential_inventory(source)
        .expect("scan inventory");
    assert!(inv.ip_count > 0);
    assert!(inv.mac_and_l2_count > 0);
    assert!(inv.names_and_ids_count > 0);
    assert!(inv.credentials_count > 0);
    assert!(inv.payloads_and_bodies_count > 0);

    let key = [0x5Au8; 32];
    let opts = frameassembly::reverse::confidential::ConfidentialOptions {
        key,
        obfuscate_ips: true,
        obfuscate_macs_and_l2: true,
        obfuscate_names_and_ids: true,
        redact_credentials: true,
        cut_payloads_and_bodies: true,
    };
    let redacted =
        frameassembly::reverse::confidential::apply_confidential_redaction(source, &opts)
            .expect("apply redaction");
    for (idx, needle) in [
        "10.42.1.99",
        "core-edge-1",
        "foundry-core",
        "310410123456789",
        "ts.corp.local",
        "print.corp.local",
        "git.corp.local",
        "010203040506",
        "hunter2",
        "private chat",
        "secret message",
        "cat /etc/shadow",
        "dc=corp,dc=local",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
    ]
    .iter()
    .enumerate()
    {
        assert!(!redacted.contains(needle), "value leaked at check #{idx}");
    }
    let reparsed = parse_program(&redacted).expect("redacted v3.8.0 source must parse");
    validate_semantics(&reparsed, &redacted).expect("redacted v3.8.0 source must validate");
    assert_eq!(
        compile_program(&reparsed).expect("must recompile").len(),
        12
    );
}

/// Checks Part B standalone fallbacks, non-initial fragments, 32-bit IPv6 `ipid`, `u64` wait, and TX offload.
#[test]
fn part_b_check_fallbacks_and_fragments() {
    let assert_partb_wire_roundtrip = |label: &str, src: &str, expected_kw: &str| -> String {
        let orig_frames = compile_frames(src);
        let pcap = serialize_pcapng(&orig_frames).unwrap_or_else(|e| panic!("[{label}] {e}"));
        let reversed = reverse_pcap_bytes(&pcap).unwrap_or_else(|e| panic!("[{label}] {e}"));
        assert_eq!(reversed.packet_count, orig_frames.len(), "[{label}] count");
        assert!(
            reversed.frasm.contains("host host1") && reversed.frasm.contains("host host2"),
            "[{label}] hosts:\n{}",
            reversed.frasm
        );
        assert!(
            reversed.frasm.contains(expected_kw),
            "[{label}] missing '{expected_kw}':\n{}",
            reversed.frasm
        );
        let re_frames = compile_frames(&reversed.frasm);
        assert_eq!(
            orig_frames.len(),
            re_frames.len(),
            "[{label}] recompile count"
        );
        for ((ob, _), (rb, _)) in orig_frames.iter().zip(re_frames.iter()) {
            let matches_padded = rb.len() >= ob.len()
                && &rb[..ob.len()] == ob.as_slice()
                && rb[ob.len()..].iter().all(|&b| b == 0);
            assert!(
                ob == rb || matches_padded,
                "[{label}] wire mismatch:\n{}",
                reversed.frasm
            );
        }
        reversed.frasm
    };

    // 1. Standalone eth, llc, and rawip round-trip (no fake vlan 1 or udp fallback).
    assert_partb_wire_roundtrip(
        "partb_eth_custom",
        "host a { mac 02:00:00:00:00:11 }\nhost b { mac 02:00:00:00:00:22 }\ncapture { a -> b eth ethertype 0x88b6 hexpayload \"deadbeef\" }",
        "eth ethertype 0x88b6",
    );
    assert_partb_wire_roundtrip(
        "partb_llc_snap",
        "host a { mac 02:00:00:00:00:11 }\nhost b { mac 02:00:00:00:00:22 }\ncapture { a -> b llc dsap 0xaa ssap 0xaa ctrl 3 oui \"001122\" pid 0x88b6 hexpayload \"cafe\" }",
        "snap oui \"001122\"",
    );
    assert_partb_wire_roundtrip(
        "partb_llc_raw",
        "host a { mac 02:00:00:00:00:11 }\nhost b { mac 02:00:00:00:00:22 }\ncapture { a -> b llc dsap 0x06 ssap 0x06 ctrl 3 hexpayload \"cafe\" }",
        "llc dsap 6 ssap 6",
    );
    assert_partb_wire_roundtrip(
        "partb_rawip_custom",
        "host a { ip 10.10.0.1 }\nhost b { ip 10.10.0.2 }\ncapture { a -> b rawip proto 254 hexpayload \"01020304\" }",
        "rawip proto 254",
    );

    // 2. Non-initial fragments preserve true IP protocol with zero fabricated L4 header.
    for (kw, src) in [
        (
            "icmp",
            "host a { ip 10.10.0.1 }\nhost b { ip 10.10.0.2 }\ncapture { a -> b fragoffset 8 icmp hexpayload \"aabbccdd\" }",
        ),
        (
            "gre",
            "host a { ip 10.10.0.1 }\nhost b { ip 10.10.0.2 }\ncapture { a -> b fragoffset 8 gre hexpayload \"11223344\" }",
        ),
        (
            "esp",
            "host a { ip 10.10.0.1 }\nhost b { ip 10.10.0.2 }\ncapture { a -> b fragoffset 8 esp hexpayload \"55667788\" }",
        ),
    ] {
        let rev = assert_partb_wire_roundtrip(&format!("partb_frag_{kw}"), src, kw);
        assert!(
            !rev.contains(" udp "),
            "fragoffset > 0 must not fall back to udp:\n{rev}"
        );
    }

    // 3. 32-bit IPv6 Fragment ID round-trips; >65535 on IPv4 is rejected.
    let v6_src = "host a { ip 2001:db8::1 }\nhost b { ip 2001:db8::2 }\ncapture { a -> b ipid 0x12345678 mf fragoffset 0 udp hexpayload \"aabb\" }";
    assert_partb_wire_roundtrip("partb_v6_ipid32", v6_src, "ipid 0x12345678");
    let v4_bad =
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b ipid 0x12345678 udp }";
    assert!(
        parse_program(v4_bad).is_err(),
        "IPv4 ipid > 65535 must fail validation"
    );

    // 4. u64 nanosecond wait precision (> 4.29s without lossy rounding).
    let long_wait_src = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b icmp wait 5000000001ns\n a <- b icmp }";
    let long_frames = compile_frames(long_wait_src);
    let long_cap = serialize_pcapng(&long_frames).unwrap();
    let long_rev = reverse_pcap_bytes(&long_cap).unwrap();
    assert!(
        long_rev.frasm.contains("wait 5000000001ns"),
        "lost u64 ns precision:\n{}",
        long_rev.frasm
    );

    // 5. OS NIC TX CHECKSUM_PARTIAL offload seed normalization vs genuine badchecksum.
    let mut tx_frame = compile_frames("host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b tcp psh ack payload \"hello\" }")[0].0.clone();
    let tcp_off = 34usize;
    let partial = !frameassembly::packet::l4_pseudo_checksum(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        6,
        tx_frame.len() - tcp_off,
        &[],
    );
    tx_frame[tcp_off + 16..tcp_off + 18].copy_from_slice(&partial.to_be_bytes());
    let tx_cap = serialize_pcapng(&[(tx_frame, 0)]).unwrap();
    let tx_rev = reverse_pcap_bytes(&tx_cap).unwrap();
    assert!(
        !tx_rev.frasm.contains("badchecksum"),
        "TX offload seed must not emit badchecksum:\n{}",
        tx_rev.frasm
    );
    assert!(
        tx_rev
            .warnings
            .iter()
            .any(|w| w.contains("CHECKSUM_PARTIAL"))
    );
}

/// Checks Part B multi-chunk SCTP unbundling and coalesced Modbus/TCP record unbundling.
#[test]
fn part_b_check_unbundling_and_tso() {
    // 6. Multi-chunk SCTP unbundling (SACK + DATA -> 2 sequential wait 0ms statements).
    let mut sctp_eth = Vec::new();
    sctp_eth.extend_from_slice(&[0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00]);
    let sack = [0x03u8, 0, 0, 16, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0];
    let data = [
        0x00u8, 0x03, 0, 20, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 60, b'A', b'B', b'C', b'D',
    ];
    let mut sctp = vec![0x30, 0x39, 0x96, 0x0c, 0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0];
    sctp.extend_from_slice(&sack);
    sctp.extend_from_slice(&data);
    let crc = frameassembly::builders::carriers::crc32c(&sctp);
    sctp[8..12].copy_from_slice(&crc.to_le_bytes());
    let ip_len = (20 + sctp.len()) as u16;
    let mut ip = vec![
        0x45, 0, 0, 0, 0, 1, 0, 0, 64, 132, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    let ics = frameassembly::packet::internet_checksum(&[&ip]);
    ip[10..12].copy_from_slice(&ics.to_be_bytes());
    sctp_eth.extend_from_slice(&ip);
    sctp_eth.extend_from_slice(&sctp);
    let sctp_rev = reverse_pcap_bytes(&serialize_pcapng(&[(sctp_eth, 0)]).unwrap()).unwrap();
    assert_eq!(
        sctp_rev.packet_count, 2,
        "multi-chunk SCTP must unbundle to 2 statements:\n{}",
        sctp_rev.frasm
    );
    assert!(sctp_rev.frasm.contains("wait 0ms"));

    // 7. Coalesced TCP record unbundling (2 complete Modbus/TCP frames in 1 segment).
    let mb1 = [0u8, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 2];
    let mb2 = [0u8, 2, 0, 0, 0, 6, 1, 3, 0, 4, 0, 2];
    let mut mb_both = Vec::new();
    mb_both.extend_from_slice(&mb1);
    mb_both.extend_from_slice(&mb2);
    let coal = frameassembly::packet::build_wire_packet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        [0x02, 0, 0, 0, 0, 1],
        [0x02, 0, 0, 0, 0, 2],
        &Default::default(),
        &Default::default(),
        &Default::default(),
        true,
        51234,
        502,
        &[
            frameassembly::ast::TcpFlag::Psh,
            frameassembly::ast::TcpFlag::Ack,
        ],
        Some(1000),
        Some(1000),
        Some(64240),
        None,
        Some(&mb_both),
    )
    .unwrap();
    let coal_rev = reverse_pcap_bytes(&serialize_pcapng(&[(coal, 0)]).unwrap()).unwrap();
    assert_eq!(
        coal_rev.packet_count, 2,
        "coalesced Modbus/TCP must unbundle to 2:\n{}",
        coal_rev.frasm
    );
}

/// Checks Part B >64 KiB TSO/GRO TCP super-frame splitting.
#[test]
fn part_b_check_tso_split() {
    // 8. >64 KiB TSO/GRO TCP super-frame split (IPv4 total_len=0 placeholder, 70,000B payload).
    let mut tso = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00];
    tso.extend_from_slice(&[
        0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ]);
    tso.extend_from_slice(&[
        0xc0, 0x00, 0x00, 0x50, 0, 0, 0x03, 0xe8, 0, 0, 0x03, 0xe8, 0x50, 0x18, 0xfa, 0xf0, 0, 0,
        0, 0,
    ]);
    tso.resize(tso.len() + 70_000, b'X');
    let tso_rev = reverse_pcap_bytes(&serialize_pcapng(&[(tso, 0)]).unwrap()).unwrap();
    assert_eq!(
        tso_rev.packet_count, 2,
        "70KB TSO frame must split into 2 segments:\n{}",
        tso_rev.frasm
    );
}

/// Checks Part B out-of-order/snaplen warnings and all 13 newly added capture linktypes.
#[test]
fn part_b_check_warnings_and_linktypes() {
    // 9. Out-of-order timestamp & snaplen-truncation warnings.
    let f1 =
        compile_frames("host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b icmp }")
            [0]
        .0
        .clone();
    let ooo_cap = serialize_pcapng(&[(f1.clone(), 10_000_000), (f1.clone(), 5_000_000)]).unwrap();
    let ooo_rev = reverse_pcap_bytes(&ooo_cap).unwrap();
    assert!(ooo_rev.warnings.iter().any(|w| w.contains("out-of-order")));

    let mut trunc_buf = Vec::new();
    {
        let mut w = PcapNgWriter::new(&mut trunc_buf).unwrap();
        let idb = InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 262_144,
            options: vec![],
        };
        w.write_block(&Block::InterfaceDescription(idb)).unwrap();
        let epb = EnhancedPacketBlock {
            interface_id: 0,
            timestamp: Duration::from_nanos(0),
            original_len: (f1.len() + 20) as u32,
            data: Cow::Borrowed(&f1),
            options: vec![],
        };
        w.write_block(&Block::EnhancedPacket(epb)).unwrap();
    }
    let trunc_rev = reverse_pcap_bytes(&trunc_buf).unwrap();
    assert!(
        trunc_rev
            .warnings
            .iter()
            .any(|w| w.contains("snaplen-truncated"))
    );

    // 10. All 13 newly added linktype normalizers (incl. PKTAP 149/258).
    let ipv4_pkt = f1[14..].to_vec();
    let mut pktap_data = vec![0u8; 24];
    pktap_data[0..4].copy_from_slice(&24u32.to_le_bytes());
    pktap_data[12..16].copy_from_slice(&1u32.to_le_bytes());
    pktap_data.extend_from_slice(&f1);

    let mut nflog_data = vec![2u8, 0, 0, 0];
    let nla_len = (4 + ipv4_pkt.len()) as u16;
    nflog_data.extend_from_slice(&nla_len.to_le_bytes());
    nflog_data.extend_from_slice(&9u16.to_le_bytes());
    nflog_data.extend_from_slice(&ipv4_pkt);
    while !nflog_data.len().is_multiple_of(4) {
        nflog_data.push(0);
    }

    let mut pflog_data = vec![0u8; 100];
    pflog_data[0] = 100;
    pflog_data[1] = 2;
    pflog_data.extend_from_slice(&ipv4_pkt);

    let mut enc_data = vec![2u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    enc_data.extend_from_slice(&ipv4_pkt);

    let mut ipnet_data = vec![0u8; 24];
    ipnet_data.extend_from_slice(&ipv4_pkt);

    let mut ppp_data = vec![0x00, 0x21];
    ppp_data.extend_from_slice(&ipv4_pkt);

    let mut ppp_hdlc_data = vec![0xFF, 0x03, 0x00, 0x21];
    ppp_hdlc_data.extend_from_slice(&ipv4_pkt);

    let pppoe_raw = compile_frames("host a { mac 02:00:00:00:00:01 }\nhost b { mac 02:00:00:00:00:02 }\ncapture { a -> b lcp }")[0].0[14..].to_vec();

    let mut chdlc_data = vec![0x0F, 0x00, 0x08, 0x00];
    chdlc_data.extend_from_slice(&ipv4_pkt);

    // Minimal unencrypted 802.11 Data + LLC/SNAP + IPv4
    let mut dot11 = vec![0x08u8, 0x00, 0, 0];
    dot11.extend_from_slice(&[
        0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 3, 0, 0,
    ]);
    dot11.extend_from_slice(&[0xAA, 0xAA, 0x03, 0, 0, 0, 0x08, 0x00]);
    dot11.extend_from_slice(&ipv4_pkt);

    let mut radiotap = vec![0, 0, 8, 0, 0, 0, 0, 0];
    radiotap.extend_from_slice(&dot11);

    let mut prism = vec![0u8; 144];
    prism[0..4].copy_from_slice(&0x41u32.to_le_bytes());
    prism[4..8].copy_from_slice(&144u32.to_le_bytes());
    prism.extend_from_slice(&dot11);

    let mut avs = vec![0u8; 64];
    avs[4..8].copy_from_slice(&64u32.to_be_bytes());
    avs.extend_from_slice(&dot11);

    let mut ppi = vec![0, 0, 8, 0];
    ppi.extend_from_slice(&1u32.to_le_bytes());
    ppi.extend_from_slice(&f1);

    let cases: &[(DataLink, &[u8])] = &[
        (DataLink::PKTAP, &pktap_data),
        (DataLink::Unknown(149), &pktap_data),
        (DataLink::NFLOG, &nflog_data),
        (DataLink::PFLOG, &pflog_data),
        (DataLink::ENC, &enc_data),
        (DataLink::IPNET, &ipnet_data),
        (DataLink::PPP, &ppp_data),
        (DataLink::PPP_HDLC, &ppp_hdlc_data),
        (DataLink::PPP_ETHER, &pppoe_raw),
        (DataLink::C_HDLC, &chdlc_data),
        (DataLink::IEEE802_11, &dot11),
        (DataLink::IEEE802_11_RADIOTAP, &radiotap),
        (DataLink::IEEE802_11_PRISM, &prism),
        (DataLink::IEEE802_11_AVS, &avs),
        (DataLink::PPI, &ppi),
    ];
    for (lt, raw) in cases {
        let mut buf = Vec::new();
        {
            let mut w = PcapNgWriter::new(&mut buf).unwrap();
            let idb = InterfaceDescriptionBlock {
                linktype: *lt,
                snaplen: 262_144,
                options: vec![],
            };
            w.write_block(&Block::InterfaceDescription(idb)).unwrap();
            let epb = EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_nanos(0),
                original_len: raw.len() as u32,
                data: Cow::Borrowed(raw),
                options: vec![],
            };
            w.write_block(&Block::EnhancedPacket(epb)).unwrap();
        }
        let rev = reverse_pcap_bytes(&buf)
            .unwrap_or_else(|e| panic!("linktype {lt:?} failed reverse: {e}"));
        assert_eq!(rev.packet_count, 1, "linktype {lt:?} packet_count mismatch");
    }
}

/// Verifies all 32 shared `(wire_l4, default_port)` collision groups (including new v3.8.0 protocols,
/// `caldav`/`carddav` responses, `smb create`/`filename`, `rdp mcs`/`width`/`height`, `turn channeldata`,
/// and `dnp3sa appfunc 120`) round-trip back to their intended protocol keyword without shadowing or fallback.
#[test]
fn test_all_32_port_collision_groups_roundtrip() {
    let cases: &[(&str, &str)] = &[
        // sctp/29169
        ("hnbap", "hnbap"),
        ("rua", "rua"),
        // tcp/70
        ("gopher selector \"/doc\" search \"alt\"", "gopher"),
        ("gopherplus plusflag \"+\"", "gopherplus"),
        // tcp/80
        ("caldav status 200", "caldav"),
        ("carddav status 200", "carddav"),
        ("bhttp authority \"api.example\" path \"/v1\"", "bhttp"),
        ("ohttp keyid 7", "ohttp"),
        ("cose msgtype \"mac0\" alg 5", "cose"),
        ("sgp22 smdp \"dp.example.test\"", "sgp22"),
        ("sgp32 smdp \"iot.example.test\"", "sgp32"),
        // tcp/102
        ("s7comm func readvar", "s7comm"),
        ("tpkt", "tpkt"),
        // tcp/443
        (
            "masque mode \"ip\" target \"198.51.100.1\" targetport 443",
            "masque",
        ),
        ("tls clienthello sni \"example.test\"", "tls"),
        // tcp/445
        ("smb create", "smb"),
        ("smb filename \"test.txt\"", "smb"),
        // tcp/548
        ("afp dsicmd 2", "afp"),
        ("dsi dsicmd 1 bodyhex \"1000\"", "dsi"),
        // tcp/3200
        ("sapdiag", "sapdiag"),
        ("sapni", "sapni"),
        // tcp/3389
        ("rdp mcs", "rdp"),
        ("rdp width 1024 height 768", "rdp"),
        // tcp/4222
        ("gsup", "gsup"),
        ("nats", "nats"),
        // tcp/5555
        ("adb", "adb"),
        ("riemann", "riemann"),
        // tcp/9000
        ("clickhouse", "clickhouse"),
        ("fcgi", "fcgi"),
        // tcp/9100
        ("escpos", "escpos"),
        ("zpl", "zpl"),
        // tcp/10000
        ("hpfeeds", "hpfeeds"),
        ("ndmp", "ndmp"),
        // tcp/20000
        ("dnp3 read", "dnp3"),
        ("dnp3sa appfunc 120", "dnp3sa"),
        // tcp/24007
        ("glusterfs", "glusterfs"),
        ("glusterpmap", "glusterpmap"),
        // udp/102
        ("rgoose", "rgoose"),
        ("rsv", "rsv"),
        // udp/135
        ("epm", "epm"),
        ("lsarpc", "lsarpc"),
        // udp/161
        ("snmp1", "snmp1"),
        ("snmp2", "snmp2"),
        // udp/443
        ("quic initial", "quic"),
        ("gquic", "gquic"),
        // udp/500
        ("ikev2", "ikev2"),
        ("isakmp", "isakmp"),
        // udp/1044
        ("uftp4", "uftp4"),
        ("uftp5", "uftp5"),
        // udp/3478
        ("stun", "stun"),
        ("turn channeldata", "turn channeldata"),
        ("turnchannel channel 0x4001", "turnchannel"),
        // udp/4556
        ("bpv6", "bpv6"),
        ("bpv7", "bpv7"),
        // udp/4729
        ("gsmtap", "gsmtap"),
        ("lterrc", "lterrc"),
        // udp/5000
        ("tapa", "tapa"),
        ("unistim", "unistim"),
        // udp/5004
        ("applemidi", "applemidi"),
        ("rtp", "rtp"),
        // udp/5555
        ("arubaerm", "arubaerm"),
        ("sigcomp", "sigcomp"),
        ("xcp cmd 0xfe counter 3", "xcp"),
        // udp/6881
        ("btdht", "btdht"),
        ("btutp", "btutp"),
        // udp/8000
        ("fortinetsso", "fortinetsso"),
        ("oicq", "oicq"),
        // udp/17754
        ("zep", "zep"),
        ("zbeebeacon", "zbeebeacon"),
        // udp/37008
        ("tzsp", "tzsp"),
        ("wlan", "wlan"),
        // udp/5683
        ("edhoc method 3 suite 6 cid 15", "edhoc"),
        ("oscore msgid 9", "oscore"),
        // udp/30490
        (
            "someipsd entrytype 1 serviceid 0x2222 endpointip 10.1.2.3",
            "someipsd",
        ),
        ("someip", "someip"),
        // tcp/13400
        ("uds sid 0x22 subfunc 0x01", "uds"),
        ("doip", "doip"),
    ];
    for &(stmt, expected_kw) in cases {
        let src = format!(
            "host h1 {{ ip 10.88.0.1 mac 02:11:22:33:44:01 }}\n\
             host h2 {{ ip 10.88.0.2 mac 02:11:22:33:44:02 }}\n\
             capture {{ h1 -> h2 {stmt} }}\n"
        );
        let _ = assert_protocol_roundtrip(&format!("coll_{expected_kw}"), &src, expected_kw);
    }
}

/// Verifies multi-IDB `.pcapng` (`ETHERNET = 0`, `LINUX_SLL2 = 1`) for mixed Ethernet + MCTP captures,
/// MCTP-only `.pcapng` / classic `.pcap` (`LINUX_SLL2`), classic `.pcap` mixed-linktype rejection,
/// `inspect_frame_with_linktype`, and full reverse round-trips across all 5 MCTP protocols.
#[test]
fn test_multi_idb_pcapng_mctp_roundtrip_and_classic_pcap_rejection() {
    use pcap_file::DataLink;
    use pcap_file::pcap::PcapParser;
    use pcap_file::pcapng::{Block, PcapNgParser};

    let mixed_src = r#"
        host h1 { ip 10.77.0.1 mac 02:11:22:33:44:01 }
        host h2 { ip 10.77.0.2 mac 02:11:22:33:44:02 }
        capture {
            h1 -> h2 mctp dsteid 20 srceid 21 msgtype 0x7e
            h1 -> h2 dns qname "example.test"
            h1 -> h2 mctpc cmd 0x04
            h1 -> h2 pldm pldmtype 2 cmd 0x01
            h1 -> h2 spdm spdmver 0x12 reqcode 0x84
            h1 -> h2 nvmemi opcode 0x01 dword0 7
        }
    "#;
    let prog = parse_program(mixed_src).expect("parse mixed MCTP program");
    let (frames, hosts) =
        frameassembly::backend::compile_program_with_metadata(&prog).expect("compile mixed");
    assert_eq!(frames.len(), 6);
    assert_eq!(frames[0].linktype, frameassembly::pcap::LINKTYPE_LINUX_SLL2);
    assert_eq!(frames[1].linktype, frameassembly::pcap::LINKTYPE_ETHERNET);

    let classic_tuples: Vec<(Vec<u8>, u64, u32)> = frames
        .iter()
        .map(|f| (f.data.clone(), f.timestamp_ns, f.linktype))
        .collect();
    let mixed_err = frameassembly::pcap::serialize_classic_pcap_with_linktypes(&classic_tuples)
        .expect_err("mixed linktypes must be rejected for classic .pcap");
    assert!(
        mixed_err.contains(".pcapng"),
        "expected actionable .pcapng hint, got: {mixed_err}"
    );

    let ng_tuples: Vec<(Vec<u8>, u64, Option<String>, u32)> = frames
        .iter()
        .map(|f| {
            (
                f.data.clone(),
                f.timestamp_ns,
                f.comment.clone(),
                f.linktype,
            )
        })
        .collect();
    let ng_bytes = frameassembly::pcap::serialize_pcapng_with_linktypes(&ng_tuples, &hosts)
        .expect("serialize mixed PCAPNG");
    let (mut rem, mut parser) = PcapNgParser::new(&ng_bytes).expect("parse PCAPNG header");
    let mut idbs = Vec::new();
    let mut epb_ifaces = Vec::new();
    while !rem.is_empty() {
        let (next, blk) = parser.next_block(rem).expect("next block");
        rem = next;
        match blk {
            Block::InterfaceDescription(idb) => idbs.push(idb.linktype),
            Block::EnhancedPacket(epb) => epb_ifaces.push(epb.interface_id),
            _ => {}
        }
    }
    assert_eq!(idbs, vec![DataLink::ETHERNET, DataLink::LINUX_SLL2]);
    assert_eq!(epb_ifaces, vec![1, 0, 1, 1, 1, 1]);

    // Inspect helper summarizes LINUX_SLL2 MCTP frames cleanly.
    let s0 =
        frameassembly::inspect::inspect_frame_with_linktype(&frames[0].data, frames[0].linktype);
    assert_eq!(s0.protocol, "MCTP");
    assert!(s0.endpoints.contains("EID 21 -> EID 20"));
    let s3 =
        frameassembly::inspect::inspect_frame_with_linktype(&frames[3].data, frames[3].linktype);
    assert_eq!(s3.protocol, "PLDM");

    // Reverse round-trips all 6 mixed frames cleanly.
    let rev = reverse_pcap_bytes(&ng_bytes).expect("reverse mixed PCAPNG");
    assert_eq!(rev.packet_count, 6);
    for kw in ["mctp", "dns", "mctpc", "pldm", "spdm", "nvmemi"] {
        assert!(rev.frasm.contains(kw), "missing {kw} in:\n{}", rev.frasm);
    }

    // MCTP-only capture emits a single LINUX_SLL2 IDB (0) in .pcapng and LINUX_SLL2 in classic .pcap.
    let mctp_only_src = r#"
        host bmc { mac 02:00:00:00:00:01 }
        host nic { mac 02:00:00:00:00:02 }
        capture { bmc -> nic pldm }
    "#;
    let (only_frames, only_hosts) = frameassembly::backend::compile_program_with_metadata(
        &parse_program(mctp_only_src).unwrap(),
    )
    .unwrap();
    let only_ng = frameassembly::pcap::serialize_pcapng_with_linktypes(
        &[(
            only_frames[0].data.clone(),
            only_frames[0].timestamp_ns,
            None,
            only_frames[0].linktype,
        )],
        &only_hosts,
    )
    .unwrap();
    let (mut rem2, mut parser2) = PcapNgParser::new(&only_ng).unwrap();
    let mut only_idbs = Vec::new();
    while !rem2.is_empty() {
        let (next, blk) = parser2.next_block(rem2).unwrap();
        rem2 = next;
        if let Block::InterfaceDescription(idb) = blk {
            only_idbs.push(idb.linktype);
        }
    }
    assert_eq!(only_idbs, vec![DataLink::LINUX_SLL2]);

    let only_pcap = frameassembly::pcap::serialize_classic_pcap_with_linktypes(&[(
        only_frames[0].data.clone(),
        only_frames[0].timestamp_ns,
        only_frames[0].linktype,
    )])
    .unwrap();
    let (_, pp) = PcapParser::new(&only_pcap).unwrap();
    assert_eq!(pp.header().datalink, DataLink::LINUX_SLL2);
}

/// Verifies all 5 RFC 10024 / FIPS 203 TLS 1.3 PQC `keyshare` groups round-trip and dissect with
/// `0` `_ws.malformed` frames in `sharkd 4.6.10`, and invalid groups are semantically rejected.
#[test]
fn test_tls_pqc_keyshare_groups_roundtrip_and_sharkd() {
    let groups = [
        ("x25519mlkem768", 0x11ECu16, 1216usize, 1120usize),
        ("secp256r1mlkem768", 0x11EB, 1249, 1153),
        ("secp384r1mlkem1024", 0x11ED, 1665, 1665),
        ("mlkem768", 0x0201, 1184, 1088),
        ("mlkem1024", 0x0202, 1568, 1568),
    ];
    let mut src = String::from(
        "host c { ip 10.66.0.1 mac 02:11:22:33:44:01 }\n\
         host s { ip 10.66.0.2 mac 02:11:22:33:44:02 }\n\
         capture {\n",
    );
    for (name, gid, ch_len, sh_len) in groups {
        let ch_src = format!(
            "host c {{ ip 10.66.0.1 mac 02:11:22:33:44:01 }}\n\
             host s {{ ip 10.66.0.2 mac 02:11:22:33:44:02 }}\n\
             capture {{ c -> s tls clienthello sni \"pqc.example\" keyshare {name} }}\n"
        );
        let sh_src = format!(
            "host c {{ ip 10.66.0.1 mac 02:11:22:33:44:01 }}\n\
             host s {{ ip 10.66.0.2 mac 02:11:22:33:44:02 }}\n\
             capture {{ s -> c tls serverhello keyshare {name} }}\n"
        );
        let ch_frames = compile_frames(&ch_src);
        let sh_frames = compile_frames(&sh_src);
        let gid_be = gid.to_be_bytes();
        let ch_len_be = (ch_len as u16).to_be_bytes();
        let sh_len_be = (sh_len as u16).to_be_bytes();
        assert!(
            ch_frames[0]
                .0
                .windows(4)
                .any(|w| w == [gid_be[0], gid_be[1], ch_len_be[0], ch_len_be[1]]),
            "ClientHello missing key_share header for {name}"
        );
        assert!(
            sh_frames[0]
                .0
                .windows(4)
                .any(|w| w == [gid_be[0], gid_be[1], sh_len_be[0], sh_len_be[1]]),
            "ServerHello missing key_share header for {name}"
        );
        let _ = assert_protocol_roundtrip(
            &format!("tls_pqc_ch_{name}"),
            &ch_src,
            &format!("keyshare {name}"),
        );
        let _ = assert_protocol_roundtrip(
            &format!("tls_pqc_sh_{name}"),
            &sh_src,
            &format!("keyshare {name}"),
        );
        src.push_str(&format!(
            "    c -> s tls clienthello sni \"pqc.example\" keyshare {name} wait 1ms\n\
                 s -> c tls serverhello keyshare {name} wait 1ms\n"
        ));
    }
    src.push_str("}\n");

    let bad_src = "host c { ip 10.66.0.1 }\nhost s { ip 10.66.0.2 }\ncapture { c -> s tls clienthello keyshare secp384r1mlkem768 }\n";
    assert!(
        parse_program(bad_src).is_err(),
        "invalid keyshare secp384r1mlkem768 must fail validation"
    );

    let sharkd_bin = if Path::new("/usr/bin/sharkd").exists() {
        "/usr/bin/sharkd"
    } else {
        "sharkd"
    };
    if Command::new(sharkd_bin)
        .arg("-v")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        return;
    }
    let frames = compile_frames(&src);
    let cap_guard = TempPath::new("sharkd_tls_pqc", "pcapng");
    fs::write(cap_guard.as_path(), serialize_pcapng(&frames).unwrap()).unwrap();
    let mut child = Command::new(sharkd_bin)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sharkd -");
    let rpc = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"load\",\"params\":{{\"file\":\"{}\"}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"frames\",\"params\":{{\"filter\":\"_ws.malformed\"}}}}\n\
         {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"bye\"}}\n",
        cap_guard
            .as_str()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(rpc.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait sharkd");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"result\":[]"),
        "Expected 0 malformed TLS PQC frames, got:\n{stdout}"
    );
}

/// Verifies DNP3 IEEE 1815 `0xA6BC` CRC-16 + `3c 02 06`, HSMS port `5001`, GLBP/HSRP default
/// srcport/TTL with unicast `dst_ip` preservation, and `gopherplus`/`afp` semantic validation.
#[test]
fn test_gopherplus_afp_validation_and_dnp3_hsms_glbp_fixes() {
    use frameassembly::builders::l7::dnp3::calculate_dnp3_crc;

    // IEEE 1815 standard link header check vector: 05 64 05 C0 01 00 00 04 -> wire bytes E9 21 (LE u16 0x21E9).
    assert_eq!(
        calculate_dnp3_crc(&[0x05, 0x64, 0x05, 0xC0, 0x01, 0x00, 0x00, 0x04]),
        0x21E9
    );
    let dnp3_frames = compile_frames(
        "host h1 { ip 10.1.0.1 mac 02:11:22:33:44:01 }\n\
         host h2 { ip 10.1.0.2 mac 02:11:22:33:44:02 }\n\
         capture { h1 -> h2 dnp3 read }\n",
    );
    let tcp_off = 14 + 20 + 20;
    let dnp3_pay = &dnp3_frames[0].0[tcp_off..];
    assert_eq!(&dnp3_pay[10..16], &[0xC0, 0xC0, 0x01, 0x3C, 0x02, 0x06]);

    // HSMS defaults to secondary SEMI E37 port 5001 (avoids stock Wireshark 5000 RSL and 5500 VNC clashes).
    let hsms_frames = compile_frames(
        "host h1 { ip 10.1.0.1 }\nhost h2 { ip 10.1.0.2 }\ncapture { h1 -> h2 hsms }\n",
    );
    assert_eq!(
        u16::from_be_bytes([hsms_frames[0].0[36], hsms_frames[0].0[37]]),
        5001
    );

    // GLBP defaults to srcport 3222, dstport 3222, ttl 1 while preserving explicit unicast dst_ip.
    let glbp_frames = compile_frames(
        "host h1 { ip 10.1.0.1 }\nhost h2 { ip 10.1.0.2 }\ncapture { h1 -> h2 glbp }\n",
    );
    assert_eq!(glbp_frames[0].0[22], 1); // TTL
    assert_eq!(&glbp_frames[0].0[30..34], &[10, 1, 0, 2]);
    assert_eq!(
        u16::from_be_bytes([glbp_frames[0].0[34], glbp_frames[0].0[35]]),
        3222
    );
    assert_eq!(
        u16::from_be_bytes([glbp_frames[0].0[36], glbp_frames[0].0[37]]),
        3222
    );

    // Semantic validation rejects byte-identical shadowing inputs on gopherplus and afp.
    for bad in [
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b gopherplus plusflag \"alt\" }\n",
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b afp dsicmd 1 }\n",
    ] {
        assert!(
            parse_program(bad).is_err(),
            "expected semantic error for: {bad}"
        );
    }
}

/// Verifies all 1,175 registered zero-arg protocols achieve bit-exact, idempotent 1:1 roundtrips
/// with zero `hexpayload` fallback (except raw carriers `eth`, `llc`, `rawip`; `ipsec -> esp`),
/// plus all dual-transport / optional-UDP overrides and representative freshly fixed modifiers.
#[test]
fn test_all_1175_zero_arg_bitexact_idempotent_and_dual_transport() {
    use frameassembly::backend::compile_program_with_metadata;
    use frameassembly::pcap::serialize_pcapng_with_linktypes;
    for (idx, meta) in ALL_PROTOCOLS.iter().enumerate() {
        let kw = meta.keyword;
        let src1 = if meta.is_ipv6_only() {
            format!(
                "host a {{ ip 2001:db8:42:{idx:x}::1 mac 02:aa:00:00:00:01 }}\n\
                 host b {{ ip 2001:db8:42:{idx:x}::2 mac 02:aa:00:00:00:02 }}\n\
                 capture {{ a -> b {kw} }}\n"
            )
        } else {
            format!(
                "host a {{ ip 10.42.0.1 mac 02:aa:00:00:00:01 }}\n\
                 host b {{ ip 10.42.0.2 mac 02:aa:00:00:00:02 }}\n\
                 capture {{ a -> b {kw} }}\n"
            )
        };
        let prog1 = parse_program(&src1).unwrap_or_else(|e| panic!("parse1 failed for {kw}: {e}"));
        let (frames1, hosts1) = compile_program_with_metadata(&prog1)
            .unwrap_or_else(|e| panic!("compile1 failed for {kw}: {e}"));
        let raw1: Vec<(Vec<u8>, u64, Option<String>, u32)> = frames1
            .iter()
            .map(|f| {
                (
                    f.data.clone(),
                    f.timestamp_ns,
                    f.comment.clone(),
                    f.linktype,
                )
            })
            .collect();
        let pcap1 = serialize_pcapng_with_linktypes(&raw1, &hosts1)
            .unwrap_or_else(|e| panic!("pcap1 failed for {kw}: {e}"));
        let rev1 =
            reverse_pcap_bytes(&pcap1).unwrap_or_else(|e| panic!("rev1 failed for {kw}: {e}"));
        let expected_kw = if kw == "ipsec" { "esp" } else { kw };
        assert!(
            rev1.frasm.contains(&format!(" {expected_kw}"))
                || rev1.frasm.contains(&format!("\t{expected_kw}")),
            "keyword lost for {kw}:\n{}",
            rev1.frasm
        );
        if !matches!(kw, "eth" | "llc" | "rawip") {
            assert!(
                !rev1.frasm.contains("hexpayload"),
                "unexpected hexpayload fallback for {kw}:\n{}",
                rev1.frasm
            );
        }
        let prog2 =
            parse_program(&rev1.frasm).unwrap_or_else(|e| panic!("parse2 failed for {kw}: {e}"));
        let (frames2, hosts2) = compile_program_with_metadata(&prog2)
            .unwrap_or_else(|e| panic!("compile2 failed for {kw}: {e}"));
        assert_eq!(frames1.len(), frames2.len(), "frame count diff for {kw}");
        for (f1, f2) in frames1.iter().zip(frames2.iter()) {
            let eq = f1.data == f2.data
                || (f2.data.len() >= f1.data.len()
                    && f2.data[..f1.data.len()] == f1.data[..]
                    && f2.data[f1.data.len()..].iter().all(|&b| b == 0));
            assert!(
                eq && f1.linktype == f2.linktype,
                "wire mismatch for {kw}:\n{}",
                rev1.frasm
            );
        }
        let raw2: Vec<(Vec<u8>, u64, Option<String>, u32)> = frames2
            .iter()
            .map(|f| {
                (
                    f.data.clone(),
                    f.timestamp_ns,
                    f.comment.clone(),
                    f.linktype,
                )
            })
            .collect();
        let pcap2 = serialize_pcapng_with_linktypes(&raw2, &hosts2).unwrap();
        let rev2 = reverse_pcap_bytes(&pcap2).unwrap();
        assert_eq!(rev1.frasm, rev2.frasm, "non-idempotent reverse for {kw}");
    }

    let dual_and_mods_src = "\
host a { ip 10.50.0.1 mac 02:bb:00:00:00:01 }
host b { ip 10.50.0.2 mac 02:bb:00:00:00:02 }
capture {
    a -> b dlt sessionid 42 appid \"TEST\" ctxid \"MAIN\" ecuid \"ECU2\" wait 1ms
    a -> b dlt transport tcp sessionid 42 appid \"TEST\" ctxid \"MAIN\" wait 1ms
    a -> b doirp transport tcp wait 1ms
    a -> b ax4000 transport tcp wait 1ms
    a -> b zenoh transport tcp wait 1ms
    a -> b fivecolegacy transport tcp wait 1ms
    a -> b h501 transport tcp wait 1ms
    a -> b ajns transport tcp wait 1ms
    a -> b li5g transport udp wait 1ms
    a -> b systat transport udp wait 1ms
    a -> b lsc transport udp wait 1ms
    a -> b icep transport udp wait 1ms
    a -> b hsfz transport udp wait 1ms
    a -> b h245 transport udp wait 1ms
    a -> b laplink transport udp wait 1ms
    a -> b dlep transport tcp wait 1ms
    a -> b ipx transport udp wait 1ms
    a -> b ecpri transport udp wait 1ms
    a -> b slmp transport udp wait 1ms
    a -> b profinet transport udp wait 1ms
    a -> b ethercat transport udp wait 1ms
    a -> b l2tp v3 transport udp wait 1ms
    a -> b syslogtls sni \"log2.example.test\" alpn \"syslog-tls\" wait 1ms
    a -> b ipcomp raw 1 wait 1ms
    a -> b avsp deviceid 7 wait 1ms
    a -> b bier bfirid 9 wait 1ms
    a -> b sml wait 1ms
    a -> b zrtp wait 1ms
    a -> b vrt wait 1ms
}
";
    let prog = parse_program(dual_and_mods_src).expect("dual/mod parse");
    let (frames, hosts) = compile_program_with_metadata(&prog).expect("dual/mod compile");
    let raw: Vec<(Vec<u8>, u64, Option<String>, u32)> = frames
        .iter()
        .map(|f| {
            (
                f.data.clone(),
                f.timestamp_ns,
                f.comment.clone(),
                f.linktype,
            )
        })
        .collect();
    let pcap = serialize_pcapng_with_linktypes(&raw, &hosts).expect("dual/mod pcap");
    let rev = reverse_pcap_bytes(&pcap).expect("dual/mod reverse");
    assert_eq!(rev.packet_count, frames.len());
    assert!(
        !rev.frasm.contains("hexpayload"),
        "dual/mod hexpayload fallback:\n{}",
        rev.frasm
    );
    let prog2 = parse_program(&rev.frasm).expect("dual/mod reparse");
    let (frames2, _) = compile_program_with_metadata(&prog2).expect("dual/mod recompile");
    assert_eq!(frames.len(), frames2.len());
    for (i, (f1, f2)) in frames.iter().zip(frames2.iter()).enumerate() {
        assert_eq!(f1.data, f2.data, "dual/mod wire mismatch at frame #{i}");
    }

    let hopopt_src = "\
host a { ip 2001:db8:55::1 mac 02:bb:00:00:00:01 }
host b { ip 2001:db8:55::2 mac 02:bb:00:00:00:02 }
capture { a -> b hopopt optdata \"0102\" }
";
    let hprog = parse_program(hopopt_src).expect("hopopt parse");
    let (hframes, hhosts) = compile_program_with_metadata(&hprog).expect("hopopt compile");
    let hraw: Vec<(Vec<u8>, u64, Option<String>, u32)> = hframes
        .iter()
        .map(|f| {
            (
                f.data.clone(),
                f.timestamp_ns,
                f.comment.clone(),
                f.linktype,
            )
        })
        .collect();
    let hpcap = serialize_pcapng_with_linktypes(&hraw, &hhosts).expect("hopopt pcap");
    let hrev = reverse_pcap_bytes(&hpcap).expect("hopopt reverse");
    let hprog2 = parse_program(&hrev.frasm).expect("hopopt reparse");
    let (hframes2, _) = compile_program_with_metadata(&hprog2).expect("hopopt recompile");
    assert_eq!(
        hframes[0].data, hframes2[0].data,
        "hopopt optdata wire mismatch"
    );
}

/// Regression tests for security alerts #41 (HPACK amplification cap), #42 (Kerberos empty
/// principal part linearity), #43 (backend 300 MiB cumulative output cap), and #44 (pre-recursion
/// flow nesting depth cap).
#[test]
fn test_security_alerts_41_to_44_regressions() {
    // #41: HTTP/2 HEADERS frame with 2,100 indexed `:method: GET` bytes (0x82) and oversized table update.
    for hpack in [vec![0x82u8; 2100], vec![0x3F, 0xE1, 0xFF, 0x03]] {
        let mut h2 = Vec::with_capacity(9 + hpack.len());
        let len = hpack.len() as u32;
        h2.push(((len >> 16) & 0xFF) as u8);
        h2.push(((len >> 8) & 0xFF) as u8);
        h2.push((len & 0xFF) as u8);
        h2.extend_from_slice(&[0x01, 0x04, 0x00, 0x00, 0x00, 0x01]);
        h2.extend_from_slice(&hpack);
        let pkt = frameassembly::packet::build_wire_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            &Default::default(),
            &Default::default(),
            &Default::default(),
            true,
            45678,
            443,
            &[
                frameassembly::ast::TcpFlag::Psh,
                frameassembly::ast::TcpFlag::Ack,
            ],
            Some(1000),
            Some(1000),
            Some(64240),
            None,
            Some(&h2),
        )
        .expect("build h2 test frame");
        let pcap = serialize_pcapng(&[(pkt, 0)]).expect("serialize h2 cap");
        let rev = reverse_pcap_bytes(&pcap).expect("reverse h2 cap safely");
        assert!(
            !rev.frasm.contains(" http2 "),
            "oversized HPACK block must be rejected safely"
        );
    }

    // #42: Kerberos principal with consecutive slashes must encode empty segments as zero-length strings.
    let krb_simple = compile_frames(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b kerberos cname \"svc/EXAMPLE.COM\" }\n",
    );
    let krb_empty_seg = compile_frames(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b kerberos cname \"svc//EXAMPLE.COM\" }\n",
    );
    // Adding one empty GeneralString (tag 0x1B + len 0x00) plus 1 extra slash adds <= 4 bytes, never full principal length.
    assert!(
        krb_empty_seg[0].0.len() <= krb_simple[0].0.len() + 4,
        "kerberos empty segment unexpectedly expanded payload size"
    );

    // #43: Backend cumulative 300 MiB budget cap across frame + comment bytes.
    let big_payload = "A".repeat(55_000);
    let big_src = format!(
        "host a {{ ip 10.0.0.1 }}\nhost b {{ ip 10.0.0.2 }}\ncapture {{ copies 6000 {{ a -> b udp payload \"{big_payload}\" }} }}\n"
    );
    let big_prog = parse_program(&big_src).expect("parse budget test program");
    let big_err = compile_program(&big_prog).expect_err("budget cap must reject >300 MiB output");
    assert!(
        big_err.contains("exceeds maximum budget"),
        "unexpected budget error: {big_err}"
    );

    // #44: Flow call chain deeper than MAX_NESTING_DEPTH (64) must fail closed without stack overflow.
    let mut deep_src =
        String::from("host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\nflow f0() { a -> b icmp }\n");
    for idx in 1..=70 {
        deep_src.push_str(&format!("flow f{idx}() {{ f{}() }}\n", idx - 1));
    }
    deep_src.push_str("capture { f70() }\n");
    assert!(
        parse_program(&deep_src).is_err(),
        "deep flow chain (>64) must fail validation cleanly"
    );
}
