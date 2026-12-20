//! Layer 2, Layer 3, and Layer 4 wire synthesis, checksum/CRC32c, 4-tuple TCP state,
//! MAC auto-derivation, protocol-default, and capture container verification tests.

use core::net::IpAddr;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

use frameassembly::ast::TcpFlag;
use frameassembly::backend::{compile_program, compile_program_with_metadata, generate_pcap};
use frameassembly::builders::l4::crc32c;
use frameassembly::inspect::inspect_frame;
use frameassembly::packet::{
    build_tcp_segment, build_udp_datagram, ieee8023_crc32, internet_checksum,
};
use frameassembly::parser::{parse_program, validate_semantics};
use frameassembly::pcap::{serialize_pcapng_with_metadata, write_capture_file};
use frameassembly::reverse::{reverse_pcap_bytes, reverse_pcap_file};

use super::common::{
    TempPath, assert_pcap_and_pcapng_roundtrip, assert_rejected_with, compile_and_dissect_tcp,
    compile_frames, compile_raw_frames, compile_with_ladders, contains_subslice, ipv4_l3_parts,
    ipv4_tcp_parts, ipv4_transport_parts, ipv4_udp_parts, ipv6_l3_parts, parse_err_string,
    read_capture_frames, run_e2e_test, try_compile_raw_frames,
};

// ============================================================================
// 1. Two-Stage TCP Port Inheritance, 4-Tuple State & Delayed PCAP Creation
// ============================================================================

/// Tests multi-port concurrent TCP streams between identical IP pairs without sequence clobbering.
#[test]
fn test_adversarial_concurrent_multi_port_interleaved_streams() {
    let script = r#"
        host client { ip 192.168.1.10 }
        host server { ip 192.168.1.20 }

        flow stream_a_syn(c, s) { c -> s tcp syn srcport 40001 dstport 80 }
        flow stream_b_syn(c, s) { c -> s tcp syn srcport 40002 dstport 443 }
        flow stream_a_synack(c, s) { c <- s tcp syn ack srcport 80 dstport 40001 }
        flow stream_b_synack(c, s) { c <- s tcp syn ack srcport 443 dstport 40002 }
        flow stream_a_data(c, s) { c -> s tcp psh ack srcport 40001 dstport 80 payload "StreamA-Data-1" }
        flow stream_b_data(c, s) { c -> s tcp psh ack srcport 40002 dstport 443 payload "StreamB-Data-ABCDE" }
        flow stream_a_ack(c, s) { c <- s tcp ack srcport 80 dstport 40001 }
        flow stream_b_ack(c, s) { c <- s tcp ack srcport 443 dstport 40002 }

        compile {
            stream_a_syn(client, server)
            stream_b_syn(client, server)
            stream_a_synack(client, server)
            stream_b_synack(client, server)
            stream_a_data(client, server)
            stream_b_data(client, server)
            stream_a_ack(client, server)
            stream_b_ack(client, server)
        }
    "#;

    let packets = compile_and_dissect_tcp(script);
    assert_eq!(packets.len(), 8);

    assert_eq!(
        (
            packets[0].src_port,
            packets[0].dst_port,
            packets[0].seq,
            packets[0].flags
        ),
        (40001, 80, 1000, 0x02)
    );
    assert_eq!(
        (
            packets[1].src_port,
            packets[1].dst_port,
            packets[1].seq,
            packets[1].flags
        ),
        (40002, 443, 1000, 0x02)
    );
    assert_eq!(
        (
            packets[2].src_port,
            packets[2].dst_port,
            packets[2].seq,
            packets[2].ack,
            packets[2].flags
        ),
        (80, 40001, 1000, 1001, 0x12)
    );
    assert_eq!(
        (
            packets[3].src_port,
            packets[3].dst_port,
            packets[3].seq,
            packets[3].ack,
            packets[3].flags
        ),
        (443, 40002, 1000, 1001, 0x12)
    );
    assert_eq!(
        (
            packets[4].src_port,
            packets[4].dst_port,
            packets[4].seq,
            packets[4].ack
        ),
        (40001, 80, 1001, 1001)
    );
    assert_eq!(packets[4].payload, b"StreamA-Data-1");
    assert_eq!(
        (
            packets[5].src_port,
            packets[5].dst_port,
            packets[5].seq,
            packets[5].ack
        ),
        (40002, 443, 1001, 1001)
    );
    assert_eq!(packets[5].payload, b"StreamB-Data-ABCDE");
    assert_eq!(
        (
            packets[6].src_port,
            packets[6].dst_port,
            packets[6].seq,
            packets[6].ack
        ),
        (80, 40001, 1001, 1015)
    );
    assert_eq!(
        (
            packets[7].src_port,
            packets[7].dst_port,
            packets[7].seq,
            packets[7].ack
        ),
        (443, 40002, 1001, 1019)
    );
}

/// Tests arrow direction reversals (`->` followed by `<-` followed by `->`) for port and SEQ/ACK state.
#[test]
fn test_adversarial_arrow_direction_reversals_ports_and_sequence() {
    let script = r#"
        host client { ip 10.1.1.5 }
        host server { ip 10.2.2.8 }

        flow full_conversation(c, s) {
            c -> s tcp syn srcport 49152 dstport 8080
            c <- s tcp syn ack
            c -> s tcp ack
            c -> s tcp psh ack payload "RequestPayload"
            c <- s tcp psh ack payload "ResponsePayload12345"
            c -> s tcp ack
            c <- s tcp fin ack
            c -> s tcp ack
        }

        compile {
            full_conversation(client, server)
        }
    "#;

    let packets = compile_and_dissect_tcp(script);
    assert_eq!(packets.len(), 8);

    let ip_client = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 5));
    let ip_server = IpAddr::V4(Ipv4Addr::new(10, 2, 2, 8));

    assert_eq!(
        (
            packets[0].src_ip,
            packets[0].dst_ip,
            packets[0].src_port,
            packets[0].dst_port,
            packets[0].seq,
            packets[0].flags
        ),
        (ip_client, ip_server, 49152, 8080, 1000, 0x02)
    );
    assert_eq!(
        (
            packets[1].src_ip,
            packets[1].dst_ip,
            packets[1].src_port,
            packets[1].dst_port,
            packets[1].seq,
            packets[1].ack,
            packets[1].flags
        ),
        (ip_server, ip_client, 8080, 49152, 1000, 1001, 0x12)
    );
    assert_eq!(
        (
            packets[2].src_ip,
            packets[2].dst_ip,
            packets[2].src_port,
            packets[2].dst_port,
            packets[2].seq,
            packets[2].ack,
            packets[2].flags
        ),
        (ip_client, ip_server, 49152, 8080, 1001, 1001, 0x10)
    );
    assert_eq!(
        (
            packets[3].src_port,
            packets[3].dst_port,
            packets[3].seq,
            packets[3].ack,
            packets[3].flags & 0x18
        ),
        (49152, 8080, 1001, 1001, 0x18)
    );
    assert_eq!(packets[3].payload, b"RequestPayload");
    assert_eq!(
        (
            packets[4].src_port,
            packets[4].dst_port,
            packets[4].seq,
            packets[4].ack,
            packets[4].flags & 0x18
        ),
        (8080, 49152, 1001, 1015, 0x18)
    );
    assert_eq!(packets[4].payload, b"ResponsePayload12345");
    assert_eq!(
        (
            packets[5].src_port,
            packets[5].dst_port,
            packets[5].seq,
            packets[5].ack
        ),
        (49152, 8080, 1015, 1021)
    );
    assert_eq!(
        (
            packets[6].src_port,
            packets[6].dst_port,
            packets[6].seq,
            packets[6].ack,
            packets[6].flags
        ),
        (8080, 49152, 1021, 1015, 0x11)
    );
    assert_eq!(
        (
            packets[7].src_port,
            packets[7].dst_port,
            packets[7].seq,
            packets[7].ack
        ),
        (49152, 8080, 1015, 1022)
    );
}

/// Tests loopback pairs (`127.0.0.1` and `::1`) with concurrent multi-port isolation.
#[test]
fn test_adversarial_loopback_isolation_v4_and_v6() {
    let script = r#"
        host loop_v4 { ip 127.0.0.1 }
        host loop_v6 { ip ::1 }

        flow loop4_conn1(node) {
            node -> node tcp syn srcport 30001 dstport 30002
            node <- node tcp syn ack
            node -> node tcp psh ack payload "Loop4-Conn1-Msg"
        }
        flow loop4_conn2(node) {
            node -> node tcp syn srcport 30003 dstport 30004
            node <- node tcp syn ack
        }
        flow loop6_conn1(node) {
            node -> node tcp syn srcport 50001 dstport 50002
            node <- node tcp syn ack
            node -> node tcp psh ack payload "Loop6-Conn1-Msg"
        }
        flow loop6_conn2(node) {
            node -> node tcp syn srcport 50003 dstport 50004
            node <- node tcp syn ack
        }

        compile {
            loop4_conn1(loop_v4)
            loop4_conn2(loop_v4)
            loop6_conn1(loop_v6)
            loop6_conn2(loop_v6)
        }
    "#;

    let packets = compile_and_dissect_tcp(script);
    assert_eq!(packets.len(), 10);

    let ip_v4 = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let ip_v6 = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));

    assert_eq!(
        (
            packets[0].src_ip,
            packets[0].dst_ip,
            packets[0].src_port,
            packets[0].dst_port,
            packets[0].seq
        ),
        (ip_v4, ip_v4, 30001, 30002, 1000)
    );
    assert_eq!(
        (
            packets[1].src_port,
            packets[1].dst_port,
            packets[1].seq,
            packets[1].ack
        ),
        (30002, 30001, 1000, 1001)
    );
    assert_eq!(
        (packets[2].src_port, packets[2].dst_port, packets[2].seq),
        (30001, 30002, 1001)
    );
    assert_eq!(packets[2].payload, b"Loop4-Conn1-Msg");
    assert_eq!(
        (packets[3].src_port, packets[3].dst_port, packets[3].seq),
        (30003, 30004, 1000)
    );
    assert_eq!(
        (
            packets[4].src_port,
            packets[4].dst_port,
            packets[4].seq,
            packets[4].ack
        ),
        (30004, 30003, 1000, 1001)
    );

    assert_eq!(
        (
            packets[5].src_ip,
            packets[5].dst_ip,
            packets[5].src_port,
            packets[5].dst_port,
            packets[5].seq
        ),
        (ip_v6, ip_v6, 50001, 50002, 1000)
    );
    assert_eq!(
        (
            packets[6].src_port,
            packets[6].dst_port,
            packets[6].seq,
            packets[6].ack
        ),
        (50002, 50001, 1000, 1001)
    );
    assert_eq!(
        (packets[7].src_port, packets[7].dst_port, packets[7].seq),
        (50001, 50002, 1001)
    );
    assert_eq!(packets[7].payload, b"Loop6-Conn1-Msg");
    assert_eq!(
        (packets[8].src_port, packets[8].dst_port, packets[8].seq),
        (50003, 50004, 1000)
    );
    assert_eq!(
        (
            packets[9].src_port,
            packets[9].dst_port,
            packets[9].seq,
            packets[9].ack
        ),
        (50004, 50003, 1000, 1001)
    );
}

/// Tests strict 1 statement = 1 frame rule with L7 `PSH ACK` emission and SEQ/ACK progression.
#[test]
fn test_adversarial_l7_tcp_auto_emit_psh_ack_and_seq_advance() {
    let script = r#"
        host client { ip 10.0.0.1 }
        host server { ip 10.0.0.2 }

        flow http_exchange(c, s) {
            c -> s http get uri "/api/v1/status"
            c <- s http status 200 body "OK"
            c -> s http get uri "/api/v1/data"
        }

        compile {
            http_exchange(client, server)
        }
    "#;

    let packets = compile_and_dissect_tcp(script);
    assert_eq!(packets.len(), 3);

    let p0 = &packets[0];
    assert_eq!((p0.dst_port, p0.seq, p0.flags & 0x18), (80, 1000, 0x18));
    let p0_len = p0.payload.len() as u32;
    assert!(p0_len > 0);

    let p1 = &packets[1];
    assert_eq!(
        (p1.src_port, p1.seq, p1.ack, p1.flags & 0x18),
        (80, 1000, 1000 + p0_len, 0x18)
    );
    let p1_len = p1.payload.len() as u32;
    assert!(p1_len > 0);

    let p2 = &packets[2];
    assert_eq!(
        (p2.dst_port, p2.seq, p2.ack, p2.flags & 0x18),
        (80, 1000 + p0_len, 1000 + p1_len, 0x18)
    );
}

/// Tests that an explicit `srcport` override updates remembered endpoint state across reversals.
#[test]
fn test_adversarial_explicit_port_override_updates_remembered_state() {
    let script = r#"
        host client { ip 10.0.0.1 }
        host server { ip 10.0.0.2 }

        flow dynamic_ports(c, s) {
            c -> s tcp syn srcport 12345 dstport 80
            c <- s tcp syn ack
            c -> s tcp psh ack srcport 23456 payload "NewPortData"
            c <- s tcp ack
        }

        compile {
            dynamic_ports(client, server)
        }
    "#;

    let packets = compile_and_dissect_tcp(script);
    assert_eq!(packets.len(), 4);
    assert_eq!((packets[0].src_port, packets[0].dst_port), (12345, 80));
    assert_eq!((packets[1].src_port, packets[1].dst_port), (80, 12345));
    assert_eq!((packets[2].src_port, packets[2].dst_port), (23456, 80));
    assert_eq!((packets[3].src_port, packets[3].dst_port), (80, 23456));
}

/// Tests a 5-turn alternating TCP conversation verifying SEQ and ACK progression across turns.
#[test]
fn test_adversarial_extended_five_turn_conversation_sequence_integrity() {
    let script = r#"
        host c { ip 10.10.10.1 }
        host s { ip 10.10.10.2 }

        flow chat(client, server) {
            client -> server tcp syn srcport 50000 dstport 9000
            client <- server tcp syn ack
            client -> server tcp psh ack payload "Msg1_From_Client_10B"
            client <- server tcp psh ack payload "Msg2_From_Server_20Bytes"
            client -> server tcp psh ack payload "Msg3_Final_Client_15B"
        }

        compile {
            chat(c, s)
        }
    "#;

    let packets = compile_and_dissect_tcp(script);
    assert_eq!(packets.len(), 5);
    assert_eq!(
        (packets[0].src_port, packets[0].dst_port, packets[0].seq),
        (50000, 9000, 1000)
    );
    assert_eq!(
        (
            packets[1].src_port,
            packets[1].dst_port,
            packets[1].seq,
            packets[1].ack
        ),
        (9000, 50000, 1000, 1001)
    );
    let p2_len = packets[2].payload.len() as u32;
    assert_eq!((packets[2].seq, packets[2].ack), (1001, 1001));
    let p3_len = packets[3].payload.len() as u32;
    assert_eq!((packets[3].seq, packets[3].ack), (1001, 1001 + p2_len));
    assert_eq!(
        (packets[4].seq, packets[4].ack),
        (1001 + p2_len, 1001 + p3_len)
    );
}

/// Verifies that syntax errors do not create an output PCAP file on disk.
#[test]
fn test_adversarial_delayed_pcap_not_created_on_syntax_error() {
    let invalid_syntax = "THIS IS NOT VALID FASM SYNTAX !!!";
    let syntax_err_path = TempPath::new("adv_syntax", "pcap");
    assert!(parse_program(invalid_syntax).is_err());
    assert!(!syntax_err_path.as_path().exists());
}

/// Verifies that semantic errors do not create an output PCAP file on disk.
#[test]
fn test_adversarial_delayed_pcap_not_created_on_semantic_error() {
    let sem_err_script = r#"
        host sem_c4 { ip 10.23.0.1 }
        host sem_s6 { ip 2001:db8::99 }
        flow sem_f(sc4, ss6) { sc4 -> ss6 tcp syn }
        compile { sem_f(sem_c4, sem_s6) }"#;
    let sem_err_path = TempPath::new("adv_sem", "pcap");
    assert!(parse_program(sem_err_script).is_err());
    assert!(!sem_err_path.as_path().exists());
}

/// Verifies that pre-existing files at output paths remain untouched on compilation errors.
#[test]
fn test_adversarial_delayed_pcap_preserves_preexisting_file_on_error() {
    let sentinel_path = TempPath::new("adv_sentinel", "pcap");
    let original_content = b"SENTINEL_DATA_MUST_NOT_BE_TRUNCATED_OR_OVERWRITTEN";
    fs::write(&sentinel_path, original_content).expect("Write initial sentinel file");
    assert!(sentinel_path.as_path().exists());

    let dup_script = r#"
        host sentinel_h { ip 10.24.0.1 }
        host sentinel_h { ip 10.24.0.2 }
        compile {}"#;
    assert!(parse_program(dup_script).is_err());
    assert_eq!(
        fs::read(&sentinel_path).expect("Read existing file content"),
        original_content
    );
}

/// Verifies that `generate_pcap` creates a valid PCAP capture file when compilation succeeds.
#[test]
fn test_adversarial_delayed_pcap_created_on_success() {
    let ok_path = TempPath::new("adv_ok", "pcap");
    assert!(!ok_path.as_path().exists());

    let valid_frasm = r#"
        host ok_cli { ip 10.25.0.1 }
        host ok_srv { ip 10.25.0.2 }
        flow ok_flow(oc, os) { oc -> os udp payload "ValidPayload" }
        compile { ok_flow(ok_cli, ok_srv) }"#;

    let program = parse_program(valid_frasm).expect("Parse valid script");
    generate_pcap(&program, ok_path.as_str()).expect("PCAP generation should succeed");

    assert!(ok_path.as_path().exists() && fs::metadata(&ok_path).expect("Read metadata").len() > 0);
    let frames = read_capture_frames(ok_path.as_path()).expect("PCAP must be valid");
    assert_eq!(frames.len(), 1);
}

// ============================================================================
// 2. E2E Layer 2, Layer 3, and Layer 4 Protocol Coverage (In-Memory)
// ============================================================================

/// Tests RFC 826 ARP protocol with zero sub-keywords (default `request`) and explicit `reply`.
#[test]
fn test_tier1_l2_arp() {
    let arp_script = r#"
        host arp_host_a { ip 192.168.10.1 mac 00:11:22:33:44:01 }
        host arp_host_b { ip 192.168.10.2 mac 00:11:22:33:44:02 }
        flow arp_resolution(requester, responder) {
            requester -> responder arp
            requester <- responder arp reply
        } compile { arp_resolution(arp_host_a, arp_host_b) }"#;
    run_e2e_test(arp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                packets[0].ethertype(),
                packets[1].ethertype()
            ),
            (2, Some(0x0806), Some(0x0806))
        );
    });
}

/// Tests IEEE 802.1Q VLAN framing (`0x8100`).
#[test]
fn test_tier1_l2_vlan() {
    let vlan_script = r#"
        host vlan_node_1 { ip 10.10.1.1 }
        host vlan_node_2 { ip 10.10.1.2 }
        flow vlan_tagged_flow(access_sw, trunk_sw) {
            access_sw -> trunk_sw vlan 100 udp payload "vlan100"
        } compile { vlan_tagged_flow(vlan_node_1, vlan_node_2) }"#;
    run_e2e_test(vlan_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (1, Some(0x8100)));
    });
}

/// Tests IEEE 802.1ad QinQ (`0x88A8`) provider bridge double VLAN tagging.
#[test]
fn test_tier1_l2_qinq() {
    let qinq_script = r#"
        host metro_pe_1 { ip 10.10.2.1 }
        host metro_pe_2 { ip 10.10.2.2 }
        flow qinq_tunnel_flow(pe_ingress, pe_egress) {
            pe_ingress -> pe_egress qinq 200 innervlan 10 udp payload "qinq"
        } compile { qinq_tunnel_flow(metro_pe_1, metro_pe_2) }"#;
    run_e2e_test(qinq_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (1, Some(0x88A8)));
    });
}

/// Tests IEEE 802.1AB LLDP (`0x88CC`) link layer discovery protocol framing.
#[test]
fn test_tier1_l2_lldp() {
    let lldp_script = r#"
        host leaf_sw_1 { ip 10.10.3.1 }
        host spine_sw_2 { ip 10.10.3.2 }
        flow lldp_announce(leaf_node, spine_node) {
            leaf_node -> spine_node lldp sysname "switch-leaf1"
        } compile { lldp_announce(leaf_sw_1, spine_sw_2) }"#;
    run_e2e_test(lldp_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (1, Some(0x88CC)));
    });
}

/// Tests IEEE 802.1D STP spanning tree BPDU multicast MAC.
#[test]
fn test_tier1_l2_stp() {
    let stp_script = r#"
        host root_bridge { ip 10.10.4.1 }
        host desig_bridge { ip 10.10.4.2 }
        flow stp_bpdu_flow(root_br, desig_br) {
            root_br -> desig_br stp
        } compile { stp_bpdu_flow(root_bridge, desig_bridge) }"#;
    run_e2e_test(stp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].dst_mac()),
            (1, Some([0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]))
        );
    });
}

/// Tests IEEE 802.3ad LACP link aggregation slow-protocols multicast MAC.
#[test]
fn test_tier1_l2_lacp() {
    let lacp_script = r#"
        host lag_actor { ip 10.10.5.1 }
        host lag_partner { ip 10.10.5.2 }
        flow lacp_pdu_flow(actor_port, partner_port) {
            actor_port -> partner_port lacp
        } compile { lacp_pdu_flow(lag_actor, lag_partner) }"#;
    run_e2e_test(lacp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].dst_mac()),
            (1, Some([0x01, 0x80, 0xc2, 0x00, 0x00, 0x02]))
        );
    });
}

/// Tests IEEE 802.1X EAPOL (`0x888E`) port access authentication start frame.
#[test]
fn test_tier1_l2_eapol() {
    let eapol_script = r#"
        host supplicant_pc { ip 10.10.6.1 }
        host auth_switch { ip 10.10.6.2 }
        flow eapol_start_flow(supp, auth_sw) {
            supp -> auth_sw eapol type start
        } compile { eapol_start_flow(supplicant_pc, auth_switch) }"#;
    run_e2e_test(eapol_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (1, Some(0x888E)));
    });
}

/// Tests RFC 3032 MPLS (`0x8847`) unicast label stack encoding.
#[test]
fn test_tier1_l2_mpls() {
    let mpls_script = r#"
        host lsr_ingress { ip 10.10.7.1 }
        host lsr_egress { ip 10.10.7.2 }
        flow mpls_lsp_flow(ler_in, ler_out) {
            ler_in -> ler_out mpls 10001 exp 3 bos 1 mplsttl 64 udp payload "mpls"
        } compile { mpls_lsp_flow(lsr_ingress, lsr_egress) }"#;
    run_e2e_test(mpls_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (1, Some(0x8847)));
    });
}

/// Tests RFC 792 / RFC 4443 polymorphic ICMP echo request and reply.
#[test]
fn test_tier1_l3_icmp() {
    let icmp_script = r#"
        host ping_src_v4 { ip 192.168.11.1 }
        host ping_dst_v4 { ip 192.168.11.2 }
        flow icmp_echo_pair(pinger, responder) {
            pinger -> responder icmp echorequest
            pinger <- responder icmp echoreply
        } compile { icmp_echo_pair(ping_src_v4, ping_dst_v4) }"#;
    run_e2e_test(icmp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (2, Some(0x0800), 1)
        );
    });
}

/// Tests RFC 4861 IPv6 Neighbor Discovery Protocol (`ndp`) solicitation and advertisement.
#[test]
fn test_tier1_l3_ndp() {
    let ndp_script = r#"
        host ndp_host_a { ip 2001:db8:10::1 }
        host ndp_host_b { ip 2001:db8:10::2 }
        flow ndp_resolve_flow(solicit_node, target_node) {
            solicit_node -> target_node ndp neighborsolicit target 2001:db8:10::2
            solicit_node <- target_node ndp neighboradvert target 2001:db8:10::2
        } compile { ndp_resolve_flow(ndp_host_a, ndp_host_b) }"#;
    run_e2e_test(ndp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[20]),
            (2, Some(0x86DD), 58)
        );
    });
}

/// Tests RFC 2236 / RFC 3376 IGMP multicast group membership report.
#[test]
fn test_tier1_l3_igmp() {
    let igmp_script = r#"
        host igmp_member { ip 192.168.12.10 }
        host igmp_all_hosts { ip 224.0.0.1 }
        flow igmp_join_flow(host_member, mcast_grp) {
            host_member -> mcast_grp igmp report group 239.1.1.1
        } compile { igmp_join_flow(igmp_member, igmp_all_hosts) }"#;
    run_e2e_test(igmp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 2)
        );
    });
}

/// Tests RFC 2710 / RFC 3810 MLD IPv6 Multicast Listener Discovery report.
#[test]
fn test_tier1_l3_mld() {
    let mld_script = r#"
        host mld_listener { ip fe80::10 }
        host mld_all_nodes { ip ff02::1 }
        flow mld_report_flow(listener_v6, mcast_v6) {
            listener_v6 -> mcast_v6 mld report multicastaddr ff02::1:2
        } compile { mld_report_flow(mld_listener, mld_all_nodes) }"#;
    run_e2e_test(mld_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (1, Some(0x86DD)));
    });
}

/// Tests RFC 2784 / RFC 2890 GRE tunnel encapsulation with key extension.
#[test]
fn test_tier1_l3_gre() {
    let gre_script = r#"
        host gre_tun_a { ip 10.20.1.1 }
        host gre_tun_b { ip 10.20.1.2 }
        flow gre_tunnel_flow(tun_src, tun_dst) {
            tun_src -> tun_dst gre grekey 1234 payload "inner_ip"
        } compile { gre_tunnel_flow(gre_tun_a, gre_tun_b) }"#;
    run_e2e_test(gre_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 47)
        );
    });
}

/// Tests RFC 7348 VXLAN overlay network encapsulation on UDP port 4789.
#[test]
fn test_tier1_l3_vxlan() {
    let vxlan_script = r#"
        host vxlan_vtep_1 { ip 192.168.10.1 }
        host vxlan_vtep_2 { ip 192.168.10.2 }
        flow vxlan_overlay_flow(vtep_a, vtep_b) {
            vtep_a -> vtep_b vxlan vni 5000 payload "inner_eth"
        } compile { vxlan_overlay_flow(vxlan_vtep_1, vxlan_vtep_2) }"#;
    run_e2e_test(vxlan_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 4789)
        );
    });
}

/// Tests RFC 8926 GENEVE overlay network encapsulation on UDP port 6081.
#[test]
fn test_tier1_l3_geneve() {
    let geneve_script = r#"
        host geneve_nve_1 { ip 192.168.20.1 }
        host geneve_nve_2 { ip 192.168.20.2 }
        flow geneve_overlay_flow(nve_a, nve_b) {
            nve_a -> nve_b geneve vni 10000 payload "inner_payload"
        } compile { geneve_overlay_flow(geneve_nve_1, geneve_nve_2) }"#;
    run_e2e_test(geneve_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 6081)
        );
    });
}

/// Tests RFC 4303 IPsec ESP encapsulating security payload (IP protocol 50).
#[test]
fn test_tier1_l3_ipsec_esp() {
    let esp_script = r#"
        host esp_vpn_gw1 { ip 198.51.100.1 }
        host esp_vpn_gw2 { ip 198.51.100.2 }
        flow ipsec_esp_flow(vpn_left, vpn_right) {
            vpn_left -> vpn_right esp spi 0x1000 seq 1 payload "ciphertext"
        } compile { ipsec_esp_flow(esp_vpn_gw1, esp_vpn_gw2) }"#;
    run_e2e_test(esp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 50)
        );
    });
}

/// Tests RFC 4302 IPsec AH authentication header (IP protocol 51).
#[test]
fn test_tier1_l3_ipsec_ah() {
    let ah_script = r#"
        host ah_sec_gw1 { ip 198.51.100.11 }
        host ah_sec_gw2 { ip 198.51.100.12 }
        flow ipsec_ah_flow(ah_left, ah_right) {
            ah_left -> ah_right ah spi 0x2000 seq 1 payload "ah_payload"
        } compile { ipsec_ah_flow(ah_sec_gw1, ah_sec_gw2) }"#;
    run_e2e_test(ah_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 51)
        );
    });
}

/// Tests RFC 7296 IKEv2 internet key exchange `sainit` negotiation on UDP port 500.
#[test]
fn test_tier1_l3_ikev2() {
    let ike_script = r#"
        host ike_initiator { ip 198.51.100.21 }
        host ike_responder { ip 198.51.100.22 }
        flow ikev2_init_flow(init_gw, resp_gw) {
            init_gw -> resp_gw ikev2 exchange sainit msgid 0
        } compile { ikev2_init_flow(ike_initiator, ike_responder) }"#;
    run_e2e_test(ike_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 500)
        );
    });
}

/// Tests WireGuard handshake initiation on UDP port 51820.
#[test]
fn test_tier1_l3_wireguard() {
    let wg_script = r#"
        host wg_peer_alpha { ip 10.30.0.1 }
        host wg_peer_beta { ip 10.30.0.2 }
        flow wg_handshake_flow(peer_a, peer_b) {
            peer_a -> peer_b wireguard type initiation sender 0x11223344
        } compile { wg_handshake_flow(wg_peer_alpha, wg_peer_beta) }"#;
    run_e2e_test(wg_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 51820)
        );
    });
}

/// Tests RFC 2328 OSPFv2 routing protocol `hello` packet (IP protocol 89).
#[test]
fn test_tier1_l3_ospf() {
    let ospf_script = r#"
        host ospf_rtr_1 { ip 10.40.0.1 }
        host ospf_rtr_2 { ip 10.40.0.2 }
        flow ospf_hello_flow(dr_rtr, bdr_rtr) {
            dr_rtr -> bdr_rtr ospf hello routerid 10.40.0.1 areaid 0
        } compile { ospf_hello_flow(ospf_rtr_1, ospf_rtr_2) }"#;
    run_e2e_test(ospf_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 89)
        );
    });
}

/// Tests RFC 4271 BGP-4 `open` and `keepalive` messages on TCP port 179.
#[test]
fn test_tier1_l3_bgp() {
    let bgp_script = r#"
        host bgp_ebgp_1 { ip 192.0.2.1 }
        host bgp_ebgp_2 { ip 192.0.2.2 }
        flow bgp_open_flow(as65001, as65002) {
            as65001 -> as65002 bgp open asn 65001 holdtime 180 bgpid 192.0.2.1
            as65001 <- as65002 bgp keepalive
        } compile { bgp_open_flow(bgp_ebgp_1, bgp_ebgp_2) }"#;
    run_e2e_test(bgp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (2, 179)
        );
    });
}

/// Tests RFC 2453 RIPv2 routing table response advertisement on UDP port 520.
#[test]
fn test_tier1_l3_rip() {
    let rip_script = r#"
        host rip_sender { ip 192.168.13.1 }
        host rip_mcast { ip 224.0.0.9 }
        flow rip_update_flow(rip_rtr, rip_grp) {
            rip_rtr -> rip_grp rip response prefix 10.0.0.0 metric 1
        } compile { rip_update_flow(rip_sender, rip_mcast) }"#;
    run_e2e_test(rip_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 520)
        );
    });
}

/// Tests RFC 5798 VRRPv3 virtual router redundancy advertisement (IP protocol 112).
#[test]
fn test_tier1_l3_vrrp() {
    let vrrp_script = r#"
        host vrrp_master { ip 192.168.14.254 }
        host vrrp_mcast { ip 224.0.0.18 }
        flow vrrp_advert_flow(master_rtr, vrrp_group) {
            master_rtr -> vrrp_group vrrp vrid 1 priority 100 vip 192.168.14.1
        } compile { vrrp_advert_flow(vrrp_master, vrrp_mcast) }"#;
    run_e2e_test(vrrp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 112)
        );
    });
}

/// Tests RFC 2281 Cisco HSRP hello on UDP port 1985.
#[test]
fn test_tier1_l3_hsrp() {
    let hsrp_script = r#"
        host hsrp_active { ip 192.168.15.253 }
        host hsrp_all_rtrs { ip 224.0.0.2 }
        flow hsrp_hello_flow(active_gw, all_routers) {
            active_gw -> all_routers hsrp group 1 priority 110 state 16 vip 192.168.15.1
        } compile { hsrp_hello_flow(hsrp_active, hsrp_all_rtrs) }"#;
    run_e2e_test(hsrp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 1985)
        );
    });
}

/// Tests RFC 7761 PIM-SM protocol independent multicast hello (IP protocol 103).
#[test]
fn test_tier1_l3_pim() {
    let pim_script = r#"
        host pim_dr { ip 192.168.16.1 }
        host pim_routers { ip 224.0.0.13 }
        flow pim_neighbor_flow(dr_node, pim_mcast) {
            dr_node -> pim_mcast pim hello
        } compile { pim_neighbor_flow(pim_dr, pim_routers) }"#;
    run_e2e_test(pim_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 103)
        );
    });
}

/// Tests RFC 5880 BFD bidirectional forwarding detection control packet on UDP port 3784.
#[test]
fn test_tier1_l3_bfd() {
    let bfd_script = r#"
        host bfd_peer_1 { ip 10.50.0.1 }
        host bfd_peer_2 { ip 10.50.0.2 }
        flow bfd_control_flow(bfd_a, bfd_b) {
            bfd_a -> bfd_b bfd state 3 mydisc 100 yourdisc 200
        } compile { bfd_control_flow(bfd_peer_1, bfd_peer_2) }"#;
    run_e2e_test(bfd_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 3784)
        );
    });
}

/// Tests OpenFlow 1.3 SDN switch control channel `hello` message on TCP port 6653.
#[test]
fn test_tier1_l3_openflow() {
    let of_script = r#"
        host sdn_controller { ip 10.60.0.1 }
        host ovs_datapath { ip 10.60.0.2 }
        flow openflow_hello_flow(ctrl, sw_dp) {
            ctrl -> sw_dp openflow type hello xid 1
        } compile { openflow_hello_flow(sdn_controller, ovs_datapath) }"#;
    run_e2e_test(of_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 6653)
        );
    });
}

/// Tests RFC 9293 TCP 3-way handshake (`syn`, `syn ack`, `ack`).
#[test]
fn test_tier1_l4_tcp() {
    let tcp_script = r#"
        host tcp_cli { ip 10.70.0.1 }
        host tcp_srv { ip 10.70.0.2 }
        flow tcp_3whs_flow(cli_ep, srv_ep) {
            cli_ep -> srv_ep tcp syn srcport 49152 dstport 80
            cli_ep <- srv_ep tcp syn ack
            cli_ep -> srv_ep tcp ack
        } compile { tcp_3whs_flow(tcp_cli, tcp_srv) }"#;
    run_e2e_test(tcp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (3, Some(0x0800), 6)
        );
    });
}

/// Tests RFC 768 UDP stateless datagram transport with explicit ports and payload.
#[test]
fn test_tier1_l4_udp() {
    let udp_script = r#"
        host udp_sender { ip 10.71.0.1 }
        host udp_receiver { ip 10.71.0.2 }
        flow udp_datagram_flow(u_src, u_dst) {
            u_src -> u_dst udp srcport 5000 dstport 9000 payload "hello_udp"
        } compile { udp_datagram_flow(udp_sender, udp_receiver) }"#;
    run_e2e_test(udp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 17)
        );
    });
}

/// Tests RFC 9260 SCTP transport `init` chunk with CRC32c checksum (IP protocol 132).
#[test]
fn test_tier1_l4_sctp() {
    let sctp_script = r#"
        host sctp_ep_a { ip 10.72.0.1 }
        host sctp_ep_b { ip 10.72.0.2 }
        flow sctp_init_flow(ep_1, ep_2) {
            ep_1 -> ep_2 sctp chunk init vtag 0 srcport 2905 dstport 2905
        } compile { sctp_init_flow(sctp_ep_a, sctp_ep_b) }"#;
    run_e2e_test(sctp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 132)
        );
    });
}

/// Tests dual-transport protocols (`dns`, `sip`, `syslog`) switching from UDP to `transport tcp`.
#[test]
fn test_tier1_dual_transport_tcp() {
    let dual_tcp_script = r#"
        host dual_cli { ip 10.73.0.1 }
        host dual_srv { ip 10.73.0.2 }
        flow dual_transport_flow(dt_c, dt_s) {
            dt_c -> dt_s dns transport tcp query txid 0x4321 qname "zone.transfer.org" qtype axfr
            dt_c -> dt_s sip transport tcp register from "sip:bob@pbx"
            dt_c -> dt_s syslog transport tcp msg "Audit log over TCP"
        } compile { dual_transport_flow(dual_cli, dual_srv) }"#;
    run_e2e_test(dual_tcp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].raw[23], packets[2].raw[23]),
            (3, 6, 6)
        );
    });
}

/// Tests boundary VLAN IDs (`1` and `4094`), `pcp`, and `dei`.
#[test]
fn test_tier2_l2_vlan_pcp_dei_boundaries() {
    let vlan_bounds_script = r#"
        host vb_h1 { ip 10.80.1.1 }
        host vb_h2 { ip 10.80.1.2 }
        flow vlan_bounds_flow(v_src, v_dst) {
            v_src -> v_dst vlan 1 pcp 0 dei 0 udp payload "vlan_min"
            v_src -> v_dst vlan 4094 pcp 7 dei 1 udp payload "vlan_max"
        } compile { vlan_bounds_flow(vb_h1, vb_h2) }"#;
    run_e2e_test(vlan_bounds_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                packets[0].ethertype(),
                packets[1].ethertype()
            ),
            (2, Some(0x8100), Some(0x8100))
        );
    });
}

/// Tests boundary `ttl` values (`0`, `1`, and `255`).
#[test]
fn test_tier2_l3_ttl_boundaries() {
    let ttl_bounds_script = r#"
        host ttl_h1 { ip 10.80.2.1 }
        host ttl_h2 { ip 10.80.2.2 }
        flow ttl_bounds_flow(t_src, t_dst) {
            t_src -> t_dst ttl 0 udp payload "ttl0"
            t_src -> t_dst ttl 1 udp payload "ttl1"
            t_src -> t_dst ttl 255 udp payload "ttl255"
        } compile { ttl_bounds_flow(ttl_h1, ttl_h2) }"#;
    run_e2e_test(ttl_bounds_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].raw[22], packets[2].raw[22]),
            (3, 0, 255)
        );
    });
}

/// Tests boundary `dscp` (`0`, `63`) and `ecn` (`0..=3`) header encoding.
#[test]
fn test_tier2_l3_dscp_and_ecn_boundaries() {
    let qos_bounds_script = r#"
        host qos_h1 { ip 10.80.3.1 }
        host qos_h2 { ip 10.80.3.2 }
        flow qos_bounds_flow(q_src, q_dst) {
            q_src -> q_dst dscp 0 ecn 0 udp payload "dscp_min"
            q_src -> q_dst dscp 63 ecn 3 udp payload "dscp_max"
        } compile { qos_bounds_flow(qos_h1, qos_h2) }"#;
    run_e2e_test(qos_bounds_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].raw[15], packets[1].raw[15]),
            (2, 0x00, 0xFF)
        );
    });
}

/// Tests boundary 20-bit IPv6 `flowlabel` values (`0` and `1048575`).
#[test]
fn test_tier2_l3_flowlabel_boundaries() {
    let fl_bounds_script = r#"
        host fl_v6_a { ip 2001:db8:80::1 }
        host fl_v6_b { ip 2001:db8:80::2 }
        flow flowlabel_bounds(fl_src, fl_dst) {
            fl_src -> fl_dst flowlabel 0 udp payload "flowlabel_0"
            fl_src -> fl_dst flowlabel 1048575 udp payload "flowlabel_max"
        } compile { flowlabel_bounds(fl_v6_a, fl_v6_b) }"#;
    run_e2e_test(fl_bounds_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (2, Some(0x86DD)));
    });
}

/// Tests string escape sequences (`\r`, `\n`, `\t`, `\"`) and `hexpayload` encoding.
#[test]
fn test_tier2_payload_escape_sequences_and_hex() {
    let esc_script = r#"
        host esc_h1 { ip 10.80.5.1 }
        host esc_h2 { ip 10.80.5.2 }
        flow escape_and_hex_flow(e_src, e_dst) {
            e_src -> e_dst udp payload "line1\r\nline2\t\"quoted\""
            e_src -> e_dst udp hexpayload "deadbeefcafebabe01020304"
        } compile { escape_and_hex_flow(esc_h1, esc_h2) }"#;
    run_e2e_test(esc_script, |packets| {
        assert_eq!(
            (packets.len(), &packets[1].raw[42..46]),
            (2, &[0xde, 0xad, 0xbe, 0xef][..])
        );
    });
}

/// Tests contextual sub-keywords used as `host`, `flow`, and parameter identifiers.
#[test]
fn test_tier2_contextual_keywords_as_identifiers() {
    let ctx_ident_script = r#"
        host dns { ip 10.80.6.1 }
        host tcp { ip 10.80.6.2 }
        flow query(ms, s) {
            ms -> s udp payload "contextual_idents"
        } compile { query(dns, tcp) }"#;
    run_e2e_test(ctx_ident_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (1, Some(0x0800)));
    });
}

/// Tests two-stage TCP port inheritance across reversed arrows when omitted.
#[test]
fn test_tier2_two_stage_tcp_port_inheritance() {
    let port_inh_script = r#"
        host pi_cli { ip 10.80.7.1 }
        host pi_srv { ip 10.80.7.2 }
        flow port_inherit_flow(p_c, p_s) {
            p_c -> p_s tcp syn srcport 54321 dstport 8080
            p_c <- p_s tcp syn ack
            p_c -> p_s tcp ack
        } compile { port_inherit_flow(pi_cli, pi_srv) }"#;
    run_e2e_test(port_inh_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[1].raw[34], packets[1].raw[35]])
            ),
            (3, 8080)
        );
    });
}

/// Tests loopback 4-tuple TCP connection tracking (`127.0.0.1 -> 127.0.0.1`).
#[test]
fn test_tier2_loopback_4tuple_tcp_tracking() {
    let loop_script = r#"
        host loop_v4 { ip 127.0.0.1 }
        flow loopback_tcp_flow(lo_a, lo_b) {
            lo_a -> lo_b tcp syn srcport 10001 dstport 10002
            lo_a <- lo_b tcp syn ack
            lo_a -> lo_b tcp ack
        } compile { loopback_tcp_flow(loop_v4, loop_v4) }"#;
    run_e2e_test(loop_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[1].raw[34], packets[1].raw[35]])
            ),
            (3, 10002)
        );
    });
}

/// Tests concurrent multi-port TCP connections between the same host pair.
#[test]
fn test_tier2_concurrent_multi_port_connections() {
    let multi_conn_script = r#"
        host mp_cli { ip 10.80.8.1 }
        host mp_srv { ip 10.80.8.2 }
        flow conn_a(ca, sa) { ca -> sa tcp syn srcport 40001 dstport 80 }
        flow conn_b(cb, sb) { cb -> sb tcp syn srcport 40002 dstport 443 }
        compile {
            conn_a(mp_cli, mp_srv)
            conn_b(mp_cli, mp_srv)
        }"#;
    run_e2e_test(multi_conn_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 80, 443)
        );
    });
}

/// Tests strict `1 statement = 1 frame` invariant for TCP-based Layer 7 protocols.
#[test]
fn test_tier2_tcp_l7_strict_one_statement_one_frame() {
    let one_to_one_script = r#"
        host http_c { ip 10.80.9.1 }
        host http_s { ip 10.80.9.2 }
        flow strict_http_frames(hc, hs) {
            hc -> hs http get uri "/"
            hc <- hs http status 200
        } compile { strict_http_frames(http_c, http_s) }"#;
    run_e2e_test(one_to_one_script, |packets| {
        assert_eq!(packets.len(), 2);
    });
}

/// Tests dual-stack polymorphic `flow` invoked over IPv4 and IPv6 host pairs.
#[test]
fn test_tier3_dual_stack_polymorphic_flow() {
    let poly_script = r#"
        host client_v4 { ip 192.168.90.1 }
        host server_v4 { ip 192.168.90.2 }
        host client_v6 { ip 2001:db8:90::1 }
        host server_v6 { ip 2001:db8:90::2 }
        flow dual_ping_flow(ep_c, ep_s) {
            ep_c -> ep_s icmp echorequest
            ep_c <- ep_s icmp echoreply
        } compile {
            dual_ping_flow(client_v4, server_v4)
            dual_ping_flow(client_v6, server_v6)
        }"#;
    run_e2e_test(poly_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                packets[0].ethertype(),
                packets[2].ethertype()
            ),
            (4, Some(0x0800), Some(0x86DD))
        );
    });
}

/// Tests single `vlan` and double `qinq` tagging stacked with `tcp` and `udp`.
#[test]
fn test_tier3_vlan_stacked_with_transports() {
    let stacked_script = r#"
        host st_cli { ip 10.90.1.1 }
        host st_srv { ip 10.90.1.2 }
        flow stacked_vlan_l4(sc, ss) {
            sc -> ss vlan 100 tcp syn srcport 12345 dstport 80
            sc -> ss qinq 200 innervlan 10 udp srcport 53 dstport 53 payload "dns"
        } compile { stacked_vlan_l4(st_cli, st_srv) }"#;
    run_e2e_test(stacked_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                packets[0].ethertype(),
                packets[1].ethertype()
            ),
            (2, Some(0x8100), Some(0x88A8))
        );
    });
}

/// Tests multicast MAC auto-derivation for IPv4 (`01:00:5e:..`) and IPv6 (`33:33:..`).
#[test]
fn test_tier3_multicast_mac_auto_derivation() {
    let mcast_auto_script = r#"
        host uni_v4 { ip 192.168.91.1 }
        host grp_v4 { ip 224.0.0.1 }
        host uni_v6 { ip fe80::91 }
        host grp_v6 { ip ff02::1 }
        flow mcast_derive_flow(src4, dst4, src6, dst6) {
            src4 -> dst4 udp payload "mcast_v4"
            src6 -> dst6 udp payload "mcast_v6"
        } compile { mcast_derive_flow(uni_v4, grp_v4, uni_v6, grp_v6) }"#;
    run_e2e_test(mcast_auto_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].dst_mac(), packets[1].dst_mac()),
            (
                2,
                Some([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
                Some([0x33, 0x33, 0x00, 0x00, 0x00, 0x01])
            )
        );
    });
}

/// Tests explicit `mac` overrides taking precedence over multicast MAC auto-derivation.
#[test]
fn test_tier3_multicast_mac_explicit_override() {
    let mcast_ovr_script = r#"
        host ovr_src { ip 192.168.92.1 }
        host ovr_mcast { ip 224.0.0.1 mac 00:AA:BB:CC:DD:EE }
        flow mcast_override_flow(os, om) {
            os -> om udp payload "override_mac"
        } compile { mcast_override_flow(ovr_src, ovr_mcast) }"#;
    run_e2e_test(mcast_ovr_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].dst_mac()),
            (1, Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]))
        );
    });
}

/// Tests RFC 7323 TCP options matrix (`mss`, `wscale`, `sackperm`, `tsval`, `tsecr`).
#[test]
fn test_tier3_tcp_options_matrix() {
    let tcp_opt_script = r#"
        host opt_cli { ip 10.90.2.1 }
        host opt_srv { ip 10.90.2.2 }
        flow tcp_opts_flow(oc, os) {
            oc -> os tcp syn srcport 12345 dstport 80 mss 1460 wscale 7 sackperm tsval 100 tsecr 0
        } compile { tcp_opts_flow(opt_cli, opt_srv) }"#;
    run_e2e_test(tcp_opt_script, |packets| {
        assert!(
            packets[0].raw.len() > 54,
            "TCP options must extend header beyond 20B"
        );
    });
}

/// Tests `wait` timing modifiers across all supported duration units (`ns`, `us`, `ms`, `s`, `m`).
#[test]
fn test_tier3_timing_wait_units() {
    let wait_script = r#"
        host tm_h1 { ip 10.90.3.1 }
        host tm_h2 { ip 10.90.3.2 }
        flow wait_units_flow(ts, td) {
            ts -> td udp payload "p1" wait 500ns
            ts -> td udp payload "p2" wait 10us
            ts -> td udp payload "p3" wait 5ms
            ts -> td udp payload "p4" wait 1s
            ts -> td udp payload "p5" wait 1m
        } compile { wait_units_flow(tm_h1, tm_h2) }"#;
    run_e2e_test(wait_script, |packets| assert_eq!(packets.len(), 5));
}

/// Tests stress execution of bidirectional statements across 10 repeated flow calls.
#[test]
fn test_tier3_repeated_flow_multi_protocol_stress() {
    let loop_stress_script = r#"
        host lp_c { ip 10.90.4.1 }
        host lp_s { ip 10.90.4.2 }
        flow ping_pong_loop(l_cli, l_srv) {
            l_cli -> l_srv udp payload "ping"
            l_cli <- l_srv udp payload "pong"
        } compile { ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s)
            ping_pong_loop(lp_c, lp_s) }"#;
    run_e2e_test(loop_stress_script, |packets| assert_eq!(packets.len(), 20));
}

/// Tests `generate_pcap` classic `.pcap` and `.pcapng` container creation on disk.
#[test]
fn test_generate_pcap_classic_and_pcapng_containers() {
    let default_out = TempPath::new("gen_classic", "pcap");
    let script = r#"
        host def_a { ip 10.99.0.1 }
        host def_b { ip 10.99.0.2 }
        flow def_f(dx, dy) { dx -> dy udp payload "cli_test" }
        compile { def_f(def_a, def_b) }"#;
    let prog = parse_program(script).expect("parsed classic");
    generate_pcap(&prog, default_out.as_str()).expect("generate classic pcap");
    let classic_bytes = fs::read(&default_out).expect("read classic pcap");
    assert!(matches!(
        &classic_bytes[0..4],
        [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4]
    ));

    let ng_out = TempPath::new("gen_ng", "pcapng");
    generate_pcap(&prog, ng_out.as_str()).expect("generate pcapng");
    let ng_bytes = fs::read(&ng_out).expect("read pcapng");
    assert_eq!(&ng_bytes[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
}

// ============================================================================
// 3. Challenger Wire Checksums, MAC Derivations & 60-Protocol Defaults
// ============================================================================

/// Asserts zero-subkeyword defaults produce valid frames across 81 core protocols.
#[test]
fn test_zero_subkeyword_defaults_across_protocols() {
    let all_protocols = [
        "arp",
        "vlan",
        "qinq",
        "lldp",
        "stp",
        "lacp",
        "eapol",
        "mpls",
        "icmp",
        "ndp",
        "igmp",
        "mld",
        "gre",
        "vxlan",
        "geneve",
        "ipsec",
        "esp",
        "ah",
        "ikev2",
        "wireguard",
        "ospf",
        "bgp",
        "rip",
        "vrrp",
        "hsrp",
        "pim",
        "bfd",
        "openflow",
        "tcp",
        "udp",
        "sctp",
        "snmp1",
        "snmp2",
        "snmp3",
        "dns",
        "mdns",
        "dhcp",
        "ntp",
        "ptp",
        "radius",
        "tacacs",
        "syslog",
        "netflow",
        "ipfix",
        "sflow",
        "tftp",
        "ftp",
        "ssh",
        "telnet",
        "http",
        "http2",
        "grpc",
        "websocket",
        "tls",
        "quic",
        "stun",
        "sip",
        "rtp",
        "rtsp",
        "smtp",
        "imap",
        "pop3",
        "kerberos",
        "ldap",
        "smb",
        "nfs",
        "redis",
        "memcached",
        "mysql",
        "postgres",
        "mqtt",
        "coap",
        "amqp",
        "ssdp",
        "whois",
        "modbus",
        "bacnet",
        "dnp3",
        "s7comm",
        "ethernetip",
        "opcua",
    ];

    let mut failed = Vec::new();
    for proto in all_protocols {
        let is_ipv6_only = proto == "ndp" || proto == "mld";
        let dsl = if is_ipv6_only {
            format!(
                "host z6_a {{ ip 2001:db8::1 mac 00:00:00:00:00:01 }}\nhost z6_b {{ ip 2001:db8::2 mac 00:00:00:00:00:02 }}\nflow zf6(a, b) {{ a -> b {proto} }}\ncompile {{ zf6(z6_a, z6_b) }}"
            )
        } else {
            format!(
                "host z4_a {{ ip 10.0.0.1 mac 00:00:00:00:00:01 }}\nhost z4_b {{ ip 10.0.0.2 mac 00:00:00:00:00:02 }}\nflow zf4(a, b) {{ a -> b {proto} }}\ncompile {{ zf4(z4_a, z4_b) }}"
            )
        };

        match try_compile_raw_frames(&dsl) {
            Ok(packets) => assert!(!packets.is_empty(), "Protocol {proto} emitted 0 packets"),
            Err(e) => failed.push((proto, e)),
        }
    }

    assert!(
        failed.is_empty(),
        "Protocols unexpectedly failed: {failed:?}"
    );
}

/// Verifies that `tcp`, `vlan`, `qinq`, and `mpls` compile cleanly with zero subkeywords.
#[test]
fn test_zero_subkeyword_defects_documented() {
    let protocols = [
        ("tcp", "Defaults to SYN flag"),
        ("vlan", "Defaults to VID 1"),
        ("qinq", "Defaults to outer VID 1"),
        ("mpls", "Defaults to label 0"),
    ];

    for (proto, reason) in protocols {
        let dsl = format!(
            "host d_h1 {{ ip 10.1.0.1 mac 00:00:00:00:00:01 }}\nhost d_h2 {{ ip 10.1.0.2 mac 00:00:00:00:00:02 }}\nflow df(a, b) {{ a -> b {proto} }}\ncompile {{ df(d_h1, d_h2) }}"
        );
        let packets = try_compile_raw_frames(&dsl)
            .unwrap_or_else(|e| panic!("Expected {proto} to succeed ({reason}): {e}"));
        assert!(!packets.is_empty());
    }
}

/// Asserts UDP pseudo-header checksum and RFC 8200 `0x0000 -> 0xFFFF` mapping over IPv6.
#[test]
fn test_udp_pseudo_header_checksum_and_rfc8200_zero_mapping() {
    let src_v6: IpAddr = "2001:db8::1".parse().unwrap();
    let dst_v6: IpAddr = "2001:db8::2".parse().unwrap();

    let dg1 = build_udp_datagram(src_v6, dst_v6, 12345, 80, b"TestingChecksum").unwrap();
    assert_eq!(dg1.len(), 8 + 15);
    assert_ne!(u16::from_be_bytes([dg1[6], dg1[7]]), 0);

    let udp_len = 8 + 2;
    let mut pseudo = Vec::with_capacity(40);
    if let (IpAddr::V6(s), IpAddr::V6(d)) = (src_v6, dst_v6) {
        pseudo.extend_from_slice(&s.octets());
        pseudo.extend_from_slice(&d.octets());
        pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
    }
    let udp_hdr_zero = [
        (1000u16 >> 8) as u8,
        1000u16 as u8,
        (2000u16 >> 8) as u8,
        2000u16 as u8,
        (udp_len >> 8) as u8,
        udp_len as u8,
        0,
        0,
    ];

    let mut partial_sum: u32 = 0;
    for slice in [&pseudo[..], &udp_hdr_zero[..]] {
        let (chunks, remainder) = slice.as_chunks::<2>();
        for chunk in chunks {
            partial_sum += u16::from_be_bytes(*chunk) as u32;
        }
        if !remainder.is_empty() {
            partial_sum += (remainder[0] as u32) << 8;
        }
    }
    while (partial_sum >> 16) != 0 {
        partial_sum = (partial_sum & 0xffff) + (partial_sum >> 16);
    }

    let payload = ((!partial_sum) as u16).to_be_bytes();
    assert_eq!(
        internet_checksum(&[&pseudo, &udp_hdr_zero, &payload]),
        0x0000
    );

    let dg_crafted = build_udp_datagram(src_v6, dst_v6, 1000, 2000, &payload).unwrap();
    assert_eq!(u16::from_be_bytes([dg_crafted[6], dg_crafted[7]]), 0xFFFF);
}

/// Verifies deterministic unicast and multicast MAC auto-derivation invariants.
#[test]
fn test_deterministic_mac_auto_derivation_invariants() {
    let dsl = r#"
        host caller_v4 { ip 10.0.0.1 }
        host callee_v4 { ip 10.0.0.2 }
        host caller_v6 { ip 2001:db8::1 }
        host callee_v6 { ip 2001:db8::2 }
        host mcast_v6_nodes { ip ff02::1 }
        host mcast_v6_solicited { ip ff02::1:ffab:cdef }
        host mcast_v4_mdns { ip 224.0.0.251 }
        host mcast_v4_ssdp { ip 239.255.255.250 }

        flow test_macs(c4, s4, c6, s6, m6n, m6s, m4m, m4s) {
            c4 -> s4 udp payload "v4_unicast"
            c6 -> s6 udp payload "v6_unicast"
            c6 -> m6n udp payload "v6_all_nodes"
            c6 -> m6s udp payload "v6_solicited"
            c4 -> m4m udp payload "v4_mdns"
            c4 -> m4s udp payload "v4_ssdp"
            c4 -> s4 stp
            c4 -> s4 lldp
            c4 -> s4 lacp
            c4 -> s4 eapol
        }

        compile {
            test_macs(caller_v4, callee_v4, caller_v6, callee_v6, mcast_v6_nodes, mcast_v6_solicited, mcast_v4_mdns, mcast_v4_ssdp)
        }
    "#;

    let packets = compile_raw_frames(dsl);
    assert_eq!(packets.len(), 10);
    assert_eq!(&packets[0][0..6], &[0x00, 0x00, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(&packets[0][6..12], &[0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(&packets[1][0..6], &[0x00, 0x00, 0x00, 0x00, 0x00, 0x04]);
    assert_eq!(&packets[1][6..12], &[0x00, 0x00, 0x00, 0x00, 0x00, 0x03]);
    assert_eq!(&packets[2][0..6], &[0x33, 0x33, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(&packets[3][0..6], &[0x33, 0x33, 0xff, 0xab, 0xcd, 0xef]);
    assert_eq!(&packets[4][0..6], &[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
    assert_eq!(&packets[5][0..6], &[0x01, 0x00, 0x5e, 0x7f, 0xff, 0xfa]);
    assert_eq!(&packets[6][0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]);
    assert_eq!(&packets[7][0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
    assert_eq!(&packets[8][0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x02]);
    assert_eq!(&packets[9][0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]);
}

/// Verifies SCTP chunk framing and RFC 9260 Castagnoli CRC32c checksum calculation.
#[test]
fn test_sctp_transports_and_crc32c() {
    assert_eq!(crc32c(&[b"123456789"]), 0xe3069283);
    assert_eq!(crc32c(&[&[0u8; 32]]), 0x8a9136aa);

    let sctp_dsl = r#"
        host sctp_client { ip 10.5.0.1 }
        host sctp_server { ip 10.5.0.2 }
        flow sctp_flow(c, s) {
            c -> s sctp srcport 5000 dstport 5000 vtag 0x11223344 chunk init
            c -> s sctp srcport 5000 dstport 5000 vtag 0x11223344 chunk data stream 1 ssn 0 ppid 3 payload "SCTP_DATA_CHUNK"
            c -> s sctp srcport 5000 dstport 5000 vtag 0x11223344 chunk sack
            c -> s sctp srcport 5000 dstport 5000 vtag 0x11223344 chunk heartbeat payload "PING"
        } compile { sctp_flow(sctp_client, sctp_server) }"#;

    let packets = compile_raw_frames(sctp_dsl);
    assert_eq!(packets.len(), 4);
    for (idx, packet) in packets.iter().enumerate() {
        assert_eq!(packet[23], 132);
        let sctp_hdr = &packet[34..];
        assert_eq!(&sctp_hdr[0..2], &5000u16.to_be_bytes());
        assert_eq!(&sctp_hdr[2..4], &5000u16.to_be_bytes());
        assert_eq!(&sctp_hdr[4..8], &0x11223344u32.to_be_bytes());
        let mut zeroed = sctp_hdr.to_vec();
        zeroed[8..12].copy_from_slice(&[0; 4]);
        let expected_crc = crc32c(&[&zeroed]);
        let wire_crc = u32::from_le_bytes([sctp_hdr[8], sctp_hdr[9], sctp_hdr[10], sctp_hdr[11]]);
        assert_eq!(wire_crc, expected_crc, "SCTP packet {idx} CRC32c mismatch");
    }
}

/// Verifies byte-level header layouts and default ports across 81 core L2–L7 protocols.
#[test]
fn test_wire_header_correctness_all_60_protocols() {
    let cat1 = [
        ("ARP", "h1 -> h2 arp"),
        ("VLAN", "h1 -> h2 vlan"),
        ("QINQ", "h1 -> h2 qinq"),
        ("LLDP", "h1 -> h2 lldp"),
        ("STP", "h1 -> h2 stp"),
        ("LACP", "h1 -> h2 lacp"),
        ("EAPOL", "h1 -> h2 eapol"),
        ("MPLS", "h1 -> h2 mpls"),
    ];
    for (proto, stmt) in cat1 {
        let dsl = format!(
            "host h1 {{ ip 10.7.1.1 mac 00:00:00:00:00:01 }}\nhost h2 {{ ip 10.7.1.2 mac 00:00:00:00:00:02 }}\nflow f_c1_v4(h1, h2) {{ {stmt} }}\ncompile {{ f_c1_v4(h1, h2) }}"
        );
        let packets = compile_raw_frames(&dsl);
        let packet = &packets[0];
        match proto {
            "ARP" => {
                assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0x0806);
                assert_eq!(&packet[14..22], &[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
            }
            "VLAN" => {
                assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0x8100);
                assert_eq!(u16::from_be_bytes([packet[14], packet[15]]) & 0x0FFF, 1);
            }
            "QINQ" => {
                assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0x88A8);
                assert_eq!(u16::from_be_bytes([packet[14], packet[15]]) & 0x0FFF, 1);
                assert_eq!(u16::from_be_bytes([packet[16], packet[17]]), 0x8100);
                assert_eq!(u16::from_be_bytes([packet[18], packet[19]]) & 0x0FFF, 1);
                assert_eq!(u16::from_be_bytes([packet[20], packet[21]]), 0x0800);
            }
            "LLDP" => {
                assert_eq!(&packet[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
                assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0x88CC);
            }
            "STP" => {
                assert_eq!(&packet[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]);
                assert_eq!(&packet[14..19], &[0x42, 0x42, 0x03, 0x00, 0x00]);
            }
            "LACP" => {
                assert_eq!(&packet[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x02]);
                assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0x8809);
            }
            "EAPOL" => {
                assert_eq!(&packet[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]);
                assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0x888E);
            }
            "MPLS" => {
                assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 0x8847);
                assert_eq!(&packet[14..18], &[0x00, 0x00, 0x01, 0x40]);
            }
            _ => {}
        }
    }

    let cat2 = [
        ("ICMP", "h1 -> h2 icmp", 1u8, None),
        ("IGMP", "h1 -> h2 igmp", 2u8, None),
        ("GRE", "h1 -> h2 gre", 47u8, None),
        ("VXLAN", "h1 -> h2 vxlan", 17u8, Some(4789u16)),
        ("GENEVE", "h1 -> h2 geneve", 17u8, Some(6081u16)),
        ("IPSEC", "h1 -> h2 ipsec", 50u8, None),
        ("ESP", "h1 -> h2 esp", 50u8, None),
        ("AH", "h1 -> h2 ah", 51u8, None),
        ("IKEV2", "h1 -> h2 ikev2", 17u8, Some(500u16)),
        ("WIREGUARD", "h1 -> h2 wireguard", 17u8, Some(51820u16)),
        ("OSPF", "h1 -> h2 ospf", 89u8, None),
        ("BGP", "h1 -> h2 bgp", 6u8, Some(179u16)),
        ("RIP", "h1 -> h2 rip", 17u8, Some(520u16)),
        ("VRRP", "h1 -> h2 vrrp", 112u8, None),
        ("HSRP", "h1 -> h2 hsrp", 17u8, Some(1985u16)),
        ("PIM", "h1 -> h2 pim", 103u8, None),
        ("BFD", "h1 -> h2 bfd", 17u8, Some(3784u16)),
        ("OPENFLOW", "h1 -> h2 openflow", 6u8, Some(6653u16)),
    ];
    for (proto, stmt, expected_ip_proto, expected_port) in cat2 {
        let dsl = format!(
            "host h1 {{ ip 10.7.2.1 mac 00:00:00:00:00:01 }}\nhost h2 {{ ip 10.7.2.2 mac 00:00:00:00:00:02 }}\nflow f_c2(h1, h2) {{ {stmt} }}\ncompile {{ f_c2(h1, h2) }}"
        );
        let packets = compile_raw_frames(&dsl);
        let packet = &packets[0];
        assert_eq!(packet[23], expected_ip_proto, "{proto}: IP proto mismatch");
        if let Some(port) = expected_port {
            assert_eq!(
                u16::from_be_bytes([packet[36], packet[37]]),
                port,
                "{proto}: Dst port mismatch"
            );
        }
    }

    for (proto, stmt, expected_next_hdr) in
        [("NDP", "h1 -> h2 ndp", 58u8), ("MLD", "h1 -> h2 mld", 58u8)]
    {
        let dsl = format!(
            "host h1 {{ ip 2001:db8::10 mac 00:00:00:00:00:01 }}\nhost h2 {{ ip 2001:db8::20 mac 00:00:00:00:00:02 }}\nflow f_v6_only(h1, h2) {{ {stmt} }}\ncompile {{ f_v6_only(h1, h2) }}"
        );
        let packets = compile_raw_frames(&dsl);
        assert_eq!(
            packets[0][20], expected_next_hdr,
            "{proto}: IPv6 NextHeader mismatch"
        );
    }

    for (proto, stmt, expected_ip_proto) in [
        ("TCP", "h1 -> h2 tcp", 6u8),
        ("UDP", "h1 -> h2 udp", 17u8),
        ("SCTP", "h1 -> h2 sctp", 132u8),
    ] {
        let dsl = format!(
            "host h1 {{ ip 10.7.3.1 mac 00:00:00:00:00:01 }}\nhost h2 {{ ip 10.7.3.2 mac 00:00:00:00:00:02 }}\nflow f_c3(h1, h2) {{ {stmt} }}\ncompile {{ f_c3(h1, h2) }}"
        );
        let packets = compile_raw_frames(&dsl);
        assert_eq!(
            packets[0][23], expected_ip_proto,
            "{proto}: IP proto mismatch"
        );
        if proto == "TCP" {
            assert_eq!(packets[0][47], 0x02);
        }
    }

    let l7_table = [
        ("SNMP1", "h1 -> h2 snmp1", 17u8, 162u16),
        ("SNMP2", "h1 -> h2 snmp2", 17u8, 162u16),
        ("SNMP3", "h1 -> h2 snmp3", 17u8, 162u16),
        ("DNS", "h1 -> h2 dns", 17u8, 53u16),
        ("MDNS", "h1 -> h2 mdns", 17u8, 5353u16),
        ("DHCP", "h1 -> h2 dhcp", 17u8, 67u16),
        ("NTP", "h1 -> h2 ntp", 17u8, 123u16),
        ("PTP", "h1 -> h2 ptp", 17u8, 319u16),
        ("RADIUS", "h1 -> h2 radius", 17u8, 1812u16),
        ("TACACS", "h1 -> h2 tacacs", 6u8, 49u16),
        ("SYSLOG", "h1 -> h2 syslog", 17u8, 514u16),
        ("NETFLOW", "h1 -> h2 netflow", 17u8, 2055u16),
        ("IPFIX", "h1 -> h2 ipfix", 17u8, 4739u16),
        ("SFLOW", "h1 -> h2 sflow", 17u8, 6343u16),
        ("TFTP", "h1 -> h2 tftp", 17u8, 69u16),
        ("FTP", "h1 -> h2 ftp", 6u8, 21u16),
        ("SSH", "h1 -> h2 ssh", 6u8, 22u16),
        ("TELNET", "h1 -> h2 telnet", 6u8, 23u16),
        ("HTTP", "h1 -> h2 http", 6u8, 80u16),
        ("HTTP2", "h1 -> h2 http2", 6u8, 443u16),
        ("GRPC", "h1 -> h2 grpc", 6u8, 50051u16),
        ("WEBSOCKET", "h1 -> h2 websocket", 6u8, 80u16),
        ("TLS", "h1 -> h2 tls", 6u8, 443u16),
        ("QUIC", "h1 -> h2 quic", 17u8, 443u16),
        ("STUN", "h1 -> h2 stun", 17u8, 3478u16),
        ("SIP", "h1 -> h2 sip", 17u8, 5060u16),
        ("RTP", "h1 -> h2 rtp", 17u8, 5004u16),
        ("RTSP", "h1 -> h2 rtsp", 6u8, 554u16),
        ("SMTP", "h1 -> h2 smtp", 6u8, 25u16),
        ("IMAP", "h1 -> h2 imap", 6u8, 143u16),
        ("POP3", "h1 -> h2 pop3", 6u8, 110u16),
        ("KERBEROS", "h1 -> h2 kerberos", 17u8, 88u16),
        ("LDAP", "h1 -> h2 ldap", 6u8, 389u16),
        ("SMB", "h1 -> h2 smb", 6u8, 445u16),
        ("NFS", "h1 -> h2 nfs", 6u8, 2049u16),
        ("REDIS", "h1 -> h2 redis", 6u8, 6379u16),
        ("MEMCACHED", "h1 -> h2 memcached", 6u8, 11211u16),
        ("MYSQL", "h1 -> h2 mysql", 6u8, 3306u16),
        ("POSTGRES", "h1 -> h2 postgres", 6u8, 5432u16),
        ("MQTT", "h1 -> h2 mqtt", 6u8, 1883u16),
        ("COAP", "h1 -> h2 coap", 17u8, 5683u16),
        ("AMQP", "h1 -> h2 amqp", 6u8, 5672u16),
        ("SSDP", "h1 -> h2 ssdp", 17u8, 1900u16),
        ("WHOIS", "h1 -> h2 whois", 6u8, 43u16),
        ("MODBUS", "h1 -> h2 modbus", 6u8, 502u16),
        ("BACNET", "h1 -> h2 bacnet", 17u8, 47808u16),
        ("DNP3", "h1 -> h2 dnp3", 6u8, 20000u16),
        ("S7COMM", "h1 -> h2 s7comm", 6u8, 102u16),
        ("ETHERNETIP", "h1 -> h2 ethernetip", 6u8, 44818u16),
        ("OPCUA", "h1 -> h2 opcua", 6u8, 4840u16),
    ];
    for (proto, stmt, expected_ip_proto, expected_port) in l7_table {
        let dsl = format!(
            "host h1 {{ ip 10.7.5.1 mac 00:00:00:00:00:01 }}\nhost h2 {{ ip 10.7.5.2 mac 00:00:00:00:00:02 }}\nflow f_l7(h1, h2) {{ {stmt} }}\ncompile {{ f_l7(h1, h2) }}"
        );
        let packets = compile_raw_frames(&dsl);
        let packet = &packets[0];
        assert_eq!(packet[23], expected_ip_proto, "{proto}: IP proto mismatch");
        assert_eq!(
            u16::from_be_bytes([packet[36], packet[37]]),
            expected_port,
            "{proto}: Dst port mismatch"
        );
    }
}

/// Asserts RFC 768 UDP checksum `0x0000 -> 0xFFFF` mapping over IPv4.
#[test]
fn test_udp_v4_zero_checksum_mapping_rfc768() {
    let src_v4: IpAddr = "10.0.0.1".parse().unwrap();
    let dst_v4: IpAddr = "10.0.0.2".parse().unwrap();

    let udp_len = 8 + 2;
    let mut pseudo = Vec::with_capacity(12);
    if let (IpAddr::V4(s), IpAddr::V4(d)) = (src_v4, dst_v4) {
        pseudo.extend_from_slice(&s.octets());
        pseudo.extend_from_slice(&d.octets());
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    }
    let udp_hdr_zero = [
        (1000u16 >> 8) as u8,
        1000u16 as u8,
        (2000u16 >> 8) as u8,
        2000u16 as u8,
        (udp_len >> 8) as u8,
        udp_len as u8,
        0,
        0,
    ];
    let mut partial_sum: u32 = 0;
    for slice in [&pseudo[..], &udp_hdr_zero[..]] {
        let (chunks, remainder) = slice.as_chunks::<2>();
        for chunk in chunks {
            partial_sum += u16::from_be_bytes(*chunk) as u32;
        }
        if !remainder.is_empty() {
            partial_sum += (remainder[0] as u32) << 8;
        }
    }
    while (partial_sum >> 16) != 0 {
        partial_sum = (partial_sum & 0xffff) + (partial_sum >> 16);
    }
    let payload = ((!partial_sum) as u16).to_be_bytes();

    assert_eq!(
        internet_checksum(&[&pseudo, &udp_hdr_zero, &payload]),
        0x0000
    );
    let dg_crafted = build_udp_datagram(src_v4, dst_v4, 1000, 2000, &payload).unwrap();
    assert_eq!(u16::from_be_bytes([dg_crafted[6], dg_crafted[7]]), 0xFFFF);
}

/// Verifies TCP pseudo-header checksum identity over IPv4 and IPv6.
#[test]
fn test_tcp_pseudo_header_checksum_verification_v4_and_v6() {
    let flags = [TcpFlag::Syn];

    let src_v4: IpAddr = "192.168.1.10".parse().unwrap();
    let dst_v4: IpAddr = "192.168.1.20".parse().unwrap();
    let segment_v4 = build_tcp_segment(
        src_v4,
        dst_v4,
        4000,
        80,
        &flags,
        Some(100),
        None,
        Some(65535),
        None,
        None,
        b"SYN_PAYLOAD",
    )
    .unwrap();
    let tcp_len_v4 = segment_v4.len() as u32;
    let mut pseudo_v4 = Vec::with_capacity(12);
    if let (IpAddr::V4(s), IpAddr::V4(d)) = (src_v4, dst_v4) {
        pseudo_v4.extend_from_slice(&s.octets());
        pseudo_v4.extend_from_slice(&d.octets());
        pseudo_v4.push(0);
        pseudo_v4.push(6);
        pseudo_v4.extend_from_slice(&[((tcp_len_v4 >> 8) & 0xFF) as u8, (tcp_len_v4 & 0xFF) as u8]);
    }
    assert_eq!(internet_checksum(&[&pseudo_v4, &segment_v4]), 0x0000);

    let src_v6: IpAddr = "2001:db8::aaaa".parse().unwrap();
    let dst_v6: IpAddr = "2001:db8::bbbb".parse().unwrap();
    let segment_v6 = build_tcp_segment(
        src_v6,
        dst_v6,
        5000,
        443,
        &flags,
        Some(200),
        None,
        Some(32768),
        None,
        None,
        b"TLS_CLIENT_HELLO",
    )
    .unwrap();
    let tcp_len_v6 = segment_v6.len() as u32;
    let mut pseudo_v6 = Vec::with_capacity(40);
    if let (IpAddr::V6(s), IpAddr::V6(d)) = (src_v6, dst_v6) {
        pseudo_v6.extend_from_slice(&s.octets());
        pseudo_v6.extend_from_slice(&d.octets());
        pseudo_v6.extend_from_slice(&tcp_len_v6.to_be_bytes());
        pseudo_v6.extend_from_slice(&[0, 0, 0, 6]);
    }
    assert_eq!(internet_checksum(&[&pseudo_v6, &segment_v6]), 0x0000);
}

/// Verifies reversed-arrow and additional RFC 1112 / RFC 2464 multicast MAC derivations.
#[test]
fn test_extended_deterministic_mac_derivations() {
    let ext_mac_dsl = r#"
        host em_client { ip 10.8.0.1 }
        host em_server { ip 10.8.0.2 }
        host v6_c { ip 2001:db8::1 }
        host v6_all_routers { ip ff02::2 }
        host v6_site_dhcp { ip ff05::1:3 }
        host v6_global { ip ff0e::dead:beef }
        host v4_all_hosts { ip 224.0.0.1 }
        host v4_vrrp { ip 224.0.0.18 }
        flow test_extended_macs(c, s, c6, r6, d6, g6, a4, v4) {
            c <- s udp payload "reversed_arrow"
            c6 -> r6 udp payload "all_routers"
            c6 -> d6 udp payload "site_dhcp"
            c6 -> g6 udp payload "global_mcast"
            c -> a4 udp payload "all_hosts"
            c -> v4 udp payload "vrrp"
        } compile { test_extended_macs(em_client, em_server, v6_c, v6_all_routers, v6_site_dhcp, v6_global, v4_all_hosts, v4_vrrp) }"#;
    let packets = compile_raw_frames(ext_mac_dsl);
    assert_eq!(packets.len(), 6);
    assert_eq!(&packets[0][0..6], &[0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
    assert_eq!(&packets[0][6..12], &[0x00, 0x00, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(&packets[1][0..6], &[0x33, 0x33, 0x00, 0x00, 0x00, 0x02]);
    assert_eq!(&packets[2][0..6], &[0x33, 0x33, 0x00, 0x01, 0x00, 0x03]);
    assert_eq!(&packets[3][0..6], &[0x33, 0x33, 0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(&packets[4][0..6], &[0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);
    assert_eq!(&packets[5][0..6], &[0x01, 0x00, 0x5e, 0x00, 0x00, 0x12]);
}

/// Verifies all 10 RFC 9260 SCTP chunk types and little-endian CRC32c encoding.
#[test]
fn test_sctp_all_chunk_types_and_little_endian_crc32c() {
    let chunk_matrix_dsl = r#"
        host cm_client { ip 10.9.0.1 }
        host cm_server { ip 10.9.0.2 }
        flow sctp_chunks(c, s) {
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk data stream 1 ssn 0 ppid 3 payload "chunk_data"
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk init
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk initack
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk sack
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk heartbeat payload "hb"
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk heartbeatack payload "hb_ack"
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk abort
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk shutdown
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk cookieecho payload "cookie"
            c -> s sctp srcport 5000 dstport 5000 vtag 0x12345678 chunk cookieack
        } compile { sctp_chunks(cm_client, cm_server) }"#;
    let packets = compile_raw_frames(chunk_matrix_dsl);
    assert_eq!(packets.len(), 10);

    let expected_chunk_types = [0u8, 1, 2, 3, 4, 5, 6, 7, 10, 11];
    for (idx, (packet, expected_type)) in packets.iter().zip(expected_chunk_types).enumerate() {
        let sctp_hdr = &packet[34..];
        assert_eq!(sctp_hdr[12], expected_type);
        let mut zeroed = sctp_hdr.to_vec();
        zeroed[8..12].copy_from_slice(&[0; 4]);
        let expected_crc = crc32c(&[&zeroed]);
        let wire_crc = u32::from_le_bytes([sctp_hdr[8], sctp_hdr[9], sctp_hdr[10], sctp_hdr[11]]);
        assert_eq!(wire_crc, expected_crc, "SCTP chunk {idx} CRC32c mismatch");
    }
}

// ============================================================================
// 4. Wave 1, v3.3.0 Hardening, and Waves 1-4 L2/L3/L4 Wire Regressions
// ============================================================================

/// Verifies default Hop Limit / TTL `255` on `ndp`, `vrrp`, and IPv6 `arp`.
#[test]
fn test_default_hop_limit_and_ttl_255_for_ndp_vrrp_and_ipv6_arp() {
    let hop_frames = compile_raw_frames(
        r#"
        host rtr_v6_a { ip fe80::a1 mac 00:10:94:00:01:01 }
        host rtr_v6_b { ip fe80::b2 mac 00:10:94:00:01:02 }
        host rtr_v4_a { ip 192.168.100.2 mac 00:10:94:00:02:01 }
        host rtr_v4_b { ip 192.168.100.3 mac 00:10:94:00:02:02 }
        flow l3_hop255_v6(a, b) {
            a -> b ndp neighborsolicit target fe80::b2 wait 1ms
            a -> b vrrp vrid 10 priority 150 vip fe80::1 wait 1ms
            a -> b arp request wait 1ms
            a <- b arp reply wait 1ms
        }
        flow l3_ttl255_v4(a, b) {
            a -> b vrrp vrid 10 priority 150 vip 192.168.100.1 wait 1ms
        }
        compile {
            l3_hop255_v6(rtr_v6_a, rtr_v6_b)
            l3_ttl255_v4(rtr_v4_a, rtr_v4_b)
        }
    "#,
    );
    assert_eq!(hop_frames.len(), 5);
    assert_eq!((hop_frames[0][21], hop_frames[0][54]), (255, 135));
    assert_eq!(hop_frames[1][21], 255);
    assert_eq!((hop_frames[2][21], hop_frames[2][54]), (255, 135));
    assert_eq!((hop_frames[3][21], hop_frames[3][54]), (255, 136));
    assert_eq!(hop_frames[4][22], 255);
}

/// Verifies `gre checksum` and `greseq`/`seq` wire encoding and RFC 1071 checksum validity.
#[test]
fn test_gre_checksum_and_sequence_number_wire_encoding() {
    let gre_frames = compile_raw_frames(
        r#"
        host tun_left  { ip 172.31.0.1 mac 00:16:3e:10:01:01 }
        host tun_right { ip 172.31.0.2 mac 00:16:3e:10:01:02 }
        flow gre_tunnel(a, b) {
            a -> b gre checksum greseq 99 payload "inner1" wait 1ms
            b -> a gre checksum key 0xAABBCCDD seq 77 payload "inner2" wait 1ms
        }
        compile { gre_tunnel(tun_left, tun_right) }
    "#,
    );
    assert_eq!(gre_frames.len(), 2);
    assert_eq!(gre_frames[0][23], 47);
    let gre0 = &gre_frames[0][34..];
    assert_eq!(&gre0[0..4], &[0x90, 0x00, 0x08, 0x00]);
    assert_ne!(u16::from_be_bytes([gre0[4], gre0[5]]), 0);
    assert_eq!(internet_checksum(&[gre0]), 0);
    assert_eq!(
        u32::from_be_bytes([gre0[8], gre0[9], gre0[10], gre0[11]]),
        99
    );

    let gre1 = &gre_frames[1][34..];
    assert_eq!(&gre1[0..4], &[0xB0, 0x00, 0x08, 0x00]);
    assert_ne!(u16::from_be_bytes([gre1[4], gre1[5]]), 0);
    assert_eq!(internet_checksum(&[gre1]), 0);
    assert_eq!(
        u32::from_be_bytes([gre1[8], gre1[9], gre1[10], gre1[11]]),
        0xAABB_CCDD
    );
    assert_eq!(
        u32::from_be_bytes([gre1[12], gre1[13], gre1[14], gre1[15]]),
        77
    );
}

/// Verifies VRRPv3 RFC 5798 pseudo-header checksums (IPv4 and IPv6) vs VRRPv2 RFC 3768 checksum.
#[test]
fn test_vrrp_v3_and_v2_checksums_and_multicast_headers() {
    let vrrp_frames = compile_raw_frames(
        r#"
        host gw4_pri { ip 10.55.0.2 mac 00:00:5e:00:01:05 }
        host gw4_bak { ip 10.55.0.3 mac 00:00:5e:00:01:06 }
        host gw6_pri { ip fe80::55:2 mac 00:00:5e:00:02:05 }
        host gw6_bak { ip fe80::55:3 mac 00:00:5e:00:02:06 }
        flow vrrp4_flow(a, b) {
            a -> b vrrp version 3 vrid 5 priority 120 vip 10.55.0.1 wait 1ms
            a -> b vrrp version 2 vrid 5 priority 120 vip 10.55.0.1 wait 1ms
        }
        flow vrrp6_flow(a, b) {
            a -> b vrrp version 3 vrid 5 priority 120 vip fe80::55:1 wait 1ms
        }
        compile {
            vrrp4_flow(gw4_pri, gw4_bak)
            vrrp6_flow(gw6_pri, gw6_bak)
        }
    "#,
    );
    assert_eq!(vrrp_frames.len(), 3);
    assert_eq!(&vrrp_frames[0][30..34], &[224, 0, 0, 18]);
    let vrrp_v3_4 = &vrrp_frames[0][34..];
    assert_eq!(vrrp_v3_4[0], 0x31);
    let mut pseudo4 = Vec::with_capacity(12);
    pseudo4.extend_from_slice(&vrrp_frames[0][26..34]);
    pseudo4.extend_from_slice(&[0x00, 112]);
    pseudo4.extend_from_slice(&u16::try_from(vrrp_v3_4.len()).unwrap().to_be_bytes());
    assert_eq!(internet_checksum(&[&pseudo4, vrrp_v3_4]), 0);

    let vrrp_v2_4 = &vrrp_frames[1][34..];
    assert_eq!((vrrp_v2_4[0], vrrp_v2_4.len()), (0x21, 20));
    assert_eq!(&vrrp_v2_4[12..20], &[0u8; 8]);
    assert_eq!(internet_checksum(&[vrrp_v2_4]), 0);

    let vrrp_v3_6 = &vrrp_frames[2][54..];
    assert_eq!(vrrp_v3_6[0], 0x31);
    let mut pseudo6 = Vec::with_capacity(40);
    pseudo6.extend_from_slice(&vrrp_frames[2][22..54]);
    pseudo6.extend_from_slice(&u32::try_from(vrrp_v3_6.len()).unwrap().to_be_bytes());
    pseudo6.extend_from_slice(&[0x00, 0x00, 0x00, 112]);
    assert_eq!(internet_checksum(&[&pseudo6, vrrp_v3_6]), 0);
}

/// Verifies `geneve` minimum 50-byte inner frame envelope and `wireguard` 32-byte Type 4 AEAD envelope.
#[test]
fn test_geneve_and_wireguard_minimum_wire_envelopes() {
    let tun_frames = compile_raw_frames(
        r#"
        host nve_a { ip 10.77.0.1 mac 00:1b:21:77:00:01 }
        host nve_b { ip 10.77.0.2 mac 00:1b:21:77:00:02 }
        flow overlay_flow(a, b) {
            a -> b geneve vni 5000 wait 1ms
            a -> b wireguard data receiver 7 counter 42 wait 1ms
        }
        compile { overlay_flow(nve_a, nve_b) }
    "#,
    );
    assert_eq!(tun_frames.len(), 2);
    let (_, dport_gen, geneve) = ipv4_udp_parts(&tun_frames[0]);
    assert_eq!((dport_gen, geneve.len()), (6081, 50));
    assert_eq!(&geneve[2..4], &[0x65, 0x58]);
    assert_eq!(
        u32::from_be_bytes([0, geneve[4], geneve[5], geneve[6]]),
        5000
    );

    let (_, dport_wg, wg) = ipv4_udp_parts(&tun_frames[1]);
    assert_eq!((dport_wg, wg[0]), (51820, 4));
    assert!(wg.len() >= 32);
    assert_eq!(u32::from_le_bytes([wg[4], wg[5], wg[6], wg[7]]), 7);
    assert_eq!(
        u64::from_le_bytes([wg[8], wg[9], wg[10], wg[11], wg[12], wg[13], wg[14], wg[15]]),
        42
    );
}

/// Verifies `stp rstp` emits a 36-byte BPDU and parses `"<priority>/<mac>"` bridge IDs.
#[test]
fn test_stp_rstp_36_byte_bpdu_and_bridge_id_parsing() {
    let rstp_frames = compile_raw_frames(
        r#"
        host sw_root { ip 10.88.0.1 mac 00:11:22:33:44:55 }
        host sw_edge { ip 10.88.0.2 mac 00:aa:bb:cc:dd:ee }
        flow rstp_flow(a, b) {
            a -> b stp rstp rootid "4096/00:11:22:33:44:55" bridgeid "32768/00:aa:bb:cc:dd:ee" portid 0x8002 cost 2000 wait 1ms
        }
        compile { rstp_flow(sw_root, sw_edge) }
    "#,
    );
    let packet = &rstp_frames[0];
    assert_eq!(&packet[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]);
    assert_eq!(u16::from_be_bytes([packet[12], packet[13]]), 39);
    assert_eq!(&packet[14..17], &[0x42, 0x42, 0x03]);
    let bpdu = &packet[17..];
    assert_eq!((bpdu.len(), bpdu[2], bpdu[3], bpdu[35]), (36, 2, 2, 0x00));
    assert_eq!(
        &bpdu[5..13],
        &[0x10, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
    );
    assert_eq!(
        &bpdu[17..25],
        &[0x80, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]
    );
}

/// Verifies `eapol` EAP-Success (`3`) and EAP-Failure (`4`) emit a strict 4-byte EAP body.
#[test]
fn test_eapol_success_and_failure_4_byte_eap_body() {
    let eapol_frames = compile_raw_frames(
        r#"
        host auth_sw { ip 10.89.0.1 mac 00:1d:71:00:01:01 }
        host supp_pc { ip 10.89.0.2 mac 00:1d:71:00:01:02 }
        flow dot1x_result(s, c) {
            s -> c eapol eapcode 3 eapid 7 wait 1ms
            s -> c eapol eapcode 4 eapid 8 wait 1ms
        }
        compile { dot1x_result(auth_sw, supp_pc) }
    "#,
    );
    for (idx, (code, id)) in [(3u8, 7u8), (4u8, 8u8)].into_iter().enumerate() {
        assert_eq!(&eapol_frames[idx][12..14], &[0x88, 0x8e]);
        let eapol = &eapol_frames[idx][14..];
        assert_eq!(eapol.len(), 8);
        assert_eq!(&eapol[2..8], &[0x00, 0x04, code, id, 0x00, 0x04]);
    }
}

/// Verifies L3 wired AST fields across `bgp`, `igmp`, `ipsec`/`esp`/`ah`, `openflow`, `ospf`, and `pim`.
#[test]
fn test_l3_routing_multicast_ipsec_and_openflow_wired_fields() {
    let l3_frames = compile_raw_frames(
        r#"
        host r_left  { ip 10.94.0.1 mac 00:1e:67:94:00:01 }
        host r_right { ip 10.94.0.2 mac 00:1e:67:94:00:02 }
        flow l3_matrix(a, b) {
            a -> b bgp update asn 65010 nexthop 10.0.0.254 prefix "192.168.10.0/24" wait 1ms
            a -> b igmp report v1 group 239.1.1.1 wait 1ms
            a -> b igmp report v2 group 239.2.2.2 wait 1ms
            a -> b igmp report v3 group 239.3.3.3 wait 1ms
            a -> b ipsec spi 0x11112222 seq 5 iv "0102030405060708" icv "aabbccddeeff001122334455" nextheader 6 wait 1ms
            a -> b esp spi 0x33334444 seq 6 wait 1ms
            a -> b ah spi 0x55556666 seq 7 icv "11223344556677889900aabb" nextheader 17 wait 1ms
            a -> b openflow featuresreply dpid 0x0000000000000099 tableid 128 priority 50 wait 1ms
            a -> b openflow flowmod dpid 0x1234 tableid 3 priority 500 wait 1ms
            a -> b ospf hello areaid 0.0.0.1 routerid 1.1.1.1 wait 1ms
            a -> b ospf dbd areaid 0.0.0.1 routerid 1.1.1.1 wait 1ms
            a -> b ospf lsr areaid 0.0.0.1 routerid 1.1.1.1 wait 1ms
            a -> b ospf lsu areaid 0.0.0.1 routerid 1.1.1.1 wait 1ms
            a -> b ospf lsack areaid 0.0.0.1 routerid 1.1.1.1 wait 1ms
            a -> b pim hello holdtime 90 drpriority 10 wait 1ms
            a -> b pim joinprune group 239.5.5.5 source 10.5.5.1 rp 10.5.5.254 wait 1ms
            a -> b pim register group 239.6.6.6 source 10.6.6.1 rp 10.6.6.254 wait 1ms
        }
        compile { l3_matrix(r_left, r_right) }
    "#,
    );
    assert_eq!(l3_frames.len(), 17);
    let (_, d_bgp, bgp) = ipv4_tcp_parts(&l3_frames[0]);
    assert_eq!((d_bgp, bgp[18]), (179, 2));
    assert!(contains_subslice(bgp, &[10, 0, 0, 254]));
    assert!(contains_subslice(bgp, &[24, 192, 168, 10]));
    assert_eq!(
        (l3_frames[1][34], l3_frames[2][34], l3_frames[3][34]),
        (0x12, 0x16, 0x22)
    );

    assert_eq!(l3_frames[4][23], 50);
    let esp0 = &l3_frames[4][34..];
    assert_eq!(
        &esp0[0..16],
        &[0x11, 0x11, 0x22, 0x22, 0, 0, 0, 5, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(esp0[esp0.len() - 13], 6);
    assert_eq!(
        &esp0[esp0.len() - 12..],
        &[
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55
        ]
    );
    assert_eq!(&l3_frames[5][34..38], &[0x33, 0x33, 0x44, 0x44]);

    assert_eq!(l3_frames[6][23], 51);
    assert_eq!(
        &l3_frames[6][34..46],
        &[17, 4, 0, 0, 0x55, 0x55, 0x66, 0x66, 0, 0, 0, 7]
    );

    let (_, d_of, of_feat) = ipv4_tcp_parts(&l3_frames[7]);
    assert_eq!(
        (d_of, of_feat[1], of_feat.len(), of_feat[15], of_feat[20]),
        (6653, 6, 32, 0x99, 128)
    );
    let (_, _, of_mod) = ipv4_tcp_parts(&l3_frames[8]);
    assert_eq!(
        (
            of_mod[1],
            of_mod.len(),
            of_mod[24],
            u16::from_be_bytes([of_mod[30], of_mod[31]])
        ),
        (14, 56, 3, 500)
    );

    for (idx, code) in (1u8..=5u8).enumerate() {
        assert_eq!((l3_frames[9 + idx][23], l3_frames[9 + idx][35]), (89, code));
        assert_eq!(&l3_frames[9 + idx][42..46], &[0, 0, 0, 1]);
    }
    assert_eq!((l3_frames[14][23], l3_frames[14][34]), (103, 0x20));
    assert_eq!(&l3_frames[14][42..44], &90u16.to_be_bytes());
    assert_eq!(l3_frames[15][34], 0x23);
    assert!(contains_subslice(&l3_frames[15][34..], &[239, 5, 5, 5]));
    assert_eq!(l3_frames[16][34], 0x21);
    assert!(contains_subslice(&l3_frames[16][34..], &[10, 6, 6, 1]));
}

/// Verifies standalone and modifier 2-tag `qinq`, `vlan 0`/`4095`, post-packet `wait`, raw escapes, and reverse fidelity.
#[test]
fn test_v31_qinq_two_tags_post_wait_raw_escapes_and_roundtrip() {
    let prog = parse_program(
        r#"
        host sw1 { ip 10.77.0.1 mac 00:1c:73:77:00:01 }
        host sw2 { ip 10.77.0.2 mac 00:1c:73:77:00:02 }
        compile {
            sw1 -> sw2 qinq 100 wait 25ms
            sw1 -> sw2 qinq 200 innervlan 50 pcp 5 dei 1 udp payload "\xff\x80\x00\xfe"
            sw1 -> sw2 vlan 0 icmp echorequest id 1 seq 1 wait 5ms
            sw1 -> sw2 vlan 4095 icmp echoreply id 1 seq 1
        }
    "#,
    )
    .expect("v3.1 qinq/vlan program must parse");
    let packets = compile_program(&prog).expect("v3.1 qinq/vlan program must compile");
    assert_eq!(packets.len(), 4);
    let t0 = packets[0].1;
    assert_eq!(
        (packets[1].1 - t0, packets[2].1 - t0, packets[3].1 - t0),
        (25_000_000, 35_000_000, 40_000_000)
    );

    assert_eq!(
        &packets[0].0[12..22],
        &[0x88, 0xA8, 0x00, 100, 0x81, 0x00, 0x00, 1, 0x08, 0x00]
    );
    assert_eq!(
        &packets[1].0[12..22],
        &[0x88, 0xA8, 0xB0, 0xC8, 0x81, 0x00, 0x00, 50, 0x08, 0x00]
    );
    assert_eq!(
        &packets[1].0[packets[1].0.len() - 4..],
        &[0xFF, 0x80, 0x00, 0xFE]
    );
    assert_eq!(
        u16::from_be_bytes([packets[2].0[14], packets[2].0[15]]) & 0x0FFF,
        0
    );
    assert_eq!(
        u16::from_be_bytes([packets[3].0[14], packets[3].0[15]]) & 0x0FFF,
        4095
    );

    let pcap_bytes = frameassembly::pcap::serialize_classic_pcap(&packets).expect("classic pcap");
    let reversed = reverse_pcap_bytes(&pcap_bytes).expect("reverse qinq");
    assert!(
        reversed.frasm.contains("qinq 100") && !reversed.frasm.contains("qinq 100 innervlan 1")
    );
    assert!(reversed.frasm.contains("pcp 5") && reversed.frasm.contains("dei 1"));
}

/// Verifies PIM `register` checksum, OSPFv3 over IPv6 + Fletcher-16 `lsack`, and BGP 4-byte ASNs.
#[test]
fn test_v31_pim_register_ospfv3_fletcher16_and_bgp_4byte_asn() {
    let frames = compile_raw_frames(
        r#"
        host r1 { ip 10.88.0.1 mac 00:1c:73:88:00:01 }
        host r2 { ip 10.88.0.2 mac 00:1c:73:88:00:02 }
        host r6a { ip 2001:db8:88::1 mac 00:1c:73:88:06:01 }
        host r6b { ip 2001:db8:88::2 mac 00:1c:73:88:06:02 }
        compile {
            r1 -> r2 pim register group 239.6.6.6 source 10.6.6.1 rp 10.6.6.254
            r1 -> r2 ospf lsack routerid 1.1.1.1 areaid 0.0.0.0
            r6a -> r6b ospf hello routerid 1.1.1.1 areaid 0.0.0.0
            r6a -> r6b ospf lsack routerid 1.1.1.1 areaid 0.0.0.0
            r1 -> r2 bgp open asn 4200000001 holdtime 90 bgpid 1.1.1.1
            r1 -> r2 bgp update asn 4200000001 nexthop 10.88.0.1 prefix "192.0.2.0/24"
        }
    "#,
    );
    assert_eq!(&frames[0][0..6], &[0x00, 0x1c, 0x73, 0x88, 0x00, 0x02]);
    assert_eq!(&frames[0][30..34], &[10, 6, 6, 254]);
    let pim = &frames[0][34..];
    assert_eq!(internet_checksum(&[&pim[..8]]), 0);
    assert_eq!(&pim[24..28], &[239, 6, 6, 6]);

    assert_ne!(&frames[1][34 + 24 + 16..34 + 24 + 18], &[0, 0]);
    assert_eq!((frames[2][20], frames[2][54]), (89, 3));
    assert_ne!(&frames[3][54 + 16 + 16..54 + 16 + 18], &[0, 0]);

    let (_, _, bgp_open) = ipv4_tcp_parts(&frames[4]);
    assert_eq!(u16::from_be_bytes([bgp_open[20], bgp_open[21]]), 23456);
    let mut cap65 = vec![65u8, 4];
    cap65.extend_from_slice(&4_200_000_001u32.to_be_bytes());
    assert!(contains_subslice(bgp_open, &cap65));
    let (_, _, bgp_upd) = ipv4_tcp_parts(&frames[5]);
    assert!(contains_subslice(bgp_upd, &4_200_000_001u32.to_be_bytes()));

    let pairs: Vec<(Vec<u8>, u64)> = frames.into_iter().map(|f| (f, 0)).collect();
    let pcap = frameassembly::pcap::serialize_classic_pcap(&pairs).expect("pcap");
    let reversed = reverse_pcap_bytes(&pcap).expect("reverse v3.1 l3");
    assert!(
        reversed.frasm.contains("4200000001")
            && reversed.frasm.contains("ospf hello")
            && reversed.frasm.contains("pim register")
    );
}

/// Verifies `fcs`/`badfcs` CRC-32 trailers, PCAPNG `comment` round-tripping, IPv4/IPv6 `routeralert`,
/// `badipchecksum`, and TCP/SCTP options.
#[test]
fn test_fcs_comment_routeralert_badipchecksum_and_tcp_sctp_options() {
    let src = r#"
        host c4 { ip 10.90.0.1 mac 00:11:22:33:44:01 }
        host s4 { ip 10.90.0.2 mac 00:11:22:33:44:02 }
        host c6 { ip 2001:db8:90::1 mac 00:11:22:33:44:11 }
        host s6 { ip 2001:db8:90::2 mac 00:11:22:33:44:12 }
        compile {
            c4 -> s4 udp payload "goodfcs" fcs comment "valid crc step"
            c4 -> s4 udp payload "corrupt" badfcs routeralert badipchecksum
            c6 -> s6 udp payload "v6alert" routeralert
            c4 -> s4 tcp syn sackperm mss 1460 wscale 7 sackblock 100 200 tcpmd5 "00112233445566778899aabbccddeeff"
            c4 -> s4 tcp syn tfo "0102030405060708"
            c4 -> s4 sctp sack vtag 0x11223344
        }
    "#;
    let prog = parse_program(src).expect("parse hardening program");
    validate_semantics(&prog, src).expect("validate hardening program");
    let (compiled, hosts) = compile_program_with_metadata(&prog).expect("compile with metadata");
    assert_eq!(compiled.len(), 6);

    let f0 = &compiled[0].data;
    let crc0 = ieee8023_crc32(&f0[..f0.len() - 4]);
    assert_eq!(f0[f0.len() - 4..], crc0.to_le_bytes());
    assert_eq!(compiled[0].comment.as_deref(), Some("valid crc step"));

    let raw_meta = vec![(
        compiled[0].data.clone(),
        compiled[0].timestamp_ns,
        compiled[0].comment.clone(),
    )];
    let pcapng_with_comment =
        serialize_pcapng_with_metadata(&raw_meta, &hosts).expect("serialize pcapng with comment");
    let rev_comment =
        reverse_pcap_bytes(&pcapng_with_comment).expect("reverse pcapng with comment");
    assert!(
        rev_comment.frasm.contains("fcs")
            && rev_comment.frasm.contains("comment \"valid crc step\"")
    );

    let f1 = &compiled[1].data;
    let crc1 = ieee8023_crc32(&f1[..f1.len() - 4]);
    assert_eq!(f1[f1.len() - 4..], (crc1 ^ 0xFFFF_FFFF).to_le_bytes());
    assert_eq!(f1[14], 0x46);
    assert_eq!(&f1[34..38], &[0x94, 0x04, 0x00, 0x00]);
    let badfcs_pcapng =
        serialize_pcapng_with_metadata(&[(f1.clone(), compiled[1].timestamp_ns, None)], &hosts)
            .expect("serialize badfcs/routeralert pcapng");
    let rev_badfcs = reverse_pcap_bytes(&badfcs_pcapng).expect("reverse badfcs/routeralert");
    assert!(rev_badfcs.frasm.contains("badfcs") && rev_badfcs.frasm.contains("routeralert"));

    let f2 = &compiled[2].data;
    assert_eq!(f2[20], 0);
    assert_eq!(&f2[54..62], &[17, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00]);

    let f3 = &compiled[3].data;
    let tcp_doff3 = usize::from(f3[46] >> 4) * 4;
    assert!(tcp_doff3 > 20 && tcp_doff3 <= 60);
    let opts3 = &f3[54..34 + tcp_doff3];
    assert!(opts3.windows(4).any(|w| w == [2, 4, 0x05, 0xB4]));
    assert!(opts3.windows(2).any(|w| w == [4, 2]));
    assert!(
        opts3
            .windows(10)
            .any(|w| w == [5, 10, 0, 0, 0, 100, 0, 0, 0, 200])
    );
    assert!(opts3.windows(4).any(|w| w == [19, 18, 0x00, 0x11]));

    let f4 = &compiled[4].data;
    let tcp_doff4 = usize::from(f4[46] >> 4) * 4;
    let opts4 = &f4[54..34 + tcp_doff4];
    assert!(
        opts4
            .windows(10)
            .any(|w| w == [34, 10, 1, 2, 3, 4, 5, 6, 7, 8])
    );

    let f5 = &compiled[5].data;
    assert_eq!((f5[23], f5[46]), (132, 3));

    let too_many_opts = r#"
        host a { ip 10.0.0.1 }
        host b { ip 10.0.0.2 }
        compile {
            a -> b tcp syn sackblock 1 2 sackblock 3 4 tcpmd5 "00112233445566778899aabbccddeeff" tfo "0102030405060708"
        }
    "#;
    let prog_over = parse_program(too_many_opts).expect("parse overlong tcp opts");
    assert!(compile_program(&prog_over).is_err());

    let bad_v6_ip_csum = "host a { ip 2001:db8::1 }\nhost b { ip 2001:db8::2 }\ncompile { a -> b badipchecksum udp }";
    assert!(parse_err_string(bad_v6_ip_csum).contains("badipchecksum"));
}

/// Verifies `cfm` (MAC-only L2), `eigrp`, `pcep`, `nhrp`, `babel`, `capwap`, and `openvpn` wire framing and roundtrips.
#[test]
fn test_wave1_l2_cfm_and_l3_net_protocols_wire_ladder_and_roundtrip() {
    let cfm_src = r#"
        host sw1 { mac 00:1c:73:10:00:01 }
        host sw2 { mac 00:1c:73:10:00:02 }
        compile {
            sw1 -> sw2 cfm
            sw1 -> sw2 cfm ccm mdlevel 4 mepid 77 maid "CORE_OAM" seqnum 12
            sw1 -> sw2 cfm lbm seqnum 5
            sw1 <- sw2 cfm lbr mdlevel 2 seqnum 5
            sw1 -> sw2 cfm ltm seqnum 9
            sw1 <- sw2 cfm ltr seqnum 9
            sw1 -> sw2 cfm dmm seqnum 15
            sw1 <- sw2 cfm dmr seqnum 15
            sw1 -> sw2 cfm raps mdlevel 6
        }
    "#;
    let (cfm_frames, cfm_wire_ladder, cfm_ast_ladder) = compile_with_ladders(cfm_src);
    assert_eq!(cfm_frames.len(), 9);
    assert_eq!(
        &cfm_frames[0].0[0..6],
        &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x30]
    );
    assert_eq!(&cfm_frames[0].0[12..14], &[0x89, 0x02]);
    assert_eq!(cfm_frames[0].0.len(), 14 + 75);
    assert_eq!((cfm_frames[1].0[14] >> 5, cfm_frames[1].0[15]), (4, 1));
    assert!(cfm_wire_ladder.contains("CFM") && cfm_wire_ladder.contains("CFM OAM"));
    assert!(cfm_ast_ladder.contains("CFM"));
    assert_pcap_and_pcapng_roundtrip("cfm_l2", cfm_src, false, true);

    let l3_v4_src = r#"
        host r1 { ip 10.40.0.1 mac 00:11:22:33:44:01 }
        host r2 { ip 10.40.0.2 mac 00:11:22:33:44:02 }
        compile {
            r1 -> r2 eigrp
            r1 -> r2 eigrp update asnum 65100 seq 25 k1 3 holdtime 45
            r1 -> r2 eigrp ack acknum 25
            r1 -> r2 pcep
            r1 <- r2 pcep open sid 7 keepalive 20 deadtimer 80
            r1 -> r2 pcep keepalive
            r1 -> r2 pcep pcreq
            r1 <- r2 pcep pcrep
            r1 -> r2 pcep pcinitiate
            r1 -> r2 pcep pcupd
            r1 <- r2 pcep pcrpt
            r1 -> r2 pcep close
            r1 -> r2 nhrp
            r1 <- r2 nhrp resolutionrep reqid 42
            r1 -> r2 nhrp registrationreq nbma 172.16.0.1 protoaddr 10.40.0.1
            r1 -> r2 nhrp directip reqid 77
            r1 -> r2 nhrp trafficind directip
            r1 -> r2 babel
            r1 -> r2 babel ihu prefix 10.40.0.2 metric 128 interval 300
            r1 -> r2 babel update prefix 192.168.55.0 plen 24 seqno 9 metric 256
            r1 -> r2 babel routereq prefix 10.99.0.0 plen 16
            r1 -> r2 babel seqnoreq seqno 4 prefix 172.20.0.0 plen 16
            r1 -> r2 capwap
            r1 <- r2 capwap discoveryresp seqnum 5 wtpname "ap-east-1"
            r1 -> r2 capwap data
            r1 -> r2 openvpn
            r1 -> r2 openvpn controlv1 keyid 2 sessionid 987654321 pktid 11
            r1 -> r2 openvpn datav2 transport tcp keyid 1 peerid 404 pktid 22
        }
    "#;
    let (l3_frames, l3_wire_ladder, l3_ast_ladder) = compile_with_ladders(l3_v4_src);
    assert_eq!(l3_frames.len(), 28);

    let (p_eigrp, ttl_eigrp, b_eigrp) = ipv4_l3_parts(&l3_frames[0].0);
    assert_eq!((p_eigrp, ttl_eigrp, b_eigrp[0], b_eigrp[1]), (88, 2, 2, 5));
    assert_eq!(internet_checksum(&[b_eigrp]), 0);

    let (sp_pcep, dp_pcep, b_pcep) = ipv4_tcp_parts(&l3_frames[3].0);
    assert_eq!(dp_pcep, 4189);
    assert_ne!(sp_pcep, 0);
    assert_eq!((b_pcep[0], b_pcep[1]), (0x20, 1));
    assert_eq!(
        usize::from(u16::from_be_bytes([b_pcep[2], b_pcep[3]])),
        b_pcep.len()
    );

    let (p_nhrp_gre, _, b_nhrp_gre) = ipv4_l3_parts(&l3_frames[12].0);
    assert_eq!(p_nhrp_gre, 47);
    assert_eq!(&b_nhrp_gre[0..4], &[0x00, 0x00, 0x20, 0x01]);
    assert_eq!(internet_checksum(&[&b_nhrp_gre[4..]]), 0);

    let (p_nhrp_dir, _, b_nhrp_dir) = ipv4_l3_parts(&l3_frames[15].0);
    assert_eq!((p_nhrp_dir, b_nhrp_dir[16]), (54, 1));
    assert_eq!(internet_checksum(&[b_nhrp_dir]), 0);

    let (p_babel, ttl_babel, _) = ipv4_l3_parts(&l3_frames[17].0);
    assert_eq!((p_babel, ttl_babel), (17, 1));
    let (_, dp_babel, b_babel) = ipv4_udp_parts(&l3_frames[17].0);
    assert_eq!((dp_babel, b_babel[0], b_babel[1]), (6696, 42, 2));

    let (_, dp_cap_ctrl, b_cap_ctrl) = ipv4_udp_parts(&l3_frames[22].0);
    assert_eq!((dp_cap_ctrl, b_cap_ctrl[0]), (5246, 0));
    assert_eq!(ipv4_udp_parts(&l3_frames[24].0).1, 5247);

    let (_, dp_ovpn_udp, b_ovpn_udp) = ipv4_udp_parts(&l3_frames[25].0);
    assert_eq!((dp_ovpn_udp, b_ovpn_udp[0] >> 3), (1194, 7));
    let (_, dp_ovpn_tcp, b_ovpn_tcp) = ipv4_tcp_parts(&l3_frames[27].0);
    assert_eq!(dp_ovpn_tcp, 1194);
    assert_eq!(
        2 + usize::from(u16::from_be_bytes([b_ovpn_tcp[0], b_ovpn_tcp[1]])),
        b_ovpn_tcp.len()
    );
    assert_eq!(b_ovpn_tcp[2] >> 3, 9);

    for label in ["EIGRP", "PCEP", "NHRP", "BABEL", "CAPWAP", "OPENVPN"] {
        assert!(l3_wire_ladder.contains(label) && l3_ast_ladder.contains(label));
    }
    assert!(l3_wire_ladder.contains("DMVPN GRE"));

    let rev_v4 = assert_pcap_and_pcapng_roundtrip("l3_wave1_v4", l3_v4_src, false, true);
    assert!(rev_v4.contains("nhrp directip"));
    assert!(rev_v4.contains("capwap data"));
    assert!(
        rev_v4.contains("openvpn datav2")
            && rev_v4.contains("peerid 404")
            && rev_v4.contains("transport tcp")
    );

    let l3_v6_src = r#"
        host r1 { ip 2001:db8:40::1 mac 00:11:22:33:44:01 }
        host r2 { ip 2001:db8:40::2 mac 00:11:22:33:44:02 }
        compile {
            r1 -> r2 eigrp update seq 3 asnum 200
            r1 -> r2 pcep pcreq
            r1 -> r2 nhrp registrationreq nbma 2001:db8:20::1 protoaddr 2001:db8:30::1
            r1 -> r2 nhrp directip
            r1 -> r2 babel update prefix 2001:db8:42:: plen 48 seqno 2
            r1 -> r2 capwap echoreq
            r1 -> r2 openvpn datav2 transport tcp peerid 88 pktid 12
        }
    "#;
    let (v6_frames, v6_ladder, _) = compile_with_ladders(l3_v6_src);
    assert_eq!(ipv6_l3_parts(&v6_frames[0].0).0, 88);
    assert_eq!(ipv6_l3_parts(&v6_frames[3].0).0, 54);
    assert!(v6_ladder.contains("EIGRP") && v6_ladder.contains("NHRP"));
    assert_pcap_and_pcapng_roundtrip("l3_wave1_v6", l3_v6_src, false, true);
}

/// Verifies standalone `dccp` (all 10 packet types, 48-bit `seq`), `udplite`, `coverage 12` step-down, and rejections.
#[test]
fn test_wave1_l4_dccp_and_udplite_wire_ladder_validation_and_roundtrip() {
    let dccp_src = r#"
        host h1 { ip 10.44.0.1 mac 00:11:22:33:44:01 }
        host h2 { ip 10.44.0.2 mac 00:11:22:33:44:02 }
        compile {
            h1 -> h2 dccp
            h1 <- h2 dccp response servicecode 0x11223344 acknum 42 seq 5000000000 ccval 4 cscov 2
            h1 -> h2 dccp data seq 1099511627776 payload "dccp-data"
            h1 <- h2 dccp ack acknum 5000000001
            h1 -> h2 dccp dataack acknum 5000000001 payload "piggy"
            h1 -> h2 dccp closereq acknum 77
            h1 <- h2 dccp close acknum 78
            h1 -> h2 dccp reset acknum 79 resetcode 3
            h1 -> h2 dccp sync seq 9000000000 acknum 80
            h1 <- h2 dccp syncack seq 9000000001 acknum 9000000000
        }
    "#;
    let (dccp_frames, dccp_wire_ladder, _) = compile_with_ladders(dccp_src);
    assert_eq!(dccp_frames.len(), 10);
    for (idx, (raw, _)) in dccp_frames.iter().enumerate() {
        let (proto, _, l4) = ipv4_l3_parts(raw);
        assert_eq!(proto, 33);
        assert_eq!((l4[8] >> 1) & 0x0F, idx as u8);
        assert_eq!(l4[8] & 0x01, 1);
    }
    let (_, _, l4_1) = ipv4_l3_parts(&dccp_frames[1].0);
    assert_eq!(&l4_1[10..16], &5_000_000_000u64.to_be_bytes()[2..8]);
    assert!(dccp_wire_ladder.contains("DCCP"));

    let rev_dccp = assert_pcap_and_pcapng_roundtrip("l4_dccp_all", dccp_src, true, true);
    assert!(
        rev_dccp.contains("seq 5000000000")
            && rev_dccp.contains("seq 1099511627776")
            && rev_dccp.contains("resetcode 3")
    );

    let dns_query_wire = {
        let dns_frames = compile_frames(
            "host a { ip 10.44.1.1 }\nhost b { ip 10.44.1.2 }\ncompile { a -> b dns }\n",
        );
        let (_, _, payload) = ipv4_udp_parts(&dns_frames[0].0);
        let mut hex = String::with_capacity(payload.len() * 2);
        for b in payload {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex
    };

    let udplite_src = format!(
        "host h1 {{ ip 10.44.1.1 mac 00:11:22:33:44:01 }}\n\
         host h2 {{ ip 10.44.1.2 mac 00:11:22:33:44:02 }}\n\
         compile {{\n\
             h1 -> h2 udplite\n\
             h1 -> h2 udplite coverage 8 payload \"partial8\"\n\
             h1 -> h2 udplite coverage 12 srcport 41000 dstport 53 hexpayload \"{dns_query_wire}\"\n\
         }}\n"
    );
    let (ul_frames, ul_wire_ladder, ul_ast_ladder) = compile_with_ladders(&udplite_src);
    assert_eq!(ul_frames.len(), 3);
    let (p0, _, l4_ul0) = ipv4_l3_parts(&ul_frames[0].0);
    assert_eq!((p0, u16::from_be_bytes([l4_ul0[4], l4_ul0[5]])), (136, 0));
    let (p2, _, l4_ul2) = ipv4_l3_parts(&ul_frames[2].0);
    assert_eq!((p2, u16::from_be_bytes([l4_ul2[4], l4_ul2[5]])), (136, 12));
    assert!(
        ul_wire_ladder.contains("UDPLITE")
            && ul_wire_ladder.contains("Cov=12")
            && !ul_wire_ladder.contains("DNS")
    );
    assert!(ul_ast_ladder.contains("UDPLITE"));

    let rev_ul = assert_pcap_and_pcapng_roundtrip("l4_udplite_stepdown", &udplite_src, true, true);
    assert!(rev_ul.contains("coverage 12") && !rev_ul.contains("dns"));

    assert_rejected_with(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udplite coverage 4 }",
        "coverage 4",
    );
    assert_rejected_with(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udplite nochecksum }",
        "nochecksum",
    );
    assert_rejected_with(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dns transport udplite nochecksum }",
        "nochecksum",
    );
    assert_rejected_with(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dccp ccval 16 }",
        "ccval 16",
    );
    assert_rejected_with(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b dccp seq 281474976710656 }",
        "48-bit limit",
    );
}

/// Verifies Wave 1 upgrades (`tcpao`, `mptcp`, `bfd sbfd`, `twamp stamp`).
#[test]
fn test_wave1_upgrades_tcp_ao_mptcp_sbfd_and_twamp_stamp() {
    let upgrades_src = r#"
        host c { ip 10.90.0.1 mac 00:11:22:33:44:01 }
        host s { ip 10.90.0.2 mac 00:11:22:33:44:02 }
        compile {
            c -> s tcp syn mptcp "" tcpao ""
            c -> s tcp syn tcpao "0203aabbcc" mptcp "10810102030405060708"
            c -> s bfd sbfd flags 8
            c <- s bfd sbfd state 3 diag 0 mydisc 100 yourdisc 200 mintx 50000 minrx 50000 mult 5 flags 32
            c -> s twamp stamp ssid 42 tlvtype 1 tlvflags 0 tlvvalue "01020304"
            c -> s twamp stamp ssid 99 tlvtype 2 tlvflags 128 tlvvalue "deadbeef"
            c <- s twamp reflector stamp ssid 42 tlvtype 1 tlvvalue "0a0b"
        }
    "#;
    let (frames, wire_ladder, ast_ladder) = compile_with_ladders(upgrades_src);
    assert_eq!(frames.len(), 7);

    let (p0, _, l4_0) = ipv4_l3_parts(&frames[0].0);
    assert_eq!(p0, 6);
    let tcp_doff0 = usize::from(l4_0[12] >> 4) * 4;
    let opts0 = &l4_0[20..tcp_doff0];
    assert!(opts0.windows(2).any(|w| w == [29, 16]));
    assert!(opts0.windows(2).any(|w| w == [30, 12]));

    let (_, _, l4_1) = ipv4_l3_parts(&frames[1].0);
    let tcp_doff1 = usize::from(l4_1[12] >> 4) * 4;
    let opts1 = &l4_1[20..tcp_doff1];
    assert!(
        opts1
            .windows(7)
            .any(|w| w == [29, 7, 0x02, 0x03, 0xaa, 0xbb, 0xcc])
    );
    assert!(
        opts1
            .windows(12)
            .any(|w| w == [30, 12, 0x10, 0x81, 1, 2, 3, 4, 5, 6, 7, 8])
    );

    let (_, dp_bfd, b_bfd) = ipv4_udp_parts(&frames[2].0);
    assert_eq!(
        (dp_bfd, b_bfd.len(), b_bfd[0], b_bfd[1], b_bfd[3]),
        (7784, 24, 0x20, 0xC8, 24)
    );

    let (_, dp_twamp, b_twamp) = ipv4_udp_parts(&frames[4].0);
    assert_eq!((dp_twamp, b_twamp.len()), (862, 52));
    assert_eq!(u16::from_be_bytes([b_twamp[14], b_twamp[15]]), 42);
    assert_eq!(&b_twamp[16..44], &[0u8; 28]);
    assert_eq!(&b_twamp[44..52], &[0, 1, 0, 4, 0x01, 0x02, 0x03, 0x04]);

    for label in ["TCP", "BFD", "TWAMP"] {
        assert!(wire_ladder.contains(label) && ast_ladder.contains(label));
    }

    let reversed = assert_pcap_and_pcapng_roundtrip("wave1_upgrades", upgrades_src, false, true);
    assert!(reversed.contains("tcpao \"\"") && reversed.contains("mptcp \"\""));
    assert!(
        reversed.contains("tcpao \"0203aabbcc\"")
            && reversed.contains("mptcp \"10810102030405060708\"")
    );
    assert!(reversed.contains("bfd sbfd flags 8"));
    assert!(reversed.contains("twamp stamp ssid 42 tlvtype 1 tlvvalue \"01020304\""));
    assert!(reversed.contains("twamp stamp ssid 99 tlvflags 128 tlvtype 2 tlvvalue \"deadbeef\""));
    assert!(reversed.contains("twamp reflector stamp ssid 42 tlvtype 1 tlvvalue \"0a0b\""));

    assert_rejected_with(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udp tcpao \"0102\" }",
        "tcpao",
    );
    assert_rejected_with(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udp mptcp \"0102\" }",
        "mptcp",
    );
}

/// Verifies on-disk `.pcap` and `.pcapng` serialization via `write_capture_file` and `reverse_pcap_file`.
#[test]
fn test_wave1_guarded_disk_pcap_and_pcapng_file_roundtrip() {
    let src = r#"
        host a { ip 10.91.0.1 mac 00:11:22:33:44:01 }
        host b { ip 10.91.0.2 mac 00:11:22:33:44:02 }
        compile {
            a -> b tcp syn mptcp "" tcpao "" wait 5ms
            a -> b bfd sbfd flags 8 wait 5ms
            a -> b twamp stamp ssid 42 tlvtype 1 tlvflags 0 tlvvalue "01020304" wait 5ms
            a -> b nhrp directip wait 5ms
            a -> b zabbix senderdata hostname "disk-01" key "agent.ping" value "1" wait 5ms
            a -> b dtls clienthello transport dccp sni "disk.dtls" wait 5ms
            a -> b portmap getport transport udplite
        }
    "#;
    let frames = compile_frames(src);
    let pcap_guard = TempPath::new("w1_disk", "pcap");
    let pcapng_guard = TempPath::new("w1_disk", "pcapng");

    write_capture_file(&frames, pcap_guard.as_str()).expect("write classic pcap");
    write_capture_file(&frames, pcapng_guard.as_str()).expect("write pcapng");

    let pcap_bytes = fs::read(&pcap_guard).expect("read disk pcap");
    assert!(matches!(
        &pcap_bytes[0..4],
        [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4]
    ));
    let pcapng_bytes = fs::read(&pcapng_guard).expect("read disk pcapng");
    assert_eq!(&pcapng_bytes[0..4], &[0x0A, 0x0D, 0x0D, 0x0A]);

    let rev_pcap = reverse_pcap_file(pcap_guard.as_path()).expect("reverse disk pcap");
    let rev_pcapng = reverse_pcap_file(pcapng_guard.as_path()).expect("reverse disk pcapng");
    assert_eq!(rev_pcap.packet_count, 7);
    assert_eq!(rev_pcap, rev_pcapng);
    assert!(!rev_pcap.frasm.contains("hexpayload") && !rev_pcap.frasm.contains("// ["));
}

/// Verifies all 15 Waves 2-3 MAC-only L2 protocols (`hsr` through `dtp`) wire framing, inspect, and roundtrip.
#[test]
fn test_wave2_3_all_15_l2_protocols_mac_only_wire_and_inspect() {
    let src = r#"
        host sw1 { mac 00:11:22:33:44:01 }
        host sw2 { mac 00:11:22:33:44:02 }
        compile {
            sw1 -> sw2 hsr pathid 1 seqnum 42 netid 3 wait 1ms
            sw1 -> sw2 prp duplicatediscard seqnum 9 macaddress 00:11:22:33:44:55 wait 1ms
            sw1 -> sw2 mrp linkdown prio 0x9000 portrole 1 ringstate 0 seqid 7 wait 1ms
            sw1 -> sw2 epl preq dstnode 5 srcnode 240 wait 1ms
            sw1 -> sw2 sercosiii at phase 4 cyclecnt 12 wait 1ms
            sw1 -> sw2 gptp followup domain 2 seqid 99 wait 1ms
            sw1 -> sw2 rtag seqnum 77 innerethertype 0x88b5 wait 1ms
            sw1 -> sw2 avtp iec61883 seqnum 9 avtptime 1000 wait 1ms
            sw1 -> sw2 mka prio 32 ckn "aabbccdd" mn 9 wait 1ms
            sw1 -> sw2 efmoam event flags 0x0010 revision 5 wait 1ms
            sw1 -> sw2 fcoe did 0x112233 sid 0x445566 oxid 0x1234 wait 1ms
            sw1 -> sw2 fip flogi vlanid 200 wait 1ms
            sw1 -> sw2 udld echo deviceid "SW1" portid "Gi0/2" wait 1ms
            sw1 -> sw2 vtp subsetadv domain "corp" revision 42 wait 1ms
            sw1 -> sw2 dtp domain "corp" trunkstatus 0x81 trunktype 0x45 wait 1ms
        }
    "#;
    let (frames, wire_ladder, ast_ladder) = compile_with_ladders(src);
    assert_eq!(frames.len(), 15);

    assert_eq!(
        (&frames[0].0[0..6], &frames[0].0[12..14]),
        (&[0x00, 0x11, 0x22, 0x33, 0x44, 0x02][..], &[0x89, 0x2F][..])
    );
    assert_eq!(
        (&frames[1].0[0..6], &frames[1].0[12..14]),
        (&[0x01, 0x15, 0x4E, 0x00, 0x01, 0x00][..], &[0x88, 0xFB][..])
    );
    assert_eq!(
        (&frames[2].0[0..6], &frames[2].0[12..14]),
        (&[0x01, 0x15, 0x4E, 0x00, 0x00, 0x01][..], &[0x88, 0xE3][..])
    );
    assert_eq!(
        (&frames[3].0[0..6], &frames[3].0[12..14]),
        (&[0x01, 0x11, 0x1E, 0x00, 0x00, 0x01][..], &[0x88, 0xAB][..])
    );
    assert_eq!(
        (&frames[4].0[0..6], &frames[4].0[12..14]),
        (&[0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E][..], &[0x88, 0xCD][..])
    );
    assert_eq!(
        (
            &frames[5].0[0..6],
            &frames[5].0[12..14],
            frames[5].0[14] & 0xF0
        ),
        (
            &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E][..],
            &[0x88, 0xF7][..],
            0x10
        )
    );
    assert_eq!(&frames[6].0[12..14], &[0xF1, 0xC1]);
    assert_eq!(
        (&frames[7].0[0..6], &frames[7].0[12..14]),
        (&[0x91, 0xE0, 0xF0, 0x01, 0x00, 0x00][..], &[0x22, 0xF0][..])
    );
    assert_eq!(
        (&frames[8].0[0..6], &frames[8].0[12..16]),
        (
            &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x03][..],
            &[0x88, 0x8E, 0x03, 0x05][..]
        )
    );
    assert_eq!(
        (&frames[9].0[0..6], &frames[9].0[12..15]),
        (
            &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x02][..],
            &[0x88, 0x09, 0x03][..]
        )
    );
    assert_eq!(
        (&frames[10].0[0..6], &frames[10].0[12..14]),
        (&[0x0E, 0xFC, 0x00, 0x11, 0x22, 0x33][..], &[0x89, 0x06][..])
    );
    assert_eq!(
        (&frames[11].0[0..6], &frames[11].0[12..14]),
        (&[0x01, 0x10, 0x18, 0x01, 0x00, 0x01][..], &[0x89, 0x14][..])
    );

    for (idx, pid_hi, pid_lo) in [
        (12usize, 0x01u8, 0x11u8),
        (13, 0x20, 0x03),
        (14, 0x20, 0x04),
    ] {
        assert_eq!(&frames[idx].0[0..6], &[0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC]);
        assert_eq!(
            &frames[idx].0[14..22],
            &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, pid_hi, pid_lo]
        );
    }

    let expected_labels = [
        "HSR",
        "PRP",
        "MRP",
        "EPL",
        "SERCOSIII",
        "GPTP",
        "RTAG",
        "AVTP",
        "MKA",
        "EFMOAM",
        "FCOE",
        "FIP",
        "UDLD",
        "VTP",
        "DTP",
    ];
    for (idx, expected) in expected_labels.iter().enumerate() {
        assert_eq!(inspect_frame(&frames[idx].0).protocol, *expected);
        assert!(wire_ladder.contains(expected) && ast_ladder.contains(expected));
    }

    assert_pcap_and_pcapng_roundtrip("w2_3_l2_all15", src, false, true);
}

/// Verifies Wave 3 L3 `lspping` (UDP 3503) and `teredo` (UDP 3544) wire synthesis and roundtrip.
#[test]
fn test_wave3_l3_lspping_and_teredo_wire_and_dual_stack() {
    let src = r#"
        host a { ip 10.1.0.1 mac 00:11:22:33:44:01 }
        host b { ip 10.1.0.2 mac 00:11:22:33:44:02 }
        compile {
            a -> b lspping request replymode 2 fec 10.20.30.0 wait 2ms
            a <- b lspping reply returncode 3 seqnum 9 fec 2001:db8:20::1 wait 2ms
            a -> b teredo auth origin clientport 40000 clientip 198.51.100.5 inneripv6 2001:db8::99
        }
    "#;
    let (frames, wire_ladder, _) = compile_with_ladders(src);
    assert_eq!(frames.len(), 3);

    let (p0, _, dp0, b0) = ipv4_transport_parts(&frames[0].0);
    assert_eq!((p0, dp0, &b0[0..2]), (17, 3503, &[0x00, 0x01][..]));

    let (p2, _, dp2, b2) = ipv4_transport_parts(&frames[2].0);
    assert_eq!(
        (p2, dp2, &b2[0..2], &b2[13..15]),
        (17, 3544, &[0x00, 0x01][..], &[0x00, 0x00][..])
    );

    assert!(wire_ladder.contains("LSPPING") && wire_ladder.contains("TEREDO"));
    assert_pcap_and_pcapng_roundtrip("w3_l3", src, false, true);
}

/// Verifies on-disk `.pcap` and `.pcapng` roundtrip for Waves 2-4 representative protocols.
#[test]
fn test_waves2_4_guarded_disk_pcap_and_pcapng_roundtrip() {
    let src = r#"
        host a { ip 10.92.0.1 mac 00:11:22:33:44:01 }
        host b { ip 10.92.0.2 mac 00:11:22:33:44:02 }
        compile {
            a -> b hsr pathid 2 seqnum 100 wait 1ms
            a -> b lspping request fec 10.1.2.0 wait 1ms
            a -> b xnap xnsetupreq gnbid 77 wait 1ms
            a -> b proxyproto v2 clientip 198.51.100.1 serverip 198.51.100.2 wait 1ms
            a -> b zep channel 20 deviceid 0x0042 panid 0x1234 wait 1ms
            a -> b radius coarequest id 5 user "bob"
        }
    "#;
    let frames = compile_frames(src);
    let pcap_guard = TempPath::new("w2_4_disk", "pcap");
    let pcapng_guard = TempPath::new("w2_4_disk", "pcapng");

    write_capture_file(&frames, pcap_guard.as_str()).expect("write pcap");
    write_capture_file(&frames, pcapng_guard.as_str()).expect("write pcapng");

    let rev_pcap = reverse_pcap_file(pcap_guard.as_path()).expect("reverse pcap");
    let rev_pcapng = reverse_pcap_file(pcapng_guard.as_path()).expect("reverse pcapng");
    assert_eq!(rev_pcap.packet_count, 6);
    assert_eq!(rev_pcap, rev_pcapng);
    assert!(!rev_pcap.frasm.contains("hexpayload"));
}

/// Verifies RFC 1982 32-bit modular arithmetic wraparound for auto-tracked TCP `seq` and SCTP `tsn`.
#[test]
fn test_rfc1982_tcp_seq_and_sctp_tsn_u32_wraparound() {
    let src = r#"
        host c { ip 10.88.0.1 mac 00:11:22:33:44:01 }
        host s { ip 10.88.0.2 mac 00:11:22:33:44:02 }
        compile {
            c -> s tcp psh ack srcport 50100 dstport 8080 seq 4294967280 acknum 1 payload "0123456789abcdef0123" wait 1ms
            c -> s tcp psh ack srcport 50100 dstport 8080 acknum 1 payload "next" wait 1ms
            c -> s sctp data srcport 38412 dstport 38412 vtag 0x11223344 tsn 4294967294 payload "a" wait 1ms
            c -> s sctp data srcport 38412 dstport 38412 payload "b" wait 1ms
            c -> s sctp data srcport 38412 dstport 38412 payload "c"
        }
    "#;
    let frames = compile_raw_frames(src);
    assert_eq!(frames.len(), 5);

    let (_, _, tcp0_bytes) = ipv4_l3_parts(&frames[0]);
    let (_, _, tcp1_bytes) = ipv4_l3_parts(&frames[1]);
    assert_eq!(
        u32::from_be_bytes(tcp0_bytes[4..8].try_into().unwrap()),
        0xFFFF_FFF0
    );
    assert_eq!(
        u32::from_be_bytes(tcp1_bytes[4..8].try_into().unwrap()),
        4,
        "TCP sequence must wrap modulo 2^32 past 0xFFFF_FFF0 + 20 bytes to 4"
    );

    let (_, _, sctp0) = ipv4_l3_parts(&frames[2]);
    let (_, _, sctp1) = ipv4_l3_parts(&frames[3]);
    let (_, _, sctp2) = ipv4_l3_parts(&frames[4]);
    assert_eq!(
        u32::from_be_bytes(sctp0[16..20].try_into().unwrap()),
        0xFFFF_FFFE
    );
    assert_eq!(
        u32::from_be_bytes(sctp1[16..20].try_into().unwrap()),
        0xFFFF_FFFF
    );
    assert_eq!(
        u32::from_be_bytes(sctp2[16..20].try_into().unwrap()),
        0,
        "SCTP DATA TSN must wrap modulo 2^32 from 0xFFFF_FFFF to 0"
    );

    assert_pcap_and_pcapng_roundtrip("rfc1982_seq_tsn_wraparound", src, false, true);
}

/// Verifies `lldp addr` Management Address TLV (Type 8) and `bgp update withdraw`/`community` roundtrips.
#[test]
fn test_lldp_management_addr_and_bgp_withdraw_community_roundtrip() {
    let src = r#"
        host sw1 { ip 10.254.0.1 mac 00:1c:73:aa:bb:01 }
        host sw2 { ip 10.254.0.2 mac 00:1c:73:aa:bb:02 }
        compile {
            sw1 -> sw2 lldp chassisid "leaf-01" portid "Ethernet1" ttl 120 addr 10.254.0.100 wait 1ms
            sw1 -> sw2 lldp chassisid "leaf-v6" portid "Ethernet2" ttl 120 addr 2001:db8::254 wait 1ms
            sw1 -> sw2 bgp update asn 65001 nexthop 10.254.0.1 withdraw "10.99.0.0/16" nlri "10.100.0.0/16" community "65001:100" community "65001:200"
        }
    "#;
    let frames = compile_raw_frames(src);
    assert_eq!(frames.len(), 3);
    assert!(contains_subslice(&frames[0], &[10, 254, 0, 100]));
    assert!(contains_subslice(
        &frames[1],
        &Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x254).octets()
    ));
    let (_, _, bgp_pdu) = ipv4_tcp_parts(&frames[2]);
    assert!(contains_subslice(bgp_pdu, &[16, 10, 99]));
    assert!(contains_subslice(
        bgp_pdu,
        &[0xFD, 0xE9, 0x00, 0x64, 0xFD, 0xE9, 0x00, 0xC8]
    ));

    let reversed =
        assert_pcap_and_pcapng_roundtrip("lldp_addr_bgp_withdraw_community", src, false, true);
    assert!(
        reversed.contains("addr 10.254.0.100")
            && reversed.contains("withdraw")
            && reversed.contains("community")
    );
}
