//! Parser, syntax, diagnostic hint, inline `compile`, `repeat`, nested `flow`, dual-stack,
//! MAC-only L2 host, deferred bound, and former Linguist `.frasm` sample regression tests.

use frameassembly::backend::compile_program;
use frameassembly::error::CompilerError;
use frameassembly::parser::{parse_program, validate_semantics};
use miette::Diagnostic;

use super::common::{
    assert_parse_error, assert_rejected_with, assert_semantic_error, compile_frames,
    parse_err_string,
};

// ============================================================================
// 1. Strict-Lowercase Grammar, Identifiers & Self-Healing Hints
// ============================================================================

/// Verifies strict-lowercase `[a-z0-9]+` keywords paired with flexible user-defined identifiers
/// containing uppercase, `_`, and internal `-`, plus all five time units (`ns`, `us`, `ms`, `s`, `m`).
#[test]
fn test_v2_strict_lowercase_keywords_and_flexible_hyphenated_identifiers() {
    let frasm_source = r#"
        host fw-dmz-01 { ip 10.10.1.10 mac 00:1A:2B:3C:4D:01 }
        host CORE_SW_1 { ip 10.10.1.20 mac 00:1a:2b:3c:4d:02 }

        flow handshake-v2(Client_A, srv-node-2) {
            Client_A->srv-node-2 vlan 100 pcp 5 dei 1 dscp 46 ecn 2 ttl 64 tcp syn srcport 51000 dstport 8080 seq 2000 win 65535 mss 1460 wscale 7 sackperm tsval 100 tsecr 0 wait 100ns
            Client_A<-srv-node-2 vlan 100 pcp 5 dei 0 dscp 46 ecn 2 ttl 64 tcp syn ack seq 4000 acknum 2001 win 32768 mss 1460 wscale 6 sackperm tsval 200 tsecr 100 wait 50us
            Client_A -> srv-node-2 tcp ack win 65535 wait 5ms
            Client_A -> srv-node-2 http get uri "/api/v1/status" hosthdr "service.internal" payload "ping" wait 2s
            Client_A <- srv-node-2 http status 200 reason "OK" body "{\"ok\":true}" wait 1m
        }

        capture {
            handshake-v2(fw-dmz-01, CORE_SW_1)
            handshake-v2(fw-dmz-01, CORE_SW_1)
            fw-dmz-01 -> CORE_SW_1 dns query txid 0x1234 qname "example.com" qtype "a" wait 10ms
            fw-dmz-01 <- CORE_SW_1 dns response txid 0x1234 qname "example.com" qtype "a" rdata "93.184.216.34" wait 15ms
        }
    "#;

    let frames = compile_frames(frasm_source);
    assert_eq!(frames.len(), 12);

    let snmp_frasm = r#"
        host agent-01 { ip 192.168.10.1 mac 00:11:22:33:44:01 }
        host nms_srv  { ip 192.168.10.2 mac 00:11:22:33:44:02 }
        capture {
            agent-01 -> nms_srv snmp3 trap user "admin" engineid "80001f8880510001" engineboots 3 enginetime 1200 auth sha256 "authpass123" priv aes "privpass123" varbind 1.3.6.1.2.1.1.3.0 timeticks 5000 wait 250ns
            agent-01 -> nms_srv icmp echorequest id 1 seq 1 wait 40us
            agent-01 <- nms_srv icmp echoreply id 1 seq 1 wait 12ms
            agent-01 -> nms_srv udp srcport 40000 dstport 9000 hexpayload "deadbeef" wait 3s
            agent-01 <- nms_srv udp hexpayload "cafebabe" wait 2m
            agent-01 -> nms_srv udp hexpayload "0102"
        }
    "#;
    let snmp_frames = compile_frames(snmp_frasm);
    assert_eq!(snmp_frames.len(), 6);
    let t0 = snmp_frames[0].1;
    assert_eq!(snmp_frames[1].1 - t0, 250);
    assert_eq!(snmp_frames[2].1 - snmp_frames[1].1, 40_000);
    assert_eq!(snmp_frames[3].1 - snmp_frames[2].1, 12_000_000);
    assert_eq!(snmp_frames[4].1 - snmp_frames[3].1, 3_000_000_000);
    assert_eq!(snmp_frames[5].1 - snmp_frames[4].1, 120_000_000_000);
}

/// Verifies that uppercase, underscore, hyphenated, and `loop` keyword typos are rejected
/// with actionable `miette::Diagnostic::help` replacement hints.
#[test]
fn test_keyword_typo_and_loop_diagnostics() {
    let cases: &[(&str, &str)] = &[
        (
            "HOST h1 { ip 10.0.0.1 }\nhost h2 { ip 10.0.0.2 }\ncapture { h1 -> h2 icmp }\n",
            "replace 'HOST' with 'host'",
        ),
        (
            "host h1 { ip 10.0.0.1 }\nhost h2 { ip 10.0.0.2 }\ncapture { h1 -> h2 icmp echo_request }\n",
            "replace 'echo_request' with 'echorequest'",
        ),
        (
            "host h1 { ip 10.0.0.1 }\nhost h2 { ip 10.0.0.2 }\ncapture { h1 -> h2 tcp syn SACK_PERM }\n",
            "replace 'SACK_PERM' with 'sackperm'",
        ),
        (
            "host h1 { ip 10.0.0.1 }\nhost h2 { ip 10.0.0.2 }\ncapture { h1 -> h2 http get host-hdr \"a.com\" }\n",
            "replace 'host-hdr' with 'hosthdr'",
        ),
        (
            "host h1 { ip 10.0.0.1 }\nhost h2 { ip 10.0.0.2 }\nflow f(a, b) { a -> b icmp }\ncapture { loop 2 { f(h1, h2) } }\n",
            "replace 'loop' with 'iterations'",
        ),
    ];

    for &(bad_src, expected_hint) in cases {
        let err = parse_program(bad_src).expect_err("must reject keyword typo or loop");
        let help_text = err.help().map(|h| h.to_string()).unwrap_or_default();
        let combined = format!("{err} | {help_text}");
        assert!(
            combined.contains(expected_hint),
            "expected hint '{expected_hint}' in diagnostic, got: {combined}"
        );
    }
}

/// Verifies `whois` (`TCP/43`) vs `bacnet whois` (`UDP/47808`) dispatch and unified
/// `hellotime` handling on `stp` (`u16` ticks) vs `hsrp` (`u8` seconds `0..=255`).
#[test]
fn test_v2_whois_vs_bacnet_whois_and_unified_hellotime() {
    let frasm_source = r#"
        host h1 { ip 10.0.0.1 mac 00:11:22:33:44:01 }
        host h2 { ip 10.0.0.2 mac 00:11:22:33:44:02 }
        capture {
            h1 -> h2 whois domain "example.com"
            h1 -> h2 bacnet whois objectinstance 100
            h1 -> h2 stp hellotime 512 maxage 5120 forwarddelay 3840
            h1 -> h2 hsrp state 16 group 10 priority 120 hellotime 3 holdtime 10 vip 10.0.0.254
        }
    "#;
    let frames = compile_frames(frasm_source);
    assert_eq!(frames.len(), 4);
    assert_eq!(frames[0].0[23], 6);
    assert_eq!(u16::from_be_bytes([frames[0].0[36], frames[0].0[37]]), 43);
    assert_eq!(frames[1].0[23], 17);
    assert_eq!(
        u16::from_be_bytes([frames[1].0[36], frames[1].0[37]]),
        47808
    );

    let bad_hsrp = r#"
        host h1 { ip 10.0.0.1 }
        host h2 { ip 10.0.0.2 }
        capture {
            h1 -> h2 hsrp group 1 hellotime 300 vip 10.0.0.254
        }
    "#;
    let err = parse_program(bad_hsrp).expect_err("HSRP hellotime > 255 must fail");
    assert!(
        err.to_string()
            .contains("HSRP hellotime 300 out of range (0..=255)"),
        "unexpected error: {err}"
    );
}

/// Verifies seven formerly masked parser syntax constructs now parse cleanly.
#[test]
fn test_reproduce_and_document_e2e_masked_parser_bugs() {
    let cases = [
        (
            "FTP CODE and REPLY",
            "host b_c1 { ip 10.6.1.1 }\nhost b_s1 { ip 10.6.1.2 }\nflow bf1(c, s) { c <- s ftp code 331 reply \"Password required\" }\ncapture { bf1(b_c1, b_s1) }",
        ),
        (
            "SMTP CODE and REPLY",
            "host b_m1 { ip 10.6.2.1 }\nhost b_m2 { ip 10.6.2.2 }\nflow bf2(m1, m2) { m1 <- m2 smtp code 250 reply \"250-mail.dest.org\" }\ncapture { bf2(b_m1, b_m2) }",
        ),
        (
            "PTP DOMAIN unquoted integer",
            "host b_gm { ip 10.6.3.1 }\nhost b_sl { ip 10.6.3.2 }\nflow bf3(m, s) { m -> s ptp msgtype sync domain 0 }\ncapture { bf3(b_gm, b_sl) }",
        ),
        (
            "RADIUS CODE ACCESS_REQUEST",
            "host b_nas { ip 10.6.4.1 }\nhost b_rad { ip 10.6.4.2 }\nflow bf4(n, r) { n -> r radius code accessrequest id 1 user \"alice\" }\ncapture { bf4(b_nas, b_rad) }",
        ),
        (
            "MEMCACHED KEY",
            "host b_app { ip 10.6.5.1 }\nhost b_mc { ip 10.6.5.2 }\nflow bf5(a, d) { a -> d memcached get key \"session:123\" }\ncapture { bf5(b_app, b_mc) }",
        ),
        (
            "TACACS TYPE AUTHEN",
            "host b_tc { ip 10.6.6.1 }\nhost b_ts { ip 10.6.6.2 }\nflow bf6(c, s) { c -> s tacacs type authen user \"admin\" }\ncapture { bf6(b_tc, b_ts) }",
        ),
        (
            "TFTP MODE octet",
            "host b_pxe { ip 10.6.7.1 }\nhost b_tftp { ip 10.6.7.2 }\nflow bf7(c, s) { c -> s tftp rrq filename \"boot.bin\" mode \"octet\" }\ncapture { bf7(b_pxe, b_tftp) }",
        ),
    ];

    for (name, script) in cases {
        let parse_result = parse_program(script);
        assert!(
            parse_result.is_ok(),
            "Expected script '{name}' to parse cleanly, got: {:?}",
            parse_result.err()
        );
    }
}

// ============================================================================
// 2. Inline `capture { ... }`, `repeat`, Nested `flow` & LL(2) Lookahead
// ============================================================================

/// Verifies that directional statements directly inside `capture { ... }` compile to the exact
/// same bytes and timestamps as equivalent `flow` declarations.
#[test]
fn test_inline_compile_statements_without_flows_match_flow_invocation() {
    let inline_frasm = r#"
        host client { ip 10.0.0.10 mac 00:1c:73:aa:bb:01 }
        host server { ip 10.0.0.20 mac 00:1c:73:aa:bb:02 }

        capture {
            client -> server tcp syn srcport 49152 dstport 443 seq 1000 win 65535 mss 1460 wait 1ms
            client <- server tcp syn ack seq 5000 acknum 1001 win 65535 mss 1460 wait 1ms
            client -> server tcp ack win 65535 wait 1ms
            client -> server tls clienthello sni "secure.example.com" wait 5ms
            client <- server tls serverhello wait 2ms
        }
    "#;

    let flow_frasm = r#"
        host client { ip 10.0.0.10 mac 00:1c:73:aa:bb:01 }
        host server { ip 10.0.0.20 mac 00:1c:73:aa:bb:02 }

        flow tls_handshake(c, s) {
            c -> s tcp syn srcport 49152 dstport 443 seq 1000 win 65535 mss 1460 wait 1ms
            c <- s tcp syn ack seq 5000 acknum 1001 win 65535 mss 1460 wait 1ms
            c -> s tcp ack win 65535 wait 1ms
            c -> s tls clienthello sni "secure.example.com" wait 5ms
            c <- s tls serverhello wait 2ms
        }

        capture {
            tls_handshake(client, server)
        }
    "#;

    let inline_frames = compile_frames(inline_frasm);
    let flow_frames = compile_frames(flow_frasm);
    assert_eq!(inline_frames.len(), 5);
    assert_eq!(inline_frames, flow_frames);
}

/// Verifies mixing inline frame statements with `flow` invocations inside `capture { ... }`.
#[test]
fn test_mixing_inline_statements_and_flow_invocations_in_compile() {
    let frasm_source = r#"
        host h1 { ip 172.16.0.1 mac 00:11:22:33:44:01 }
        host h2 { ip 172.16.0.2 mac 00:11:22:33:44:02 }

        flow ping_exchange(a, b) {
            a -> b icmp echorequest id 0x0042 seq 1 wait 2ms
            a <- b icmp echoreply id 0x0042 seq 1 wait 2ms
        }

        capture {
            h1 -> h2 arp request wait 1ms
            h1 <- h2 arp reply wait 1ms
            ping_exchange(h1, h2)
            h1 -> h2 dns query txid 0xabcd qname "internal.corp" qtype "a" wait 3ms
            ping_exchange(h1, h2)
            ping_exchange(h1, h2)
            ping_exchange(h1, h2)
            h1 <- h2 dns response txid 0xabcd qname "internal.corp" qtype "a" rdata "172.16.0.99" wait 4ms
        }
    "#;

    let frames = compile_frames(frasm_source);
    assert_eq!(frames.len(), 12);
    assert_eq!(&frames[0].0[12..14], &[0x08, 0x06]);
    assert_eq!(&frames[1].0[12..14], &[0x08, 0x06]);
    assert_eq!(frames[2].0[23], 1);
    assert_eq!(frames[3].0[23], 1);
    assert_eq!(frames[4].0[23], 17);
    assert_eq!(u16::from_be_bytes([frames[4].0[36], frames[4].0[37]]), 53);
    assert_eq!(frames[11].0[23], 17);
    assert_eq!(u16::from_be_bytes([frames[11].0[34], frames[11].0[35]]), 53);
}

/// Verifies 4-tuple TCP sequence/ack progression and bidirectional port inheritance inside inline `capture { ... }`.
#[test]
fn test_inline_compile_tcp_4tuple_seq_ack_and_port_inheritance() {
    let frasm_source = r#"
        host client { ip 10.1.1.10 mac 00:00:00:00:00:01 }
        host server { ip 10.1.1.20 mac 00:00:00:00:00:02 }

        capture {
            client -> server tcp syn srcport 54321 dstport 8080 seq 1000
            client <- server tcp syn ack seq 2000
            client -> server tcp ack
            client -> server http get uri "/test" hosthdr "app.local"
            client <- server tcp ack
            client <- server tcp fin ack
            client -> server tcp fin ack
        }
    "#;

    let frames = compile_frames(frasm_source);
    assert_eq!(frames.len(), 7);

    let tcp_info = |frame: &[u8]| -> (u16, u16, u32, u32, u8, u32) {
        let ihl = ((frame[14] & 0x0F) as usize) * 4;
        let l4 = &frame[14 + ihl..];
        let sport = u16::from_be_bytes([l4[0], l4[1]]);
        let dport = u16::from_be_bytes([l4[2], l4[3]]);
        let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
        let data_off = ((l4[12] >> 4) as usize) * 4;
        let flags = l4[13];
        let payload_len = (l4.len() - data_off) as u32;
        (sport, dport, seq, ack, flags, payload_len)
    };

    assert_eq!(tcp_info(&frames[0].0), (54321, 8080, 1000, 0, 0x02, 0));
    assert_eq!(tcp_info(&frames[1].0), (8080, 54321, 2000, 1001, 0x12, 0));
    assert_eq!(tcp_info(&frames[2].0), (54321, 8080, 1001, 2001, 0x10, 0));

    let (sp3, dp3, seq3, ack3, flags3, http_len) = tcp_info(&frames[3].0);
    assert_eq!(
        (sp3, dp3, seq3, ack3, flags3),
        (54321, 8080, 1001, 2001, 0x18)
    );
    assert!(http_len > 0);

    let (sp4, dp4, seq4, ack4, flags4, _) = tcp_info(&frames[4].0);
    assert_eq!(
        (sp4, dp4, seq4, ack4, flags4),
        (8080, 54321, 2001, 1001 + http_len, 0x10)
    );

    let (sp5, dp5, seq5, ack5, flags5, _) = tcp_info(&frames[5].0);
    assert_eq!(
        (sp5, dp5, seq5, ack5, flags5),
        (8080, 54321, 2001, 1001 + http_len, 0x11)
    );

    let (sp6, dp6, seq6, ack6, flags6, _) = tcp_info(&frames[6].0);
    assert_eq!(
        (sp6, dp6, seq6, ack6, flags6),
        (54321, 8080, 1001 + http_len, 2002, 0x11)
    );
}

/// Verifies LL(2) boundary lookahead when contextual keywords are used as host or flow identifiers.
#[test]
fn test_ll2_boundary_lookahead_contextual_keywords_as_host_and_flow_identifiers() {
    let frasm_source = r#"
        host iphost  { ip 10.20.0.1 }
        host machost { ip 10.20.0.2 }
        host ttl     { ip 10.20.0.3 }
        host seq     { ip 10.20.0.4 }
        host ack     { ip 10.20.0.5 }
        host win     { ip 10.20.0.6 }
        host user    { ip 10.20.0.7 }
        host domain  { ip 10.20.0.8 }
        host status  { ip 10.20.0.9 }
        host code    { ip 10.20.0.10 }
        host id      { ip 10.20.0.11 }
        host type    { ip 10.20.0.12 }
        host version { ip 10.20.0.13 }

        flow ack(ip, mac) {
            ip -> mac tcp syn
            mac -> ip tcp syn ack
        }

        flow status(user, domain) {
            user -> domain dns query qname "test.local"
            domain -> user dns response qname "test.local" rdata "10.20.0.99"
        }

        flow version(id, type) {
            id -> type icmp echorequest
            type -> id icmp echoreply
        }

        capture {
            iphost -> machost tcp syn srcport 40000 dstport 80
            ttl <- seq tcp syn ack
            ack -> win udp srcport 5000 dstport 5001 payload "hello"
            user <- domain http get uri "/health"
            status -> code icmp echorequest
            id <- type arp request
            version -> iphost tcp ack
            ack(ttl, seq)
            status(user, domain)
            version(id, type)
            ack(status, code)
            ack(status, code)
        }
    "#;

    let frames = compile_frames(frasm_source);
    assert_eq!(frames.len(), 17);
}

/// Verifies nested `repeat <n> { ... }`, zero-iteration `copies 0 { ... }`, cumulative `wait`,
/// UTF-8 BOM skipping, multiline `hexpayload`, unclosed-string rejection, and EOF `//` comments.
#[test]
fn test_repeat_wait_bom_multiline_hexpayload_and_eof_comments() {
    let repeat_src = "\u{FEFF}\
host c { ip 10.88.0.1 mac 00:11:22:33:44:01 }
host s { ip 10.88.0.2 mac 00:11:22:33:44:02 }
flow burst(x, y) {
    iterations 2 {
        x -> y tcp psh ack payload \"ab\" wait 2ms
    }
}
capture {
    copies 0 {
        c -> s arp
    }
    iterations 2 {
        burst(c, s)
    }
    c -> s udp srcport 4000 dstport 5000
        hexpayload \"de ad:be ef\" wait 1s
}
// trailing EOF comment without newline";

    let frames = compile_frames(repeat_src);
    assert_eq!(
        frames.len(),
        5,
        "expected 4 repeated TCP frames + 1 UDP frame"
    );

    for (idx, (raw, _)) in frames[..4].iter().enumerate() {
        let seq = u32::from_be_bytes([raw[38], raw[39], raw[40], raw[41]]);
        assert_eq!(
            seq,
            1000 + (idx as u32) * 2,
            "TCP seq mismatch on iter {idx}"
        );
    }
    let t0 = frames[0].1;
    assert_eq!(frames[1].1 - t0, 2_000_000);
    assert_eq!(frames[2].1 - t0, 4_000_000);
    assert_eq!(frames[3].1 - t0, 6_000_000);
    assert_eq!(frames[4].1 - t0, 8_000_000);

    assert_eq!(&frames[4].0[42..], &[0xDE, 0xAD, 0xBE, 0xEF]);

    let inline_eof =
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b icmp } // eof";
    assert_eq!(compile_frames(inline_eof).len(), 1);

    let unclosed = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b udp hexpayload \"dead\nbeef\" }";
    let err = parse_program(unclosed).unwrap_err();
    assert!(matches!(err, CompilerError::LexError { .. }));
}

// ============================================================================
// 3. Optional-`ip` Layer 2 Host Tests
// ============================================================================

/// Verifies that MAC-only `host` declarations compile cleanly across `stp`, `lldp`, `lacp`,
/// `eapol`, `vlan`, `qinq`, `mpls`, and `arp`.
#[test]
fn test_mac_only_hosts_across_all_8_layer2_protocols() {
    let frasm_source = r#"
        host host1 { mac 00:1c:73:00:00:01 }
        host host2 { mac 00-1C-73-00-00-02 }
        host host3 { mac 001c.7300.0003 }

        capture {
            host1 -> host2 stp rootid "32768/00:1c:73:00:00:01" bridgeid "32768/00:1c:73:00:00:01" portid 0x8001 cost 4
            host1 -> host2 stp rstp cost 2000
            host1 -> host2 lldp chassisid "sw1.dc" portid "Ethernet1" ttl 120 sysname "leaf-01"
            host1 -> host2 lacp actorsys 00:1c:73:00:00:01 actorkey 10 actorport 1 partnersys 00:1c:73:00:00:02 partnerkey 10 partnerport 1
            host1 -> host2 eapol version 2 type eappacket eapcode 1 eapid 7 eapmethod 1 identity "alice@corp"
            host1 -> host2 vlan 150 pcp 6 dei 1 payload "l2-vlan-default"
            host1 -> host2 vlan 200 ethertype 0x88f7 hexpayload "0002002c"
            host1 -> host3 qinq 1000 innervlan 250 payload "l2-qinq-payload"
            host2 -> host3 mpls 104857 exp 5 bos 1 mplsttl 64 payload "mpls-l2-circuit"
            host1 -> host2 arp request senderip 192.168.1.1 targetip 192.168.1.2
            host1 <- host2 arp reply senderip 192.168.1.2 targetip 192.168.1.1
        }
    "#;

    let frames = compile_frames(frasm_source);
    assert_eq!(frames.len(), 11);

    assert_eq!(&frames[0].0[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]);
    assert_eq!(&frames[0].0[6..12], &[0x00, 0x1c, 0x73, 0x00, 0x00, 0x01]);
    assert_eq!(&frames[0].0[14..17], &[0x42, 0x42, 0x03]);
    assert_eq!(&frames[1].0[14..17], &[0x42, 0x42, 0x03]);
    assert_eq!(&frames[2].0[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
    assert_eq!(&frames[2].0[12..14], &[0x88, 0xcc]);
    assert_eq!(&frames[3].0[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x02]);
    assert_eq!(&frames[3].0[12..14], &[0x88, 0x09]);
    assert_eq!(&frames[4].0[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]);
    assert_eq!(&frames[4].0[12..14], &[0x88, 0x8e]);
    assert_eq!(&frames[5].0[12..14], &[0x81, 0x00]);
    assert_eq!(&frames[5].0[16..18], &[0x88, 0xb5]);
    assert_eq!(&frames[6].0[12..14], &[0x81, 0x00]);
    assert_eq!(&frames[6].0[16..18], &[0x88, 0xf7]);
    assert_eq!(&frames[7].0[12..14], &[0x88, 0xa8]);
    assert_eq!(&frames[7].0[16..18], &[0x81, 0x00]);
    assert_eq!(&frames[7].0[20..22], &[0x88, 0xb5]);
    assert_eq!(&frames[7].0[0..6], &[0x00, 0x1c, 0x73, 0x00, 0x00, 0x03]);
    assert_eq!(&frames[8].0[12..14], &[0x88, 0x47]);
    assert_eq!(&frames[9].0[12..14], &[0x08, 0x06]);
    assert_eq!(&frames[9].0[28..32], &[192, 168, 1, 1]);
    assert_eq!(&frames[9].0[38..42], &[192, 168, 1, 2]);
    assert_eq!(&frames[10].0[12..14], &[0x08, 0x06]);
    assert_eq!(&frames[10].0[28..32], &[192, 168, 1, 2]);
    assert_eq!(&frames[10].0[38..42], &[192, 168, 1, 1]);
}

/// Verifies that an empty `host h1 { }` declaration omitting both `ip` and `mac` is rejected.
#[test]
fn test_empty_host_declaration_rejected() {
    let empty_host_frasm = r#"
        host h1 { }
        host h2 { mac 00:1c:73:00:00:02 }
        capture {
            h1 -> h2 lldp
        }
    "#;

    let err = parse_program(empty_host_frasm).expect_err("empty host block must be rejected");
    match err {
        CompilerError::ParseError { message, .. } => {
            assert!(
                message.contains("must specify at least an 'ip'/'ipv4'/'ipv6' or 'mac' field"),
                "unexpected ParseError message: {message}"
            );
        }
        other => panic!("expected CompilerError::ParseError, got: {other:?}"),
    }
}

/// Verifies that MAC-only hosts fail semantic validation for Layer 3, Layer 4, and Layer 7 IP protocols.
#[test]
fn test_mac_only_host_rejected_for_l3_l4_l7_ip_requiring_protocols() {
    let protocols = [
        "icmp echorequest",
        "ospf hello",
        "tcp syn",
        "udp dstport 9999",
        "sctp init",
        "dns query qname \"example.com\"",
        "http get uri \"/\"",
        "snmp3 trap user \"admin\"",
    ];

    for proto_stmt in protocols {
        let inline_caller_src = format!(
            "host l2_only {{ mac 00:1c:73:00:00:01 }}\nhost ip_host {{ ip 10.0.0.2 }}\ncapture {{\n    l2_only -> ip_host {proto_stmt}\n}}"
        );
        let err = parse_program(&inline_caller_src)
            .expect_err("MAC-only caller must fail for IP-requiring protocol");
        match err {
            CompilerError::SemanticError { message, .. } => {
                assert!(
                    message.contains("requires an 'ip <address>' field on host 'l2_only'"),
                    "unexpected semantic error for '{proto_stmt}': {message}"
                );
            }
            other => panic!("expected SemanticError for '{proto_stmt}', got: {other:?}"),
        }

        let flow_callee_src = format!(
            "host ip_host {{ ip 10.0.0.1 }}\nhost l2_only {{ mac 00:1c:73:00:00:02 }}\nflow test_f(a, b) {{\n    a -> b {proto_stmt}\n}}\ncapture {{\n    test_f(ip_host, l2_only)\n}}"
        );
        let err = parse_program(&flow_callee_src)
            .expect_err("MAC-only callee must fail for IP-requiring protocol");
        match err {
            CompilerError::SemanticError { message, .. } => {
                assert!(
                    message.contains("requires an 'ip <address>' field on host 'l2_only'"),
                    "unexpected semantic error for '{proto_stmt}': {message}"
                );
            }
            other => panic!("expected SemanticError for '{proto_stmt}', got: {other:?}"),
        }
    }
}

// ============================================================================
// 4. Spanned Semantic Diagnostics, Negative Tests & Deferred Bounds
// ============================================================================

/// Tests rejection of mixed IPv4 and IPv6 endpoints in a single statement.
#[test]
fn test_adversarial_semantic_mixed_ipv4_ipv6() {
    let script_forward = r#"
        host mix_v4_a { ip 192.168.1.1 }
        host mix_v6_b { ip 2001:db8::1 }
        flow mix_fwd(ma, mb) { ma -> mb tcp syn }
        capture { mix_fwd(mix_v4_a, mix_v6_b) }"#;
    assert_semantic_error(script_forward, "Mixed IPv4 and IPv6");

    let script_reverse = r#"
        host mix_v6_c { ip 2001:db8::2 }
        host mix_v4_d { ip 192.168.1.2 }
        flow mix_rev(mc, md) { mc <- md udp }
        capture { mix_rev(mix_v6_c, mix_v4_d) }"#;
    assert_semantic_error(script_reverse, "Mixed IPv4 and IPv6");
}

/// Tests IEEE 802.1Q VLAN ID boundaries (`0` and `4095` valid; `> 4095` rejected).
#[test]
fn test_adversarial_semantic_out_of_range_vlan() {
    let script_zero = r#"
        host v0_cli { ip 10.11.0.1 }
        host v0_srv { ip 10.11.0.2 }
        flow vlan_zero_f(vc0, vs0) { vc0 -> vs0 tcp syn vlan 0 }
        capture { vlan_zero_f(v0_cli, v0_srv) }"#;
    assert!(parse_program(script_zero).is_ok());

    let script_4095 = r#"
        host v_max_cli { ip 10.11.1.1 }
        host v_max_srv { ip 10.11.1.2 }
        flow vlan_4095_f(vcm, vsm) { vcm -> vsm tcp syn vlan 4095 }
        capture { vlan_4095_f(v_max_cli, v_max_srv) }"#;
    assert!(parse_program(script_4095).is_ok());

    let script_4096 = r#"
        host v_hi_cli { ip 10.11.2.1 }
        host v_hi_srv { ip 10.11.2.2 }
        flow vlan_4096_f(vch, vsh) { vch -> vsh tcp syn vlan 4096 }
        capture { vlan_4096_f(v_hi_cli, v_hi_srv) }"#;
    assert_semantic_error(script_4096, "VLAN ID 4096 out of range");
}

/// Tests rejection of out-of-range DSCP values (`DSCP > 63`).
#[test]
fn test_adversarial_semantic_out_of_range_dscp() {
    let dscp_bad_script = r#"
        host dscp_c { ip 10.12.0.1 }
        host dscp_s { ip 10.12.0.2 }
        flow dscp_bad_f(dc, ds) { dc -> ds udp dscp 64 }
        capture { dscp_bad_f(dscp_c, dscp_s) }"#;
    assert_semantic_error(dscp_bad_script, "DSCP 64 out of range");
}

/// Tests rejection of out-of-range ECN values (`ECN > 3`).
#[test]
fn test_adversarial_semantic_out_of_range_ecn() {
    let ecn_bad_script = r#"
        host ecn_c { ip 10.13.0.1 }
        host ecn_s { ip 10.13.0.2 }
        flow ecn_bad_f(ec, es) { ec -> es udp ecn 4 }
        capture { ecn_bad_f(ecn_c, ecn_s) }"#;
    assert_semantic_error(ecn_bad_script, "ECN 4 out of range");
}

/// Tests rejection of out-of-range TTL values (`TTL > 255`).
#[test]
fn test_adversarial_semantic_out_of_range_ttl() {
    let ttl_bad_script = r#"
        host ttl_c { ip 10.14.0.1 }
        host ttl_s { ip 10.14.0.2 }
        flow ttl_bad_f(tc, ts) { tc -> ts udp ttl 256 }
        capture { ttl_bad_f(ttl_c, ttl_s) }"#;
    assert_semantic_error(ttl_bad_script, "TTL 256 out of range");
}

/// Tests rejection of out-of-range FLOWLABEL values (`FLOWLABEL > 0xFFFFF`) and IPv4 `flowlabel` rejection.
#[test]
fn test_adversarial_semantic_out_of_range_and_ipv4_flowlabel() {
    let fl_bad_script = r#"
        host fl_c6 { ip fe80::11 }
        host fl_s6 { ip fe80::12 }
        flow fl_bad_f(fc, fs) { fc -> fs tcp syn flowlabel 1048576 }
        capture { fl_bad_f(fl_c6, fl_s6) }"#;
    assert_semantic_error(fl_bad_script, "FLOWLABEL 1048576 out of range");

    let fl_v4_script = r#"
        host fl_v4_a { ip 10.80.4.1 }
        host fl_v4_b { ip 10.80.4.2 }
        flow flowlabel_ipv4_ignore(v4_s, v4_d) {
            v4_s -> v4_d flowlabel 99999 udp payload "v4_flowlabel"
        } capture { flowlabel_ipv4_ignore(fl_v4_a, fl_v4_b) }"#;
    let err = parse_program(fl_v4_script)
        .expect_err("flowlabel on IPv4 endpoints must fail semantic validation");
    match err {
        CompilerError::SemanticError { message, span, .. } => {
            assert_eq!(
                message,
                "Invalid L3 modifier: 'flowlabel' only applies to IPv6, not IPv4 host 'fl_v4_a'"
            );
            assert!(span.1 > 0, "SemanticError span length must be > 0");
        }
        other => panic!("Expected SemanticError, got {other:?}"),
    }
}

/// Tests rejection of out-of-range GENTRAP values (`GENTRAP > 6`).
#[test]
fn test_adversarial_semantic_out_of_range_gentrap() {
    let gt_bad_script = r#"
        host gt_c { ip 10.15.0.1 }
        host gt_s { ip 10.15.0.2 }
        flow gt_bad_f(gc, gs) { gc -> gs snmp1 gentrap 7 }
        capture { gt_bad_f(gt_c, gt_s) }"#;
    assert_semantic_error(gt_bad_script, "GENTRAP 7 out of range");
}

/// Tests rejection of duplicate `HOST` declarations.
#[test]
fn test_adversarial_semantic_duplicate_host() {
    let dup_host_script = r#"
        host my_host { ip 10.16.0.1 }
        host my_host { ip 10.16.0.2 }
        capture {}"#;
    assert_semantic_error(dup_host_script, "Duplicate host declaration: 'my_host'");
}

/// Tests rejection of duplicate `FLOW` declarations.
#[test]
fn test_adversarial_semantic_duplicate_flow() {
    let dup_flow_script = r#"
        host df_h1 { ip 10.17.0.1 }
        host df_h2 { ip 10.17.0.2 }
        flow my_flow(a, b) { a -> b udp }
        flow my_flow(x, y) { x -> y tcp syn }
        capture { my_flow(df_h1, df_h2) }"#;
    assert_semantic_error(dup_flow_script, "Duplicate flow declaration: 'my_flow'");
}

/// Tests rejection of duplicate parameters in a `FLOW` definition.
#[test]
fn test_adversarial_semantic_duplicate_flow_params() {
    let dup_param_script = r#"
        host dp_h1 { ip 10.18.0.1 }
        flow f(dup, dup) { dup -> dup udp }
        capture { f(dp_h1, dp_h1) }"#;
    assert_semantic_error(dup_param_script, "Duplicate parameter 'dup' in flow 'f'");
}

/// Tests rejection of duplicate statement modifier keys.
#[test]
fn test_adversarial_semantic_duplicate_statement_modifier_keys() {
    let script_ttl = r#"
        host dm_c1 { ip 10.19.1.1 }
        host dm_s1 { ip 10.19.1.2 }
        flow dm_f1(c1, s1) { c1 -> s1 udp ttl 10 ttl 20 }
        capture { dm_f1(dm_c1, dm_s1) }"#;
    assert_semantic_error(script_ttl, "Duplicate statement modifier 'ttl'");

    let script_vlan = r#"
        host dm_c2 { ip 10.19.2.1 }
        host dm_s2 { ip 10.19.2.2 }
        flow dm_f2(c2, s2) { c2 -> s2 udp vlan 100 vlan 200 }
        capture { dm_f2(dm_c2, dm_s2) }"#;
    assert_semantic_error(script_vlan, "Duplicate statement modifier 'vlan'");

    let script_srcport = r#"
        host dm_c3 { ip 10.19.3.1 }
        host dm_s3 { ip 10.19.3.2 }
        flow dm_f3(c3, s3) { c3 -> s3 tcp syn srcport 1000 srcport 2000 }
        capture { dm_f3(dm_c3, dm_s3) }"#;
    assert_semantic_error(script_srcport, "Duplicate statement modifier 'srcport'");
}

/// Tests rejection of duplicate TCP flags within a statement.
#[test]
fn test_adversarial_semantic_duplicate_tcp_flags() {
    let dup_flag_script = r#"
        host tf_c { ip 10.20.0.1 }
        host tf_s { ip 10.20.0.2 }
        flow tf_f(tc, ts) { tc -> ts tcp syn syn }
        capture { tf_f(tf_c, tf_s) }"#;
    assert_semantic_error(
        dup_flag_script,
        "Duplicate statement modifier: TCP flag 'syn' specified multiple times",
    );
}

/// Tests rejection when both `payload` and `hexpayload` are specified on the same statement.
#[test]
fn test_adversarial_semantic_duplicate_conflicting_payloads() {
    let both_pay_script = r#"
        host bp_c { ip 10.21.0.1 }
        host bp_s { ip 10.21.0.2 }
        flow bp_f(bc, bs) { bc -> bs udp payload "hello" hexpayload "68656c6c6f" }
        capture { bp_f(bp_c, bp_s) }"#;
    assert_semantic_error(
        both_pay_script,
        "cannot specify both 'payload' and 'hexpayload'",
    );
}

/// Tests fail-closed `ParseError` and `SemanticError` rejections of invalid cross-protocol modifiers.
#[test]
fn test_adversarial_semantic_invalid_cross_protocol_modifiers() {
    let script_udp_flags = r#"
        host xp_c1 { ip 10.22.1.1 }
        host xp_s1 { ip 10.22.1.2 }
        flow xp_f1(a1, b1) { a1 -> b1 udp syn }
        capture { xp_f1(xp_c1, xp_s1) }"#;
    assert_semantic_error(script_udp_flags, "TCP flags cannot be used with 'udp'");

    let script_udp_seq = r#"
        host xp_c2 { ip 10.22.2.1 }
        host xp_s2 { ip 10.22.2.2 }
        flow xp_f2(a2, b2) { a2 -> b2 udp seq 1000 }
        capture { xp_f2(xp_c2, xp_s2) }"#;
    assert_semantic_error(
        script_udp_seq,
        "'seq'/'acknum'/'win' cannot be used with 'udp'",
    );

    let script_udp_snmp = r#"
        host xp_c3 { ip 10.22.3.1 }
        host xp_s3 { ip 10.22.3.2 }
        flow xp_f3(a3, b3) { a3 -> b3 udp community "public" }
        capture { xp_f3(xp_c3, xp_s3) }"#;
    assert_parse_error(
        script_udp_snmp,
        "unexpected modifier 'community' for protocol 'udp'",
    );

    let script_tcp_snmp = r#"
        host xp_c4 { ip 10.22.4.1 }
        host xp_s4 { ip 10.22.4.2 }
        flow xp_f4(a4, b4) { a4 -> b4 tcp syn community "public" }
        capture { xp_f4(xp_c4, xp_s4) }"#;
    assert_parse_error(
        script_tcp_snmp,
        "unexpected modifier 'community' for protocol 'tcp'",
    );

    let script_snmp1_flags = r#"
        host xp_c5 { ip 10.22.5.1 }
        host xp_s5 { ip 10.22.5.2 }
        flow xp_f5(a5, b5) { a5 -> b5 snmp1 syn }
        capture { xp_f5(xp_c5, xp_s5) }"#;
    assert_semantic_error(script_snmp1_flags, "TCP flags cannot be used with 'snmp1'");

    let script_snmp1_usm = r#"
        host xp_c6 { ip 10.22.6.1 }
        host xp_s6 { ip 10.22.6.2 }
        flow xp_f6(a6, b6) { a6 -> b6 snmp1 user "alice" }
        capture { xp_f6(xp_c6, xp_s6) }"#;
    assert_semantic_error(
        script_snmp1_usm,
        "SNMPv3 USM fields cannot be used with 'snmp1'",
    );

    let script_snmp1_getbulk = r#"
        host xp_c7 { ip 10.22.7.1 }
        host xp_s7 { ip 10.22.7.2 }
        flow xp_f7(a7, b7) { a7 -> b7 snmp1 getbulk }
        capture { xp_f7(xp_c7, xp_s7) }"#;
    assert_semantic_error(
        script_snmp1_getbulk,
        "'getbulk', 'inform', and 'report' are not supported in 'snmp1'",
    );

    let script_snmp1_report = r#"
        host xp_c7r { ip 10.22.7.3 }
        host xp_s7r { ip 10.22.7.4 }
        flow xp_f7r(a7r, b7r) { a7r -> b7r snmp1 report }
        capture { xp_f7r(xp_c7r, xp_s7r) }"#;
    assert_semantic_error(
        script_snmp1_report,
        "'getbulk', 'inform', and 'report' are not supported in 'snmp1'",
    );

    let script_snmp2_trap = r#"
        host xp_c8 { ip 10.22.8.1 }
        host xp_s8 { ip 10.22.8.2 }
        flow xp_f8(a8, b8) { a8 -> b8 snmp2 enterprise "1.3.6.1.4.1" }
        capture { xp_f8(xp_c8, xp_s8) }"#;
    assert_semantic_error(
        script_snmp2_trap,
        "SNMPv1 trap fields cannot be used with 'snmp2'",
    );

    let script_snmp3_comm = r#"
        host xp_c9 { ip 10.22.9.1 }
        host xp_s9 { ip 10.22.9.2 }
        flow xp_f9(a9, b9) { a9 -> b9 snmp3 community "public" }
        capture { xp_f9(xp_c9, xp_s9) }"#;
    assert_semantic_error(script_snmp3_comm, "'community' cannot be used with 'snmp3'");
}

/// Verifies strict lowercase diagnostic labels and deferred per-protocol numeric width bounds.
#[test]
fn test_strict_lowercase_error_labels_and_deferred_width_bounds() {
    let dup_cases = [
        (
            "host a { mac 00:11:22:33:44:01 }\nhost b { mac 00:11:22:33:44:02 }\ncapture { a -> b cdp nativevlan 10 nativevlan 20 }",
            "Duplicate statement modifier 'nativevlan'",
        ),
        (
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b diameter originhost \"h1\" originhost \"h2\" }",
            "Duplicate statement modifier 'originhost'",
        ),
        (
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b ngap amfueid 1 amfueid 2 }",
            "Duplicate statement modifier 'amfueid'",
        ),
        (
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b bmp peertype 0 peertype 1 }",
            "Duplicate statement modifier 'peertype'",
        ),
    ];
    for (src, expected_msg) in dup_cases {
        let msg = parse_err_string(src);
        assert!(msg.contains(expected_msg), "for `{src}`, got `{msg}`");
        assert!(
            !msg.contains('_') && !msg.contains("kw"),
            "leaked raw key: `{msg}`"
        );
    }

    let ok_wide = "\
host a { ip 10.0.0.1 }
host b { ip 10.0.0.2 }
capture {
    a -> b stun bindingrequest txid 70000
    a -> b turn allocate txid 70000
    a -> b mgcp crcx txid 70000
    a -> b smb negotiate status 70000 sessionid 0x0001000000000001
    a -> b ethernetip listidentity status 70000
    a -> b dcerpc fault status 70000
    a -> b memcached get flags 70000
    a -> b mongodb query flags 70000
    a -> b ntlm negotiate flags 70000
    a -> b quic initial version 70000
    a -> b sccp register version 70000
    a -> b opcua msgtype \"MSG\" seqnum 70000 reqid 70000
    a -> b mongodb query reqid 70000
    a -> b ipmi ping seqnum 70000
    a -> b twamp sender seqnum 70000
    a -> b gtpc echorequest seqnum 70000
    a -> b pfcp heartbeatrequest seqnum 70000 recovery 70000
    a -> b rtcp sr seqnum 70000
    a -> b ngap initialuemessage tac 0xFFFFFF
    a -> b s1ap initialuemessage tac 65535
    a -> b nsh ttl 63
}
";
    assert_eq!(compile_frames(ok_wide).len(), 21);

    let out_of_range_cases = [
        ("a -> b dns query txid 65536", "txid 65536 out of range"),
        ("a -> b mdns query txid 65536", "txid 65536 out of range"),
        (
            "a -> b modbus readcoils txid 65536",
            "txid 65536 out of range",
        ),
        ("a -> b doh query txid 65536", "txid 65536 out of range"),
        ("a -> b hartip init txid 65536", "txid 65536 out of range"),
        ("a -> b http get status 65536", "status 65536 out of range"),
        (
            "a -> b sip invite status 65536",
            "status 65536 out of range",
        ),
        (
            "a -> b rtsp options status 65536",
            "status 65536 out of range",
        ),
        (
            "a -> b doh response status 65536",
            "status 65536 out of range",
        ),
        ("a -> b mgcp crcx status 65536", "status 65536 out of range"),
        (
            "a -> b nvmetcp response status 65536",
            "status 65536 out of range",
        ),
        (
            "a -> b gesrtp response status 65536",
            "status 65536 out of range",
        ),
        (
            "a -> b iscsi response status 256",
            "status 256 out of range",
        ),
        ("a -> b ipmi response status 256", "status 256 out of range"),
        (
            "a -> b twamp reflector status 256",
            "status 256 out of range",
        ),
        ("a -> b stp flags 256", "flags 256 out of range"),
        ("a -> b ikev2 flags 256", "flags 256 out of range"),
        ("a -> b tacacs authen flags 256", "flags 256 out of range"),
        ("a -> b s7commplus flags 256", "flags 256 out of range"),
        ("a -> b iscsi nop flags 256", "flags 256 out of range"),
        ("a -> b nvmetcp read flags 256", "flags 256 out of range"),
        ("a -> b tns connect flags 65536", "flags 65536 out of range"),
        (
            "a -> b modbus writesinglecoil value 65536",
            "value 65536 out of range",
        ),
        ("a -> b fins write value 65536", "value 65536 out of range"),
        (
            "a -> b melsec write value 65536",
            "value 65536 out of range",
        ),
        ("a -> b c1222 write value 65536", "value 65536 out of range"),
        ("a -> b ipmi ping version 256", "version 256 out of range"),
        (
            "a -> b tns connect version 65536",
            "version 65536 out of range",
        ),
        (
            "a -> b gesrtp read seqnum 65536",
            "seqnum 65536 out of range",
        ),
        ("a -> b h323 grq seqnum 65536", "seqnum 65536 out of range"),
        (
            "a -> b nvmetcp read reqid 65536",
            "reqid 65536 out of range",
        ),
        (
            "a -> b gtpc echorequest recovery 256",
            "recovery 256 out of range",
        ),
        ("a -> b ipmi request lun 256", "lun 256 out of range"),
        ("a -> b iscsi read lun 65536", "lun 65536 out of range"),
        (
            "a -> b s1ap initialuemessage tac 65536",
            "tac 65536 out of range",
        ),
        (
            "a -> b ngap initialuemessage tac 16777216",
            "tac 16777216 out of range",
        ),
        (
            "a -> b tacacs authen sessionid 4294967296",
            "sessionid 4294967296 out of range",
        ),
        (
            "a -> b ipmi ping sessionid 4294967296",
            "sessionid 4294967296 out of range",
        ),
        (
            "a -> b netconf hello sessionid 4294967296",
            "sessionid 4294967296 out of range",
        ),
        (
            "a -> b s7commplus sessionid 4294967296",
            "sessionid 4294967296 out of range",
        ),
        ("a -> b nsh ttl 64", "NSH ttl 64 out of range (0..=63)"),
    ];
    for (stmt, expected) in out_of_range_cases {
        let full =
            format!("host a {{ ip 10.0.0.1 }}\nhost b {{ ip 10.0.0.2 }}\ncapture {{ {stmt} }}");
        let msg = parse_err_string(&full);
        assert!(
            msg.contains(expected),
            "for `{stmt}`, expected `{expected}`, got `{msg}`"
        );
        assert!(!msg.contains('_'), "unexpected underscore in error `{msg}`");
    }

    let bad_srv6 = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b srv6 }";
    assert!(parse_err_string(bad_srv6).contains("requires IPv6 endpoints"));

    let l2_mac_ok = "\
host sw1 { mac 00:11:22:33:44:01 }
host sw2 { mac 00:11:22:33:44:02 }
capture {
    sw1 -> sw2 profinet
    sw1 -> sw2 ethercat
}
";
    assert_eq!(compile_frames(l2_mac_ok).len(), 2);

    for bad_ot_udp in [
        "host sw1 { mac 00:11:22:33:44:01 }\nhost sw2 { mac 00:11:22:33:44:02 }\ncapture { sw1 -> sw2 profinet transport udp }",
        "host sw1 { mac 00:11:22:33:44:01 }\nhost sw2 { mac 00:11:22:33:44:02 }\ncapture { sw1 -> sw2 ethercat transport udp }",
    ] {
        assert!(parse_err_string(bad_ot_udp).contains("requires an 'ip <address>'"));
    }
}

/// Verifies semantic rejection bounds for Waves 2-4 L2, L3, and L7 protocols.
#[test]
fn test_waves2_4_negative_semantic_validation() {
    let base_ip = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\n";
    let base_mac = "host a { mac 00:11:22:33:44:01 }\nhost b { mac 00:11:22:33:44:02 }\n";

    assert_rejected_with(
        &format!("{base_mac}capture {{ a -> b hsr pathid 16 }}"),
        "15",
    );
    assert_rejected_with(&format!("{base_mac}capture {{ a -> b hsr netid 8 }}"), "7");
    assert_rejected_with(
        &format!("{base_mac}capture {{ a -> b sercosiii phase 5 }}"),
        "4",
    );
    assert_rejected_with(
        &format!("{base_mac}capture {{ a -> b fcoe did 0x1000000 }}"),
        "did",
    );
    assert_rejected_with(
        &format!("{base_mac}capture {{ a -> b fip vlanid 4096 }}"),
        "4095",
    );
    assert_rejected_with(
        &format!("{base_ip}capture {{ a -> b rtps guidprefix \"01020304\" }}"),
        "12 bytes",
    );
    assert_rejected_with(
        &format!("{base_ip}capture {{ a -> b asterix cat 256 }}"),
        "255",
    );
    assert_rejected_with(
        &format!("{base_ip}capture {{ a -> b dlms invokeid 300 }}"),
        "255",
    );
    assert_rejected_with(&format!("{base_mac}capture {{ a -> b rgoose }}"), "require");
    assert_rejected_with(
        &format!("{base_ip}capture {{ a -> b m3ua transport tcp }}"),
        "transport",
    );
    assert_rejected_with(
        &format!("{base_ip}capture {{ a -> b srt syn }}"),
        "TCP flags",
    );
    assert_rejected_with(
        &format!("{base_ip}capture {{ a -> b collectd hostname \"a\" hostname \"b\" }}"),
        "Duplicate",
    );
}

// ============================================================================
// 5. Former Linguist Sample Programs (Regression Coverage)
// ============================================================================

/// Regression-tests both former Linguist `.frasm` samples (enterprise dual-stack TLS 1.3 + HTTP +
/// SNMPv3 USM, and industrial OT Modbus + DNP3 + S7comm + OPC UA over QinQ/MPLS).
#[test]
fn test_former_linguist_sample_programs_parse_validate_and_compile() {
    let enterprise_snmpv3_and_tls = r#"// FrameAssembly (.frasm) Sample 1: Enterprise Dual-Stack TLS 1.3, HTTP/1.1 & Encrypted SNMPv3 USM
// Media Type: text/vnd.frameassembly
// Specification: https://frameassembly-lang.dev/docs

host branch_client_v4 { ip 10.40.10.15 mac 00:1a:2b:40:10:0f }
host app_gateway_v4   { ip 10.40.10.80 mac 00:1a:2b:40:10:50 }
host branch_client_v6 { ip 2001:db8:40:10::15 mac 00-1A-2B-40-60-0F }
host app_gateway_v6   { ip 2001:db8:40:10::80 mac 001a.2b40.6050 }
host nms_receiver     { ip 10.40.99.200 mac 00:50:56:99:00:c8 }

// Dual-stack TCP 3-way handshake, TLS 1.3 negotiation, and HTTP health check
flow enterprise_web_transaction(client, gateway) {
    client -> gateway vlan 140 pcp 3 dscp 26 tcp syn srcport 53100 dstport 443 win 65535 mss 1460 sackperm wait 1ms
    client <- gateway vlan 140 pcp 3 dscp 26 tcp syn ack win 65535 mss 1460 sackperm wait 1ms
    client -> gateway vlan 140 pcp 3 dscp 26 tcp ack wait 1ms
    client -> gateway vlan 140 pcp 3 dscp 26 tls clienthello sni "portal.corp.example.com" ciphersuite 4865 alpn "h2" wait 3ms
    client <- gateway vlan 140 pcp 3 dscp 26 tls serverhello ciphersuite 4865 alpn "h2" wait 2ms
    client -> gateway vlan 140 http get uri "/api/v1/health" hosthdr "portal.corp.example.com" wait 4ms
    client <- gateway vlan 140 http status 200 reason "OK" contenttype "application/json" body "{\"ok\":true}" wait 2ms
}

// RFC 3414 / 3826 / 7860 SNMPv3 USM authPriv (HMAC-SHA256 + AES-128) trap notification
flow snmpv3_security_alert(gateway, nms) {
    gateway -> nms vlan 99 dscp 48 snmp3 trap user "noc_secops" engineid "80001f888010401050" engineboots 12 enginetime 86400 auth sha256 "NocAuthPass2026!" priv aes "NocPrivPass2026!" reqid 4001 oid 1.3.6.1.6.3.1.1.5.4 varbind 1.3.6.1.2.1.1.5.0 string "app-gw-01.corp" varbind 1.3.6.1.2.1.2.2.1.8.1 int 1 wait 5ms
}

capture {
    enterprise_web_transaction(branch_client_v4, app_gateway_v4)
    enterprise_web_transaction(branch_client_v6, app_gateway_v6)
    snmpv3_security_alert(app_gateway_v4, nms_receiver)
}"#;

    let industrial_ot_modbus_dnp3 = r#"// FrameAssembly (.frasm) Sample 2: Industrial OT / SCADA Conduit Verification (Modbus, DNP3, S7comm, OPC UA)
// Media Type: text/vnd.frameassembly
// Specification: https://frameassembly-lang.dev/docs

host scada_hmi      { ip 192.168.110.10 mac 00:1b:21:b0:00:10 }
host substation_plc { ip 192.168.110.50 mac 00:0e:8c:b0:00:50 }

// Purdue Level 2 HMI to Level 1 PLC polling across 802.1ad QinQ and MPLS transport
flow industrial_conduit_audit(hmi, plc) {
    // Explicit TCP 3-way handshake on Modbus TCP port 502
    hmi -> plc vlan 110 pcp 5 dscp 46 tcp syn srcport 54502 dstport 502 win 64240 mss 1460 wait 1ms
    hmi <- plc vlan 110 pcp 5 dscp 46 tcp syn ack win 64240 mss 1460 wait 1ms
    hmi -> plc vlan 110 pcp 5 dscp 46 tcp ack wait 1ms

    // Modbus TCP Function 0x03 (Read Holding Registers) request and response
    hmi -> plc vlan 110 pcp 5 dscp 46 modbus readholdingregisters txid 101 unitid 1 addr 40001 count 4 wait 3ms
    hmi <- plc vlan 110 pcp 5 dscp 46 modbus readholdingregisters txid 101 unitid 1 count 4 value 1500 isresponse wait 3ms

    // IEEE 1815 DNP3 Class 0 integrity poll with automatic CRC-16 calculation
    hmi -> plc qinq 2100 innervlan 110 mpls 24000 exp 5 bos 1 mplsttl 64 dnp3 read src 1 dst 10 seq 1 group 60 variation 1 wait 4ms

    // Siemens S7comm communication setup and OPC UA Binary Hello handshake
    hmi -> plc vlan 110 s7comm setupcomm rosctr "job" pduref 201 wait 2ms
    hmi -> plc vlan 110 opcua msgtype "hel" chunktype "f" endpointurl "opc.tcp://192.168.110.50:4840" wait 2ms
}

capture {
    industrial_conduit_audit(scada_hmi, substation_plc)
}"#;

    for (name, src, expected_frames) in [
        (
            "enterprise_snmpv3_and_tls",
            enterprise_snmpv3_and_tls,
            15usize,
        ),
        (
            "industrial_ot_modbus_dnp3",
            industrial_ot_modbus_dnp3,
            8usize,
        ),
    ] {
        assert!(
            !src.to_ascii_lowercase().contains("loop "),
            "Sample {name} must not use removed loop syntax"
        );
        let prog = parse_program(src).unwrap_or_else(|e| panic!("Failed to parse {name}: {e:?}"));
        validate_semantics(&prog, src)
            .unwrap_or_else(|e| panic!("Failed semantics in {name}: {e:?}"));
        let frames =
            compile_program(&prog).unwrap_or_else(|e| panic!("Failed compilation in {name}: {e}"));
        assert_eq!(
            frames.len(),
            expected_frames,
            "frame count mismatch in {name}"
        );
    }
}

/// Verifies `O(V + E)` memoized semantic validation on a 30-level diamond `flow` DAG (`2^30`
/// logical paths) and static rejection when emitted frames exceed the `100,000`-frame ceiling.
#[test]
fn test_diamond_flow_dag_memoized_linear_validation_and_frame_cap() {
    let mut dag_src = String::from(
        "host h1 { ip 10.0.0.1 mac 00:11:22:33:44:01 }\n\
         host h2 { ip 10.0.0.2 mac 00:11:22:33:44:02 }\n\
         flow f0(a, b) {}\n",
    );
    for lvl in 1..=30 {
        let prev = lvl - 1;
        dag_src.push_str(&format!(
            "flow f{lvl}(a, b) {{ f{prev}(a, b)\n f{prev}(b, a) }}\n"
        ));
    }
    dag_src.push_str("capture { f30(h1, h2) }\n");

    let t0 = std::time::Instant::now();
    let prog = parse_program(&dag_src).expect("30-level diamond DAG must parse");
    validate_semantics(&prog, &dag_src)
        .expect("30-level empty diamond DAG must validate in O(V+E)");
    assert!(
        t0.elapsed() < std::time::Duration::from_secs(2),
        "30-level diamond DAG validation took {:?} (expected linear memoized time)",
        t0.elapsed()
    );

    let mut over_cap_src = String::from(
        "host h1 { ip 10.0.0.1 mac 00:11:22:33:44:01 }\n\
         host h2 { ip 10.0.0.2 mac 00:11:22:33:44:02 }\n\
         flow f0(a, b) { a -> b icmp }\n",
    );
    for lvl in 1..=17 {
        let prev = lvl - 1;
        over_cap_src.push_str(&format!(
            "flow f{lvl}(a, b) {{ f{prev}(a, b)\n f{prev}(b, a) }}\n"
        ));
    }
    over_cap_src.push_str("capture { f17(h1, h2) }\n");
    assert!(
        matches!(
            parse_program(&over_cap_src),
            Err(CompilerError::SemanticError { .. })
        ),
        "2^17 (131,072 > 100,000) emitted frames must fail static semantic validation"
    );
}

/// Verifies unrecognized trailing or standalone statement tokens fail closed (`ErrMode::Cut`)
/// instead of silently stopping and synthesizing a phantom `TCP SYN`.
#[test]
fn test_unrecognized_statement_tokens_fail_closed_without_phantom_tcp_syn() {
    for bad_stmt in ["c -> s \"hello\"", "c -> s vlan 100 bogus", "c -> s 12345"] {
        let src = format!(
            "host c {{ ip 10.0.0.1 }}\nhost s {{ ip 10.0.0.2 }}\ncapture {{ {bad_stmt} }}\n"
        );
        assert!(
            parse_program(&src).is_err(),
            "Expected fail-closed parse error on '{bad_stmt}'"
        );
    }
}
