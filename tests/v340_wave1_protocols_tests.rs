//! Comprehensive v3.4.0 Wave 1 protocol integration, wire-header, packet-ladder, validation,
//! and reverse round-trip test suite across all 15 net-new protocols (`cfm`, `eigrp`, `pcep`,
//! `nhrp`, `babel`, `capwap`, `openvpn`, `dccp`, `udplite`, `zabbix`, `dtls`, `icap`, `ocsp`,
//! `portmap`, `bittorrent`), universal `transport dccp` and `transport udplite` L7 encapsulation,
//! and all 3 Wave 1 upgrades (`tcp` `tcpao`/`mptcp`, `bfd sbfd`, and `twamp stamp`).
//!
//! Every test validates strict-lowercase `.frasm` parsing, semantic validation, wire byte layout,
//! [`frameassembly::inspect::format_packet_ladder`] terminal output, classic `.pcap` and
//! nanosecond `.pcapng` serialization, [`frameassembly::reverse::reverse_pcap_bytes`] and
//! [`frameassembly::reverse::reverse_pcap_file`] round-tripping, and byte-identical recompilation.

/// Enclosing test module scoped to Rust `1.100.0` Clippy MSRV for [`core::mem::DropGuard`].
#[clippy::msrv = "1.100.0"]
mod suite {
    use std::fs;
    use std::mem::DropGuard;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use frameassembly::backend::compile_program;
    use frameassembly::inspect::{format_packet_ladder, inspect_frame};
    use frameassembly::packet::internet_checksum;
    use frameassembly::parser::{parse_program, validate_semantics};
    use frameassembly::pcap::{serialize_classic_pcap, serialize_pcapng, write_capture_file};
    use frameassembly::reverse::{reverse_pcap_bytes, reverse_pcap_file};

    /// Removes a temporary capture path when the owning [`DropGuard`] goes out of scope.
    fn remove_temp_path(path: PathBuf) {
        let _ = fs::remove_file(&path);
    }

    /// Allocates a unique path in `std::env::temp_dir()` protected by a [`DropGuard`].
    fn guarded_temp_path(ext: &str) -> DropGuard<PathBuf, fn(PathBuf)> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "frameassembly_v340_w1_{}_{}.{}",
            std::process::id(),
            seq,
            ext
        ));
        DropGuard::new(path, remove_temp_path)
    }

    /// Parses, validates, compiles `src`, and renders both wire-inferred and AST-tagged packet ladders.
    fn compile_with_ladders(src: &str) -> (Vec<(Vec<u8>, u64)>, String, String) {
        let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e:?}\n{src}"));
        validate_semantics(&prog, src)
            .unwrap_or_else(|e| panic!("semantic check failed: {e:?}\n{src}"));
        let frames =
            compile_program(&prog).unwrap_or_else(|e| panic!("compile failed: {e}\n{src}"));
        assert!(!frames.is_empty(), "program emitted zero frames:\n{src}");
        let wire_ladder = format_packet_ladder(&frames, &[]);
        let ast_ladder = format_packet_ladder(&frames, &prog.emitted_protocols());
        (frames, wire_ladder, ast_ladder)
    }

    /// Compiles `src`, round-trips through both classic PCAP and PCAPNG via `reverse_pcap_bytes`,
    /// verifies zero fallback comments or unexpected `hexpayload`, and checks byte-identical recompilation.
    fn assert_pcap_and_pcapng_roundtrip(
        label: &str,
        src: &str,
        allow_hexpayload: bool,
        check_exact_bytes: bool,
    ) -> String {
        let prog =
            parse_program(src).unwrap_or_else(|e| panic!("[{label}] parse failed: {e:?}\n{src}"));
        validate_semantics(&prog, src)
            .unwrap_or_else(|e| panic!("[{label}] semantic check failed: {e:?}\n{src}"));
        let orig_frames = compile_program(&prog)
            .unwrap_or_else(|e| panic!("[{label}] compile failed: {e}\n{src}"));

        let pcap = serialize_classic_pcap(&orig_frames)
            .unwrap_or_else(|e| panic!("[{label}] serialize_classic_pcap failed: {e}"));
        let pcapng = serialize_pcapng(&orig_frames)
            .unwrap_or_else(|e| panic!("[{label}] serialize_pcapng failed: {e}"));
        assert_eq!(pcapng[0..4].as_array::<4>(), Some(&[0x0A, 0x0D, 0x0D, 0x0A]));

        let mut first_fasm = String::new();
        for (fmt_name, cap_bytes) in [("pcap", pcap), ("pcapng", pcapng)] {
            let rev = reverse_pcap_bytes(&cap_bytes).unwrap_or_else(|e| {
                panic!("[{label}/{fmt_name}] reverse_pcap_bytes failed: {e}")
            });
            assert_eq!(
                rev.packet_count,
                orig_frames.len(),
                "[{label}/{fmt_name}] packet count mismatch"
            );
            assert!(
                !rev.fasm.contains("// ["),
                "[{label}/{fmt_name}] unexpected reverse fallback comment:\n{}",
                rev.fasm
            );
            if !allow_hexpayload {
                assert!(
                    !rev.fasm.contains("hexpayload"),
                    "[{label}/{fmt_name}] unexpected hexpayload step-down:\n{}",
                    rev.fasm
                );
            }

            let reprog = parse_program(&rev.fasm).unwrap_or_else(|e| {
                panic!("[{label}/{fmt_name}] re-parse failed: {e:?}\n{}", rev.fasm)
            });
            validate_semantics(&reprog, &rev.fasm).unwrap_or_else(|e| {
                panic!("[{label}/{fmt_name}] re-validate failed: {e:?}\n{}", rev.fasm)
            });
            let reframes = compile_program(&reprog).unwrap_or_else(|e| {
                panic!("[{label}/{fmt_name}] re-compile failed: {e}\n{}", rev.fasm)
            });
            assert_eq!(
                orig_frames.len(),
                reframes.len(),
                "[{label}/{fmt_name}] recompiled frame count mismatch"
            );
            if check_exact_bytes {
                let orig_t0 = orig_frames[0].1;
                let re_t0 = reframes[0].1;
                for (idx, ((ob, ot), (rb, rt))) in
                    orig_frames.iter().zip(reframes.iter()).enumerate()
                {
                    assert_eq!(
                        ob,
                        rb,
                        "[{label}/{fmt_name}] wire bytes mismatch at frame {idx}\n--- FASM ---\n{}",
                        rev.fasm
                    );
                    assert_eq!(
                        ot.saturating_sub(orig_t0),
                        rt.saturating_sub(re_t0),
                        "[{label}/{fmt_name}] timestamp delta mismatch at frame {idx}"
                    );
                }
            }
            if first_fasm.is_empty() {
                first_fasm = rev.fasm;
            }
        }
        first_fasm
    }

    /// Extracts `(ip_proto, ttl, l3_payload)` from an Ethernet II + IPv4 frame.
    fn ipv4_l3_parts(frame: &[u8]) -> (u8, u8, &[u8]) {
        assert_eq!(frame[12..14].as_array::<2>(), Some(&[0x08, 0x00]));
        let ihl = usize::from(frame[14] & 0x0F) * 4;
        assert!(ihl >= 20 && 14 + ihl <= frame.len());
        (frame[23], frame[22], &frame[14 + ihl..])
    }

    /// Extracts `(next_hdr, hop_limit, l3_payload)` from an Ethernet II + IPv6 frame (no ext headers).
    fn ipv6_l3_parts(frame: &[u8]) -> (u8, u8, &[u8]) {
        assert_eq!(frame[12..14].as_array::<2>(), Some(&[0x86, 0xDD]));
        assert!(frame.len() >= 54);
        (frame[20], frame[21], &frame[54..])
    }

    /// Extracts `(sport, dport, l7_payload)` from an IPv4 UDP frame.
    fn ipv4_udp_parts(frame: &[u8]) -> (u16, u16, &[u8]) {
        let (proto, _ttl, l4) = ipv4_l3_parts(frame);
        assert_eq!(proto, 17, "expected IPv4 UDP protocol 17");
        (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
            &l4[8..],
        )
    }

    /// Extracts `(sport, dport, l7_payload)` from an IPv4 TCP frame (accounting for Data Offset).
    fn ipv4_tcp_parts(frame: &[u8]) -> (u16, u16, &[u8]) {
        let (proto, _ttl, l4) = ipv4_l3_parts(frame);
        assert_eq!(proto, 6, "expected IPv4 TCP protocol 6");
        let hdr_len = usize::from(l4[12] >> 4) * 4;
        assert!(hdr_len >= 20 && hdr_len <= l4.len());
        (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
            &l4[hdr_len..],
        )
    }

    /// Parses and asserts that `src` fails compilation/validation with an error containing `needle`.
    fn assert_rejected_with(src: &str, needle: &str) {
        let err = match parse_program(src) {
            Ok(prog) => validate_semantics(&prog, src)
                .expect_err("expected semantic rejection")
                .to_string(),
            Err(e) => e.to_string(),
        };
        assert!(
            err.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()),
            "expected error containing {needle:?}, got: {err}"
        );
    }

    // ========================================================================
    // 1. Net-New L2 (`cfm`) & L3 (`eigrp`, `pcep`, `nhrp`, `babel`, `capwap`, `openvpn`)
    // ========================================================================

    /// Verifies `cfm` (MAC-only L2), `eigrp`, `pcep`, `nhrp` (GRE `0x2001` and `directip` IP `54`),
    /// `babel`, `capwap` (`5246`/`5247`), and `openvpn` (UDP/TCP `1194`) wire synthesis, packet
    /// ladder formatting, and PCAP/PCAPNG roundtrips across IPv4 and IPv6.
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
        assert_eq!(&cfm_frames[0].0[0..6], &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x30]);
        assert_eq!(cfm_frames[0].0[12..14].as_array::<2>(), Some(&[0x89, 0x02]));
        assert_eq!(cfm_frames[0].0.len(), 14 + 75); // 75B CCM PDU + End TLV 0x00
        assert_eq!(cfm_frames[1].0[14] >> 5, 4);
        assert_eq!(cfm_frames[1].0[15], 1); // CCM opcode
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

        // EIGRP: IP proto 88, TTL 2, RFC 1071 checksum == 0
        let (p_eigrp, ttl_eigrp, b_eigrp) = ipv4_l3_parts(&l3_frames[0].0);
        assert_eq!((p_eigrp, ttl_eigrp, b_eigrp[0], b_eigrp[1]), (88, 2, 2, 5));
        assert_eq!(internet_checksum(&[b_eigrp]), 0);

        // PCEP: TCP 4189, common header version 1 (0x20), exact BE u16 length
        let (sp_pcep, dp_pcep, b_pcep) = ipv4_tcp_parts(&l3_frames[3].0);
        assert_eq!(dp_pcep, 4189);
        assert_ne!(sp_pcep, 0);
        assert_eq!((b_pcep[0], b_pcep[1]), (0x20, 1));
        assert_eq!(usize::from(u16::from_be_bytes([b_pcep[2], b_pcep[3]])), b_pcep.len());

        // NHRP default GRE 0x2001 (IP 47) vs `nhrp directip` (IP 54)
        let (p_nhrp_gre, _, b_nhrp_gre) = ipv4_l3_parts(&l3_frames[12].0);
        assert_eq!(p_nhrp_gre, 47);
        assert_eq!(b_nhrp_gre[0..4].as_array::<4>(), Some(&[0x00, 0x00, 0x20, 0x01]));
        assert_eq!(internet_checksum(&[&b_nhrp_gre[4..]]), 0);

        let (p_nhrp_dir, _, b_nhrp_dir) = ipv4_l3_parts(&l3_frames[15].0);
        assert_eq!(p_nhrp_dir, 54);
        assert_eq!(b_nhrp_dir[16], 1); // NHRP Version 1
        assert_eq!(internet_checksum(&[b_nhrp_dir]), 0);

        // Babel: UDP 6696, TTL 1, [42, 2, body_len]
        let (p_babel, ttl_babel, _) = ipv4_l3_parts(&l3_frames[17].0);
        assert_eq!((p_babel, ttl_babel), (17, 1));
        let (_, dp_babel, b_babel) = ipv4_udp_parts(&l3_frames[17].0);
        assert_eq!((dp_babel, b_babel[0], b_babel[1]), (6696, 42, 2));

        // CAPWAP: control UDP 5246 vs data UDP 5247
        let (_, dp_cap_ctrl, b_cap_ctrl) = ipv4_udp_parts(&l3_frames[22].0);
        assert_eq!((dp_cap_ctrl, b_cap_ctrl[0]), (5246, 0));
        let (_, dp_cap_data, _) = ipv4_udp_parts(&l3_frames[24].0);
        assert_eq!(dp_cap_data, 5247);

        // OpenVPN: UDP 1194 vs TCP 1194 with 2-byte BE length prefix
        let (_, dp_ovpn_udp, b_ovpn_udp) = ipv4_udp_parts(&l3_frames[25].0);
        assert_eq!((dp_ovpn_udp, b_ovpn_udp[0] >> 3), (1194, 7));
        let (_, dp_ovpn_tcp, b_ovpn_tcp) = ipv4_tcp_parts(&l3_frames[27].0);
        assert_eq!(dp_ovpn_tcp, 1194);
        let tcp_ovpn_len = usize::from(u16::from_be_bytes([b_ovpn_tcp[0], b_ovpn_tcp[1]]));
        assert_eq!(2 + tcp_ovpn_len, b_ovpn_tcp.len());
        assert_eq!(b_ovpn_tcp[2] >> 3, 9); // P_DATA_V2

        for label in ["EIGRP", "PCEP", "NHRP", "BABEL", "CAPWAP", "OPENVPN"] {
            assert!(
                l3_wire_ladder.contains(label) && l3_ast_ladder.contains(label),
                "ladder missing {label}:\n{l3_wire_ladder}"
            );
        }
        assert!(l3_wire_ladder.contains("DMVPN GRE"));

        let rev_v4 = assert_pcap_and_pcapng_roundtrip("l3_wave1_v4", l3_v4_src, false, true);
        assert!(rev_v4.contains("nhrp directip"));
        assert!(rev_v4.contains("capwap data"));
        assert!(
            rev_v4.contains("openvpn datav2")
                && rev_v4.contains("peerid 404")
                && rev_v4.contains("transport tcp"),
            "unexpected reversed openvpn line:\n{rev_v4}"
        );

        // IPv6 verification + multicast default routing (`eigrp`, `babel`)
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

    // ========================================================================
    // 2. Layer 4 `dccp` & `udplite`, 48-bit `seq`, `coverage 12` Step-Down & Negative Checks
    // ========================================================================

    /// Verifies standalone `dccp` (all 10 packet types, 48-bit `seq > u32::MAX`), standalone
    /// `udplite`, `udplite coverage 12` non-promotion step-down, and semantic validation rejections.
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
            assert_eq!(proto, 33, "expected DCCP IP protocol 33 at frame {idx}");
            assert_eq!((l4[8] >> 1) & 0x0F, idx as u8, "unexpected DCCP type at {idx}");
            assert_eq!(l4[8] & 0x01, 1, "expected extended sequence bit X=1");
        }
        // Frame 1 carries 48-bit seq = 5_000_000_000 (0x0001_2A05_F200) at l4[10..16]
        let (_, _, l4_1) = ipv4_l3_parts(&dccp_frames[1].0);
        assert_eq!(
            &l4_1[10..16],
            &5_000_000_000u64.to_be_bytes()[2..8]
        );
        assert!(dccp_wire_ladder.contains("DCCP"));

        let rev_dccp = assert_pcap_and_pcapng_roundtrip("l4_dccp_all", dccp_src, true, true);
        assert!(rev_dccp.contains("seq 5000000000"));
        assert!(rev_dccp.contains("seq 1099511627776"));
        assert!(rev_dccp.contains("resetcode 3"));

        // UDP-Lite standalone + `coverage 12` step-down (must NOT promote to `dns` when cscov != 0)
        let dns_query_wire = {
            let dns_frames = compile_with_ladders(
                "host a { ip 10.44.1.1 }\nhost b { ip 10.44.1.2 }\ncompile { a -> b dns }\n",
            )
            .0;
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
        // Wire-inferred ladder must keep frame #3 as UDPLITE (`Cov=12`), not promote to DNS.
        assert!(ul_wire_ladder.contains("UDPLITE") && ul_wire_ladder.contains("Cov=12"));
        assert!(!ul_wire_ladder.contains("DNS"));
        assert!(ul_ast_ladder.contains("UDPLITE"));

        let rev_ul = assert_pcap_and_pcapng_roundtrip("l4_udplite_stepdown", &udplite_src, true, true);
        assert!(rev_ul.contains("coverage 12"));
        assert!(
            !rev_ul.contains("dns"),
            "udplite coverage 12 must step down as udplite rather than promoting to dns:\n{rev_ul}"
        );

        // Negative semantic validation tests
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

    // ========================================================================
    // 3. Net-New L7 (`zabbix`, `dtls`, `icap`, `ocsp`, `portmap`, `bittorrent`)
    // ========================================================================

    /// Verifies all 6 net-new Wave 1 Layer 7 protocols (`zabbix`, `dtls`, `icap`, `ocsp`,
    /// `portmap`, `bittorrent`) across modes, ports, wire headers, packet ladders, and IPv4/IPv6
    /// PCAP + PCAPNG roundtrips.
    #[test]
    fn test_wave1_l7_zabbix_dtls_icap_ocsp_portmap_bittorrent() {
        let l7_v4_src = r#"
            host c { ip 10.70.0.1 mac 00:11:22:33:44:01 }
            host s { ip 10.70.0.2 mac 00:11:22:33:44:02 }
            compile {
                c -> s zabbix request key "system.uname"
                c <- s zabbix response value "Linux"
                c -> s zabbix activechecks hostname "edge-fw-01"
                c -> s zabbix senderdata hostname "edge-fw-01" key "cpu.util" value "17"
                c -> s dtls clienthello sni "dtls.example.net" alpn "coap" cookie "aabbccdd" ciphersuite 0xc030
                c <- s dtls helloverifyrequest cookie "11223344"
                c <- s dtls serverhello alpn "coap"
                c <- s dtls certificate
                c -> s dtls finished epoch 1 seqnum 2
                c -> s dtls appdata epoch 1 seqnum 3
                c -> s dtls alert
                c -> s icap options service "avscan"
                c -> s icap reqmod uri "icap://10.70.0.2/reqmod" istag "SCAN-V2"
                c -> s icap respmod service "dlp"
                c <- s icap response status 204 istag "FA-ICAP-204"
                c -> s ocsp request serial "0a1b2c" uri "/ca/ocsp" hosthdr "ocsp.corp.local"
                c <- s ocsp response certstatus revoked serial "0a1b2c"
                c <- s ocsp response certstatus unknown
                c -> s portmap null
                c -> s portmap set prog 100003 vers 4 prot 6 port 2049
                c -> s portmap getport prog 100005 vers 3 prot 17
                c <- s portmap getport port 20048
                c -> s portmap dump transport tcp xid 0xabcdef01
                c <- s portmap dump transport tcp xid 0xabcdef01 prog 100003 vers 3 prot 6 port 2049
                c -> s bittorrent handshake infohash "aa".repeat_placeholder_avoided
            }
        "#;
        // Replace placeholder with valid 40-hex infohash & keep all 8 BitTorrent modes cleanly tested
        let l7_v4_src = l7_v4_src.replace(
            "c -> s bittorrent handshake infohash \"aa\".repeat_placeholder_avoided",
            "c -> s bittorrent handshake infohash \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" peerid \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n\
             c -> s bittorrent keepalive\n\
             c -> s bittorrent choke\n\
             c <- s bittorrent unchoke\n\
             c -> s bittorrent interested\n\
             c -> s bittorrent have pieceindex 7\n\
             c -> s bittorrent request pieceindex 7\n\
             c <- s bittorrent piece pieceindex 7 payload \"chunk-bytes\"",
        );

        let (frames, wire_ladder, ast_ladder) = compile_with_ladders(&l7_v4_src);
        assert_eq!(frames.len(), 32);

        // Zabbix 10050 (passive) vs 10051 (activechecks / senderdata)
        let (_, dp_zbx0, b_zbx0) = ipv4_tcp_parts(&frames[0].0);
        assert_eq!(dp_zbx0, 10050);
        assert!(b_zbx0.starts_with(b"ZBXD\x01"));
        assert_eq!(&b_zbx0[13..], b"system.uname\n");

        let (_, dp_zbx2, b_zbx2) = ipv4_tcp_parts(&frames[2].0);
        assert_eq!(dp_zbx2, 10051);
        assert!(String::from_utf8_lossy(&b_zbx2[13..]).contains("\"host\":\"edge-fw-01\""));

        let (_, dp_zbx3, b_zbx3) = ipv4_tcp_parts(&frames[3].0);
        assert_eq!(dp_zbx3, 10051);
        assert!(String::from_utf8_lossy(&b_zbx3[13..]).contains("\"request\":\"sender data\""));

        // DTLS UDP 4433, 0xFEFD record version, inspected as DTLS (not QUIC)
        let (_, dp_dtls, b_dtls) = ipv4_udp_parts(&frames[4].0);
        assert_eq!(dp_dtls, 4433);
        assert_eq!((b_dtls[0], b_dtls[1], b_dtls[2]), (22, 0xFE, 0xFD));
        assert_eq!(inspect_frame(&frames[4].0).protocol, "DTLS");

        // ICAP TCP 1344
        let (_, dp_icap, b_icap) = ipv4_tcp_parts(&frames[11].0);
        assert_eq!(dp_icap, 1344);
        assert!(b_icap.starts_with(b"OPTIONS icap://10.70.0.2/avscan ICAP/1.0\r\n"));

        // OCSP HTTP POST /ocsp + ASN.1 DER 0x30
        let (_, dp_ocsp, b_ocsp) = ipv4_tcp_parts(&frames[15].0);
        assert_eq!(dp_ocsp, 80);
        assert!(b_ocsp.starts_with(b"POST /ca/ocsp HTTP/1.1\r\n"));
        assert!(b_ocsp.windows(26).any(|w| w == b"application/ocsp-request\r\n"));

        // Portmap UDP 111 vs TCP 111 with 0x8000_0000 record marker
        let (_, dp_pm_udp, b_pm_udp) = ipv4_udp_parts(&frames[18].0);
        assert_eq!(dp_pm_udp, 111);
        assert_eq!(u32::from_be_bytes([b_pm_udp[12], b_pm_udp[13], b_pm_udp[14], b_pm_udp[15]]), 100_000);
        let (_, dp_pm_tcp, b_pm_tcp) = ipv4_tcp_parts(&frames[22].0);
        assert_eq!(dp_pm_tcp, 111);
        assert_eq!(b_pm_tcp[0] & 0x80, 0x80);

        // BitTorrent TCP 6881 + 68B handshake
        let (_, dp_bt, b_bt) = ipv4_tcp_parts(&frames[24].0);
        assert_eq!(dp_bt, 6881);
        assert_eq!(b_bt.len(), 68);
        assert!(b_bt.starts_with(b"\x13BitTorrent protocol"));

        for label in ["ZABBIX", "DTLS", "ICAP", "OCSP", "PORTMAP", "BITTORRENT"] {
            assert!(
                wire_ladder.contains(label) && ast_ladder.contains(label),
                "ladder missing {label}:\n{wire_ladder}"
            );
        }

        let rev_v4 = assert_pcap_and_pcapng_roundtrip("l7_wave1_v4", &l7_v4_src, false, true);
        assert!(rev_v4.contains("zabbix activechecks hostname \"edge-fw-01\""));
        assert!(rev_v4.contains("zabbix senderdata hostname \"edge-fw-01\""));
        assert!(rev_v4.contains("dtls clienthello cookie \"aabbccdd\""));
        assert!(rev_v4.contains("dtls helloverifyrequest cookie \"11223344\""));
        assert!(rev_v4.contains("icap reqmod"));
        assert!(rev_v4.contains("ocsp certstatus revoked"));
        assert!(rev_v4.contains("portmap dump xid 0xabcdef01 transport tcp"));
        assert!(rev_v4.contains("bittorrent piece pieceindex 7"));

        let l7_v6_src = r#"
            host c { ip 2001:db8:70::1 mac 00:11:22:33:44:01 }
            host s { ip 2001:db8:70::2 mac 00:11:22:33:44:02 }
            compile {
                c -> s zabbix senderdata hostname "v6-node" key "net.if.in" value "42"
                c -> s dtls clienthello sni "v6.dtls.local"
                c -> s icap options service "v6scan"
                c -> s ocsp request serial "05"
                c -> s portmap getport transport tcp
                c -> s bittorrent have pieceindex 3
            }
        "#;
        assert_pcap_and_pcapng_roundtrip("l7_wave1_v6", l7_v6_src, false, true);
    }

    // ========================================================================
    // 4. Universal `transport dccp` and `transport udplite` Across L7
    // ========================================================================

    /// Verifies universal `transport dccp` and `transport udplite` carriers across `dns`, `zabbix`,
    /// `dtls`, `portmap`, and `ngap` (wire IP protocol `33`/`136`, ladder labels, and roundtrips).
    #[test]
    fn test_universal_transport_dccp_and_udplite_across_l7_protocols() {
        let universal_src = r#"
            host c { ip 10.80.0.1 mac 00:11:22:33:44:01 }
            host s { ip 10.80.0.2 mac 00:11:22:33:44:02 }
            compile {
                c -> s dns query transport dccp txid 0x1010 qname "dccp.example" qtype "a"
                c -> s dns query transport dccp seq 42 txid 0x1011 qname "dccpseq.example" qtype "aaaa"
                c -> s dns query transport udplite txid 0x2020 qname "ulite.example" qtype "a"
                c -> s zabbix activechecks transport dccp hostname "mon-dccp"
                c -> s zabbix senderdata transport udplite hostname "mon-ul" key "k1" value "v1"
                c -> s dtls clienthello transport dccp sni "dccp.dtls.local"
                c -> s dtls serverhello transport udplite alpn "h3"
                c -> s portmap getport transport dccp prog 100003 vers 3 prot 6
                c <- s portmap getport transport udplite port 2049
                c -> s ngap initialuemessage transport dccp amfueid 10 ranueid 20
                c -> s ngap initialuemessage transport udplite amfueid 30 ranueid 40
            }
        "#;
        let (frames, wire_ladder, ast_ladder) = compile_with_ladders(universal_src);
        assert_eq!(frames.len(), 11);

        let expected_ip_protos = [33u8, 33, 136, 33, 136, 33, 136, 33, 136, 33, 136];
        for (idx, ((raw, _), expected_proto)) in frames.iter().zip(expected_ip_protos).enumerate() {
            let (proto, _, l4) = ipv4_l3_parts(raw);
            assert_eq!(proto, expected_proto, "unexpected IP proto at frame {idx}");
            if expected_proto == 33 {
                // Canonical stateless DCCP-Data carrier: Type=2, X=1, DataOffset=4 (16B), CCVal=0, CsCov=0
                assert_eq!((l4[4], l4[5], l4[8]), (4, 0, (2 << 1) | 1));
            } else {
                // Canonical L7 UDP-Lite carrier: coverage == 0 (full packet)
                assert_eq!(u16::from_be_bytes([l4[4], l4[5]]), 0);
            }
        }

        for label in ["DNS", "ZABBIX", "DTLS", "PORTMAP"] {
            assert!(
                wire_ladder.contains(label) && ast_ladder.contains(label),
                "universal carrier ladder missing {label}:\n{wire_ladder}"
            );
        }
        assert!(ast_ladder.contains("NGAP"), "AST ladder missing NGAP:\n{ast_ladder}");
        assert!(
            wire_ladder.contains("DCCP") && wire_ladder.contains("UDPLITE"),
            "wire ladder missing DCCP/UDPLITE carrier labels:\n{wire_ladder}"
        );

        let rev = assert_pcap_and_pcapng_roundtrip(
            "universal_dccp_udplite_v4",
            universal_src,
            false,
            true,
        );
        assert!(rev.contains("dns query txid 0x1010 qname \"dccp.example\" transport dccp"));
        assert!(
            rev.contains("dns query txid 0x1011 qname \"dccpseq.example\" qtype \"aaaa\" transport dccp seq 42")
        );
        assert!(rev.contains("dns query txid 0x2020 qname \"ulite.example\" transport udplite"));
        assert!(rev.contains("zabbix activechecks hostname \"mon-dccp\" transport dccp"));
        assert!(
            rev.contains("zabbix senderdata hostname \"mon-ul\" key \"k1\" value \"v1\" transport udplite")
        );
        assert!(rev.contains("dtls clienthello sni \"dccp.dtls.local\" transport dccp"));
        assert!(rev.contains("dtls serverhello alpn \"h3\" transport udplite"));
        assert!(rev.contains("portmap transport dccp"));
        assert!(rev.contains("portmap transport udplite"));
        assert!(rev.contains("ngap initialuemessage ranueid 20 transport dccp"));
        assert!(rev.contains("ngap initialuemessage ranueid 40 transport udplite"));

        // Dual-stack IPv6 universal carrier verification
        let universal_v6_src = r#"
            host c { ip 2001:db8:80::1 mac 00:11:22:33:44:01 }
            host s { ip 2001:db8:80::2 mac 00:11:22:33:44:02 }
            compile {
                c -> s dns query transport dccp qname "v6.dccp.example"
                c -> s dtls clienthello transport udplite sni "v6.ul.local"
                c -> s ngap initialuemessage transport dccp amfueid 5 ranueid 6
            }
        "#;
        let (v6_frames, _, _) = compile_with_ladders(universal_v6_src);
        assert_eq!(ipv6_l3_parts(&v6_frames[0].0).0, 33);
        assert_eq!(ipv6_l3_parts(&v6_frames[1].0).0, 136);
        assert_eq!(ipv6_l3_parts(&v6_frames[2].0).0, 33);
        assert_pcap_and_pcapng_roundtrip("universal_dccp_udplite_v6", universal_v6_src, false, true);
    }

    // ========================================================================
    // 5. Wave 1 Upgrades: `tcp` (`tcpao`, `mptcp`), `bfd sbfd`, `twamp stamp`
    // ========================================================================

    /// Verifies all 3 Wave 1 protocol upgrades (`tcp syn mptcp "" tcpao ""` + custom hex,
    /// `bfd sbfd flags 8` -> UDP `7784`, and `twamp stamp ssid 42 tlvtype 1 tlvflags 0 tlvvalue "01020304"` -> UDP `862`).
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

        // Frame 0: TCP SYN with TCP-AO Kind 29 len 16 + MPTCP Kind 30 len 12
        let (p0, _, l4_0) = ipv4_l3_parts(&frames[0].0);
        assert_eq!(p0, 6);
        let tcp_doff0 = usize::from(l4_0[12] >> 4) * 4;
        let opts0 = &l4_0[20..tcp_doff0];
        assert!(
            opts0.array_windows::<2>().any(|w| w == &[29, 16]),
            "missing default TCP-AO option (Kind 29, Len 16) in {opts0:02x?}"
        );
        assert!(
            opts0.array_windows::<2>().any(|w| w == &[30, 12]),
            "missing default MPTCP option (Kind 30, Len 12) in {opts0:02x?}"
        );

        // Frame 1: Custom hex TCP-AO (`0203aabbcc`, Kind 29 len 7) + MPTCP (`10810102030405060708`, Kind 30 len 12)
        let (_, _, l4_1) = ipv4_l3_parts(&frames[1].0);
        let tcp_doff1 = usize::from(l4_1[12] >> 4) * 4;
        let opts1 = &l4_1[20..tcp_doff1];
        assert!(opts1.windows(7).any(|w| w == [29, 7, 0x02, 0x03, 0xaa, 0xbb, 0xcc]));
        assert!(
            opts1
                .windows(12)
                .any(|w| w == [30, 12, 0x10, 0x81, 1, 2, 3, 4, 5, 6, 7, 8])
        );

        // Frame 2: BFD S-BFD -> UDP 7784, byte 0 = 0x20 (v1), byte 1 = (3 << 6) | 8 = 0xC8
        let (_, dp_bfd, b_bfd) = ipv4_udp_parts(&frames[2].0);
        assert_eq!(dp_bfd, 7784);
        assert_eq!(b_bfd.len(), 24);
        assert_eq!((b_bfd[0], b_bfd[1], b_bfd[3]), (0x20, 0xC8, 24));

        // Frame 4: TWAMP STAMP -> UDP 862, 44B base header (ssid=42 at 14..16, 28B MBZ) + 8B TLV
        let (_, dp_twamp, b_twamp) = ipv4_udp_parts(&frames[4].0);
        assert_eq!(dp_twamp, 862);
        assert_eq!(b_twamp.len(), 52);
        assert_eq!(u16::from_be_bytes([b_twamp[14], b_twamp[15]]), 42);
        assert_eq!(&b_twamp[16..44], &[0u8; 28]);
        assert_eq!(
            b_twamp[44..52].as_array::<8>(),
            Some(&[0, 1, 0, 4, 0x01, 0x02, 0x03, 0x04])
        );

        for label in ["TCP", "BFD", "TWAMP"] {
            assert!(
                wire_ladder.contains(label) && ast_ladder.contains(label),
                "upgrade ladder missing {label}:\n{wire_ladder}"
            );
        }

        let rev = assert_pcap_and_pcapng_roundtrip("wave1_upgrades", upgrades_src, false, true);
        assert!(rev.contains("tcpao \"\""));
        assert!(rev.contains("mptcp \"\""));
        assert!(rev.contains("tcpao \"0203aabbcc\""));
        assert!(rev.contains("mptcp \"10810102030405060708\""));
        assert!(rev.contains("bfd sbfd flags 8"));
        assert!(rev.contains("twamp stamp ssid 42 tlvtype 1 tlvvalue \"01020304\""));
        assert!(rev.contains("twamp stamp ssid 99 tlvflags 128 tlvtype 2 tlvvalue \"deadbeef\""));
        assert!(rev.contains("twamp reflector stamp ssid 42 tlvtype 1 tlvvalue \"0a0b\""));

        // Non-TCP statements must reject `tcpao` / `mptcp`.
        assert_rejected_with(
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udp tcpao \"0102\" }",
            "tcpao",
        );
        assert_rejected_with(
            "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b udp mptcp \"0102\" }",
            "mptcp",
        );
    }

    // ========================================================================
    // 6. Guarded Disk `.pcap` & `.pcapng` File Serialization + Reverse Roundtrip
    // ========================================================================

    /// Verifies on-disk `.pcap` and `.pcapng` file generation via [`write_capture_file`] and
    /// [`reverse_pcap_file`] using [`DropGuard`] temporary cleanup in `std::env::temp_dir()`.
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
        let prog = parse_program(src).expect("parse guarded disk test");
        validate_semantics(&prog, src).expect("validate guarded disk test");
        let frames = compile_program(&prog).expect("compile guarded disk test");

        let pcap_guard = guarded_temp_path("pcap");
        let pcapng_guard = guarded_temp_path("pcapng");

        write_capture_file(&frames, pcap_guard.to_str().expect("utf8 pcap path"))
            .expect("write classic pcap");
        write_capture_file(&frames, pcapng_guard.to_str().expect("utf8 pcapng path"))
            .expect("write pcapng");

        let pcap_bytes = fs::read(&*pcap_guard).expect("read disk pcap");
        assert!(matches!(
            pcap_bytes[0..4].as_array::<4>(),
            Some(&[0xd4, 0xc3, 0xb2, 0xa1] | &[0xa1, 0xb2, 0xc3, 0xd4])
        ));
        let pcapng_bytes = fs::read(&*pcapng_guard).expect("read disk pcapng");
        assert_eq!(pcapng_bytes[0..4].as_array::<4>(), Some(&[0x0A, 0x0D, 0x0D, 0x0A]));

        let rev_pcap = reverse_pcap_file(&*pcap_guard).expect("reverse disk pcap");
        let rev_pcapng = reverse_pcap_file(&*pcapng_guard).expect("reverse disk pcapng");
        assert_eq!(rev_pcap.packet_count, 7);
        assert_eq!(rev_pcap, rev_pcapng);
        assert!(!rev_pcap.fasm.contains("hexpayload"));
        assert!(!rev_pcap.fasm.contains("// ["));
    }
}
