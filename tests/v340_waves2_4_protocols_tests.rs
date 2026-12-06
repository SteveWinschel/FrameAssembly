//! Comprehensive v3.4.0 Waves 2-4 integration, wire-header, packet-ladder, semantic-validation,
//! universal-carrier, and reverse round-trip test suite across all 45 net-new protocols (`15` L2,
//! `2` L3, `28` L7) and 3 protocol upgrades (`socks` v4/v4a, `radius` CoA `3799`, and `amqp` v1.0).
//!
//! Every test validates strict-lowercase `.frasm` parsing, semantic validation, wire framing,
//! [`frameassembly::inspect::inspect_frame`] and [`frameassembly::inspect::format_packet_ladder`]
//! classification, classic `.pcap` and nanosecond `.pcapng` serialization with [`DropGuard`]
//! cleanup, [`frameassembly::reverse::reverse_pcap_bytes`] and [`frameassembly::reverse::reverse_pcap_file`]
//! round-tripping, and byte-identical recompilation.

/// Enclosing test module scoped to Rust `1.100.0` Clippy MSRV for [`core::mem::DropGuard`].
#[clippy::msrv = "1.100.0"]
mod suite {
    use std::fs;
    use std::mem::DropGuard;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use frameassembly::backend::compile_program;
    use frameassembly::inspect::{format_packet_ladder, inspect_frame};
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
            "frameassembly_v340_w2_4_{}_{}.{}",
            std::process::id(),
            seq,
            ext
        ));
        DropGuard::new(path, remove_temp_path)
    }

    /// Parses, validates, compiles `src`, and returns frames plus wire and AST packet ladders.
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

    /// Compiles `src`, round-trips through classic PCAP and PCAPNG via `reverse_pcap_bytes`,
    /// verifies zero unexpected `hexpayload` fallback, and asserts byte-identical recompilation.
    fn assert_pcap_and_pcapng_roundtrip(label: &str, src: &str) -> String {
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
            assert!(
                !rev.fasm.contains("hexpayload"),
                "[{label}/{fmt_name}] unexpected hexpayload fallback:\n{}",
                rev.fasm
            );

            let reprog = parse_program(&rev.fasm).unwrap_or_else(|e| {
                panic!("[{label}/{fmt_name}] re-parse failed: {e:?}\n{}", rev.fasm)
            });
            validate_semantics(&reprog, &rev.fasm).unwrap_or_else(|e| {
                panic!(
                    "[{label}/{fmt_name}] re-validate failed: {e:?}\n{}",
                    rev.fasm
                )
            });
            let reframes = compile_program(&reprog).unwrap_or_else(|e| {
                panic!(
                    "[{label}/{fmt_name}] re-compile failed: {e}\n{}",
                    rev.fasm
                )
            });
            assert_eq!(
                orig_frames.len(),
                reframes.len(),
                "[{label}/{fmt_name}] frame count mismatch"
            );
            for (i, ((ob, _), (rb, _))) in orig_frames.iter().zip(reframes.iter()).enumerate() {
                assert_eq!(
                    ob, rb,
                    "[{label}/{fmt_name}] frame #{} wire bytes mismatch\n{}",
                    i + 1,
                    rev.fasm
                );
            }
            if fmt_name == "pcapng" {
                first_fasm = rev.fasm;
            }
        }
        first_fasm
    }

    /// Asserts that `src` fails either parsing or semantic validation with an error containing `needle`.
    fn assert_rejected_with(src: &str, needle: &str) {
        let msg = match parse_program(src) {
            Err(e) => format!("{e:?}"),
            Ok(prog) => match validate_semantics(&prog, src) {
                Err(e) => format!("{e:?}"),
                Ok(()) => panic!("expected source to fail validation ({needle}):\n{src}"),
            },
        };
        assert!(
            msg.to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase()),
            "expected error mentioning `{needle}`, got `{msg}`\nsource:\n{src}"
        );
    }

    /// Extracts `(ip_proto, src_port, dst_port, l4_payload)` from an IPv4 Ethernet II frame.
    fn ipv4_transport_parts(frame: &[u8]) -> (u8, u16, u16, &[u8]) {
        assert_eq!(&frame[12..14], &[0x08, 0x00]);
        let ip = &frame[14..];
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        let proto = ip[9];
        let l4 = &ip[ihl..];
        let sp = u16::from_be_bytes([l4[0], l4[1]]);
        let dp = u16::from_be_bytes([l4[2], l4[3]]);
        let body = match proto {
            6 => {
                let doff = usize::from(l4[12] >> 4) * 4;
                &l4[doff..]
            }
            17 => &l4[8..],
            132 => &l4[12..],
            _ => l4,
        };
        (proto, sp, dp, body)
    }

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

        // EtherTypes & destination MACs for native Ethernet II L2 protocols
        assert_eq!(&frames[0].0[0..6], &[0x00, 0x11, 0x22, 0x33, 0x44, 0x02]); // HSR
        assert_eq!(&frames[0].0[12..14], &[0x89, 0x2F]);
        assert_eq!(&frames[1].0[0..6], &[0x01, 0x15, 0x4E, 0x00, 0x01, 0x00]); // PRP
        assert_eq!(&frames[1].0[12..14], &[0x88, 0xFB]);
        assert_eq!(&frames[2].0[0..6], &[0x01, 0x15, 0x4E, 0x00, 0x00, 0x01]); // MRP
        assert_eq!(&frames[2].0[12..14], &[0x88, 0xE3]);
        assert_eq!(&frames[3].0[0..6], &[0x01, 0x11, 0x1E, 0x00, 0x00, 0x01]); // EPL
        assert_eq!(&frames[3].0[12..14], &[0x88, 0xAB]);
        assert_eq!(&frames[4].0[0..6], &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E]); // SERCOS III
        assert_eq!(&frames[4].0[12..14], &[0x88, 0xCD]);
        assert_eq!(&frames[5].0[0..6], &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E]); // gPTP
        assert_eq!(&frames[5].0[12..14], &[0x88, 0xF7]);
        assert_eq!(&frames[5].0[14] & 0xF0, 0x10);
        assert_eq!(&frames[6].0[12..14], &[0xF1, 0xC1]); // R-TAG
        assert_eq!(&frames[7].0[0..6], &[0x91, 0xE0, 0xF0, 0x01, 0x00, 0x00]); // AVTP
        assert_eq!(&frames[7].0[12..14], &[0x22, 0xF0]);
        assert_eq!(&frames[8].0[0..6], &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x03]); // MKA
        assert_eq!(&frames[8].0[12..16], &[0x88, 0x8E, 0x03, 0x05]);
        assert_eq!(&frames[9].0[0..6], &[0x01, 0x80, 0xC2, 0x00, 0x00, 0x02]); // EFM OAM
        assert_eq!(&frames[9].0[12..15], &[0x88, 0x09, 0x03]);
        assert_eq!(&frames[10].0[0..6], &[0x0E, 0xFC, 0x00, 0x11, 0x22, 0x33]); // FCoE FPMA
        assert_eq!(&frames[10].0[12..14], &[0x89, 0x06]);
        assert_eq!(&frames[11].0[0..6], &[0x01, 0x10, 0x18, 0x01, 0x00, 0x01]); // FIP
        assert_eq!(&frames[11].0[12..14], &[0x89, 0x14]);

        // Cisco IEEE 802.3 LLC/SNAP (OUI 00:00:0C)
        for (idx, pid_hi, pid_lo) in [(12usize, 0x01u8, 0x11u8), (13, 0x20, 0x03), (14, 0x20, 0x04)]
        {
            assert_eq!(&frames[idx].0[0..6], &[0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC]);
            assert_eq!(
                &frames[idx].0[14..22],
                &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, pid_hi, pid_lo]
            );
        }

        let expected_labels = [
            "HSR", "PRP", "MRP", "EPL", "SERCOSIII", "GPTP", "RTAG", "AVTP", "MKA", "EFMOAM",
            "FCOE", "FIP", "UDLD", "VTP", "DTP",
        ];
        for (idx, expected) in expected_labels.iter().enumerate() {
            let summary = inspect_frame(&frames[idx].0);
            assert_eq!(summary.protocol, *expected);
            assert!(wire_ladder.contains(expected));
            assert!(ast_ladder.contains(expected));
        }

        assert_pcap_and_pcapng_roundtrip("w2_3_l2_all15", src);
    }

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
        assert_eq!((p0, dp0), (17, 3503));
        assert_eq!(&b0[0..2], &[0x00, 0x01]);

        let (p2, _, dp2, b2) = ipv4_transport_parts(&frames[2].0);
        assert_eq!((p2, dp2), (17, 3544));
        assert_eq!(&b2[0..2], &[0x00, 0x01]); // Teredo Auth indicator
        assert_eq!(&b2[13..15], &[0x00, 0x00]); // Teredo Origin indicator

        assert!(wire_ladder.contains("LSPPING") && wire_ladder.contains("TEREDO"));
        assert_pcap_and_pcapng_roundtrip("w3_l3", src);
    }

    #[test]
    fn test_wave2_4_l7_ports_wire_precedence_and_native_sctp() {
        let src = r#"
            host c { ip 10.2.0.1 mac 00:11:22:33:44:01 }
            host s { ip 10.2.0.2 mac 00:11:22:33:44:02 }
            compile {
                c -> s ams write response indexgroup 0x4020 indexoffset 12 invokeid 9 wait 1ms
                c -> s rtps heartbeat guidprefix "0102030405060708090a0b0c" seqnum 5 wait 1ms
                c -> s dlms getrequest obis "1.0.1.8.0.255" wait 1ms
                c -> s rgoose gocbref "IED1/LLN0$GO$gcb01" stnum 3 sqnum 9 wait 1ms
                c -> s pcom ascii transid 5 unitid 2 command "ID" wait 1ms
                c -> s lon config sessionid 99 wait 1ms
                c -> s asterix cat 62 sac 12 sic 34 wait 1ms
                c -> s nbss sessionreq calledname "FILESRV" callingname "WORKSTN" wait 1ms
                c -> s nbdgm directgroup dgmid 42 srcname "CLIENT1" dstname "DOMAIN" wait 1ms
                c -> s smb1 negotiate wait 1ms
                c -> s collectd hostname "node1.lab" plugin "cpu" type "gauge" gauge value "42.5" interval 10 wait 1ms
                c -> s agentx open sessionid 7 transid 8 pktid 9 wait 1ms
                c -> s kpasswd request wait 1ms
                c -> s m3ua data routingctx 7 opc 100 dpc 200 wait 1ms
                c -> s smpp submitsm srcaddr "12345" dstaddr "67890" message "hi" wait 1ms
                c -> s xnap xnsetupreq gnbid 42 mcc "310" mnc "410" wait 1ms
                c -> s f1ap f1setupreq transid 3 gnbduid 9 gnbduname "du-1" wait 1ms
                c -> s e1ap e1setupreq transid 4 gnbcuupname "cu-up-1" wait 1ms
                c -> s x2ap x2setupreq enbid 55 mcc "310" mnc "260" wait 1ms
                c -> s cql query "SELECT * FROM system.local" streamid 7 wait 1ms
                c -> s drda excsat dstport 50000 srvnam "DB2SRV" wait 1ms
                c -> s p9 treaddir tag 7 fid 3 msize 2048 wait 1ms
                c -> s isns devattrreg txid 7 iscsiname "iqn.2026-01.org.example:init1" wait 1ms
                c -> s srt ack sockid 12 seqnum 44 ts 3000 wait 1ms
                c -> s proxyproto v1 dstport 80 clientip 198.51.100.1 serverip 198.51.100.2 wait 1ms
                c -> s slp srvrqst xid 9 srvtype "service:ldap" wait 1ms
                c -> s zep ack seqnum 9 wait 1ms
                c -> s matter pbkdfparamreq exchangeid 77 msgcounter 42
            }
        "#;
        let (frames, wire_ladder, ast_ladder) = compile_with_ladders(src);
        assert_eq!(frames.len(), 28);

        let expected_l4 = [
            (6u8, 48898u16, "AMS"),
            (17, 7400, "RTPS"),
            (6, 4059, "DLMS"),
            (17, 102, "RGOOSE"),
            (6, 20256, "PCOM"),
            (17, 1628, "LON"),
            (17, 8600, "ASTERIX"),
            (6, 139, "NBSS"),
            (17, 138, "NBDGM"),
            (6, 445, "SMB1"),
            (17, 25826, "COLLECTD"),
            (6, 705, "AGENTX"),
            (17, 464, "KPASSWD"),
            (132, 2905, "M3UA"),
            (6, 2775, "SMPP"),
            (132, 38422, "XNAP"),
            (132, 38472, "F1AP"),
            (132, 38462, "E1AP"),
            (132, 36422, "X2AP"),
            (6, 9042, "CQL"),
            (6, 50000, "DRDA"),
            (6, 564, "P9"),
            (6, 3205, "ISNS"),
            (17, 4200, "SRT"),
            (6, 80, "PROXYPROTO"),
            (17, 427, "SLP"),
            (17, 17754, "ZEP"),
            (17, 5540, "MATTER"),
        ];
        for (idx, &(proto, dport, label)) in expected_l4.iter().enumerate() {
            let (ip_p, _, dp, body) = ipv4_transport_parts(&frames[idx].0);
            assert_eq!((ip_p, dp), (proto, dport), "mismatch at idx={idx} ({label})");
            if proto == 132 {
                let ppid = u32::from_be_bytes([body[12], body[13], body[14], body[15]]);
                let expected_ppid = match label {
                    "M3UA" => 3,
                    "XNAP" => 61,
                    "F1AP" => 62,
                    "E1AP" => 64,
                    "X2AP" => 27,
                    _ => unreachable!(),
                };
                assert_eq!(ppid, expected_ppid, "wrong SCTP PPID for {label}");
            }
            let summary = inspect_frame(&frames[idx].0);
            assert_eq!(summary.protocol, label, "inspect label mismatch for {label}");
            assert!(wire_ladder.contains(label) && ast_ladder.contains(label));
        }

        // Verify bare `cql query` flag alongside `cql query "..."` string
        let (cql_frames, _, _) = compile_with_ladders(
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s cql query }",
        );
        let (_, _, _, cql_body) = ipv4_transport_parts(&cql_frames[0].0);
        assert_eq!(cql_body[4], 0x07); // CQL QUERY opcode

        assert_pcap_and_pcapng_roundtrip("w2_4_l7_all28", src);
    }

    #[test]
    fn test_waves2_4_upgrades_and_transport_overrides() {
        let src = r#"
            host c { ip 10.3.0.1 mac 00:11:22:33:44:01 }
            host s { ip 10.3.0.2 mac 00:11:22:33:44:02 }
            compile {
                c -> s socks version 4 connect addr "198.51.100.7" targetport 8080 user "ops" wait 1ms
                c -> s socks version 4 connect addr "api.internal" targetport 443 user "ops" wait 1ms
                c -> s radius coarequest id 9 user "alice" nasip 10.1.1.1 wait 1ms
                c <- s radius coaack id 9 wait 1ms
                c -> s radius disconnectrequest id 10 wait 1ms
                c -> s amqp version 1 wait 1ms
                c -> s amqp version 1 heartbeat wait 1ms
                c -> s ams transport udp read wait 1ms
                c -> s dlms transport sctp aare wait 1ms
                c -> s asterix transport dccp cat 21 sac 1 sic 2 wait 1ms
                c -> s isns transport udplite scn wait 1ms
                c -> s slp transport tcp srvrqst wait 1ms
                c -> s matter transport tcp pbkdfparamreq
            }
        "#;
        let (frames, _, _) = compile_with_ladders(src);
        assert_eq!(frames.len(), 13);

        // SOCKS4 and SOCKS4a wire checks
        let (_, _, _, s4) = ipv4_transport_parts(&frames[0].0);
        assert_eq!(&s4[0..8], &[0x04, 0x01, 0x1F, 0x90, 198, 51, 100, 7]);
        let (_, _, _, s4a) = ipv4_transport_parts(&frames[1].0);
        assert_eq!(&s4a[0..8], &[0x04, 0x01, 0x01, 0xBB, 0, 0, 0, 1]);

        // RADIUS CoA / Disconnect uses UDP 3799
        assert_eq!(ipv4_transport_parts(&frames[2].0).2, 3799);
        assert_eq!(ipv4_transport_parts(&frames[3].0).1, 3799);
        assert_eq!(ipv4_transport_parts(&frames[4].0).2, 3799);

        // AMQP 1.0 header and heartbeat
        assert_eq!(ipv4_transport_parts(&frames[5].0).3, b"AMQP\x00\x01\x00\x00");
        assert_eq!(
            ipv4_transport_parts(&frames[6].0).3,
            &[0x00, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x00]
        );

        // Universal & dual TCP/UDP transport overrides
        assert_eq!(ipv4_transport_parts(&frames[7].0).0, 17); // ams transport udp
        assert_eq!(ipv4_transport_parts(&frames[8].0).0, 132); // dlms transport sctp
        assert_eq!(ipv4_transport_parts(&frames[9].0).0, 33); // asterix transport dccp
        assert_eq!(ipv4_transport_parts(&frames[10].0).0, 136); // isns transport udplite
        assert_eq!(ipv4_transport_parts(&frames[11].0).0, 6); // slp transport tcp
        assert_eq!(ipv4_transport_parts(&frames[12].0).0, 6); // matter transport tcp

        assert_pcap_and_pcapng_roundtrip("w2_4_upgrades_and_transports", src);
    }

    #[test]
    fn test_waves2_4_negative_semantic_validation() {
        let base_ip = "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\n";
        let base_mac = "host a { mac 00:11:22:33:44:01 }\nhost b { mac 00:11:22:33:44:02 }\n";

        assert_rejected_with(&format!("{base_mac}compile {{ a -> b hsr pathid 16 }}"), "15");
        assert_rejected_with(&format!("{base_mac}compile {{ a -> b hsr netid 8 }}"), "7");
        assert_rejected_with(&format!("{base_mac}compile {{ a -> b sercosiii phase 5 }}"), "4");
        assert_rejected_with(
            &format!("{base_mac}compile {{ a -> b fcoe did 0x1000000 }}"),
            "did",
        );
        assert_rejected_with(&format!("{base_mac}compile {{ a -> b fip vlanid 4096 }}"), "4095");
        assert_rejected_with(
            &format!("{base_ip}compile {{ a -> b rtps guidprefix \"01020304\" }}"),
            "12 bytes",
        );
        assert_rejected_with(&format!("{base_ip}compile {{ a -> b asterix cat 256 }}"), "255");
        assert_rejected_with(&format!("{base_ip}compile {{ a -> b dlms invokeid 300 }}"), "255");
        assert_rejected_with(
            &format!("{base_mac}compile {{ a -> b rgoose }}"),
            "require",
        );
        assert_rejected_with(
            &format!("{base_ip}compile {{ a -> b m3ua transport tcp }}"),
            "transport",
        );
        assert_rejected_with(
            &format!("{base_ip}compile {{ a -> b srt syn }}"),
            "TCP flags",
        );
        assert_rejected_with(
            &format!("{base_ip}compile {{ a -> b collectd hostname \"a\" hostname \"b\" }}"),
            "Duplicate",
        );
    }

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
        let prog = parse_program(src).expect("parse disk test");
        validate_semantics(&prog, src).expect("validate disk test");
        let frames = compile_program(&prog).expect("compile disk test");

        let pcap_guard = guarded_temp_path("pcap");
        let pcapng_guard = guarded_temp_path("pcapng");
        write_capture_file(&frames, pcap_guard.to_str().expect("utf8 pcap path"))
            .expect("write pcap");
        write_capture_file(&frames, pcapng_guard.to_str().expect("utf8 pcapng path"))
            .expect("write pcapng");

        let rev_pcap = reverse_pcap_file(&*pcap_guard).expect("reverse pcap");
        let rev_pcapng = reverse_pcap_file(&*pcapng_guard).expect("reverse pcapng");
        assert_eq!(rev_pcap.packet_count, 6);
        assert_eq!(rev_pcap, rev_pcapng);
        assert!(!rev_pcap.fasm.contains("hexpayload"));
        assert!(!rev_pcap.fasm.contains("// ["));
    }
}
