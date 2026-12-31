//! Comprehensive v4.0.0 integration tests covering `config {}`, deterministic RNG and
//! `random` bounds, 5-tier `default*` precedence, `capturestart`, `maxmtu`, `repeat` exact
//! replay (including `> 16 MiB` snapshot re-streaming fallback) vs `iterate` vs `sweep`,
//! all 14 flow datatypes + `typing static`, host `mac` aliasing, unquoted CIDR literals,
//! all 16 embedded stdlib flows (with optional `sharkd` dissection), all 9 import rules
//! (including imported-file `implicitsweep`), and confidential v4 crypto/SNMC invariants.

use std::collections::{BTreeMap, HashSet};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::{Command, Stdio};

use frameassembly::ast::StdModule;
use frameassembly::backend::{
    CompileOptions, CompiledFrame, FrameSink, compile_program_with_options,
    stream_program_with_sink,
};
use frameassembly::error::CompilerError;
use frameassembly::linker::{load_virtual_project, stdlib_module_sources};
use frameassembly::parser::{CompileLimits, parse_program};
use frameassembly::pcap::{
    LINKTYPE_LINUX_SLL2, analyze_capture_header, serialize_pcapng_with_linktypes,
};
use frameassembly::reverse::confidential::{
    ConfidentialOptions, apply_confidential_redaction, scan_confidential_inventory,
};
use frameassembly::reverse::reverse_pcap_bytes;
use miette::Diagnostic as _;

/// Compiled frame list paired with `(host_name, resolved_ip)` metadata.
type CompileOutput = (Vec<CompiledFrame>, Vec<(String, IpAddr)>);

/// Compiles `src` under `CompileOptions` using `load_virtual_project` so `use` works cleanly.
fn compile_virtual_with_options(src: &str, opts: CompileOptions) -> Result<CompileOutput, String> {
    let empty = BTreeMap::new();
    let proj = load_virtual_project("main.frasm", src, &empty, false, opts.limits)
        .map_err(|err| format!("{err}"))?;
    proj.with_program(|prog| compile_program_with_options(prog, opts))
        .map_err(|err| format!("{err}"))?
}

/// Tests `randomseed` determinism, fresh-seed divergence, `random` bounds, `randomip` usable host
/// rules (including `/31` and non-zero host-bit Quick Fix), `capturestart`, and `maxmtu`.
#[test]
fn test_v4_config_rng_bounds_capturestart_and_maxmtu() {
    let seeded_src = r#"
        config {
            randomseed 12345
            randomip 10.42.0.0/24
            randomwait 25ms
            randompayloadlength 20
            capturestart 4294967295
        }
        host c { ipv4 random mac random }
        host s { ipv4 random mac random }
        compile {
            c -> s udp payload random wait random
            c -> s tcp syn ttl random win random
        }
    "#;
    let opts = CompileOptions {
        seed_override: None,
        limits: CompileLimits::WASM,
    };
    let (f1, h1) = compile_virtual_with_options(seeded_src, opts).unwrap();
    let (f2, h2) = compile_virtual_with_options(seeded_src, opts).unwrap();
    assert_eq!(f1, f2);
    assert_eq!(h1, h2);
    // Usable `/24` hosts exclude `.0` and `.255`.
    for (_, ip) in &h1 {
        let IpAddr::V4(v4) = *ip else {
            panic!("expected IPv4 host");
        };
        let last = v4.octets()[3];
        assert!(
            (1..=254).contains(&last),
            "unexpected network/broadcast IP {v4}"
        );
    }
    assert_ne!(h1[0].1, h1[1].1);
    assert_eq!(f1[0].timestamp_ns, u64::from(u32::MAX) * 1_000_000_000);
    assert_eq!(f1[0].data.len(), 14 + 20 + 8 + 20);
    let delta_ns = f1[1].timestamp_ns - f1[0].timestamp_ns;
    assert!(
        delta_ns <= 25_000_000,
        "randomwait exceeded 25ms: {delta_ns}"
    );
    let ttl = f1[1].data[22];
    let win = u16::from_be_bytes([f1[1].data[48], f1[1].data[49]]);
    assert!(ttl >= 1, "random ttl must be in 1..=255");
    assert!(win >= 1, "random win must be in 1..=65535");

    // Different seed overrides produce distinct randomized output when `randomseed` is omitted.
    let unseeded_src = r#"
        config { randomip 10.42.0.0/24 }
        host c { ipv4 random mac random }
        host s { ipv4 10.42.0.10 }
        compile { c -> s udp payload random }
    "#;
    let (a, _) = compile_virtual_with_options(
        unseeded_src,
        CompileOptions {
            seed_override: Some(11),
            limits: CompileLimits::WASM,
        },
    )
    .unwrap();
    let (b, _) = compile_virtual_with_options(
        unseeded_src,
        CompileOptions {
            seed_override: Some(22),
            limits: CompileLimits::WASM,
        },
    )
    .unwrap();
    assert_ne!(a[0].data, b[0].data);

    // `/31` pool permits both `.0` and `.1` (RFC 3021).
    let p2p_src = r#"
        config { randomseed 9 randomip 192.0.2.0/31 }
        host a { ipv4 random }
        host b { ipv4 random }
        compile { a -> b icmp }
    "#;
    let (_, p2p_hosts) = compile_virtual_with_options(p2p_src, opts).unwrap();
    let p2p_set: HashSet<IpAddr> = p2p_hosts.into_iter().map(|(_, ip)| ip).collect();
    assert!(p2p_set.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))));
    assert!(p2p_set.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

    // Non-zero host bits Quick Fix and 13-digit millisecond `capturestart` rejection.
    let bad_cidr = parse_program("config { randomip 10.20.0.5/24 }\ncompile {}").unwrap_err();
    assert!(
        bad_cidr
            .help()
            .unwrap()
            .to_string()
            .contains("replace '10.20.0.5/24' with '10.20.0.0/24'")
    );
    assert!(parse_program("config { capturestart 1735689600000 }\ncompile {}").is_err());

    // Exact `maxmtu` L2 payload check (14-byte Eth + 4-byte VLAN + 4-byte FCS excluded from MTU)
    // and `+1` overflow error without TSO splitting.
    let ok_mtu = r#"
        config { maxmtu 68 }
        host c { ip 10.0.0.1 }
        host s { ip 10.0.0.2 }
        compile { c -> s vlan 10 fcs udp payload "0123456789012345678901234567890123456789" }
    "#;
    assert_eq!(
        compile_virtual_with_options(ok_mtu, opts).unwrap().0.len(),
        1
    );
    let over_mtu = r#"
        config { maxmtu 68 }
        host c { ip 10.0.0.1 }
        host s { ip 10.0.0.2 }
        compile { c -> s vlan 10 fcs udp payload "0123456789012345678901234567890123456789X" }
    "#;
    let err = compile_virtual_with_options(over_mtu, opts).unwrap_err();
    assert!(
        err.contains("maxmtu") && err.contains("68"),
        "unexpected error: {err}"
    );

    // `LINUX_SLL2` (20-byte pseudo-header) is exempt from `maxmtu`.
    let mctp_ok = r#"
        config { maxmtu 68 }
        host a { mac 00:11:22:33:44:01 }
        host b { mac 00:11:22:33:44:02 }
        compile { a -> b mctp }
    "#;
    let (mctp_frames, _) = compile_virtual_with_options(mctp_ok, opts).unwrap();
    assert_eq!(mctp_frames[0].linktype, LINKTYPE_LINUX_SLL2);
}

/// Tests 5-tier `default*` precedence, mandatory granularities, and portless `perconnection` grouping.
#[test]
fn test_v4_five_tier_defaults_and_portless_perconnection() {
    let src = r#"
        config {
            randomseed 17
            defaultttl 50
            defaultttl icmp random perconnection
            defaultttl ospf 1
            defaultwindow random perhost
            defaultwait 4ms
        }
        host a { ip 10.0.0.1 }
        host b { ip 10.0.0.2 }
        compile {
            a -> b udp
            a -> b udp ttl 77
            a -> b icmp echorequest
            b -> a icmp echoreply
            a -> b ospf
            a -> b tcp syn
            a -> b tcp ack
            b -> a tcp syn ack
        }
    "#;
    let opts = CompileOptions {
        seed_override: None,
        limits: CompileLimits::WASM,
    };
    let (frames, _) = compile_virtual_with_options(src, opts).unwrap();
    assert_eq!(frames.len(), 8);
    assert_eq!(frames[0].data[22], 50); // general defaultttl
    assert_eq!(frames[1].data[22], 77); // line override wins
    // Portless `perconnection` shares randomized TTL across unordered (a, b) ICMP frames.
    assert_eq!(frames[2].data[22], frames[3].data[22]);
    // Per-protocol `defaultttl ospf 1` overrides general `50`.
    assert_eq!(frames[4].data[22], 1);
    // `perhost` window matches for same sender `a` across frames 5 & 6.
    let win_a1 = u16::from_be_bytes([frames[5].data[48], frames[5].data[49]]);
    let win_a2 = u16::from_be_bytes([frames[6].data[48], frames[6].data[49]]);
    assert_eq!(win_a1, win_a2);
    assert_eq!(frames[1].timestamp_ns - frames[0].timestamp_ns, 4_000_000);

    // Missing granularity on any `default* random` directive fails with Quick Fix guidance.
    for kw in [
        "defaultwait",
        "defaultttl",
        "defaultsrcport",
        "defaultwindow",
        "defaultipid",
    ] {
        let bad = format!("config {{ {kw} random }}\ncompile {{}}");
        let err = parse_program(&bad).unwrap_err();
        let help = err.help().unwrap().to_string();
        assert!(
            help.contains("perhost")
                && help.contains("perconnection")
                && help.contains("perpacket")
        );
    }
}

/// Tests `repeat` exact replay (both `<= 16 MiB` cache and forced snapshot re-streaming fallback
/// above `16 MiB`), TCP/SCTP warning emission, `iterate` progression, and ascending/descending `sweep`.
#[test]
fn test_v4_repeat_overflow_restream_iterate_and_sweep() {
    struct CountingHashSink {
        count: u64,
        first_hash: u64,
        second_hash: u64,
        last_ts: u64,
        ts_deltas: Vec<u64>,
        prev_ts: Option<u64>,
    }
    impl FrameSink for CountingHashSink {
        fn emit_frame(&mut self, frame: CompiledFrame) -> Result<(), String> {
            let mut hash = 0xcbf2_9ce4_8422_2325u64;
            for &b in &frame.data {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(0x0100_0000_01b3);
            }
            if self.count == 0 {
                self.first_hash = hash;
            } else if self.count == 1 {
                self.second_hash = hash;
            }
            if let Some(prev) = self.prev_ts {
                self.ts_deltas.push(frame.timestamp_ns - prev);
            }
            self.prev_ts = Some(frame.timestamp_ns);
            self.last_ts = frame.timestamp_ns;
            self.count += 1;
            Ok(())
        }
    }

    // Build a `repeat 2` body whose single frame exceeds `16 MiB`? Wait: UDP/IP max is 65,535 B,
    // so emit 290 frames x 60,000 B (~17.4 MiB) in pass 1 to force `RepeatCapture` overflow fallback!
    let overflow_src = format!(
        "config {{ randomseed 99 }}\n\
         host c {{ ip 10.1.0.1 }}\n\
         host s {{ ip 10.1.0.2 }}\n\
         compile {{\n\
             repeat 2 {{\n\
                 iterate 290 {{\n\
                     c -> s udp payload \"{}\" wait 1ms\n\
                 }}\n\
             }}\n\
         }}\n",
        "A".repeat(60_000)
    );
    let prog =
        frameassembly::parser::parse_program_with_limits(&overflow_src, CompileLimits::UNLIMITED)
            .unwrap();
    let mut sink = CountingHashSink {
        count: 0,
        first_hash: 0,
        second_hash: 0,
        last_ts: 0,
        ts_deltas: Vec::new(),
        prev_ts: None,
    };
    let (stats, _) = stream_program_with_sink(
        &prog,
        CompileOptions {
            seed_override: None,
            limits: CompileLimits::UNLIMITED,
        },
        &mut sink,
    )
    .unwrap();
    assert_eq!(stats.packet_count, 580);
    assert_eq!(sink.count, 580);
    assert_eq!(sink.first_hash, sink.second_hash);
    assert_eq!(sink.ts_deltas.len(), 579);
    assert!(sink.ts_deltas.iter().all(|&d| d == 1_000_000));

    // Warning emitted for `repeat N` (`N > 1`) on TCP and SCTP.
    let tcp_warn = parse_program(
        "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { repeat 2 { c -> s tcp syn } }",
    )
    .unwrap();
    assert_eq!(tcp_warn.warnings.len(), 1);
    let sctp_warn = parse_program(
        "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { repeat 2 { c -> s sctp init } }",
    )
    .unwrap();
    assert_eq!(sctp_warn.warnings.len(), 1);

    // Ascending & descending `sweep` over `int`, `port`, `vlan`, and `ip`; invalid ranges rejected.
    let sweep_src = r#"
        host c { ip 10.0.0.1 }
        host s { ip 10.0.0.2 }
        compile {
            sweep { c -> s tcp syn dstport 83..80 }
            sweep { c -> s vlan 10..12 icmp }
            sweep { c -> s udp dstip 10.0.0.10..10.0.0.12 }
            sweep { c -> s udp ttl 5..3 }
        }
    "#;
    let (sw_frames, _) = compile_virtual_with_options(
        sweep_src,
        CompileOptions {
            seed_override: None,
            limits: CompileLimits::WASM,
        },
    )
    .unwrap();
    assert_eq!(sw_frames.len(), 4 + 3 + 3 + 3);
    let dports: Vec<u16> = sw_frames[0..4]
        .iter()
        .map(|f| u16::from_be_bytes([f.data[36], f.data[37]]))
        .collect();
    assert_eq!(dports, vec![83, 82, 81, 80]);
    let dst_octets: Vec<u8> = sw_frames[7..10].iter().map(|f| f.data[33]).collect();
    assert_eq!(dst_octets, vec![10, 11, 12]);
    let ttls: Vec<u8> = sw_frames[10..13].iter().map(|f| f.data[22]).collect();
    assert_eq!(ttls, vec![5, 4, 3]);

    for bad in [
        "host c { ip 10.0.0.1 }\ncompile { sweep { c -> c tcp wait 1ms..5ms } }",
        "host c { ip 10.0.0.1 }\ncompile { sweep { c -> c arp sha 00:11:22:33:44:01..00:11:22:33:44:03 } }",
        "host c { ip 10.0.0.1 }\ncompile { sweep { c -> c snmp2 get oid 1.3.6.1..1.3.6.2 } }",
        "host c { ip 10.0.0.1 }\ncompile { sweep { c -> c tcp dstport random..80 } }",
    ] {
        assert!(
            parse_program(bad).is_err(),
            "expected range rejection for: {bad}"
        );
    }
}

/// Tests all 14 flow datatypes, `typing static`, host `mac <other_host>` sharing + cycle reject,
/// and unquoted CIDR prefixes in `bgp`, `ldp`, and `rpkirtr`.
#[test]
fn test_v4_all_14_flow_types_typing_static_mac_aliases_and_cidrs() {
    let src = r#"
        config {
            randomseed 5
            typing static
        }
        host h1 { ipv4 10.0.0.1 mac random }
        host h2 { ipv4 10.0.0.2 mac h1 }
        host h6 { ipv6 2001:db8::1 mac 00:11:22:33:44:66 }
        flow alltypes(
            host a,
            host b,
            ip anyip,
            ipv4 v4,
            ipv6 v6,
            cidr pfx,
            netmask mask,
            mac addr_mac,
            port p,
            vlan v,
            time t,
            int n,
            text txt,
            hex raw,
            oid obj
        ) {
            a -> b tcp syn srcport p dstport p win n vlan v wait t
            a -> b udp payload txt
            a -> b udp hexpayload raw
            a -> b arp spa v4 sha addr_mac
            a -> b snmp2 get oid obj
        }
        compile {
            alltypes(h1, h2, 10.0.0.9, 10.0.0.10, 2001:db8::9, 10.20.0.0/24, 255.255.255.0, 02:aa:bb:cc:dd:ee, 4444, 100, 2ms, 4096, "hi", hex "deadbeef", 1.3.6.1.2.1.1.1.0)
            h1 -> h2 bgp update prefix 10.20.0.0/24
            h1 -> h2 ldp prefix 10.30.0.0/24
            h1 -> h2 rpkirtr prefix 10.40.0.0/24
        }
    "#;
    let opts = CompileOptions {
        seed_override: None,
        limits: CompileLimits::WASM,
    };
    let (frames, _) = compile_virtual_with_options(src, opts).unwrap();
    assert_eq!(frames.len(), 8);
    // `h2` inherits `h1`'s materialized random MAC (`dst_mac == src_mac` on frame 0).
    assert_eq!(&frames[0].data[0..6], &frames[0].data[6..12]);
    // Untyped parameter rejected under `typing static`.
    assert!(
        parse_program(
            "config { typing static }\nhost a { ip 10.0.0.1 }\nflow f(a, b) { a -> b icmp }\ncompile { f(a, a) }"
        )
        .is_err()
    );
    // Self/mutual `mac` cycles rejected.
    assert!(parse_program("host a { ip 10.0.0.1 mac a }\ncompile {}").is_err());
    assert!(
        parse_program("host a { ip 10.0.0.1 mac b }\nhost b { ip 10.0.0.2 mac a }\ncompile {}")
            .is_err()
    );
    // Nanosecond precision detection for classic `.pcap` header plan.
    let ns_prog = parse_program(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncompile { a -> b icmp wait 500ns }",
    )
    .unwrap();
    assert_eq!(
        analyze_capture_header(&ns_prog)
            .unwrap()
            .classic_ts_resolution,
        pcap_file::pcap::PcapTsResolution::NanoSecond
    );
}

/// Tests all 16 explicit stdlib flows across all 10 `use` modules (+ `use std`), including
/// non-standard QUIC ports (`ServerHello`), DNS matched `txid`, and optional `sharkd` check.
#[test]
fn test_v4_all_16_stdlib_flows_and_optional_sharkd() {
    assert_eq!(stdlib_module_sources(StdModule::Std).len(), 10);

    // Verify all 10 top-level `stdlib/*.frasm` files match embedded sources, contain no NUL/CR,
    // validate standalone as official libraries, and have compilable `// Example:` blocks.
    let empty_vfiles = BTreeMap::new();
    for &(rel_path, embedded_src) in stdlib_module_sources(StdModule::Std) {
        let disk_bytes = std::fs::read(rel_path)
            .unwrap_or_else(|err| panic!("failed to read {rel_path}: {err}"));
        assert!(
            !disk_bytes.contains(&0) && !disk_bytes.contains(&b'\r'),
            "{rel_path} must use LF line endings and contain no NUL bytes"
        );
        let disk_src =
            std::str::from_utf8(&disk_bytes).unwrap_or_else(|_| panic!("{rel_path} not UTF-8"));
        assert_eq!(
            disk_src, embedded_src,
            "{rel_path} drifted from embedded stdlib_module_sources"
        );
        let file_name = Path::new(rel_path).file_name().unwrap().to_str().unwrap();
        for entry_name in [rel_path, file_name] {
            let proj = load_virtual_project(
                entry_name,
                disk_src,
                &empty_vfiles,
                true,
                CompileLimits::WASM,
            )
            .unwrap_or_else(|err| panic!("{entry_name} failed to load as library: {err}"));
            proj.with_program(|prog| {
                assert!(prog.is_library, "{entry_name} must be a library");
                assert!(prog.hosts.is_empty(), "{entry_name} must declare no hosts");
            })
            .unwrap_or_else(|err| panic!("{entry_name} failed standalone validation: {err}"));
        }

        let mut in_example = false;
        let mut example_src = String::new();
        for line in disk_src.lines() {
            if line.trim() == "// Example:" {
                in_example = true;
                continue;
            }
            if in_example {
                if let Some(code_line) = line.strip_prefix("//   ") {
                    example_src.push_str(code_line);
                    example_src.push('\n');
                } else {
                    break;
                }
            }
        }
        assert!(
            !example_src.trim().is_empty(),
            "{rel_path} is missing a '// Example:' block"
        );
        let (ex_frames, _) = compile_virtual_with_options(
            &example_src,
            CompileOptions {
                seed_override: None,
                limits: CompileLimits::WASM,
            },
        )
        .unwrap_or_else(|err| panic!("{rel_path} '// Example:' failed to compile: {err}"));
        assert!(
            ex_frames.len() >= 2,
            "{rel_path} '// Example:' expected >= 2 frames, got {}",
            ex_frames.len()
        );
    }

    // A modified user library defining a reserved stdlib flow must still be rejected.
    let hijack_err = load_virtual_project(
        "tcp.frasm",
        "flow tcphandshake(a, b) { a -> b icmp }",
        &empty_vfiles,
        true,
        CompileLimits::WASM,
    )
    .unwrap()
    .parse_and_merge()
    .unwrap_err();
    assert!(
        hijack_err.to_string().contains("reserved"),
        "expected reserved-name rejection, got: {hijack_err}"
    );

    let src = r#"
        config { use std randomseed 42 }
        host c4 { ipv4 10.10.0.1 mac 00:11:22:33:44:01 }
        host s4 { ipv4 10.10.0.2 mac 00:11:22:33:44:02 }
        host c6 { ipv6 2001:db8::1 mac 00:11:22:33:44:03 }
        host s6 { ipv6 2001:db8::2 mac 00:11:22:33:44:04 }
        compile {
            tcphandshake(c4, s4, 50000, 8080)
            tcpsend(c4, s4, 50000, 8080, "hello")
            tcpclose(c4, s4, 50000, 8080)
            sctphandshake(c4, s4, 2905, 3868)
            sctpclose(c4, s4, 2905, 3868)
            tlshandshake(c4, s4, 50001, 8443, "app.example")
            sshhandshake(c4, s4, 50002, 2222)
            quichandshake(c4, s4, 50003, 12345, "quic.example")
            arpresolve(c4, s4)
            ndpresolve(c6, s6)
            ping4(c4, s4)
            ping6(c6, s6)
            dhcpdora(c4, s4, 10.10.0.50, 255.255.255.0)
            dhcpsarr(c6, s6, 2001:db8::50)
            dnslookup4(c4, s4, "example.com", 198.51.100.10)
            dnslookup6(c6, s6, "example.com", 2001:db8::10)
        }
    "#;
    let opts = CompileOptions {
        seed_override: None,
        limits: CompileLimits::WASM,
    };
    let (frames, hosts) = compile_virtual_with_options(src, opts).unwrap();
    // Frame counts: 3+2+3 + 4+3 + 4 + 6 + 2 + 2 + 2 + 2 + 2 + 4 + 4 + 2 + 2 = 47
    assert_eq!(frames.len(), 47);

    // Verify QUIC on non-standard ports (50003 -> 12345, then 12345 -> 50003) emits ClientHello + ServerHello.
    let quic_c = &frames[25].data[42..];
    let quic_s = &frames[26].data[42..];
    let c_hs_off = if (quic_c[21] & 0xC0) == 0x40 { 23 } else { 22 };
    let s_hs_off = if (quic_s[21] & 0xC0) == 0x40 { 23 } else { 22 };
    assert_eq!(
        quic_c[c_hs_off], 1,
        "QUIC client Initial must carry ClientHello"
    );
    assert_eq!(
        quic_s[s_hs_off], 2,
        "QUIC server Initial on non-standard port must carry ServerHello"
    );

    // Verify DNSv4 and DNSv6 query/response share matched `txid` (`0x1234`).
    assert_eq!(&frames[43].data[42..44], &frames[44].data[42..44]);
    assert_eq!(&frames[45].data[62..64], &frames[46].data[62..64]);

    // Optional `sharkd` verification for zero `_ws.malformed`.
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
        .is_ok()
    {
        let raw_meta: Vec<(Vec<u8>, u64, Option<String>, u32)> = frames
            .into_iter()
            .map(|f| (f.data, f.timestamp_ns, f.comment, f.linktype))
            .collect();
        let cap_path =
            std::env::temp_dir().join(format!("frasm_v4_stdlib_{}.pcapng", std::process::id()));
        struct RemoveOnDrop(std::path::PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _guard = RemoveOnDrop(cap_path.clone());
        std::fs::write(
            &cap_path,
            serialize_pcapng_with_linktypes(&raw_meta, &hosts).unwrap(),
        )
        .unwrap();
        let mut child = Command::new(sharkd_bin)
            .arg("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sharkd");
        let rpc = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"load\",\"params\":{{\"file\":\"{}\"}}}}\n\
             {{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"frames\",\"params\":{{\"filter\":\"_ws.malformed\"}}}}\n\
             {{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"bye\"}}\n",
            cap_path.display()
        );
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(rpc.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("\"result\":[]"),
            "sharkd reported malformed stdlib frame(s): {stdout}"
        );
    }
}

/// Tests all 9 multi-file import rules including imported-file `implicitsweep`, ignored imported
/// `compile {}`/capture settings, `ModuleError` `NamedSource`, leading `..`, and cycles/diamonds.
#[test]
fn test_v4_all_9_import_rules_and_implicitsweep() {
    let mut vfiles = BTreeMap::new();
    vfiles.insert(
        String::from("../shared.frasm"),
        String::from(
            r#"
            config {
                use tcp
                implicitsweep
                typing static
                maxmtu 68
                randomseed 999
                import "lib/leaf.frasm"
            }
            host shared_h { ipv4 10.0.0.9 }
            flow ranged_ping(host a, host b, port first, port last) {
                a -> b tcp syn dstport first..last
            }
            compile { shared_h -> shared_h icmp }
            "#,
        ),
    );
    vfiles.insert(
        String::from("../lib/leaf.frasm"),
        String::from(
            r#"
            config { import "../shared.frasm" }
            host leaf_h { ipv4 10.0.0.10 mac shared_h }
            "#,
        ),
    );
    let entry = r#"
        config { import "../shared.frasm" import "../lib/leaf.frasm" randomseed 1 }
        host main_a { ipv4 10.0.0.1 }
        host main_b { ipv4 10.0.0.2 }
        compile {
            tcphandshake(main_a, main_b, 50000, 443)
            ranged_ping(main_a, shared_h, 80, 82)
            leaf_h -> main_b udp payload "01234567890123456789012345678901234567890123456789"
        }
    "#;
    let proj = load_virtual_project("main.frasm", entry, &vfiles, false, CompileLimits::WASM)
        .expect("leading .. + diamond + cycle must load");
    assert_eq!(proj.file_count(), 3);
    proj.with_program(|prog| {
        // Main-file hosts numbered first (`0..2`), imported hosts follow (`2..4`).
        assert_eq!(prog.hosts[0].host_order_index, Some(0));
        assert_eq!(prog.hosts[1].host_order_index, Some(1));
        assert_eq!(prog.hosts[2].name, "shared_h");
        assert_eq!(prog.hosts[2].host_order_index, Some(2));
        assert_eq!(prog.hosts[3].name, "leaf_h");
        assert_eq!(prog.hosts[3].host_order_index, Some(3));
        // Entry `maxmtu` is None (imported `maxmtu 68` was ignored), so 50B UDP payload compiles!
        let (frames, _) = compile_program_with_options(
            prog,
            CompileOptions {
                seed_override: None,
                limits: CompileLimits::WASM,
            },
        )
        .unwrap();
        assert_eq!(frames.len(), 3 + 3 + 1);
    })
    .unwrap();

    // Duplicate flow across files names both files in `ModuleError` with `NamedSource`.
    let mut dup_files = BTreeMap::new();
    dup_files.insert(
        String::from("lib.frasm"),
        String::from("flow helper(a, b) { a -> b icmp }"),
    );
    let dup_entry =
        "config { import \"lib.frasm\" }\nflow helper(a, b) { a -> b icmp }\ncompile {}";
    let dup_err = load_virtual_project(
        "main.frasm",
        dup_entry,
        &dup_files,
        false,
        CompileLimits::WASM,
    )
    .unwrap()
    .parse_and_merge()
    .unwrap_err();
    match &dup_err {
        CompilerError::ModuleError { file, message, .. } => {
            assert_eq!(file, "lib.frasm");
            assert!(message.contains("main.frasm") && message.contains("lib.frasm"));
            assert!(dup_err.source_code().is_some());
        }
        other => panic!("expected ModuleError, got {other:?}"),
    }

    // Reserved stdlib name rejected in imported file.
    let mut res_files = BTreeMap::new();
    res_files.insert(
        String::from("lib.frasm"),
        String::from("flow ping4(a, b) { a -> b icmp }"),
    );
    let res_err = load_virtual_project(
        "main.frasm",
        "config { import \"lib.frasm\" }\ncompile {}",
        &res_files,
        false,
        CompileLimits::WASM,
    )
    .unwrap()
    .parse_and_merge()
    .unwrap_err();
    assert!(res_err.to_string().contains("reserved"));
}

/// Tests `-c`-only Solicited-Node Multicast redaction vs lossless non-`-c` `reverse`.
#[test]
fn test_v4_confidential_snmc_redaction_only_under_c() {
    let src = r#"
        host a { ipv6 fe80::1234:5678 mac 00:11:22:33:44:01 }
        host b { ipv6 ff02::1:ff34:5678 mac 33:33:ff:34:56:78 }
        compile {
            a -> b udp srcport 4000 dstport 5000 payload "snmc"
        }
    "#;
    let (frames, hosts) = compile_virtual_with_options(
        src,
        CompileOptions {
            seed_override: None,
            limits: CompileLimits::WASM,
        },
    )
    .unwrap();
    let raw_meta: Vec<(Vec<u8>, u64, Option<String>, u32)> = frames
        .into_iter()
        .map(|f| (f.data, f.timestamp_ns, f.comment, f.linktype))
        .collect();
    let pcapng = serialize_pcapng_with_linktypes(&raw_meta, &hosts).unwrap();
    let reversed = reverse_pcap_bytes(&pcapng).unwrap();
    assert!(reversed.frasm.contains("fe80::1234:5678"));
    assert!(
        reversed.frasm.contains("33:33:ff:34:56:78"),
        "missing SNMC MAC in:\n{}",
        reversed.frasm
    );

    let frasm_with_snmc = r#"host host1 { ip fe80::1234:5678 mac 00:11:22:33:44:01 }
host host2 { ip ff02::1:ff34:5678 mac 33:33:ff:34:56:78 }

compile {
    host1 -> host2 udp srcport 4000 dstport 5000 dstmac 33:33:ff:34:56:78 payload "snmc"
}
"#;
    let inv = scan_confidential_inventory(frasm_with_snmc).unwrap();
    assert!(inv.ip_count > 0);
    let opts = ConfidentialOptions {
        key: [0x42u8; 32],
        obfuscate_ips: true,
        obfuscate_macs_and_l2: false,
        obfuscate_names_and_ids: false,
        redact_credentials: false,
        cut_payloads_and_bodies: false,
    };
    let redacted = apply_confidential_redaction(frasm_with_snmc, &opts).unwrap();
    assert!(
        !redacted.contains("fe80::1234:5678"),
        "raw IPv6 leaked:\n{redacted}"
    );
    assert!(
        !redacted.contains("ff02::1:ff34:5678"),
        "SNMC IPv6 leaked:\n{redacted}"
    );
    assert!(
        !redacted.contains("33:33:ff:34:56:78"),
        "SNMC MAC leaked:\n{redacted}"
    );
    assert!(
        redacted.contains("ff02::1:ff"),
        "SNMC IPv6 prefix lost:\n{redacted}"
    );
    assert!(
        redacted.contains("33:33:ff:"),
        "SNMC MAC prefix lost:\n{redacted}"
    );
}
