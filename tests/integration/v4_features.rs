//! Comprehensive v4.0.0 integration tests covering scoped `config {}`, RFC 3339 `capturestart`,
//! `mtu`, `random { seed ip wait payload }` inclusive ranges and default `10.0.0.0/24` /
//! `fd00::/64` pools, flat `defaults {}` (`host|session|packet`) with 4-tier precedence and
//! `DEFAULT_SRC_PORT = 49152`, `copies` exact replay (including `> 16 MiB` snapshot re-streaming
//! fallback and zero warnings) vs `iterations`, direct `a..b` ranges (including IP ranges and
//! transitive nested-range blocking), standalone `wait` exact delta + `h`/`d` units, all 15 flow
//! datatypes (including `protocol`, `duration`, `string`, bare `"hex"` strings), `0`-arg and
//! global-host flows, `typing explicit`, host `mac` aliasing, lazy 16-flow prelude (including
//! dual-stack `ping`, `tcpreset`, non-standard QUIC `ServerHello`, matched DNS `txid`, optional
//! `sharkd`), `config { modules {} }` implicit `.frasm` + scalar config inheritance/conflicts +
//! linked `capture {}` rejection, and `-c`-only SNMC redaction.

use std::collections::{BTreeMap, HashSet};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};

use frameassembly::backend::{
    CompileOptions, CompiledFrame, FrameSink, compile_program_with_options,
    stream_program_with_sink,
};
use frameassembly::error::CompilerError;
use frameassembly::linker::{PRELUDE_FLOW_METADATA, load_virtual_project};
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

/// Compiles `src` under `CompileOptions` via `load_virtual_project` so the lazy prelude links.
fn compile_virtual_with_options(src: &str, opts: CompileOptions) -> Result<CompileOutput, String> {
    let empty = BTreeMap::new();
    let proj = load_virtual_project("main.frasm", src, &empty, false, opts.limits)
        .map_err(|err| format!("{err}"))?;
    proj.with_program(|prog| compile_program_with_options(prog, opts))
        .map_err(|err| format!("{err}"))?
}

/// Tests scoped `config {}`, `random { seed ip wait min..max payload min..max }`, default pools
/// `10.0.0.0/24` and `fd00::/64`, RFC 3339 `capturestart`, `mtu`, and `LINUX_SLL2` exemption.
#[test]
fn test_v4_config_rng_bounds_capturestart_and_mtu() {
    let seeded_src = r#"
        config {
            capturestart "2027-01-01T00:00:00Z"
            random {
                seed 12345
                ip 10.42.0.0/24
                wait 10ms..25ms
                payload 16..24
            }
        }
        host c { ipv4 random mac random }
        host s { ipv4 random mac random }
        capture {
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
    // 2027-01-01T00:00:00Z == 1798761600
    assert_eq!(f1[0].timestamp_ns, 1_798_761_600_000_000_000);
    let payload_len = f1[0].data.len() - (14 + 20 + 8);
    assert!(
        (16..=24).contains(&payload_len),
        "random payload {payload_len} out of 16..=24"
    );
    let delta_ns = f1[1].timestamp_ns - f1[0].timestamp_ns;
    assert!(
        (10_000_000..=25_000_000).contains(&delta_ns),
        "random wait {delta_ns} out of 10ms..=25ms"
    );
    assert!(f1[1].data[22] >= 1, "random ttl must be in 1..=255");
    assert!(u16::from_be_bytes([f1[1].data[48], f1[1].data[49]]) >= 1);

    // Default pools without `random { ip }` allocate from `10.0.0.0/24` and `fd00::/64`.
    let default_pool_src = r#"
        config { random { seed 3 } }
        host v4a { ip random }
        host v4b { ipv4 random }
        host v6a { ipv6 random }
        capture {
            v4a -> v4b icmp
            v6a -> v6a icmp
        }
    "#;
    let (_, dp_hosts) = compile_virtual_with_options(default_pool_src, opts).unwrap();
    for (_, ip) in &dp_hosts[..2] {
        let IpAddr::V4(v4) = *ip else {
            panic!("expected IPv4");
        };
        assert_eq!(&v4.octets()[..3], &[10, 0, 0]);
        assert!((1..=254).contains(&v4.octets()[3]));
    }
    let IpAddr::V6(v6) = dp_hosts[2].1 else {
        panic!("expected IPv6");
    };
    assert_eq!(v6.segments()[..4], [0xfd00, 0, 0, 0]);
    assert_ne!(v6, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0));

    // Inline `ip random <cidr>` overrides default pool and `/31` allows `.0` and `.1`.
    let p2p_src = r#"
        config { random { seed 9 } }
        host a { ip random 192.0.2.0/31 }
        host b { ipv4 random 192.0.2.0/31 }
        capture { a -> b icmp }
    "#;
    let (_, p2p_hosts) = compile_virtual_with_options(p2p_src, opts).unwrap();
    let p2p_set: HashSet<IpAddr> = p2p_hosts.into_iter().map(|(_, ip)| ip).collect();
    assert!(p2p_set.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))));
    assert!(p2p_set.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

    // Different seed overrides produce distinct randomized output when `seed` is omitted.
    let unseeded =
        "host c { ipv4 random }\nhost s { ipv4 10.42.0.10 }\ncapture { c -> s udp payload random }";
    let (a, _) = compile_virtual_with_options(
        unseeded,
        CompileOptions {
            seed_override: Some(11),
            limits: CompileLimits::WASM,
        },
    )
    .unwrap();
    let (b, _) = compile_virtual_with_options(
        unseeded,
        CompileOptions {
            seed_override: Some(22),
            limits: CompileLimits::WASM,
        },
    )
    .unwrap();
    assert_ne!(a[0].data, b[0].data);

    // Non-zero CIDR host bits Quick Fix and invalid RFC 3339 / 13-digit ms `capturestart` rejects.
    let bad_cidr = parse_program("config { random { ip 10.20.0.5/24 } }\ncapture {}").unwrap_err();
    assert!(
        bad_cidr
            .help()
            .unwrap()
            .to_string()
            .contains("replace '10.20.0.5/24' with '10.20.0.0/24'")
    );
    assert!(parse_program("config { capturestart 1735689600000 }\ncapture {}").is_err());
    assert!(parse_program("config { capturestart \"2023-02-29T00:00:00Z\" }\ncapture {}").is_err());

    // Exact `mtu` L2 payload check (14B Eth + 4B VLAN + 4B FCS excluded) and `+1` error.
    let ok_mtu = r#"
        config { mtu 68 }
        host c { ip 10.0.0.1 }
        host s { ip 10.0.0.2 }
        capture { c -> s vlan 10 fcs udp payload "0123456789012345678901234567890123456789" }
    "#;
    assert_eq!(
        compile_virtual_with_options(ok_mtu, opts).unwrap().0.len(),
        1
    );
    let over_mtu = r#"
        config { mtu 68 }
        host c { ip 10.0.0.1 }
        host s { ip 10.0.0.2 }
        capture { c -> s vlan 10 fcs udp payload "0123456789012345678901234567890123456789X" }
    "#;
    let err = compile_virtual_with_options(over_mtu, opts).unwrap_err();
    assert!(
        err.contains("mtu") && err.contains("68"),
        "unexpected error: {err}"
    );

    // `LINUX_SLL2` (20-byte pseudo-header) is exempt from `mtu`.
    let mctp_ok = r#"
        config { mtu 68 }
        host a { mac 00:11:22:33:44:01 }
        host b { mac 00:11:22:33:44:02 }
        capture { a -> b mctp }
    "#;
    let (mctp_frames, _) = compile_virtual_with_options(mctp_ok, opts).unwrap();
    assert_eq!(mctp_frames[0].linktype, LINKTYPE_LINUX_SLL2);
}

/// Tests flat `defaults {}` 4-tier precedence, mandatory `host|session|packet` granularities,
/// `DEFAULT_SRC_PORT = 49152`, standalone `wait` exact delta, and `h`/`d` units.
#[test]
fn test_v4_flat_defaults_standalone_wait_and_hd_units() {
    let src = r#"
        config {
            random { seed 17 }
            defaults {
                wait 10ms
                ttl 50
                win random host
                ipid random packet
            }
        }
        host a { ip 10.0.0.1 }
        host b { ip 10.0.0.2 }
        capture {
            a -> b udp
            a -> b udp ttl 77
            wait 30s
            wait 5s
            a -> b ospf
            a -> b tcp syn
            a -> b tcp ack
            a -> b icmp wait 2h
            b -> a icmp wait 1d
        }
    "#;
    let opts = CompileOptions {
        seed_override: None,
        limits: CompileLimits::WASM,
    };
    let (frames, _) = compile_virtual_with_options(src, opts).unwrap();
    assert_eq!(frames.len(), 7);
    assert_eq!(frames[0].data[22], 50); // defaults { ttl 50 }
    assert_eq!(
        u16::from_be_bytes([frames[0].data[34], frames[0].data[35]]),
        49152
    );
    assert_eq!(frames[1].data[22], 77); // line override wins
    // Standalone `wait 30s` replaces frame 1's implicit `10ms`, and consecutive `wait 5s` sums!
    assert_eq!(
        frames[2].timestamp_ns - frames[1].timestamp_ns,
        35_000_000_000
    );
    // RFC built-in OSPF TTL 1 beats general `defaults { ttl 50 }`.
    assert_eq!(frames[2].data[22], 1);
    // `host` granularity shares randomized TCP window for same sender `a`.
    let win_a1 = u16::from_be_bytes([frames[3].data[48], frames[3].data[49]]);
    let win_a2 = u16::from_be_bytes([frames[4].data[48], frames[4].data[49]]);
    assert_eq!(win_a1, win_a2);
    // `h` and `d` duration units.
    assert_eq!(
        frames[6].timestamp_ns - frames[5].timestamp_ns,
        2 * 3_600_000_000_000
    );
    assert!(frames[6].timestamp_ns >= frames[5].timestamp_ns);

    // Missing granularity on any `defaults { <k> random }` fails with `host`/`session`/`packet`.
    for kw in ["wait", "ttl", "srcport", "win", "window", "ipid"] {
        let bad = format!("config {{ defaults {{ {kw} random }} }}\ncapture {{}}");
        let err = parse_program(&bad).unwrap_err();
        let help = err.help().unwrap().to_string();
        assert!(
            help.contains("host") && help.contains("session") && help.contains("packet"),
            "unexpected help for {kw}: {help}"
        );
    }
}

/// Tests `copies` exact replay (including `> 16 MiB` snapshot re-streaming fallback and zero
/// TCP/SCTP warnings), `iterations` progression, direct `a..b` ranges (incl. IP), and transitive
/// nested-range blocking.
#[test]
fn test_v4_copies_overflow_restream_iterations_and_direct_ranges() {
    struct CountingHashSink {
        count: u64,
        first_hash: u64,
        second_hash: u64,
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
            self.count += 1;
            Ok(())
        }
    }

    let overflow_src = format!(
        "config {{ random {{ seed 99 }} }}\n\
         host c {{ ip 10.1.0.1 }}\n\
         host s {{ ip 10.1.0.2 }}\n\
         capture {{\n\
             copies 2 {{\n\
                 iterations 290 {{\n\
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
    assert!(sink.ts_deltas.iter().all(|&d| d == 1_000_000));

    // Zero warnings emitted for `copies` on TCP or SCTP in v4.0.0.
    for proto_stmt in ["tcp syn", "sctp init"] {
        let src = format!(
            "host c {{ ip 10.0.0.1 }}\nhost s {{ ip 10.0.0.2 }}\ncapture {{ copies 2 {{ c -> s {proto_stmt} }} }}"
        );
        let ok = parse_program(&src).unwrap();
        assert!(ok.warnings.is_empty(), "unexpected warning on {proto_stmt}");
    }

    // Direct ascending & descending ranges on statements and flow calls (incl. IP ranges).
    let range_src = r#"
        host c { ip 10.0.0.1 }
        host s { ip 10.0.0.2 }
        flow scan(port d) { c -> s tcp syn dstport d }
        capture {
            c -> s tcp syn dstport 83..80
            c -> s vlan 10..12 icmp
            c -> s udp dstip 10.0.0.10..10.0.0.12
            c -> s udp ttl 5..3
            scan(20..22)
        }
    "#;
    let (r_frames, _) = compile_virtual_with_options(
        range_src,
        CompileOptions {
            seed_override: None,
            limits: CompileLimits::WASM,
        },
    )
    .unwrap();
    assert_eq!(r_frames.len(), 4 + 3 + 3 + 3 + 3);
    let dports: Vec<u16> = r_frames[0..4]
        .iter()
        .map(|f| u16::from_be_bytes([f.data[36], f.data[37]]))
        .collect();
    assert_eq!(dports, vec![83, 82, 81, 80]);
    let dst_octets: Vec<u8> = r_frames[7..10].iter().map(|f| f.data[33]).collect();
    assert_eq!(dst_octets, vec![10, 11, 12]);
    let scan_dports: Vec<u16> = r_frames[13..16]
        .iter()
        .map(|f| u16::from_be_bytes([f.data[36], f.data[37]]))
        .collect();
    assert_eq!(scan_dports, vec![20, 21, 22]);

    // Transitive nested range blocking (calling a flow containing an inner range with a range arg).
    assert!(
        parse_program(
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\n\
             flow inner(port p) { c -> s tcp syn srcport p dstport 80..82 }\n\
             flow outer(port p) { inner(p) }\n\
             capture { outer(1000..1002) }"
        )
        .is_err()
    );
    // Reject non-rangeable slots.
    for bad in [
        "host c { ip 10.0.0.1 }\ncapture { c -> c tcp wait 1ms..5ms }",
        "host c { ip 10.0.0.1 }\ncapture { c -> c arp sha 00:11:22:33:44:01..00:11:22:33:44:03 }",
        "host c { ip 10.0.0.1 }\ncapture { c -> c snmp2 get oid 1.3.6.1..1.3.6.2 }",
        "host c { ip 10.0.0.1 }\ncapture { c -> c tcp dstport random..80 }",
    ] {
        assert!(parse_program(bad).is_err(), "expected reject for: {bad}");
    }
}

/// Tests all 15 flow datatypes (incl. `protocol`, `duration`, `string`, bare `"hex"` string),
/// `0`-arg and global-host flows, `typing explicit`, host `mac` aliasing, and unquoted CIDRs.
#[test]
fn test_v4_all_15_flow_types_typing_explicit_mac_aliases_and_cidrs() {
    let src = r#"
        config {
            typing explicit
            random { seed 5 }
        }
        host h1 { ipv4 10.0.0.1 mac random }
        host h2 { ipv4 10.0.0.2 mac h1 }
        host h6 { ipv6 2001:db8::1 mac 00:11:22:33:44:66 }
        flow zeroarg() {
            h1 -> h2 icmp
        }
        flow alltypes(
            host a,
            host b,
            protocol proto,
            ip anyip,
            ipv4 v4,
            ipv6 v6,
            cidr pfx,
            netmask mask,
            mac addr_mac,
            port p,
            vlan v,
            duration t,
            int n,
            string txt,
            hex raw,
            oid obj
        ) {
            a -> b proto wait t
            a -> b tcp syn srcport p dstport p win n vlan v wait t
            a -> b udp payload txt
            a -> b udp hexpayload raw
            a -> b arp spa v4 sha addr_mac
            a -> b snmp2 get oid obj
        }
        capture {
            zeroarg()
            alltypes(h1, h2, icmp, 10.0.0.9, 10.0.0.10, 2001:db8::9, 10.20.0.0/24, 255.255.255.0, 02:aa:bb:cc:dd:ee, 4444, 100, 2ms, 4096, "hi", "deadbeef", 1.3.6.1.2.1.1.1.0)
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
    assert_eq!(frames.len(), 1 + 6 + 3);
    assert_eq!(&frames[0].data[0..6], &frames[0].data[6..12]);
    // Untyped parameter rejected under `typing explicit`; `typing static` rejected.
    assert!(
        parse_program(
            "config { typing explicit }\nhost a { ip 10.0.0.1 }\nflow f(a, b) { a -> b icmp }\ncapture { f(a, a) }"
        )
        .is_err()
    );
    assert!(parse_program("config { typing static }\ncapture {}").is_err());
    // Self/mutual `mac` cycles rejected.
    assert!(parse_program("host a { ip 10.0.0.1 mac a }\ncapture {}").is_err());
    assert!(
        parse_program("host a { ip 10.0.0.1 mac b }\nhost b { ip 10.0.0.2 mac a }\ncapture {}")
            .is_err()
    );
    // Nanosecond precision detection for classic `.pcap` header plan.
    let ns_prog = parse_program(
        "host a { ip 10.0.0.1 }\nhost b { ip 10.0.0.2 }\ncapture { a -> b icmp wait 500ns }",
    )
    .unwrap();
    assert_eq!(
        analyze_capture_header(&ns_prog)
            .unwrap()
            .classic_ts_resolution,
        pcap_file::pcap::PcapTsResolution::NanoSecond
    );
}

/// Tests all 16 automatic lazy-prelude flows (incl. dual-stack `ping`, `tcpreset`, non-standard
/// QUIC `ServerHello`, matched DNS `txid`, and optional `sharkd` dissection).
#[test]
fn test_v4_all_16_prelude_flows_and_optional_sharkd() {
    assert_eq!(PRELUDE_FLOW_METADATA.len(), 16);

    // Every `stdlib/*.frasm` file exists, uses LF without NUL, validates standalone, and compiles
    // its `// Example:` block without any `use` / `import`.
    let empty_vfiles = BTreeMap::new();
    let modules: HashSet<&str> = PRELUDE_FLOW_METADATA.iter().map(|m| m.module).collect();
    assert_eq!(modules.len(), 10);
    for module in modules {
        let rel_path = format!("stdlib/{module}.frasm");
        let disk_bytes = std::fs::read(&rel_path).unwrap();
        assert!(!disk_bytes.contains(&0) && !disk_bytes.contains(&b'\r'));
        let disk_src = std::str::from_utf8(&disk_bytes).unwrap();
        let proj = load_virtual_project(
            &rel_path,
            disk_src,
            &empty_vfiles,
            true,
            CompileLimits::WASM,
        )
        .unwrap_or_else(|err| panic!("{rel_path} failed to load as library: {err}"));
        proj.with_program(|prog| {
            assert!(prog.is_library && prog.hosts.is_empty());
        })
        .unwrap();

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
        assert!(!example_src.trim().is_empty(), "{rel_path} missing example");
        let (ex_frames, _) = compile_virtual_with_options(
            &example_src,
            CompileOptions {
                seed_override: None,
                limits: CompileLimits::WASM,
            },
        )
        .unwrap_or_else(|err| panic!("{rel_path} example failed: {err}"));
        assert!(ex_frames.len() >= 2, "{rel_path} example emitted <2 frames");
    }

    // Reserved prelude name hijack rejected.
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
    assert!(hijack_err.to_string().contains("reserved"));

    let src = r#"
        config { random { seed 42 } }
        host c4 { ipv4 10.10.0.1 mac 00:11:22:33:44:01 }
        host s4 { ipv4 10.10.0.2 mac 00:11:22:33:44:02 }
        host c6 { ipv6 2001:db8::1 mac 00:11:22:33:44:03 }
        host s6 { ipv6 2001:db8::2 mac 00:11:22:33:44:04 }
        capture {
            tcphandshake(c4, s4, 50000, 8080)
            tcpsend(c4, s4, 50000, 8080, "hello")
            tcpclose(c4, s4, 50000, 8080)
            tcpreset(c4, s4, 50000, 8080)
            sctphandshake(c4, s4, 2905, 3868)
            sctpclose(c4, s4, 2905, 3868)
            tlshandshake(c4, s4, 50001, 8443, "app.example")
            sshhandshake(c4, s4, 50002, 2222)
            quichandshake(c4, s4, 50003, 12345, "quic.example")
            arpresolve(c4, s4)
            ndpresolve(c6, s6)
            ping(c4, s4)
            ping(c6, s6)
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
    // 3+2+3+1 + 4+3 + 4 + 6 + 2 + 2 + 2 + 2 + 2 + 4 + 4 + 2 + 2 = 48
    assert_eq!(frames.len(), 48);

    // QUIC on non-standard ports emits ClientHello + ServerHello.
    let quic_c = &frames[26].data[42..];
    let quic_s = &frames[27].data[42..];
    let c_hs_off = if (quic_c[21] & 0xC0) == 0x40 { 23 } else { 22 };
    let s_hs_off = if (quic_s[21] & 0xC0) == 0x40 { 23 } else { 22 };
    assert_eq!(quic_c[c_hs_off], 1);
    assert_eq!(quic_s[s_hs_off], 2);

    // DNSv4/v6 query+response share matched `txid`.
    assert_eq!(&frames[44].data[42..44], &frames[45].data[42..44]);
    assert_eq!(&frames[46].data[62..64], &frames[47].data[62..64]);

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
            std::env::temp_dir().join(format!("frasm_v4_prelude_{}.pcapng", std::process::id()));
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
            "sharkd reported malformed prelude frame(s): {stdout}"
        );
    }
}

/// Tests `config { modules { ... } }` implicit `.frasm` resolution, diamonds/cycles, main-first
/// auto-MACs, scalar config inheritance (entry wins) + sibling disagreement conflict, linked
/// `capture {}` rejection, file-local `typing explicit`, and `ModuleError` `NamedSource`.
#[test]
fn test_v4_modules_implicit_ext_inheritance_and_capture_reject() {
    let mut vfiles = BTreeMap::new();
    vfiles.insert(
        String::from("../shared.frasm"),
        String::from(
            r#"
            config {
                typing explicit
                mtu 900
                random { seed 999 }
                defaults { ttl 42 }
                modules {
                    "lib/leaf"
                }
            }
            host shared_h { ipv4 10.0.0.9 }
            flow ranged_ping(host a, host b, port d) {
                a -> b tcp syn dstport d
            }
            "#,
        ),
    );
    vfiles.insert(
        String::from("../lib/leaf.frasm"),
        String::from(
            r#"
            config {
                modules { "../shared" }
            }
            host leaf_h { ipv4 10.0.0.10 mac shared_h }
            "#,
        ),
    );
    // Entry omits `typing explicit` and defines an untyped flow — allowed because `typing explicit`
    // is strictly file-local! Entry `random { seed 1 }` overrides `shared`'s `999`; `shared`'s
    // `defaults { ttl 42 }` and `mtu 900` are inherited!
    let entry = r#"
        config {
            modules {
                "../shared"
                "../lib/leaf.frasm"
            }
            random { seed 1 }
        }
        host main_a { ipv4 10.0.0.1 }
        host main_b { ipv4 10.0.0.2 }
        flow untyped_ok(a, b) { a -> b udp }
        capture {
            tcphandshake(main_a, main_b, 50000, 443)
            ranged_ping(main_a, shared_h, 80..82)
            untyped_ok(leaf_h, main_b)
        }
    "#;
    let proj = load_virtual_project("main.frasm", entry, &vfiles, false, CompileLimits::WASM)
        .expect("leading .. + implicit .frasm + diamond + cycle must load");
    assert_eq!(proj.file_count(), 3);
    proj.with_program(|prog| {
        assert_eq!(prog.hosts[0].host_order_index, Some(0));
        assert_eq!(prog.hosts[1].host_order_index, Some(1));
        assert_eq!(prog.hosts[2].name, "shared_h");
        assert_eq!(prog.hosts[2].host_order_index, Some(2));
        assert_eq!(prog.hosts[3].name, "leaf_h");
        assert_eq!(prog.hosts[3].host_order_index, Some(3));
        assert_eq!(prog.config.mtu, Some(900));
        assert_eq!(prog.config.random_seed, Some(1));
        assert_eq!(prog.config.typing_explicit, None);
        let (frames, _) = compile_program_with_options(
            prog,
            CompileOptions {
                seed_override: None,
                limits: CompileLimits::WASM,
            },
        )
        .unwrap();
        assert_eq!(frames.len(), 3 + 3 + 1);
        assert_eq!(frames[6].data[22], 42); // inherited defaults { ttl 42 }
    })
    .unwrap();

    // Linked module containing `capture {}` is a hard error.
    let mut cap_files = BTreeMap::new();
    cap_files.insert(
        String::from("lib.frasm"),
        String::from("host x { ip 10.0.0.1 }\ncapture { x -> x icmp }"),
    );
    let cap_err = load_virtual_project(
        "main.frasm",
        "config { modules { lib } }\ncapture {}",
        &cap_files,
        false,
        CompileLimits::WASM,
    )
    .unwrap()
    .parse_and_merge()
    .unwrap_err();
    assert!(
        matches!(cap_err, CompilerError::ModuleError { .. })
            && cap_err.to_string().contains("capture"),
        "expected ModuleError rejecting capture {{}}, got: {cap_err:?}"
    );

    // Sibling config conflict fails closed naming both modules and the setting.
    let mut conflict_files = BTreeMap::new();
    conflict_files.insert(
        String::from("a.frasm"),
        String::from("config { mtu 1200 }\nhost ha { ip 10.0.0.1 }"),
    );
    conflict_files.insert(
        String::from("b.frasm"),
        String::from("config { mtu 1400 }\nhost hb { ip 10.0.0.2 }"),
    );
    let conflict_err = load_virtual_project(
        "main.frasm",
        "config { modules { a b } }\ncapture {}",
        &conflict_files,
        false,
        CompileLimits::WASM,
    )
    .unwrap()
    .parse_and_merge()
    .unwrap_err();
    let msg = conflict_err.to_string();
    assert!(
        msg.contains("a.frasm") && msg.contains("b.frasm") && msg.contains("mtu"),
        "unexpected conflict error: {msg}"
    );

    // Duplicate flow across files names both files with `NamedSource`.
    let mut dup_files = BTreeMap::new();
    dup_files.insert(
        String::from("lib.frasm"),
        String::from("flow helper(a, b) { a -> b icmp }"),
    );
    let dup_err = load_virtual_project(
        "main.frasm",
        "config { modules { lib } }\nflow helper(a, b) { a -> b icmp }\ncapture {}",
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
}

/// Tests `-c`-only Solicited-Node Multicast redaction vs lossless non-`-c` `reverse`.
#[test]
fn test_v4_confidential_snmc_redaction_only_under_c() {
    let src = r#"
        host a { ipv6 fe80::1234:5678 mac 00:11:22:33:44:01 }
        host b { ipv6 ff02::1:ff34:5678 mac 33:33:ff:34:56:78 }
        capture {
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

capture {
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
