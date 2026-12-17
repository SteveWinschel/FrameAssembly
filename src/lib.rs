//! **FrameAssembly** (`frameassembly`) is an offline, rootless network packet compiler and decompiler that compiles `.frasm` code into `.pcap` and `.pcapng` packet captures—and decompiles `.pcap` / `.pcapng` captures back into canonical `.frasm` code—across **206 native Layer 2 through Layer 7 protocols**.
//!
//! * **Website & Browser Playground:** [frameassembly-lang.dev](https://frameassembly-lang.dev/) (compile `.frasm` <-> `.pcap`/`.pcapng` and inspect packets in the browser with zero install)
//! * **Repository & CLI:** [github.com/SteveWinschel/FrameAssembly](https://github.com/SteveWinschel/FrameAssembly)
//! * **Crates.io Package:** [crates.io/crates/frameassembly](https://crates.io/crates/frameassembly)
//! * **Learn FrameAssembly:** [frameassembly-lang.dev/learn](https://frameassembly-lang.dev/learn)
//! * **`.frasm` Format Specification (`text/vnd.frameassembly`):** [frameassembly-lang.dev/docs](https://frameassembly-lang.dev/docs)
//! * **AI / LLM Context:** [frameassembly-lang.dev/llms.txt](https://frameassembly-lang.dev/llms.txt) · [frameassembly-lang.dev/llms-full.txt](https://frameassembly-lang.dev/llms-full.txt)
//!
//! Whether you are testing firewall ACLs, simulating SNMPv3 traps, validating Suricata/Zeek IDS
//! rules, or verifying VLAN/QinQ/MPLS QoS markings, generating custom network traffic manually is
//! tedious—requiring lab hardware, manual fault triggers, raw-socket privileges (`CAP_NET_RAW`),
//! or manual TCP `SEQ`/`ACK` math in `Scapy`. FrameAssembly solves this for **network engineers,
//! firewall administrators, NOC/SOC analysts, OT/SCADA integrators, and CI pipelines** with a few
//! lines of `.frasm` code and two CLI commands: compile bit-exact capture files offline in
//! unprivileged user space (no root, no live raw sockets, no `libpcap`) and replay or inspect with
//! **`tcpreplay`**, **Wireshark**, **`tshark`**, **Suricata**, or **Zeek**.
//!
//! ## Upstream Companion Workflow: FrameAssembly $\rightarrow$ Wireshark / `tshark` / `tcpreplay` / IDS
//!
//! FrameAssembly is the **upstream packet-crafting compiler** in your network testing and analysis
//! pipeline—never a competitor to packet analyzers or live wire injectors:
//!
//! 1. **Compile, Inspect, Decompile & Update (`frameassembly` / `show` / `reverse` / `update`)**: Turn a declarative `.frasm`
//!    specification into a deterministic `.pcap` / `.pcapng` file with automatic
//!    RFC defaults, 4-tuple TCP `SEQ`/`ACK` progression, bidirectional port inheritance across
//!    `->` and `<-`, `repeat <count> { ... }` loops, IPv4/IPv6 dual-stack flow reuse, and full
//!    SNMPv3 USM (`MD5`/`SHA-1`/`SHA-2` + `DES`/`AES`) cryptography (`frameassembly demo.frasm output.pcap`,
//!    or `-` for `stdin`/`stdout` PCAPNG streaming)—preview any `.frasm` or `.pcap`/`.pcapng` packet
//!    ladder in the terminal with `frameassembly show demo.frasm` (via [`inspect`]), decompile an
//!    existing `.pcap` / `.pcapng` capture back into canonical `.frasm` code with
//!    `frameassembly reverse capture.pcap`, or keep the CLI current with `frameassembly update`
//!    (part of the 5 CLI subcommands: `show`, `reverse`, `update`, `help`, and `version`).
//! 2. **Inspect & Dissect (`Wireshark` / `tshark`)**: Open the generated `.pcap` in Wireshark or
//!    assert protocol fields in automated CI pipelines with `tshark -r output.pcap -V`.
//! 3. **Replay & Validate (`tcpreplay` / `Suricata` / `Zeek`)**: Inject the synthesized `.pcap`
//!    onto physical or virtual network interfaces at wire speed using `tcpreplay -i eth0 output.pcap`
//!    to test hardware firewalls, IDS/IPS sensors (**Suricata**, **Zeek**, **Snort**), NMS trap
//!    receivers, and industrial SCADA/OT appliances.
//!
//! ## Packet-Crafting Generator Comparison (`FrameAssembly` vs. `Scapy`, `text2pcap`, `Ostinato`)
//!
//! | Capability | **FrameAssembly (`.frasm`)** | **Python + `Scapy`** | **`text2pcap` (Hex Dumps)** | **`Ostinato` (GUI / Streams)** |
//! | :--- | :--- | :--- | :--- | :--- |
//! | **Primary Interface** | Declarative `.frasm` code (`1 line = 1 frame`) | Imperative Python scripts & classes | Raw hexadecimal byte offsets | Desktop GUI & stream dialogs |
//! | **Target Audience** | Network/firewall engineers & CI pipelines | Python developers & researchers | Analysts editing hex dumps | Desktop lab engineers |
//! | **Rootless / Offline** | Offline user space (no `libpcap` or raw sockets) | Requires Python + root for wire send | Offline user space | Requires daemon / agent setup |
//! | **TCP `SEQ`/`ACK` & Ports** | Automatic 4-tuple `SEQ`/`ACK` & `<-` port swap | Manual per-packet sequence math | Manual hex recalculation | Manual per-stream configuration |
//! | **SNMPv3 `authPriv` USM** | Built-in RFC 3414/3826/7860 `SHA-2` + `AES`/`DES` | Manual ASN.1 BER & crypto code | Impractical by hand | Not built-in |
//! | **Version Control** | Clean, diffable UTF-8 `.frasm` code | Code scripts coupled to Python env | Opaque hex blobs | Binary/protobuf stream files |
//!
//! ## Common Network Testing Scenarios
//!
//! ### 1. Generate Custom Network Traffic & Protocol Exchanges Without Raw Sockets
//!
//! Instead of setting up a Python environment for `Scapy`, requesting `CAP_NET_RAW` root privileges, or calculating hexadecimal byte offsets in `text2pcap`, write your hosts and packet lines in `.frasm` code and compile directly to `.pcap` in unprivileged user space:
//!
//! ```frameassembly
//! host client { ip 192.168.1.100 }
//! host server { ip 8.8.8.8 }
//! flow dns_resolve(c, s) {
//!     c -> s dns query txid 0x1a2b qname "example.com" qtype "A"
//!     c <- s dns response txid 0x1a2b qname "example.com" qtype "A" rdata "93.184.216.34"
//! }
//! compile { dns_resolve(client, server) }
//! ```
//!
//! ```console
//! $ frameassembly dns.frasm dns.pcap
//! ```
//!
//! ### 2. Simulate SNMPv1/v2c & Encrypted SNMPv3 `authPriv` Traps Without Touching Live Gear
//!
//! Simulating SNMP traps to verify Zabbix, SolarWinds, LibreNMS, PRTG, or `snmptrapd` alerting rules normally requires configuring agent credentials, loading MIB files, and manually triggering faults on a switch. FrameAssembly replaces that with a few lines of `.frasm` code (performing RFC 3414/3826/7860 USM key localization `Ku -> Kul`, HMAC signing, and `DES-CBC`/`AES-128-CFB` encryption automatically) and two CLI commands:
//!
//! ```frameassembly
//! host router { ip 10.151.0.1 }
//! host soc    { ip 10.151.0.250 }
//! flow snmpv3_trap(r, s) {
//!     r -> s snmp3 trap user "admin" engineid "80001f8880510001" auth sha256 "authpass123" priv aes "privpass123" oid 1.3.6.1.6.3.1.1.5.3
//! }
//! compile { snmpv3_trap(router, soc) }
//! ```
//!
//! ```console
//! $ frameassembly trap.frasm trap.pcap && tcpreplay -i eth0 trap.pcap
//! ```
//!
//! ### 3. Test 802.1Q `vlan` Trunks, 802.1ad `qinq`, `mpls` & `dscp` QoS Queues
//!
//! Desktop OS network stacks and NIC drivers often strip 802.1Q VLAN tags and block raw-socket injection of carrier `qinq` double tags or custom DiffServ markings. FrameAssembly writes inner and outer VLAN tags, MPLS label stacks, and `dscp` priority bits directly into the `.pcap` file:
//!
//! ```frameassembly
//! host hub    { ip 10.99.1.1 }
//! host branch { ip 10.99.1.2 }
//! flow qinq_flow(h, b) {
//!     h -> b qinq 850 innervlan 12 icmp echorequest
//!     h <- b qinq 850 innervlan 12 icmp echoreply
//! }
//! compile { qinq_flow(hub, branch) }
//! ```
//!
//! ```console
//! $ frameassembly trunk.frasm trunk.pcap && tshark -r trunk.pcap -V
//! ```
//!
//! ### 4. Validate Firewall ACLs & Suricata / Zeek / Snort IDS Rules
//!
//! Stateful firewalls and IDS engines drop isolated packets that lack a valid 3-way TCP handshake or sequence progression. FrameAssembly tracks 4-tuple TCP `SEQ`/`ACK` progression and bidirectional port inheritance across `->` and `<-` automatically:
//!
//! ```frameassembly
//! host client { ip 192.168.1.10 }
//! host server { ip 192.168.1.80 }
//! flow ids_probe(c, s) {
//!     c -> s tcp syn srcport 49152 dstport 80 win 65535 mss 1460 wait 1ms
//!     c <- s tcp syn ack win 65535 mss 1460 wait 1ms
//!     c -> s tcp ack wait 1ms
//!     c -> s http get uri "/malicious-probe" hosthdr "target.local" wait 5ms
//!     c <- s http status 403 reason "Forbidden" body "Blocked" wait 2ms
//! }
//! compile { ids_probe(client, server) }
//! ```
//!
//! ```console
//! $ frameassembly ids_test.frasm ids_test.pcap && suricata -r ids_test.pcap
//! ```
//!
//! ### 5. Reproduce Customer Incidents & Sanitize Captures for Vendor TAC Tickets
//!
//! Instead of scrubbing production PCAPs and risking leaked internal IPs or customer payloads, write a clean `.frasm` reproducer containing only the relevant protocol exchange:
//!
//! ```frameassembly
//! host client { ip 10.0.0.10 }
//! host radius { ip 10.0.0.1 }
//! flow auth_lifecycle(c, r) {
//!     c -> r radius accessrequest user "alice" nasip 10.0.0.10
//!     c <- r radius accessaccept
//! }
//! compile { auth_lifecycle(client, radius) }
//! ```
//!
//! ```console
//! $ frameassembly tac_ticket.frasm sanitized.pcap
//! ```
//!
//! ### 6. Test Industrial OT / SCADA Firewalls Without a Live PLC
//!
//! Generate bit-accurate Modbus TCP, IEEE 1815 DNP3 (with automatic CRC-16), Siemens S7comm, BACnet/IP, EtherNet/IP, and OPC UA frames without physical PLCs or simulator VMs:
//!
//! ```frameassembly
//! host scada_master   { ip 10.200.1.10 }
//! host rtu_outstation { ip 10.200.1.50 }
//! flow dnp3_poll(m, o) {
//!     m -> o dnp3 read src 10 dst 20 group 1 variation 2
//! }
//! compile { dnp3_poll(scada_master, rtu_outstation) }
//! ```
//!
//! ```console
//! $ frameassembly ot_test.frasm ot_test.pcap && tshark -r ot_test.pcap -Y dnp3
//! ```
//!
//! ## `.frasm` File Extension & Media Type Disambiguation (`text/vnd.frameassembly`)
//!
//! `.frasm` is the canonical file extension for FrameAssembly network packet specifications
//! (IANA vendor media type `text/vnd.frameassembly`, specified in
//! [frameassembly-lang.dev/docs](https://frameassembly-lang.dev/docs)).
//! FrameAssembly `.frasm` files (`host`, `flow`, `compile`, `->`, `<-`, `//` comments) are completely
//! distinct from x86 Flat Assembler `.fasm` source files (`; ` comments, `format PE`/`ELF`, x86
//! mnemonics) and SymbiFlow/F4PGA FPGA `.fasm` bitstream assembly files (`#` comments, hardware tile bit paths).
//!
//! ## Six-Stage Zero-Copy Compiler Pipeline
//!
//! 1. **Stage 1 — Zero-Copy Lexical Analysis ([`lexer`])**: [`logos`]-powered DFA scanner
//!    ([`lexer::lex`]) recognizing 1,495 strict-lowercase `[a-z0-9]+` DSL keywords, all 206 protocols,
//!    nanosecond-to-minute time units (`ns`, `us`, `ms`, `s`, `m`), IPv4/IPv6/MAC literals, and
//!    ASN.1 OIDs without heap string allocations.
//! 2. **Stage 2 — Two-Phase Token-Slice Parsing ([`parser`], [`ast`])**: [`winnow`] combinator
//!    parser ([`parser::parse_program`]) operating over [`parser::Stream`] (with optional UTF-8 BOM
//!    `\u{feff}` skipped at lexer level so byte spans stay aligned)
//!    with `repeat <u64> { ... }`, nested `flow` calls, and protocol-scoped modifier dispatch so
//!    shared sub-keywords never shadow across protocol boundaries.
//! 3. **Stage 3 — Semantic Validation ([`parser::validate_semantics`], [`error`])**: Enforces
//!    case-insensitive symbol uniqueness, flow arity, nested-flow cycle & depth checks, homogeneous
//!    IPv4/IPv6 endpoint pairs, and IEEE/RFC field bounds with byte-accurate [`miette`] source spans
//!    ([`error::CompilerError`]).
//! 4. **Stage 4 — Zero-Heap Wire Builders, Checksums & Crypto ([`builders`], [`packet`])**:
//!    Encapsulates frames inner-outward (`L7 -> L4 -> L3 -> MPLS/QinQ/VLAN/Ethernet II`) with
//!    disjoint-slice RFC 1071 checksums ([`packet::internet_checksum`]), RFC 8200 UDP
//!    `0x0000 -> 0xFFFF` folding, RFC 9260 SCTP Castagnoli CRC32c, IEEE 1815 DNP3 CRC-16, negative
//!    corruption overrides (`badipchecksum`, `badchecksum`, `nochecksum`, `badfcs`), and
//!    RFC 3414/3826/7860 SNMPv3 USM key localization (`Ku -> Kul`), `DES-CBC`/`AES-128-CFB`, and
//!    truncated HMAC signing.
//! 5. **Stage 5 — Stateful 4-Tuple & Bidirectional Port Engine ([`backend`])**: Expands `repeat`
//!    loops and nested `flow` invocations (with unshadowed global `host` access), tracks two-stage
//!    port inheritance across `->` and `<-`, shares canonical 4-tuple TCP sequence/acknowledgment
//!    state across raw `tcp` and L7 protocols, preserves dynamic builder ports/multicast targets,
//!    and derives RFC 1112 (`01:00:5e:xx:xx:xx`) and RFC 2464 (`33:33:xx:xx:xx:xx`) multicast MACs.
//! 6. **Stage 6 — Classic `.pcap` & Nanosecond `PCAPNG` Serialization ([`pcap`]), Terminal Inspection ([`inspect`]) & 5-Stage Reverse PCAP Decompiler ([`reverse`])**: Emits classic libpcap `.pcap` files
//!    ([`pcap::serialize_classic_pcap`]) when the output path ends with `.pcap` and `SHB -> IDB -> EPB` `PCAPNG` blocks
//!    ([`pcap::serialize_pcapng`], [`pcap::serialize_pcapng_with_metadata`], [`pcap::write_capture_file_with_metadata`]) with `LINKTYPE_ETHERNET`, `IfTsResol(9)` (`10^-9`s) timestamps, and per-frame `epb_comment` options for `.pcapng`; renders terminal packet ladders via [`inspect::format_packet_ladder`];
//!    and decompiles `.pcap` / `.pcapng` captures into canonical `.frasm` code via
//!    [`reverse::reverse_pcap_reader`], [`reverse::reverse_pcap_bytes`], and
//!    [`reverse::reverse_pcap_file`] across a 5-stage reverse pipeline (`container.rs`,
//!    `topology.rs`, `oracle.rs`, `shadow_emit.rs`, and `src/reverse/{l2,l3,l4,l7}/<protocol>.rs`)
//!    with per-packet self-checking compiler oracle verification.
//!
//! ## Supported Protocol Matrix (206 Native Protocols)
//!
//! | OSI Layer | Count | Supported Protocols |
//! | :--- | :---: | :--- |
//! | **Layer 2 (Data Link, TSN, SAN & Switching)** | 34 | `arp`, `vlan` (802.1Q), `qinq` (802.1ad), `mpls`, `lldp`, `stp` / `rstp`, `lacp`, `eapol` (802.1X), `cdp`, `isis`, `macsec`, `pfc`, `pppoe`, `nsh`, `profinet`, `goose`, `sv`, `ethercat`, `cfm`, `hsr`, `prp`, `mrp`, `epl`, `sercosiii`, `gptp`, `rtag`, `avtp`, `mka`, `efmoam`, `fcoe`, `fip`, `udld`, `vtp`, `dtp` |
//! | **Layer 3 (Control, Tunnel, VPN, Routing)** | 39 | `icmp` / `ICMPv6`, `ndp`, `igmp`, `mld`, `gre`, `vxlan`, `geneve`, `ipip`, `srv6`, `erspan`, `ipsec`, `esp`, `ah`, `ikev2`, `wireguard`, `ospf`, `bgp`, `rip`, `vrrp`, `hsrp`, `glbp`, `pim`, `bfd` / `sbfd`, `openflow`, `rsvp`, `ldp`, `bmp`, `rpkirtr`, `l2tp`, `lisp`, `gtpu`, `eigrp`, `pcep`, `nhrp`, `babel`, `capwap`, `openvpn`, `lspping`, `teredo` |
//! | **Layer 4 (Transport)** | 5 | `tcp` (MPTCP/TCP-AO), `udp`, `sctp`, `dccp`, `udplite` |
//! | **Layer 7 (SNMP, Infra, Naming, Time, AAA, Telemetry)** | 27 | `snmp1`, `snmp2`, `snmp3`, `dns`, `mdns`, `llmnr`, `nbns`, `nbss`, `nbdgm`, `dhcp` / `DHCPv6`, `ntp`, `ptp`, `radius` (CoA), `kpasswd`, `tacacs`, `syslog`, `netflow`, `ipfix`, `sflow`, `collectd`, `agentx`, `ipmi`, `netconf`, `twamp` (`stamp`), `portmap`, `slp`, `zabbix` |
//! | **Layer 7 (Web, Cloud, Proxy, Telecom Core, VoIP)** | 44 | `http`, `http2`, `grpc`, `websocket`, `proxyproto`, `doh`, `ocsp`, `wsdiscovery`, `icap`, `tls`, `dtls`, `quic`, `tftp`, `ftp`, `ssh`, `telnet`, `whois`, `socks` (v4/v5), `rdp`, `vnc`, `irc`, `sip`, `rtp`, `rtcp`, `rtsp`, `srt`, `stun`, `turn`, `ssdp`, `h323`, `sccp`, `mgcp`, `gtpc`, `pfcp`, `diameter`, `ngap`, `s1ap`, `m3ua`, `smpp`, `xnap`, `f1ap`, `e1ap`, `x2ap`, `bittorrent` (`7` `native_sctp` PPIDs: `ngap`/`s1ap`/`m3ua`/`xnap`/`f1ap`/`e1ap`/`x2ap`) |
//! | **Layer 7 (Mail, Auth, Storage, Fabrics, DB, Brokers, IoT)** | 30 | `smtp`, `imap`, `pop3`, `kerberos`, `ldap`, `ntlm`, `dcerpc`, `smb`, `smb1`, `nfs`, `p9`, `iscsi`, `isns`, `nvmetcp`, `rocev2`, `postgres`, `mysql`, `mssql`, `mongodb`, `tns`, `cql`, `drda`, `redis`, `memcached`, `mqtt`, `coap`, `amqp` (0-9-1/1.0), `kafka`, `zep`, `matter` |
//! | **Layer 7 (Industrial OT, Substation, Utility & Automotive)** | 27 | `modbus`, `bacnet`, `dnp3`, `s7comm`, `s7commplus`, `ethernetip`, `opcua`, `iec104`, `mms`, `synchrophasor`, `hartip`, `fins`, `melsec`, `someip`, `doip`, `c1222`, `gesrtp`, `rocplus`, `bsap`, `knxnetip`, `ams`, `rtps`, `dlms`, `rgoose`, `pcom`, `lon`, `asterix` |
//!
//! ## Documentation & Use Cases
//!
//! * [Learn FrameAssembly](https://frameassembly-lang.dev/learn) — Five-Minute Quickstart, The FrameAssembly Book, interactive browser Debugging Labs, and FrameAssembly by Example.
//! * [Documentation](https://frameassembly-lang.dev/docs) — Getting started with `.frasm` code, defaults vs. overrides, automatic TCP `SEQ`/`ACK` & reply ports, per-layer protocol references (L2, L3, L4, SNMP, infrastructure & telemetry, web & cloud, mail/auth/storage/databases, industrial OT), multi-host dual-stack topologies, the `.frasm` media type specification (`text/vnd.frameassembly`), and compiler internals (Rust API, EBNF/GBNF/Lark grammars).
//! * [Use Cases & Examples](https://frameassembly-lang.dev/use-cases) — Ready-to-run `.frasm` recipes for SNMPv1/v2c/v3 traps, firewall ACL verification, VLAN/QinQ/MPLS QoS tagging, IDS/IPS validation, OT/SCADA testing, and `.pcap` reversal.
//!
//! ## FrameAssembly DSL Syntax Example
//!
//! ```frameassembly
//! // Define the client and HTTP server endpoints
//! host client {
//!     ip 10.0.0.10
//!     mac 00:11:22:33:44:55
//! }
//!
//! host web_server {
//!     ip 10.0.0.80
//!     mac aa:bb:cc:dd:ee:ff
//! }
//!
//! // TCP 3-way handshake followed by an HTTP GET request and 200 OK response
//! flow web_session(c, s) {
//!     c -> s tcp syn srcport 51234 dstport 80 win 65535 mss 1460 wait 1ms
//!     c <- s tcp syn ack win 65535 mss 1460 wait 1ms
//!     c -> s tcp ack wait 1ms
//!     c -> s http get uri "/index.html" hosthdr "example.com" wait 5ms
//!     c <- s http status 200 reason "OK" body "<h1>Hello</h1>" wait 2ms
//! }
//!
//! // Build the output capture
//! compile {
//!     web_session(client, web_server)
//! }
//! ```
//!
//! ## Rust Library Quickstart
//!
//! Parse a `.frasm` program and synthesize raw Ethernet frames paired with nanosecond timestamps in memory:
//!
//! ```rust
//! use frameassembly::backend::compile_program;
//! use frameassembly::parser::parse_program;
//!
//! let frasm_source = r#"
//!     host sensor { ip 192.168.10.5  mac 00:1a:2b:3c:4d:5e }
//!     host plc    { ip 192.168.10.20 mac 00:1a:2b:3c:4d:5f }
//!
//!     flow modbus_poll(c, s) {
//!         c -> s modbus txid 1 unitid 1 readholdingregisters addr 100 count 4 wait 5ms
//!         c <- s modbus txid 1 unitid 1 readholdingregisters isresponse value 42 wait 5ms
//!     }
//!
//!     compile {
//!         modbus_poll(sensor, plc)
//!     }
//! "#;
//!
//! let program = parse_program(frasm_source).expect("valid FrameAssembly program");
//! let packets = compile_program(&program).expect("successful packet synthesis");
//! assert_eq!(packets.len(), 2);
//! assert!(packets[0].0.len() > 54);
//! assert_eq!(packets[1].1 - packets[0].1, 5_000_000); // 5ms delta in nanoseconds
//! ```
//!
//! Inspect structured [`error::CompilerError`] diagnostics and byte-offset spans when validating
//! untrusted `.frasm` input:
//!
//! ```rust
//! use frameassembly::error::CompilerError;
//! use frameassembly::parser::parse_program;
//!
//! let invalid_frasm = r#"
//!     host v4_host { ip 10.0.0.1 }
//!     host v6_host { ip 2001:db8::1 }
//!     flow bad_ping(a, b) { a -> b icmp echorequest }
//!     compile { bad_ping(v4_host, v6_host) }
//! "#;
//!
//! let err = parse_program(invalid_frasm).expect_err("mixed address families must fail");
//! match err {
//!     CompilerError::SemanticError { message, span, .. } => {
//!         assert!(message.contains("Mixed IPv4 and IPv6 endpoints"));
//!         assert!(span.1 > 0);
//!     }
//!     other => panic!("unexpected error variant: {:?}", other),
//! }
//! ```

extern crate alloc;

pub mod ast;
pub mod backend;
pub mod builders;
pub mod error;
pub mod inspect;
pub mod lexer;
pub mod packet;
pub mod parser;
pub mod pcap;
pub mod reverse;
/// SNMP packet builder (backwards compatibility alias).
pub use builders::snmp::builder as snmp_builder;
/// SNMPv3 Cryptography (backwards compatibility alias).
pub use builders::snmp::crypto as snmp_crypto;
