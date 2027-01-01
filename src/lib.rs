//! **FrameAssembly** (`frameassembly`) is an offline, rootless network packet compiler and decompiler that compiles `.frasm` code into `.pcap` and `.pcapng` packet captures—and decompiles `.pcap` / `.pcapng` captures back into canonical `.frasm` code—across **1,175 native Layer 2 through Layer 7 protocols**.
//!
//! * **Website & Browser Playground:** [frameassembly-lang.dev](<https://frameassembly-lang.dev/>) (compile `.frasm` <-> `.pcap`/`.pcapng` and inspect packets in the browser with zero install)
//! * **Repository & CLI:** [github.com/SteveWinschel/FrameAssembly](<https://github.com/SteveWinschel/FrameAssembly>)
//! * **Crates.io Package:** [crates.io/crates/frameassembly](<https://crates.io/crates/frameassembly>)
//! * **Learn FrameAssembly:** [frameassembly-lang.dev/learn](<https://frameassembly-lang.dev/learn>)
//! * **`.frasm` Format Specification (`text/vnd.frameassembly`):** [frameassembly-lang.dev/docs](<https://frameassembly-lang.dev/docs>)
//! * **AI / LLM Context:** [frameassembly-lang.dev/llms.txt](<https://frameassembly-lang.dev/llms.txt>) · [frameassembly-lang.dev/llms-full.txt](<https://frameassembly-lang.dev/llms-full.txt>)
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
//! 1. **Compile, Scaffold, Inspect, Decompile & Update (`frameassembly` / `new` / `show` / `reverse` / `update`)**: Turn a declarative `.frasm`
//!    specification into a deterministic `.pcap` / `.pcapng` file with automatic
//!    RFC defaults, scoped `config { ... }` controls (`modules { ... }`, `mtu`, RFC 3339 or Unix
//!    `capturestart`, `typing implicit | explicit`, `random { seed  ip  wait  payload }`, and flat
//!    `defaults { wait  ttl  srcport  win  ipid }`), the lazy 16-flow automatic prelude, 4-tuple TCP
//!    `SEQ`/`ACK` progression, bidirectional port inheritance across `->` and `<-`, exact-copy
//!    `copies <count> { ... }`, stateful `iterations <count> { ... }`, direct single `a..b` ranges,
//!    standalone `wait <duration | random>`, `15` flow parameter types (including `protocol`,
//!    `duration`, and `string`), and full SNMPv3 USM (`MD5`/`SHA-1`/`SHA-2` + `DES`/`AES`)
//!    cryptography (`frameassembly demo`)—scaffold a starter file with `frameassembly new demo`,
//!    preview any `.frasm` or `.pcap`/`.pcapng` packet ladder in the terminal with
//!    `frameassembly show demo.frasm` (via [`inspect`]), decompile an existing `.pcap` / `.pcapng`
//!    capture back into canonical `.frasm` code with `frameassembly reverse trace` (or `-c` with
//!    optional `--save-key` / `--key`), or keep the CLI current with `frameassembly update` (with
//!    built-in `-h`/`--help` and `-V`/`--version`).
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
//! capture { dns_resolve(client, server) }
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
//! capture { snmpv3_trap(router, soc) }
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
//! capture { qinq_flow(hub, branch) }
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
//! capture { ids_probe(client, server) }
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
//! capture { auth_lifecycle(client, radius) }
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
//! capture { dnp3_poll(scada_master, rtu_outstation) }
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
//! [frameassembly-lang.dev/docs](<https://frameassembly-lang.dev/docs>)).
//! FrameAssembly `.frasm` files (`config`, `host`, `flow`, `capture`, `->`, `<-`, `//` comments) are completely
//! distinct from x86 Flat Assembler `.fasm` source files (`; ` comments, `format PE`/`ELF`, x86
//! mnemonics) and SymbiFlow/F4PGA FPGA `.fasm` bitstream assembly files (`#` comments, hardware tile bit paths).
//!
//! ## Six-Stage Zero-Copy Compiler Pipeline
//!
//! 1. **Stage 1 — Zero-Copy Lexical Analysis ([`lexer`])**: [`logos`]-powered DFA scanner
//!    ([`lexer::lex`]) recognizing strict-lowercase `[a-z0-9]+` DSL keywords, all 1,175 protocols,
//!    nanosecond-to-day time units (`ns`, `us`, `ms`, `s`, `m`, `h`, `d`), IPv4/IPv6/MAC literals, and
//!    ASN.1 OIDs without heap string allocations.
//! 2. **Stage 2 — Two-Phase Token-Slice Parsing ([`parser`], [`ast`])**: [`winnow`] combinator
//!    parser ([`parser::parse_program`]) operating over [`parser::Stream`] (with optional UTF-8 BOM
//!    `\u{feff}` skipped at lexer level so byte spans stay aligned)
//!    with `copies <u64> { ... }`, `iterations <u64> { ... }`, direct `a..b` ranges, standalone
//!    `wait`, nested `flow` calls, and protocol-scoped modifier dispatch so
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
//! 5. **Stage 5 — Stateful 4-Tuple & Bidirectional Port Engine ([`backend`])**: Expands `copies`,
//!    `iterations`, direct `a..b` ranges, standalone `wait`, and nested `flow` invocations (with
//!    unshadowed global `host` access), tracks two-stage port inheritance across `->` and `<-`
//!    (default ephemeral `srcport 49152`), shares canonical 4-tuple TCP sequence/acknowledgment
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
//! ## Supported Protocol Matrix (1,175 Native Protocols)
//!
//! | Vertical | Count | Supported Protocols |
//! | :--- | :---: | :--- |
//! | **L2 Switching, Core & Fallbacks** | 86 | `arp`, `vlan`, `qinq`, `lldp`, `stp`, `lacp`, `eapol`, `mpls`, `cdp`, `macsec`, `pppoe`, `cfm`, `udld`, `vtp`, `dtp`, `mvrp`, `mmrp`, `gvrp`, `gmrp`, `pagp`, `atcp`, `avsp`, `bacp`, `bap`, `bcpbpdu`, `bcpncp`, `bncp`, `bofl`, `cbcp`, `ccp`, `cdpcp`, `chap`, `dncp`, `ecpppp`, `eth`, `fgcphb`, `fgcpsess`, `hperm`, `hpextllc`, `intelans`, `ipv6cp`, `ipxcp`, `lcp`, `llc`, `llcudp`, `lqr`, `mplscp`, `mplsmac`, `mplsmcc`, `mplspmdlm`, `mplspmdlmdm`, `mplspmdm`, `mplspmilm`, `mplspmilmdm`, `mplspsc`, `mplstpfm`, `mplstplock`, `mplsy1711`, `nbfcp`, `nsrp`, `oampdu`, `osinlcp`, `pap`, `pppcomp`, `pppeap`, `pppeth`, `pppipcp`, `pppmp`, `pppmux`, `pppmuxcp`, `pwethcw`, `pwethnocw`, `pwoam`, `rarp`, `realtek`, `realtekrep`, `roce`, `slccp`, `snap`, `spap`, `teb`, `vjc`, `vjuc`, `vlacp`, `vsncp`, `vsnp` |
//! | **L2 Industrial, SAN, Mesh & Legacy** | 135 | `isis`, `pfc`, `nsh`, `profinet`, `goose`, `sv`, `ethercat`, `hsr`, `prp`, `mrp`, `epl`, `sercosiii`, `gptp`, `rtag`, `avtp`, `mka`, `efmoam`, `fcoe`, `fip`, `pbb`, `etag`, `trill`, `mrpmsrp`, `aoe`, `homeplugav`, `homeplug`, `lltd`, `batadv`, `aarp`, `ddp`, `ipx`, `decdna`, `declat`, `decstp`, `vinesip`, `xnsidp`, `ncsi`, `rrcp`, `rldp`, `wol`, `ectp`, `cfp`, `ciscometadata`, `vntag`, `ecp`, `gnw`, `llt`, `ieee1905`, `wsmp`, `cesoeth`, `cgmp`, `edp`, `fdp`, `sonmp`, `clnp`, `esis`, `rohc`, `brdwlk`, `mdshdr`, `elmi`, `mih`, `ismp`, `ibmrpl`, `ieee802a`, `brcmtag`, `hyperscsi`, `dlr`, `rtmac`, `ecpri`, `asamcmp`, `tecmp`, `tte`, `lacpmarker`, `ossp`, `macc`, `msnlb`, `acfcan`, `acfcanbrief`, `acfflexray`, `acflin`, `acfmost`, `acfparallel`, `acfsensor`, `acfsensorbrief`, `acfserial`, `avdeccacmp`, `avdeccadp`, `avdeccaecp`, `bier`, `bluecom`, `bpq`, `cl3`, `crf`, `csmencaps`, `dectmitel`, `eero`, `eoe`, `foe`, `ipxllc`, `l2isis`, `lapbether`, `linx`, `llap`, `mopdl`, `moprc`, `mpoa`, `netbiosllc`, `ntscf`, `nwp`, `oranfhcus`, `pnmrrt`, `pnptcp`, `pwcesopsn`, `pwsatopcw`, `qnet`, `rawfr`, `roofnet`, `rplllc`, `rtcfg`, `siii`, `slmp`, `snaeth`, `snallc`, `tdmoe`, `telkonet`, `vinesecho`, `vinesllc`, `wimaxm2m`, `wpaneth`, `x25llc`, `mctp`, `mctpc`, `pldm`, `spdm`, `nvmemi` |
//! | **L3 Core, IPv4/IPv6 & Tunnels** | 101 | `icmp`, `ndp`, `gre`, `vxlan`, `geneve`, `ipsec`, `esp`, `ah`, `ikev2`, `wireguard`, `openflow`, `ipip`, `srv6`, `erspan`, `bmp`, `rpkirtr`, `l2tp`, `lisp`, `gtpu`, `pcep`, `capwap`, `openvpn`, `lspping`, `teredo`, `etherip`, `mplsinip`, `mplsinudp`, `ethoverip`, `pgm`, `hip`, `shim6`, `mipv6`, `igrp`, `xtp`, `dsr`, `ax25`, `ipcomp`, `dvmrp`, `rgmp`, `vinesfrp`, `amt`, `mip`, `autorp`, `dlep`, `ayiya`, `batman`, `ancp`, `cpha`, `asap`, `wccp`, `wlccp`, `jmirror`, `mactelnet`, `mndp`, `arubaadp`, `papi`, `dhcpfo`, `portcontrol`, `aggfrag`, `ax4000ip`, `batgw`, `batvis`, `chaos`, `fcipproto`, `gue`, `homa`, `hopopt`, `il`, `ipv6frag`, `ipv6nonxt`, `ipv6opts`, `ipv6route`, `ipxinip`, `irtp`, `isakmp`, `isotp4`, `mux`, `ncs`, `netblt`, `nvgre`, `nvp2`, `ple`, `pup`, `rawip`, `rfc1241encap`, `rfc908rdp`, `rohcinip`, `scps`, `sixlowpaneth`, `skipproto`, `sscopmce`, `st2`, `stt`, `swipe`, `tcpencap`, `udpencap`, `vmtp`, `vxlangpe`, `wesp`, `xip`, `xnet` |
//! | **L3 Routing, Multicast & Mobility** | 37 | `igmp`, `mld`, `ospf`, `bgp`, `rip`, `vrrp`, `hsrp`, `pim`, `bfd`, `rsvp`, `ldp`, `glbp`, `eigrp`, `nhrp`, `babel`, `msdp`, `aodv`, `olsr`, `cbt`, `egp`, `ggp`, `hmp`, `idpr`, `idprcmtp`, `idrp`, `ifmp`, `igap`, `ilnp`, `isisipv4`, `lisptcp`, `manet`, `mobile`, `msnip`, `mtp`, `norm`, `rsvpe2ei`, `sdrp` |
//! | **L4 Transport & Session Framing** | 8 | `tcp`, `udp`, `sctp`, `dccp`, `udplite`, `cltp`, `ipxspx`, `xnsspp` |
//! | **L7 Classic Internet & Naming** | 27 | `dns`, `mdns`, `dhcp`, `ntp`, `syslog`, `tftp`, `ftp`, `ssh`, `telnet`, `whois`, `llmnr`, `rlogin`, `rsh`, `atnbp`, `chargen`, `daytime`, `ddtp`, `dhcpv6bulk`, `discard`, `doirp`, `echoproto`, `finger`, `gopher`, `iperf2`, `timeproto`, `tsp`, `xyplex` |
//! | **L7 Web, API, RPC & Security** | 100 | `radius`, `tacacs`, `http`, `http2`, `grpc`, `websocket`, `tls`, `quic`, `stun`, `kerberos`, `ntlm`, `socks`, `doh`, `diameter`, `turn`, `ocsp`, `portmap`, `dtls`, `icap`, `proxyproto`, `acap`, `ardp`, `beep`, `cldap`, `icp`, `kink`, `krb4`, `lwres`, `xti`, `ndps`, `sane`, `reloadframing`, `spdy`, `cmp`, `pkixtsp`, `nntp`, `roughtime`, `winsrepl`, `who`, `xot`, `acse`, `adb`, `adbcs`, `ajp13`, `banana`, `cmip`, `comsat`, `cotp`, `dbus`, `dictp`, `drb`, `etch`, `fc00`, `fcgi`, `findnd`, `gdb`, `gemini`, `giop`, `gopherplus`, `gquic`, `icep`, `jxta`, `lmtp`, `miop`, `msp`, `msproxy`, `nameserver`, `netstat`, `nex`, `ntalk`, `odmr`, `osipres`, `osises`, `pdutransport`, `poppassd`, `proxy`, `qotd`, `restconf`, `rfc1413`, `rje`, `ros`, `rpcap`, `rtse`, `rwhois`, `sieve`, `spartan`, `systat`, `talk`, `tpkt`, `userlog`, `uucp`, `wtls`, `ziop`, `zrtp`, `ntske`, `bhttp`, `ohttp`, `masque`, `cose`, `derp` |
//! | **L7 Mail, Directory, Auth & Windows** | 97 | `smtp`, `imap`, `pop3`, `ldap`, `smb`, `dcerpc`, `kpasswd`, `acme`, `atsvc`, `caldav`, `carddav`, `cdsclerk`, `cdssolicit`, `clusapi`, `conv`, `crl`, `dap`, `dcomoxid`, `disp`, `dnscrypt`, `dnsserverrpc`, `dop`, `doq`, `dot`, `drsuapi`, `dsp`, `dssetup`, `dtpt`, `dvcs`, `efsrpc`, `emsmdb`, `epm`, `epm4`, `est`, `eventlog`, `eventlog6`, `fortinetsso`, `frsapi`, `frsrpc`, `frstrans`, `fsrvp`, `hkp`, `icpr`, `idispatch`, `initshutdown`, `iprovclass`, `iremotewinspool`, `iremunknown`, `iremunknown2`, `isystemactivator`, `itypeinfo`, `iwbem`, `iwbemcid`, `iwbemcidx`, `iwbemservices`, `jmap`, `lsarpc`, `mapi`, `mdssvc`, `messenger`, `mgmt`, `netdfs`, `netlogon`, `nspi`, `odoh`, `opsi`, `pnp`, `radsec`, `rdaclif`, `remact`, `rexec`, `rfr`, `rpcecho`, `rras`, `rsacct`, `rsmisc`, `rspgo`, `rsplcy`, `samr`, `scep`, `scim`, `scvp`, `spoolss`, `srvsvc`, `svcctl`, `tacacsudp`, `tapi`, `trksvr`, `tsch`, `webdav`, `winreg`, `witness`, `wkssvc`, `x400p1`, `x400p22`, `x400p3`, `x400p7` |
//! | **L7 Storage, Filesystems & VCS** | 101 | `nfs`, `nbns`, `rocev2`, `iscsi`, `nvmetcp`, `nbss`, `nbdgm`, `smb1`, `cql`, `drda`, `p9`, `isns`, `bjnp`, `cvspserver`, `artemis`, `dlsw`, `dlm3`, `gdsdb`, `epmd`, `jdwp`, `kt`, `ndmp`, `nbd`, `dsi`, `afp`, `ncp`, `rsync`, `git`, `distcc`, `bzr`, `rx`, `afs`, `uftp4`, `uftp5`, `dblsp`, `opafe`, `cups`, `gearman`, `couchbase`, `aerospike`, `beanstalkd`, `beegfs`, `bolt`, `bootparams`, `ceph`, `clickhouse`, `ctdb`, `dblspdisc`, `fmp`, `ftam`, `glustercbk`, `glusterdump`, `glusterfs`, `glusterhnd`, `glustermgmt`, `glusterpmap`, `hdfs`, `hdfsdata`, `ifcp`, `ignite`, `influxline`, `iwarpmpa`, `klm`, `laplink`, `nats`, `netdump`, `netsync`, `nfsacl`, `nfsauth`, `nfsmount`, `nisplus`, `nispluscb`, `nlm`, `nng`, `nsm`, `ocfs2`, `pcnfsd`, `pulsar`, `rethinkdb`, `rexd`, `rquota`, `rstat`, `rusers`, `rwall`, `sadmind`, `serf`, `sgimount`, `slurm`, `solr`, `spray`, `statnotify`, `stomp`, `tarantool`, `udt`, `usbip`, `ypbind`, `yppasswd`, `ypserv`, `ypxfr`, `zookeeper`, `rdmap` |
//! | **L7 Databases, Brokers & Cloud** | 28 | `redis`, `memcached`, `mysql`, `postgres`, `mqtt`, `amqp`, `mssql`, `kafka`, `mongodb`, `tns`, `elasticsearch`, `aeron`, `compstatus`, `corosync`, `erldp`, `hpfeeds`, `hzlcst`, `lbmr`, `lbmsrs`, `lbtrm`, `lbtru`, `mq`, `openwire`, `riemann`, `scylla`, `vmwarehb`, `yami`, `zmtp` |
//! | **L7 Telemetry, Management & Observability** | 46 | `snmp1`, `snmp2`, `snmp3`, `netflow`, `ipfix`, `sflow`, `ipmi`, `twamp`, `netconf`, `zabbix`, `collectd`, `agentx`, `slp`, `ipdr`, `lmp`, `pktc`, `pktcmtafqdn`, `iperf3`, `ipvs`, `kdp`, `kismet`, `knet`, `lsdp`, `njack`, `omapi`, `pmcd`, `pmproxy`, `smux`, `tivoconnect`, `tpcp`, `tpm`, `tzsp`, `sebek`, `dlt`, `fluentd`, `forces`, `gnmi`, `graphite`, `loki`, `opentsdb`, `otlp`, `ovsdb`, `prometheus`, `statsd`, `syslogtls`, `zipkin` |
//! | **L7 Telecom, 3GPP, SIGTRAN & VoIP** | 105 | `sip`, `rtp`, `gtpc`, `pfcp`, `ngap`, `s1ap`, `rtcp`, `h323`, `sccp`, `mgcp`, `m3ua`, `smpp`, `xnap`, `f1ap`, `e1ap`, `x2ap`, `cmpp`, `enrp`, `m2pa`, `m2ua`, `sua`, `iua`, `v5ua`, `dua`, `bicc`, `hnbap`, `rua`, `sbcap`, `sabp`, `m2ap`, `m3ap`, `lcsap`, `nbap`, `e2ap`, `sgsap`, `gtpprime`, `gprsns`, `gsmipa`, `gsmtap`, `cbsp`, `uma`, `a11`, `a21`, `wimaxasncp`, `dectmitelrfp`, `ulp`, `ilp`, `sigcomp`, `ucp`, `cimd`, `megaco`, `h248`, `iax2`, `cops`, `msrp`, `mrcpv2`, `rtpproxy`, `ipdc`, `q931`, `rtcdc`, `realmrsip`, `mikey`, `pana`, `bfcp`, `cattp`, `csta`, `fpmux`, `ged125`, `gmr1bcch`, `gprsllc`, `gprssndcp`, `gsmrlp`, `gsmsim`, `gsmtaplapd`, `gsmtaplog`, `gsup`, `h223`, `h245`, `h501`, `lapd`, `lapdm`, `lct`, `li5g`, `linxtcp`, `ltenas`, `lterrc`, `lterrcudp`, `mbmssync`, `nbrtpmux`, `osmux`, `pcli`, `pktccc`, `redbackli`, `rudp`, `snpp`, `sprt`, `sscop`, `tali`, `uaudp`, `umtsrrc`, `unistim`, `w1ap`, `wimaxmacphy`, `sgp22`, `sgp32` |
//! | **L7 Industrial OT, Grid & Automotive** | 89 | `modbus`, `bacnet`, `dnp3`, `s7comm`, `ethernetip`, `opcua`, `iec104`, `mms`, `s7commplus`, `synchrophasor`, `hartip`, `fins`, `melsec`, `someip`, `doip`, `c1222`, `gesrtp`, `rocplus`, `bsap`, `ams`, `dlms`, `rgoose`, `pcom`, `lon`, `ff`, `egd`, `esio`, `sbus`, `elcom`, `trdp`, `opensafetyudp`, `ecmp`, `dof`, `gryphon`, `h1`, `hiqnet`, `llrp`, `lls`, `sickcolaa`, `sickcolab`, `s101`, `z21`, `adwin`, `autosarnm`, `busmirroring`, `caneth`, `cannelloni`, `cia3093`, `cp2179`, `dlt645`, `dnp3sa`, `dtps`, `echonetlite`, `fivecolegacy`, `haystack`, `hcrt`, `hsfz`, `hsms`, `iec101`, `iec103`, `ieee20305`, `iso15118`, `lg8979`, `lifx`, `lorapktfwd`, `mbrtu`, `mbus`, `mtconnect`, `ocpi`, `ocpp`, `openadr`, `optommp`, `osdp`, `pdc`, `rsp`, `rsv`, `selfm`, `sml`, `socketcand`, `vicp`, `vsomeip`, `vxi11async`, `vxi11core`, `vxi11intr`, `zenoh`, `someipsd`, `uds`, `xcp`, `mavlink` |
//! | **L7 IoT, Wireless, Health & Printing** | 71 | `coap`, `ssdp`, `wsdiscovery`, `knxnetip`, `zep`, `matter`, `atmtcp`, `dpp`, `acdr`, `wsp`, `wtp`, `iapp`, `lwapp`, `dmp`, `mint`, `pptp`, `dicom`, `hl7`, `ipp`, `lpd`, `tapa`, `tipc`, `xmcp`, `zebra`, `ath`, `tplinksmarthome`, `tfp`, `ajns`, `amp`, `brp`, `cwids`, `dectnr`, `devp2p`, `dmrd`, `escpos`, `ethdiscv4`, `ethdiscv5`, `fhir`, `hpjpl`, `ieee802154`, `kdsp`, `libp2p`, `mausb`, `mle`, `mqttsn`, `nebula`, `nostr`, `nxp802154sniffer`, `obex`, `peekremote`, `rtls`, `scop`, `sixlowpan`, `stratumv1`, `syncthing`, `tor`, `trel`, `tsdisco`, `ubdp`, `wassp`, `wlan`, `zbeeaps`, `zbeebeacon`, `zbeegp`, `zbeenwk`, `zbeezcl`, `zbeezdp`, `zbipbeacon`, `zpl`, `edhoc`, `oscore` |
//! | **L7 Media, Pro-AV, Gaming & Chat** | 76 | `ptp`, `rtsp`, `rdp`, `vnc`, `irc`, `srt`, `gadugadu`, `gnutella`, `artnet`, `dis`, `gvcp`, `hislip`, `rtmp`, `enttec`, `ocp1`, `applemidi`, `mp2t`, `dsmcc`, `ptpip`, `msmms`, `msnms`, `rdpudp`, `rdt`, `xmpp`, `dcc`, `icq`, `sametime`, `ymsg`, `slimp3`, `xdmcp`, `x11`, `raknet`, `quake`, `quake2`, `quake3`, `quakeworld`, `steamihsdiscovery`, `tibia`, `ts2`, `synergy`, `edonkey`, `slsk`, `a2s`, `acn`, `aim`, `alc`, `armagetronad`, `arubaerm`, `btdht`, `bttracker`, `btutp`, `cast`, `dpnet`, `dtcpip`, `gift`, `gvsp`, `idn`, `kermit`, `lsc`, `lsd`, `manolito`, `oicq`, `osc`, `pathport`, `simple`, `simulcrypt`, `skype`, `spice`, `srtcp`, `t124`, `t125`, `tsdns`, `turnchannel`, `vban`, `vsip`, `wow` |
//! | **L7 Finance, Aerospace, ERP & Misc** | 68 | `bittorrent`, `rtps`, `asterix`, `djiuav`, `s5066sis`, `bpv6`, `bpv7`, `ltp`, `sap`, `fmtp`, `dvbipdc`, `nano`, `nmf`, `packetbb`, `fix`, `sapni`, `sapdiag`, `sapigs`, `saprfc`, `saphdb`, `rmi`, `thrift`, `idmp`, `z3950`, `tetra`, `ardrone`, `ax4000`, `bitcoin`, `capnp`, `cboeboe`, `ccsds`, `cfdp`, `cigi`, `dstar`, `dubbo`, `ehs`, `epicsca`, `erspanmarker`, `fixsbe`, `graphql`, `hessian`, `iec61162450`, `iexdeep`, `interlink`, `iso8583`, `jgroups`, `jsonrpc`, `m17`, `moldudp`, `moldudp64`, `monero`, `nasdaqsoup`, `nmea0183`, `ntrip`, `ouch`, `p772`, `pmul`, `rftap`, `seedlink`, `soap`, `soupbintcp`, `tcpcl`, `tcpros`, `tuxedo`, `uhd`, `vrt`, `xmlrpc`, `zvt` |
//!
//! ## Documentation & Use Cases
//!
//! * [Learn FrameAssembly](<https://frameassembly-lang.dev/learn>) — Five-Minute Quickstart, The FrameAssembly Book, interactive browser Debugging Labs, and FrameAssembly by Example.
//! * [Documentation](<https://frameassembly-lang.dev/docs>) — Getting started with `.frasm` code, defaults vs. overrides, automatic TCP `SEQ`/`ACK` & reply ports, per-layer protocol references (L2, L3, L4, SNMP, infrastructure & telemetry, web & cloud, mail/auth/storage/databases, industrial OT), multi-host dual-stack topologies, the `.frasm` media type specification (`text/vnd.frameassembly`), and compiler internals (Rust API, EBNF/GBNF/Lark grammars).
//! * [Use Cases & Examples](<https://frameassembly-lang.dev/use-cases>) — Ready-to-run `.frasm` recipes for SNMPv1/v2c/v3 traps, firewall ACL verification, VLAN/QinQ/MPLS QoS tagging, IDS/IPS validation, OT/SCADA testing, and `.pcap` reversal.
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
//! capture {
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
//!     capture {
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
//!     capture { bad_ping(v4_host, v6_host) }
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
pub mod linker;
pub mod packet;
pub mod parser;
pub mod pcap;
pub mod reverse;
/// SNMP packet builder (backwards compatibility alias).
pub use builders::snmp::builder as snmp_builder;
/// SNMPv3 Cryptography (backwards compatibility alias).
pub use builders::snmp::crypto as snmp_crypto;
