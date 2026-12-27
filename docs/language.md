---
title: "Language Reference"
description: "Core .frasm v3.9.1 syntax: host/flow/repeat/compile structure, lowercase built-ins, modifier arity, wait timing, 4-tuple L4 state, cross-layer modifiers, and common pitfalls."
---

Every `.frasm` (`text/vnd.frameassembly`) program describes endpoints and packets declaratively using strict-lowercase networking keywords. Every one of the `1,175` native protocols compiles with **zero mandatory modifiers** (`a -> b <proto>`), filling in RFC defaults, lengths, and checksums automatically. `ipid` accepts `0..=65535` on IPv4 and full 32-bit `u32` on IPv6 (`NH 44`), and `wait` uses full `u64` nanosecond precision.

## Program Structure

A `.frasm` file requires one or more `host` blocks and exactly one `compile { ... }` block. `flow` and `repeat` are optional. Leading UTF-8 BOMs are skipped automatically.

1. **`host <id> { [ip <ipv4_or_ipv6>] [mac <mac>] }`** — Every host requires `ip`, `mac`, or both (no `=`, `:`, `,`, CIDR `/24`, `ipv4`, `ipv6`, or `mask`).
   - `mac` accepts colon (`00:11:22:33:44:55`), hyphen (`00-11-22-33-44-55`), or Cisco dot-quad (`0011.2233.4455`) notation. Omitted unicast MACs auto-assign sequentially starting at `00:00:00:00:00:01`.
   - Multicast IPv4 (`224.0.0.0/4`) derives `01:00:5e:xx:xx:xx`; multicast IPv6 (`ff00::/8`) derives `33:33:xx:xx:xx:xx` unless overridden by `mac` or `dstmac`.
   - **MAC-only hosts** are permitted by default on `221` protocols: `217` of the `221` Layer 2 protocols — excluding IP-encapsulated `hperm`, `llcudp`, `pwcesopsn`, and `pwsatopcw` — plus `sixlowpaneth`, `xip`, `ipxspx`, and `xnsspp` (`profinet`, `ethercat`, `ipx`, `ecpri`, and `slmp` require `ip` when using `transport udp`). All other protocols require `ip`.
2. **`flow <id>(<param1>, <param2>, ...) { ... }`** (optional) — Parameterized reusable sequence. Parentheses and parameters are mandatory; parameterless `flow name { ... }` is a compile error. Flows may call other flows (acyclic, max depth `64`), use `repeat`, and reference global `host` names unless shadowed by a parameter.
3. **`repeat <count> { ... }`** (optional) — Repeats enclosed frame statements, nested `repeat` blocks (max depth `64`), or `flow` calls up to `100,000` total emitted frames per program. Never use `loop`.
4. **`compile { ... }`** (one required) — Accepts `flow` calls, `repeat` blocks, and inline frame statements (`a -> b <proto> ...` for forward, `a <- b <proto> ...` for reverse reply).

```frameassembly
host client { ip 10.0.0.10 mac 00:11:22:33:44:10 }
host server { ip 10.0.0.20 mac 00:11:22:33:44:20 }

flow web_check(c, s) {
    c -> s tcp syn srcport 51234 dstport 80 win 65535 mss 1460 wait 1ms
    c <- s tcp syn ack win 65535 mss 1460 wait 1ms
    c -> s tcp ack wait 1ms
    repeat 2 {
        c -> s http get uri "/health" hosthdr "api.internal" wait 2ms
        c <- s http status 200 reason "OK" body "{\"ok\":true}" wait 2ms
    }
    c -> s tcp fin ack wait 1ms
    c <- s tcp fin ack
}

compile {
    web_check(client, server)
}
```

## Lexical & Modifier Arity Rules

- **Built-in keywords (`[a-z0-9]+`):** All built-in keywords, protocol names, modifiers, flags, and duration units (`ns`, `us`, `ms`, `s`, `m`) are strictly lowercase alphanumeric with zero `_` and zero `-` (`echorequest`, `innervlan`, `clienthello`, `hosthdr`, `transporthdr`, `sackperm`, `sackblock`, `tcpmd5`, `tcpao`, `mptcp`, `badipchecksum`, `badchecksum`, `nochecksum`, `badfcs`, `routeralert`).
- **0-arg bare flags vs multi-arg modifiers:** Bare boolean flags (`get`, `post`, `clienthello`, `serverhello`, `request`, `reply`, `echorequest`, `echoreply`, `edns0`, `syn`, `ack`, `fin`, `rst`, `psh`, `sackperm`, `df`, `mf`, `fcs`, `badfcs`, `badipchecksum`, `badchecksum`, `nochecksum`) take **zero** trailing arguments (`http get uri "/api"`, never `http get "/api"` or `badchecksum 1`). Multi-argument modifiers take separate tokens (`header "<name>" "<val>"`, `varbind <oid> <type> <val>`, `sackblock <left> <right>`, `auth <alg> "<pass>"`, `priv <alg> "<pass>"`).
- **User identifiers:** `host`, `flow`, and parameter names match `[a-zA-Z_][a-zA-Z0-9_]*(-[a-zA-Z0-9_]+)*` (uppercase, digits, underscores, and internal hyphens allowed, such as `Core_SW` or `fw-dmz-01`).
- **Literals & comments:** Double-quoted `"..."` strings (supporting `\\`, `\"`, `\n`, `\r`, `\t`, `\0`, `\'`, `\xNN` raw octets, `\uXXXX`, and `\u{...}`), decimal or `0xHEX` integers, IPv4/IPv6 addresses, MAC addresses, dotted OIDs (`1.3.6.1.2.1.1.1.0`), and `//` single-line comments only.

## Post-Packet `wait` Timing

Packet 1 starts at `0ns` (`0.000 ms`). Optional `wait <int><ns|us|ms|s|m>` sits at the **end of a frame statement** and specifies the delay **after** that packet before the next packet (`10ms` default when omitted). Standalone `wait 5ms` lines and `+5ms` prefixes are invalid.

## L4 State, Port Inheritance & Universal Carriers

- **Port inheritance & isolation:** Per endpoint pair and transport (`tcp`, `udp`, `sctp`, `dccp`, `udplite`), the first statement defaults client `srcport` to `12345` (rotating to `12346+` after closed-TCP reuse) unless overridden by explicit `srcport` or protocol-assigned client ports (`dhcp` `68`/`546`, `mdns` `5353`), which stay isolated to their own protocol. Subsequent `->` and `<-` statements inherit and swap session ports.
- **4-tuple TCP tracking:** Raw `tcp` and L7-over-TCP protocols share 4-tuple state (initial `seq 1000`, `SYN`/`FIN` advance by `1`, payloads advance by exact byte length, L7-over-TCP sets `psh ack` unless explicit flags override, default `win 64240`). `FIN` or `RST` closes the tuple.
- **Universal `transport sctp|dccp|udplite`:** All `808` L7 protocols accept `transport sctp` (auto-tracking `vtag`/`tsn`; `26` native `L7Sctp` protocols default directly to SCTP, and `26` protocols carry non-zero default PPIDs — all `L7Sctp` except `sgsap`, plus `diameter` `46`), `transport dccp` (RFC 4340 IP proto `33`, 48-bit sequences), or `transport udplite` (RFC 3828 IP proto `136`, full or explicit `coverage`).
- **Dual `transport tcp|udp` (`98`) & `transport udp` (`6`):** `dlep`, `ldp`, and `openvpn` (L3), plus `95` L7 protocols (incl. `masque`, `uds`, `xcp`) accept `transport tcp|udp`. `profinet` (`34964`), `ethercat` (`34980`), `ipx` (`213`), `ecpri` (`44798` / `0xAEFE`), `slmp` (`5007`), and `l2tp` v3 (`1701`) accept `transport udp`. See [Containers, Grammars & Dataset](/containers-and-grammars) for the complete transport matrix.

## Cross-Layer Modifiers & Fault Injection

| Layer | Modifiers | Notes & Bounds |
| :--- | :--- | :--- |
| **Meta / Trailer** | `comment "<str>"`, `fcs`, `badfcs` | `comment` writes PCAPNG EPB `opt_comment`; `fcs` appends IEEE 802.3 CRC-32; `badfcs` XOR-corrupts it. |
| **L2 Header / Tags** | `srcmac <mac>`, `dstmac <mac>`, `ethertype <u16>` | Overrides outer Ethernet MACs or standalone L2 EtherType. |
| **VLAN / QinQ** | `vlan <0..4095> [pcp <0..7>] [dei <0\|1>]`, `qinq <0..4095> [innervlan <0..4095>]` | `0x8100` 802.1Q or `0x88a8` + `0x8100` double tag (mutually exclusive on a single frame). |
| **MPLS (repeatable)** | `mpls <0..1048575> [exp\|tc <0..7>] [bos <0\|1>] [mplsttl <0..255>]` | Repeat to stack multiple `0x8847` labels. |
| **L3 IPv4 / IPv6** | `ttl <0..255>`, `dscp <0..63>`, `ecn <0..3>`, `flowlabel <0..0xfffff>`, `ipid <u32>`, `df`, `mf`, `fragoffset <0..8191>`, `routeralert`, `badipchecksum`, `nextheader <u8>` | Unified IPv4 TTL / IPv6 Hop Limit (never mix IPv4 and IPv6 on one statement); `ipid` accepts `0..=65535` on IPv4 and `u32` on IPv6 (`NH 44`); `badipchecksum` corrupts IPv4 header checksum. |
| **L4 & TCP Options** | `srcport`, `dstport`, `transport`, `seq`, `acknum`, `win\|window`, `urgent`, `mss`, `wscale`, `sackperm`, `sackblock <l> <r>`, `tsval`, `tsecr`, `tcpmd5`, `tfo`, `tcpao`, `mptcp`, `vtag`, `stream`, `ssn`, `ppid`, `tsn`, `coverage <0\|8..65535>`, `ccval <0..15>`, `cscov <0..15>`, `badchecksum`, `nochecksum`, bare TCP flags `syn ack fin rst psh urg ece cwr` | `nochecksum` zeros UDP checksum only; `udplite` rejects `coverage` `1..7`; `badchecksum` corrupts L4/ICMP checksums. |
| **Raw Payloads** | `payload "<str>"`, `hexpayload "<hex>"` | Encodes raw bytes (`\xNN` supported in `payload`) or hex octets. |

## Common Mistakes & Diagnostics

| Invalid Syntax | Valid `.frasm` v3.9.1 Syntax |
| :--- | :--- |
| `HOST a (ipv4: 10.0.0.1/24)` | `host a { ip 10.0.0.1 }` |
| `flow handshake { ... }` | `flow handshake(c, s) { ... }` |
| `loop 5 { ... }` / `+5ms a -> b tcp` | `repeat 5 { ... }` and trailing `wait 5ms` |
| `http get "/api"` / `tls clienthello 1` | `http get uri "/api"` / `tls clienthello` (bare flags take 0 args) |
| `http header "X-K: 1"` / `varbind 1.3.6.1 "ok"` | `http header "X-K" "1"` / `varbind 1.3.6.1 string "ok"` |
| `echo_request` / `inner_vlan` / `sack_perm` | `echorequest` / `innervlan` / `sackperm` |
| `sport 1234` / `dport 80` / `ack 100` | `srcport 1234` / `dstport 80` / `acknum 100` |
| `hop_limit 64` / `http ... host "x"` | `ttl 64` / `http ... hosthdr "x"` |
| `rtsp ... transport "x"` | `rtsp ... transporthdr "x"` |
| `qinq 100 200` / `# comment` / `'text'` / `;` | `qinq 100 innervlan 200` / `// comment` / `"text"` / omit `;` |
| `frameassembly compile a.frasm -o a.pcap` | `frameassembly a.frasm -o a.pcap` |

**Semantic validation notes:** `tls keyshare` accepts `x25519` (`0x001D`) and 5 RFC 10024 PQC named groups (`x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024`, `mlkem768`, `mlkem1024`). `snmp3` uses `user "..."` (never `community`) and requires non-empty `auth` whenever `priv` is set. `gopherplus plusflag` must start with `+`, `$`, or `!`. `afp dsicmd` must be `2` (`DSICommand`) or `6` (`DSIWrite`); use `dsi` for control commands. `hsms` defaults to TCP `5001` (avoids stock Wireshark `5000` `rsl` / `5500` `vnc`), and `dnp3` uses IEEE 1815 CRC-16 `0xA6BC`. `hsrp`/`glbp` preserve explicit unicast `dst` IPs (`glbp` defaults `srcport 3222`, TTL `1`); set destination host `ip 224.0.0.2` / `224.0.0.102` for automatic Wireshark dissection.

The compiler also flags x86 Flat Assembler (`;` comments, `use32`, `mov`, `org`) and FPGA FASM (`#` comments, bitstream tile lines) with dedicated diagnostics so foreign `.fasm` files fail clearly.
