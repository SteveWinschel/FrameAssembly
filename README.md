# FrameAssembly - A language for creating & editing PCAPs

[![Try in Browser](https://img.shields.io/badge/Try%20in%20Browser-frameassembly--lang.dev-0ea5e9.svg)](https://frameassembly-lang.dev/)
[![Learn FrameAssembly](https://img.shields.io/badge/Learn-frameassembly--lang.dev%2Flearn-8b5cf6.svg)](https://frameassembly-lang.dev/learn)
[![VS Code Extension](https://img.shields.io/badge/VS%20Code-Extension%20v4.0.0-007ACC.svg)](https://marketplace.visualstudio.com/items?itemName=SteveWinschel.frameassembly-vscode)
[![Crates.io](https://img.shields.io/crates/v/frameassembly.svg)](https://crates.io/crates/frameassembly)
[![Download for Windows, macOS and Linux](https://img.shields.io/badge/Download-Windows%20%C2%B7%20macOS%20%C2%B7%20Linux-16a34a.svg)](https://github.com/SteveWinschel/FrameAssembly/releases/latest)
[![MIT License](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/SteveWinschel/FrameAssembly/blob/main/LICENSE)

[**Try in Browser**](https://frameassembly-lang.dev/) • [**Learn**](https://frameassembly-lang.dev/learn) • [**Docs**](https://frameassembly-lang.dev/docs) • [**Download**](#download) • [**How to use**](#how-to-use) • [**Use Cases**](#use-cases) • [**1,175 Protocols**](#supported-protocols-1175)

## What Is FrameAssembly?

At first you may think **FrameAssembly** is a language for software development, but in truth it is a language for the very people who tend to hate programming: **Networking & Cybersecurity professionals**.

Have you ever wished you could describe traffic in a few lines of simple networking keywords, get your own `.pcap`, and run a little SQL injection test onto your favorite coworker's lab machine with the help of `tcpreplay`?

Well, here you have it. It is fun and free to use (even commercially), as long as **I'm not liable for whatever you do with it** :)

**Compilation works in both directions.** Compile FrameAssembly `.frasm` code into `.pcap` or `.pcapng` captures across **1,175 protocols**, or reverse captured `.pcap` / `.pcapng` traces back into `.frasm` code to anonymize, edit, and replay them with **`tcpreplay`**, **Wireshark**, **`tshark`**, **Suricata**, and **Zeek**.

A complete TCP handshake plus an HTTP request, in a few lines:

```frameassembly
// Code can be written similar to CLI commands
host client   { ip 10.0.0.10 mac 00:11:22:33:44:55 }
// or indented like source code because whitespace and newlines are ignored
host firewall {
    ip 10.0.0.1
    mac aa:bb:cc:dd:ee:ff
}

capture {
    client -> firewall tcp syn srcport 51234 dstport 80 win 65535 mss 1460 wait 1ms
    client <- firewall tcp syn ack win 65535 mss 1460 wait 1ms
    client -> firewall tcp ack wait 1ms
    client -> firewall http get uri "/healthz" hosthdr "api.example.com" wait 2ms
    client <- firewall http status 200 reason "OK" body "ok"
}
```

```console
$ frameassembly show test
#      Time (ms)     Source -> Destination                          Protocol    Bytes  Summary
----------------------------------------------------------------------------------------------------------------------
1      0.000         10.0.0.10 -> 10.0.0.1                          TCP         58     51234 -> 80 [SYN] seq=1000 len=0
2      1.000         10.0.0.1 -> 10.0.0.10                          TCP         58     80 -> 51234 [SYN ACK] seq=1000 ack=1001 len=0
3      2.000         10.0.0.10 -> 10.0.0.1                          TCP         54     51234 -> 80 [ACK] seq=1001 ack=1001 len=0
4      3.000         10.0.0.10 -> 10.0.0.1                          HTTP        135    51234 -> 80 [ACK PSH] seq=1001 ack=1001 len=81
5      5.000         10.0.0.1 -> 10.0.0.10                          HTTP        94     80 -> 51234 [ACK PSH] seq=1001 ack=1082 len=40

$ frameassembly test && sudo tcpreplay -i eth0 test.pcap
$ frameassembly reverse test edited
```

- **No root, no drivers, no size limits:** One self-contained binary writes `.pcap` and `.pcapng` straight to disk without `libpcap`, raw sockets, or `sudo`, and streams arbitrarily large captures (the browser playground caps at `100,000` frames / `256 MiB` to stay snappy).
- **Ready-to-call helpers, zero boilerplate:** Built-in flows like `tcphandshake`, `tlshandshake`, `tcpreset`, `dnslookup4`, `ping`, and `dhcpdora` ([`stdlib/`](https://github.com/SteveWinschel/FrameAssembly/tree/main/stdlib)) are ready to call out of the box — no imports required.
- **Plain-English capture controls:** Optional `config {}` sets your `mtu`, wall-clock `capturestart` (epoch seconds or UTC RFC 3339 timestamp), shared `modules {}`, reproducible `random` pools/ranges, and flat `defaults {}` (`ttl`, `srcport 49152`, `win`, `ipid`, `wait`), with `iterations` for live loops and `copies` for exact byte-for-byte clones.
- **Automatic wire math & fault injection:** Calculates L2–L7 lengths, checksums, and 4-tuple TCP/SCTP sequence numbers for you, or breaks them on purpose with `badfcs`, `badipchecksum`, and `badchecksum`.
- **Decompile & scrub customer captures:** `frameassembly reverse` turns `.pcap`/`.pcapng` traces (Ethernet, Linux cooked, raw IP, PPP, Wi-Fi/Radiotap, firewall logs, and DMTF MCTP) back into editable `.frasm` code, and `reverse -c` interactively scrubs IPs, MACs, hostnames, credentials, and payloads with reusable keyfiles (`--save-key`/`--key`).
- **Browser playground & VS Code linter:** Build, inspect, and reverse captures in memory at [**frameassembly-lang.dev**](https://frameassembly-lang.dev/) or lint `.frasm` live in VS Code with Hover help and 1-click Quick Fixes.

## Download

Every option runs offline and rootless with no `libpcap` or raw sockets required, writing classic `.pcap` or nanosecond `.pcapng` captures.

- **Cargo / Crates.io:** `cargo install frameassembly` ([Crates.io](https://crates.io/crates/frameassembly); update anytime with `frameassembly update`)
- **Browser Playground (Nothing to Install):** [**frameassembly-lang.dev**](https://frameassembly-lang.dev/)
- **Windows (PowerShell, no Admin):** `irm https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.ps1 | iex`
- **macOS & Linux:** `curl -fsSL https://raw.githubusercontent.com/SteveWinschel/FrameAssembly/main/install.sh | sh`
- **VS Code Extension:** `code --install-extension SteveWinschel.frameassembly-vscode` (syntax highlighting, live WebAssembly error checking, built-in flow hover docs, and 1-click Quick Fixes)
- **Offline Archives & `.deb` Packages:** [**GitHub Releases**](https://github.com/SteveWinschel/FrameAssembly/releases/latest) (Windows/macOS/Linux `.zip`/`.tar.gz` with `quickstart.frasm` and completions, Debian/Ubuntu `.deb`, and `SHA256SUMS.txt`)

## How to use

File extensions are optional when unambiguous (for example, `demo` resolves to `demo.frasm` or `demo.pcap`):

```bash
frameassembly new demo                  # creates demo.frasm with default config {} and capture {}
frameassembly demo                      # compiles demo.frasm -> classic libpcap demo.pcap
frameassembly demo -o custom.pcapng     # writes nanosecond PCAPNG (or positional custom.pcapng)
frameassembly show demo.frasm           # prints packet ladder (also accepts .pcap/.pcapng; errors if ambiguous)
frameassembly reverse trace             # decompiles trace.pcap/.pcapng -> trace.frasm
frameassembly reverse -c trace          # interactive [Y/n] redaction (TTY required; supports --save-key/--key)
frameassembly update                    # updates installed binary to latest release
frameassembly -V && frameassembly -h    # version / help (--version / --help)
```

## Use Cases

### 1. Fake Encrypted SNMPv3 Traps & Syslog Alerts (`Checkmk`, `Zabbix`)

Set realistic MTU, wall-clock start time, random jitter, and flat `defaults {}`, then fire an encrypted SNMPv3 `authPriv` trap (`SHA-256` + `AES-128`) and RFC 5424 `syslog` event without reconfiguring switch agents or pulling lab fiber:

```frameassembly
config {
    mtu 1500
    capturestart "2027-01-01T00:00:00Z"
    typing explicit

    random {
        seed 42
        wait 5ms..50ms
        payload 32..128
    }

    defaults {
        wait 10ms
        ttl 64
        srcport 49152
        win random session
        ipid random packet
    }
}

host core_sw { ip 10.10.1.2  mac 00:1a:2b:3c:4d:01 }
host checkmk { ip 10.10.1.50 mac 00:1a:2b:3c:4d:50 }

capture {
    core_sw -> checkmk vlan 100 snmp3 trap user "netops" engineid "80001f8801" engineboots 5 enginetime 3600
        auth sha256 "AuthPass123!" priv aes "PrivPass123!"
        oid 1.3.6.1.6.3.1.1.5.3 varbind 1.3.6.1.2.1.2.2.1.8.1 int 2 wait random
    core_sw -> checkmk vlan 100 syslog facility 16 severity 3 hostname "core-sw-01" app "link" msg "Gi0/1 changed state to down"
}
```

```console
$ frameassembly snmp_alert && sudo tcpreplay -i eth0 snmp_alert.pcap
```

### 2. Catch Shadow IT, NDR & IDS Alerts Without Sketchy PCAPs (`Suricata`, `Zeek`, `Snort`)

Use built-in prelude flows (`dnslookup4`, `tcphandshake`, `tlshandshake`, `tcpreset`), random host pools (`ip random <cidr>`), MAC aliases, direct port sweeps (`dstport 20..25`), and standalone `wait` pauses instead of downloading noisy third-party `.pcap` dumps:

```frameassembly
host workstation { ip random 10.40.5.0/24 mac random }
host relay_gw    { ip 10.40.5.250         mac workstation }
host sec_gateway { ip 10.40.5.1           mac 00:1c:73:40:05:01 }
host mdns_group  { ip 224.0.0.251 }

capture {
    workstation -> sec_gateway tcp syn dstport 20..25 wait 1ms
    wait 5s
    dnslookup4(workstation, sec_gateway, "shadow-ai-upload.example.net", 198.51.100.42)
    tcphandshake(workstation, sec_gateway, 53443, 443)
    tlshandshake(workstation, sec_gateway, 53443, 443, "shadow-ai-upload.example.net")
    tcpreset(workstation, sec_gateway, 53443, 443)
    wait 30s
    workstation -> mdns_group  mdns query qname "_airplay._tcp.local" qtype "ptr" wait 2ms
    relay_gw    -> sec_gateway ssdp msearch st "ssdp:all"
}
```

```console
$ frameassembly ids_test && suricata -r ids_test.pcap -k none
```

### 3. Poke Stateful Firewalls, Checksums, `iterations` vs `copies` & Custom Typed Flows

Reusable flows accept zero or more parameters across `15` optional types (`host`, `protocol`, `ip`, `ipv4`, `ipv6`, `cidr`, `netmask`, `mac`, `port`, `vlan`, `duration`, `int`, `string`, `hex`, `oid`) and can reference declared hosts directly. Use `iterations` to advance TCP/Modbus state and `copies` for exact byte-for-byte clones (and share hosts/flows across files with `config { modules { ... } }`):

```frameassembly
host eng_ws  { ip 192.168.20.25  mac 00:11:22:33:44:55 }
host dmz_srv { ip 203.0.113.10   mac aa:bb:cc:dd:ee:ff }
host ot_plc  { ip 192.168.110.50 mac 00:0e:8c:aa:bb:01 }

flow fuzzcsum(host c, host s, protocol p) {
    c -> s p badchecksum
}

flow healthcheck() {
    ping(eng_ws, dmz_srv)
}

flow acl_audit(host c, host srv, host plc) {
    tcphandshake(c, srv, 52000, 443)
    c -> srv vlan 20 tls clienthello sni "portal.example.com" ciphersuite 4866 alpn "h2" comment "Allowed HTTPS DMZ probe" wait 2ms

    tcphandshake(c, plc, 52002, 502)
    iterations 2 {
        c -> plc vlan 110 modbus readholdingregisters txid 1 unitid 1 addr 0 count 2 wait 5ms
    }
    copies 2 {
        c -> plc vlan 110 udp payload random wait 50ms
    }
    wait 1h
    fuzzcsum(c, srv, dns)
    healthcheck()
    tcpreset(c, srv, 52000, 443)
}

capture { acl_audit(eng_ws, dmz_srv, ot_plc) }
```

```console
$ frameassembly acl_test && sudo tcpreplay -i eth0 acl_test.pcap
```

### 4. Sanitize Customer `.pcap` Captures for Vendor TAC Tickets (`frameassembly reverse`)

Run `frameassembly reverse -c` in a terminal to step through `[Y/n]` redaction for IPs/subnets (Crypto-PAn, including Solicited-Node Multicast under `-c` only), MACs, L7 hostnames/IDs, credentials, and payloads, trim unrelated chatter in `.frasm`, and recompile to clean `.pcap` with valid checksums:

```frameassembly
host host1 { ip 192.0.2.10 mac 00:11:22:33:44:01 }
host host2 { ip 198.51.100.20 mac 00:11:22:33:44:02 }

capture {
    host1 -> host2 vlan 100 tcp syn srcport 54321 dstport 443 win 64240 mss 1460 wait 1ms
    host1 <- host2 vlan 100 tcp syn ack win 64240 mss 1460 wait 1ms
    host1 -> host2 vlan 100 tcp ack wait 1ms
    host1 -> host2 vlan 100 tls clienthello sni "sanitized-app.example.com" ciphersuite 4865 alpn "h2" wait 2ms
    host1 <- host2 vlan 100 tcp rst ack
}
```

```console
$ frameassembly reverse -c --save-key customer.key customer_incident ticket && frameassembly ticket ticket.pcap
```

### 5. Test Industrial TSN, 5G RAN & Cloud Fabrics Without Booking a Hardware Lab

Craft `gptp` clock sync, `hsr` ring redundancy, `dlms` smart-grid polls, 5G `xnap` handovers, `proxyproto` headers, and `radius` CoA disconnects directly in `.frasm` code and verify every field in `tshark` or Wireshark (with `h` and `d` wait units when simulating long soak intervals):

```frameassembly
host ied1 { ip 10.70.1.10 mac 00:1c:73:70:00:10 }
host ied2 { ip 10.70.1.20 mac 00:1c:73:70:00:20 }
host gnb1 { ip 10.70.2.10 mac 00:1c:73:70:01:10 }
host gnb2 { ip 10.70.2.20 mac 00:1c:73:70:01:20 }

capture {
    ied1 -> ied2 gptp sync domain 0 seqid 10 wait 1ms
    ied1 -> ied2 hsr pathid 1 seqnum 42 netid 3 wait 1ms
    ied1 -> ied2 dlms getrequest obis "1.0.1.8.0.255" wait 2ms
    gnb1 -> gnb2 xnap xnsetupreq gnbid 42 mcc "310" mnc "410" wait 2ms
    ied1 -> gnb1 proxyproto v2 clientip 198.51.100.1 serverip 198.51.100.2 wait 1ms
    ied1 -> ied2 collectd hostname "substation-gw" plugin "cpu" type "gauge" gauge value "42.5" wait 1d
    ied1 -> gnb2 radius coarequest id 9 user "alice" nasip 10.1.1.1
}
```

```console
$ frameassembly fabric_test && tshark -r fabric_test.pcap
```

More recipes live at [**frameassembly-lang.dev/use-cases**](https://frameassembly-lang.dev/use-cases).

## Supported Protocols (1,175)

| Layer | Count | Representative Protocols |
| :--- | :---: | :--- |
| **Layer 2** | 221 | `arp`, `vlan`, `qinq`, `mpls`, `lldp`, `stp`, `hsr`, `gptp`, `pbb`, `trill`, `eth`, `llc`, `mctp`, `pldm`, `spdm` ... |
| **Layer 3** | 138 | `icmp`, `ndp`, `gre`, `vxlan`, `ipsec`, `ospf`, `bgp`, `wireguard`, `hip`, `mipv6`, `rawip`, `isakmp`, `nvgre` ... |
| **Layer 4** | 8 | `tcp`, `udp`, `sctp`, `dccp`, `udplite`, `cltp`, `ipxspx`, `xnsspp` |
| **Layer 7** | 808 | `snmp3`, `dns`, `http`, `tls` (PQC `keyshare`), `quic`, `syslog`, `modbus`, `ngap`, `ntske`, `ohttp`, `uds`, `mavlink`, `derp` ... |

Complete 1,175-protocol reference at [**frameassembly-lang.dev/docs**](https://frameassembly-lang.dev/docs). Using an LLM or coding agent to generate or sanitize `.frasm` captures? Point your prompt at [**`stdlib/`**](https://github.com/SteveWinschel/FrameAssembly/tree/main/stdlib), [**llms.txt**](https://frameassembly-lang.dev/llms.txt), [**llms-small.txt**](https://github.com/SteveWinschel/FrameAssembly/blob/main/llms-small.txt), [**llms-full.txt**](https://frameassembly-lang.dev/llms-full.txt), or [**datasets/protocols.json**](https://github.com/SteveWinschel/FrameAssembly/blob/main/datasets/protocols.json), or train/evaluate on the 60,000-row, 7-config ChatML/DPO/RLVR [**FrameAssembly AI Dataset**](https://huggingface.co/datasets/SteveWinschel/frameassembly-ai-dataset) on Hugging Face.

## License

Released under the [MIT License](LICENSE). Free for personal, academic, and commercial use.

FrameAssembly is an open-source hobby project built and maintained by a solo developer on a best-effort basis, with no warranty or SLA.
