---
title: "Confidential Redaction"
description: "Sanitize customer .pcap and .pcapng captures with frameassembly reverse -c/--confidential and reusable --save-key/--key keyfiles, understand all 5 redaction categories, and verify output before sharing."
---

When a vendor TAC engineer or bug tracker asks for a packet capture, you rarely want to hand over customer subnets, hardware vendor MAC OUIs, internal hostnames, credentials, or background chatter. `frameassembly reverse` turns `.pcap` and `.pcapng` captures into editable `.frasm` code so you can scrub sensitive data, delete unrelated traffic, and recompile with valid checksums and TCP `SEQ`/`ACK` math.

## Interactive Workflow (`reverse -c` / `--confidential`)

Run `reverse -c` (or `--confidential`) inside an interactive terminal (TTY):

```bash
frameassembly reverse -c customer.pcap -o sanitized.frasm
frameassembly reverse -c --save-key lab.key customer.pcap -o sanitized.frasm
frameassembly reverse -c --key lab.key followup.pcap -o followup_sanitized.frasm
frameassembly sanitized.frasm -o sanitized.pcap
frameassembly show sanitized.pcap
```

If `stdin` or `stderr` is not attached to a TTY, FrameAssembly fails fast before reversing (do not pipe `stdin` into `reverse -c`; headless scripts or coding agents should ask the user to run `reverse -c` in an interactive terminal). `reverse -c` streams in 2 passes with no native file-size cap (pass 1 scans hosts and exact `ConfidentialInventory` counts; pass 2 redacts per statement directly to disk). When zero sensitive items are detected, it prints a short note to `stderr` and writes the `.frasm` output without prompting (still writing `--save-key` if requested).

### Reusable Crypto-PAn Keyfiles (`--save-key` / `--key`)

- Both flags require `-c` / `--confidential` and are mutually exclusive.
- **Format:** `64` lowercase hex chars + `\n` (`65` B) on write; `--key` uses a `4 KiB` bounded read trimming outer whitespace/BOM, rejecting internal whitespace, and never echoing secret text in error messages.
- **File safety:** `--save-key` opens with `create_new(true)` (`0600` on Unix), refusing existing files, `<INPUT.pcap>`, `<OUTPUT.frasm>`, and any `.pcap`/`.pcapng`/`.frasm` path.
- **Cryptographic design:** Domain-separated `HMAC-SHA256` subkeys (canonical lowercase hex and `u32::to_be_bytes()` normalization before HMAC) drive lossless cycle-walking Crypto-PAn on the exact non-preserved partition `S = U \ P` (`::ffff:a.b.c.d` delegates its low 32 bits to IPv4 anonymization; `k`-bit supernet prefixes cycle-walk cleanly).

Otherwise, it generates a fresh per-run 32-byte OS CSPRNG key (unless `--key` is supplied), prints exact counts for each detected category, and prompts `[Y/n]` one category at a time on `stderr` (pressing Enter defaults to `Y`; unrecognized replies re-prompt; EOF aborts cleanly). Prompts and warnings strip terminal control characters to block ANSI escape injection.

## What `reverse -c` Covers (5 Categories)

| Category | What Gets Obfuscated, Pseudonymized, or Cut |
| :--- | :--- |
| **1. IP Addresses & Subnets** | Prefix-preserving lossless cycle-walking Crypto-PAn obfuscation for IPv4 and IPv6 addresses, CIDRs, and embedded IP literals across DNS/mDNS/LLMNR/NBNS/DoH, LLDP/CDP, HTTP/SIP headers, routing/tunnel fields, and `proxyproto`. Preserves `0.0.0.0`, `255.255.255.255`, `127.0.0.0/8`, `224.0.0.0/4`, `::`, `::1`, `ff00::/8`, and `dhcp subnetmask`. Under `-c` **only**, rewrites the bottom 24 bits of IPv6 Solicited-Node Multicast addresses (`ff02::1:ffXX:XXXX` and `33:33:ff:XX:XX:XX`) to match the anonymized target IPv6 (normal `reverse` without `-c` stays 100% lossless and untouched). |
| **2. MAC Addresses & L2 Discovery** | Rewrites unicast MACs with HMAC-derived locally administered addresses (scrubbing vendor OUIs while preserving zero, broadcast, and multicast MACs). Pseudonymizes L2 discovery strings (`lldp`, `cdp`, `udld`, `vtp`, `dtp`, `eapol`, `isis`, `pppoe`, `cfm`, `goose`/`rgoose`/`sv`), keeping even-length hex valid where used. |
| **3. L7 Hostnames, URIs & IDs** | Pseudonymizes domain labels hierarchically (`lbl-` + 6 hex digits under `.example`, respecting 63-byte labels and 253-byte names; preserves MX numeric preference), keeps `/` path structure on URIs while redacting query values, maps `doip vin` to 17 uppercase alphanumeric characters and `gtpc imsi` to 15 digits, and covers DNS/TLS/QUIC SNI, HTTP/SIP/VoIP, DHCP/RADIUS/Diameter/Syslog, SMB/NFS/iSCSI, MQTT/Kafka, and 5G/LTE node/subscriber fields. |
| **4. L7 Credentials & Auth** | Replaces cleartext secrets with `"REDACTED"` (`"REDACTED1234"` for SNMPv3 `auth`/`priv` passwords while keeping the algorithm, `"redacted@example.com"` for SMTP addresses, `"dc=redacted"` / `"(objectClass=*)"` for LDAP), and generates exact-length lowercase HMAC hex for hex-validated fields (`snmp3 engineid`, `rtps guidprefix`, `tcpao`, `mptcp`, `tfo`, `mka ckn`, `ntlm` nonce). Covers `snmp1..3`, HTTP/SIP auth/cookie/token/API-key headers, AAA, Kerberos, NTLM, SOCKS, FTP/SMTP/IMAP/POP3, SQL/NoSQL/Redis/Memcached, and routing/VPN auth fields. |
| **5. Free-Text Bodies & Payloads** | Cuts the entire modifier clause for `comment`, `payload`, `hexpayload`, `body`, `msg`, `message`, `telnet` `data`, `sql`, `cql query`, `errmsg`, and `snmp1..3` string `varbind` entries. |

`reverse -c` always emits auditable `.frasm` code — never a binary capture directly — so you can visually inspect what changed before recompiling.

## Metadata Stripped Automatically

Reversing and recompiling automatically drops original capture metadata that would otherwise leak host or environment details:

- PCAPNG Section Header fingerprints (`shb_hardware`, `shb_os`, `shb_userappl`)
- Interface names, MACs, and IP addresses (`if_name`, `if_ipv4addr`, `if_macaddr`)
- Original `NameResolutionBlock` DNS caches
- Absolute wall-clock timestamps (packet 1 resets to `0.000 ms` with relative `wait` deltas)

## Choose `.pcap` Over `.pcapng` When Sharing

- **Classic `.pcap`** stores raw frames only — zero `NameResolutionBlock` host labels and zero `opt_comment` strings.
- **`.pcapng`** skips synthetic `host1`/`host2` names, but writes custom renamed `host <id>` labels into `NameResolutionBlock` records and embeds any remaining `comment "..."` strings. If you must share `.pcapng` (for example, mixed Ethernet + `LINUX_SLL2` MCTP captures), keep host names generic and remove `comment` modifiers first.

## Always Do a Manual Audit

Static protocol rules cannot recognize arbitrary business logic, custom binary payloads, or vendor-specific encodings inside unmodeled extensions. After running `reverse -c`:

1. Read the generated `.frasm` file in your editor (or run a quick grep) for customer names, internal domains, VLAN descriptions, or proprietary identifiers — note that editing `host` IPs or MACs does not automatically rewrite embedded L2–L7 fields (`lldp`/`cdp`, `dns`/`tls` `sni`, `http` `hosthdr`, `sip`, `gtpc`/`pfcp`/`ngap`).
2. Check any `payload` or `hexpayload` warnings printed to `stderr`. FrameAssembly warns when cleartext markers (such as SNI, DNS, HTTP, or SNMP strings) appear inside `hexpayload` bytes.
3. Recompile to `.pcap` and inspect the output with `frameassembly show sanitized.pcap` and `tshark -r sanitized.pcap -V` before attaching it to a ticket.

## Example Redacted Output

A sanitized `.frasm` file ready to recompile to `.pcap`:

```frameassembly
host host1 { ip 192.0.2.10 mac 02:1a:2b:3c:4d:01 }
host host2 { ip 198.51.100.20 mac 02:1a:2b:3c:4d:02 }

compile {
    host1 -> host2 vlan 100 dns query txid 0x4100 qname "portal.example.com" qtype "a" wait 1ms
    host1 <- host2 vlan 100 dns response txid 0x4100 qname "portal.example.com" qtype "a" rdata "198.51.100.20" wait 2ms
    host1 -> host2 vlan 100 tcp syn srcport 51400 dstport 80 win 64240 mss 1460 wait 1ms
    host1 <- host2 vlan 100 tcp syn ack win 64240 mss 1460 wait 1ms
    host1 -> host2 vlan 100 tcp ack wait 1ms
    host1 -> host2 vlan 100 http get uri "/api/v1/orders" hosthdr "portal.example.com" header "Authorization" "Bearer REDACTED" wait 2ms
    host1 <- host2 vlan 100 http status 200 reason "OK" body "{\"orders\":[]}"
}
```
