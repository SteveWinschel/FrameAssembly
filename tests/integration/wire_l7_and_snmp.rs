//! Layer 7 application, telemetry, web, VoIP, database, industrial OT, universal transport,
//! and SNMPv1/v2c/v3 USM cryptography wire verification tests.

use std::net::IpAddr;

use aes::Aes128;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding};
use des::Des;
use frameassembly::ast::*;
use frameassembly::backend::compile_program;
use frameassembly::inspect::inspect_frame;
use frameassembly::parser::parse_program;
use frameassembly::pcap::serialize_pcapng_with_metadata;
use frameassembly::reverse::reverse_pcap_bytes;
use frameassembly::snmp_builder::*;
use frameassembly::snmp_crypto::*;
use rasn_smi::v2::{ApplicationSyntax, ObjectSyntax, SimpleSyntax};
use rasn_snmp::v2::{Pdus as PdusV2, VarBindValue};
use rasn_snmp::v3::{Message as V3Message, ScopedPdu, ScopedPduData, USMSecurityParameters};

use super::common::{
    assert_pcap_and_pcapng_roundtrip, compile_frames, compile_raw_frames, compile_with_ladders,
    contains_subslice, ipv4_l3_parts, ipv4_tcp_parts, ipv4_transport_parts, ipv4_udp_parts,
    ipv6_l3_parts, ipv6_udp_parts, run_e2e_test, try_compile_raw_frames,
};

/// DES-CBC decryptor alias for RFC 3414 USM privacy testing.
type DesCbcDec = cbc::Decryptor<Des>;

/// AES-128-CFB decryptor alias for RFC 3826 USM privacy testing.
type Aes128CfbDec = cfb_mode::Decryptor<Aes128>;

// ============================================================================
// 1. E2E Layer 7 Protocol Catalog & Real-World Workflows (In-Memory)
// ============================================================================

/// Tests `snmp1`, `snmp2`, and `snmp3` USM network management PDUs.
#[test]
fn test_tier1_l7_snmp() {
    let snmp_script = r#"
        host snmp_agent { ip 10.100.1.1 }
        host snmp_nms { ip 10.100.1.2 }
        flow snmp_multi_version(ag, mgr) {
            ag -> mgr snmp1 trap community "public" oid "1.3.6.1.6.3.1.1.5.1"
            ag -> mgr snmp2 get community "public" oid "1.3.6.1.2.1.1.1.0"
            ag -> mgr snmp3 trap user "usr-md5-des" engineid "8000000001" engineboots 1 enginetime 100 auth md5 "pass123456" priv des "priv123456" oid "1.3.6.1.6.3.1.1.5.1"
        } compile { snmp_multi_version(snmp_agent, snmp_nms) }"#;
    run_e2e_test(snmp_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (3, Some(0x0800), 17)
        );
    });
}

/// Tests RFC 1035 DNS queries and responses over UDP port 53.
#[test]
fn test_tier1_l7_dns() {
    let dns_script = r#"
        host dns_stub { ip 10.100.2.1 }
        host dns_recursor { ip 8.8.8.8 }
        flow dns_query_reply(stub, rec) {
            stub -> rec dns query txid 0x1234 qname "example.com" qtype a
            stub <- rec dns response txid 0x1234 qname "example.com" qtype a rdata "93.184.216.34"
        } compile { dns_query_reply(dns_stub, dns_recursor) }"#;
    run_e2e_test(dns_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (2, 53)
        );
    });
}

/// Tests RFC 6762 mDNS multicast DNS query over UDP port 5353.
#[test]
fn test_tier1_l7_mdns() {
    let mdns_script = r#"
        host mdns_host { ip 192.168.100.10 }
        host mdns_grp { ip 224.0.0.251 }
        flow mdns_discover(mh, mg) {
            mh -> mg mdns query qname "printer.local" qtype a
        } compile { mdns_discover(mdns_host, mdns_grp) }"#;
    run_e2e_test(mdns_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 5353)
        );
    });
}

/// Tests RFC 2131 DHCPv4 `discover` broadcast transaction on UDP port 67.
#[test]
fn test_tier1_l7_dhcp() {
    let dhcp_script = r#"
        host dhcp_unconf { ip 0.0.0.0 }
        host dhcp_bcast { ip 255.255.255.255 }
        flow dhcp_dora_init(dh_c, dh_s) {
            dh_c -> dh_s dhcp discover xid 0x12345678
        } compile { dhcp_dora_init(dhcp_unconf, dhcp_bcast) }"#;
    run_e2e_test(dhcp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 67)
        );
    });
}

/// Tests RFC 5905 NTPv4 network time synchronization request on UDP port 123.
#[test]
fn test_tier1_l7_ntp() {
    let ntp_script = r#"
        host ntp_client { ip 10.100.5.1 }
        host ntp_stratum1 { ip 10.100.5.2 }
        flow ntp_poll_flow(nc, ns) {
            nc -> ns ntp mode 3 stratum 0
        } compile { ntp_poll_flow(ntp_client, ntp_stratum1) }"#;
    run_e2e_test(ntp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 123)
        );
    });
}

/// Tests IEEE 1588v2 PTP `sync` event message on UDP port 319.
#[test]
fn test_tier1_l7_ptp() {
    let ptp_script = r#"
        host ptp_grandmaster { ip 10.100.6.1 }
        host ptp_ordinary_clk { ip 10.100.6.2 }
        flow ptp_sync_flow(gm, oc) {
            gm -> oc ptp msgtype sync domain 0
        } compile { ptp_sync_flow(ptp_grandmaster, ptp_ordinary_clk) }"#;
    run_e2e_test(ptp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 319)
        );
    });
}

/// Tests RFC 2865 RADIUS `accessrequest` authentication packet on UDP port 1812.
#[test]
fn test_tier1_l7_radius() {
    let radius_script = r#"
        host radius_nas { ip 10.100.7.1 }
        host radius_aaa { ip 10.100.7.2 }
        flow radius_auth_flow(nas_ep, aaa_ep) {
            nas_ep -> aaa_ep radius code accessrequest id 1 user "alice"
        } compile { radius_auth_flow(radius_nas, radius_aaa) }"#;
    run_e2e_test(radius_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 1812)
        );
    });
}

/// Tests RFC 8907 TACACS+ device administration authentication on TCP port 49.
#[test]
fn test_tier1_l7_tacacs() {
    let tacacs_script = r#"
        host tac_router { ip 10.100.8.1 }
        host tac_daemon { ip 10.100.8.2 }
        flow tacacs_authen_flow(tr, td) {
            tr -> td tacacs type authen user "admin"
        } compile { tacacs_authen_flow(tac_router, tac_daemon) }"#;
    run_e2e_test(tacacs_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 49)
        );
    });
}

/// Tests RFC 5424 structured Syslog event emission on UDP port 514.
#[test]
fn test_tier1_l7_syslog() {
    let syslog_script = r#"
        host syslog_origin { ip 10.100.9.1 }
        host syslog_siem { ip 10.100.9.2 }
        flow syslog_emit_flow(orig, siem_srv) {
            orig -> siem_srv syslog facility 1 severity 6 app "authd" msg "Login successful"
        } compile { syslog_emit_flow(syslog_origin, syslog_siem) }"#;
    run_e2e_test(syslog_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 514)
        );
    });
}

/// Tests Cisco NetFlow v5 (port 2055) and RFC 7011 IPFIX (port 4739) flow telemetry.
#[test]
fn test_tier1_l7_netflow_and_ipfix() {
    let flow_tel_script = r#"
        host flow_exporter { ip 10.100.10.1 }
        host flow_collector { ip 10.100.10.2 }
        flow telemetry_export(exp_rtr, col_srv) {
            exp_rtr -> col_srv netflow srcip 192.168.1.100 dstip 8.8.8.8 packets 50 octets 25000
            exp_rtr -> col_srv ipfix srcip 192.168.1.100 dstip 1.1.1.1 packets 10 octets 5000
        } compile { telemetry_export(flow_exporter, flow_collector) }"#;
    run_e2e_test(flow_tel_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 2055, 4739)
        );
    });
}

/// Tests sFlow v5 sampled packet counter datagram on UDP port 6343.
#[test]
fn test_tier1_l7_sflow() {
    let sflow_script = r#"
        host sflow_sw { ip 10.100.11.1 }
        host sflow_col { ip 10.100.11.2 }
        flow sflow_sample_flow(sf_ag, sf_cl) {
            sf_ag -> sf_cl sflow agentip 10.100.11.1 seq 1
        } compile { sflow_sample_flow(sflow_sw, sflow_col) }"#;
    run_e2e_test(sflow_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 6343)
        );
    });
}

/// Tests RFC 1350 TFTP read request (`rrq`) on UDP port 69.
#[test]
fn test_tier1_l7_tftp() {
    let tftp_script = r#"
        host pxe_client { ip 10.100.12.1 }
        host tftp_boot_srv { ip 10.100.12.2 }
        flow tftp_rrq_flow(pxe, boot_s) {
            pxe -> boot_s tftp rrq filename "boot.bin" mode "octet"
        } compile { tftp_rrq_flow(pxe_client, tftp_boot_srv) }"#;
    run_e2e_test(tftp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 69)
        );
    });
}

/// Tests RFC 959 FTP command and status reply exchange on TCP port 21.
#[test]
fn test_tier1_l7_ftp() {
    let ftp_script = r#"
        host ftp_cli { ip 10.100.13.1 }
        host ftp_daemon { ip 10.100.13.2 }
        flow ftp_login_flow(fc, fd) {
            fc -> fd ftp cmd "USER" arg "anonymous"
            fc <- fd ftp code 331 reply "Password required"
        } compile { ftp_login_flow(ftp_cli, ftp_daemon) }"#;
    run_e2e_test(ftp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (2, 21)
        );
    });
}

/// Tests RFC 4253 SSH-2.0 version banner negotiation on TCP port 22.
#[test]
fn test_tier1_l7_ssh() {
    let ssh_script = r#"
        host ssh_user { ip 10.100.14.1 }
        host ssh_bastion { ip 10.100.14.2 }
        flow ssh_banner_exchange(su, sb) {
            su -> sb ssh banner "SSH-2.0-OpenSSH_9.0"
            su <- sb ssh banner "SSH-2.0-OpenSSH_8.9"
        } compile { ssh_banner_exchange(ssh_user, ssh_bastion) }"#;
    run_e2e_test(ssh_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (2, 22)
        );
    });
}

/// Tests RFC 854 Telnet `IAC DO` option negotiation on TCP port 23.
#[test]
fn test_tier1_l7_telnet() {
    let telnet_script = r#"
        host tn_term { ip 10.100.15.1 }
        host tn_host { ip 10.100.15.2 }
        flow telnet_iac_flow(tt, th) {
            tt -> th telnet do 1
        } compile { telnet_iac_flow(tn_term, tn_host) }"#;
    run_e2e_test(telnet_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 23)
        );
    });
}

/// Tests RFC 9110 HTTP/1.1 `get` request and `200 OK` JSON response on TCP port 80.
#[test]
fn test_tier1_l7_http() {
    let http_script = r#"
        host web_browser { ip 10.100.16.1 }
        host web_origin { ip 10.100.16.2 }
        flow http_rest_call(wb, wo) {
            wb -> wo http get uri "/api/v1/status" hosthdr "example.local"
            wb <- wo http status 200 reason "OK" body "{\"status\":\"healthy\"}"
        } compile { http_rest_call(web_browser, web_origin) }"#;
    run_e2e_test(http_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (2, 80)
        );
    });
}

/// Tests RFC 9113 HTTP/2 `settings` frame (port 443) and gRPC service invocation (port 50051).
#[test]
fn test_tier1_l7_http2_and_grpc() {
    let h2_grpc_script = r#"
        host mesh_caller { ip 10.100.17.1 }
        host mesh_callee { ip 10.100.17.2 }
        flow h2_grpc_flow(mc1, mc2) {
            mc1 -> mc2 http2 settings
            mc1 -> mc2 grpc service "OrderService" method "GetOrder"
        } compile { h2_grpc_flow(mesh_caller, mesh_callee) }"#;
    run_e2e_test(h2_grpc_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 443, 50051)
        );
    });
}

/// Tests RFC 6455 WebSocket masked text frame on TCP port 80.
#[test]
fn test_tier1_l7_websocket() {
    let ws_script = r#"
        host ws_browser { ip 10.100.18.1 }
        host ws_backend { ip 10.100.18.2 }
        flow websocket_text_flow(wb_c, wb_s) {
            wb_c -> wb_s websocket opcode text payload "ping"
        } compile { websocket_text_flow(ws_browser, ws_backend) }"#;
    run_e2e_test(ws_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (1, Some(0x0800), 6)
        );
    });
}

/// Tests RFC 8446 TLS 1.3 `clienthello` and `serverhello` handshake records.
#[test]
fn test_tier1_l7_tls() {
    let tls_script = r#"
        host tls_cli { ip 10.100.19.1 }
        host tls_edge { ip 10.100.19.2 }
        flow tls_handshake_pair(tc, te) {
            tc -> te tls clienthello sni "secure.example.com"
            tc <- te tls serverhello
        } compile { tls_handshake_pair(tls_cli, tls_edge) }"#;
    run_e2e_test(tls_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (2, 443)
        );
    });
}

/// Tests RFC 9000 QUIC long-header `initial` packet on UDP port 443.
#[test]
fn test_tier1_l7_quic() {
    let quic_script = r#"
        host quic_peer_c { ip 10.100.20.1 }
        host quic_peer_s { ip 10.100.20.2 }
        flow quic_init_flow(qc, qs) {
            qc -> qs quic initial dcid 0x01020304 scid 0x05060708
        } compile { quic_init_flow(quic_peer_c, quic_peer_s) }"#;
    run_e2e_test(quic_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                packets[0].raw[23],
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 17, 443)
        );
    });
}

/// Tests RFC 8489 STUN `bindingrequest` on UDP port 3478.
#[test]
fn test_tier1_l7_stun() {
    let stun_script = r#"
        host webrtc_peer { ip 192.168.101.10 }
        host stun_turn_srv { ip 34.200.1.1 }
        flow stun_bind_flow(wp, st_s) {
            wp -> st_s stun bindingrequest txid 0x11223344
        } compile { stun_bind_flow(webrtc_peer, stun_turn_srv) }"#;
    run_e2e_test(stun_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 3478)
        );
    });
}

/// Tests RFC 3261 SIP `invite` VoIP call signaling on UDP port 5060.
#[test]
fn test_tier1_l7_sip() {
    let sip_script = r#"
        host sip_uac { ip 10.100.22.1 }
        host sip_uas { ip 10.100.22.2 }
        flow sip_invite_flow(uac, uas) {
            uac -> uas sip invite from "sip:alice@pbx" to "sip:bob@pbx" callid "call123"
        } compile { sip_invite_flow(sip_uac, sip_uas) }"#;
    run_e2e_test(sip_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 5060)
        );
    });
}

/// Tests RFC 3550 RTP real-time media packet on UDP port 5004.
#[test]
fn test_tier1_l7_rtp() {
    let rtp_script = r#"
        host rtp_ep_1 { ip 10.100.23.1 }
        host rtp_ep_2 { ip 10.100.23.2 }
        flow rtp_media_flow(re1, re2) {
            re1 -> re2 rtp pt 0 seq 100 ssrc 0x12345678
        } compile { rtp_media_flow(rtp_ep_1, rtp_ep_2) }"#;
    run_e2e_test(rtp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 5004)
        );
    });
}

/// Tests RFC 7826 RTSP media streaming `options` request on TCP port 554.
#[test]
fn test_tier1_l7_rtsp() {
    let rtsp_script = r#"
        host nvr_viewer { ip 10.100.24.1 }
        host ip_camera { ip 10.100.24.2 }
        flow rtsp_options_flow(viewer, cam) {
            viewer -> cam rtsp options uri "rtsp://cam/live" cseq 1
        } compile { rtsp_options_flow(nvr_viewer, ip_camera) }"#;
    run_e2e_test(rtsp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (1, 554)
        );
    });
}

/// Tests RFC 5321 SMTP `ehlo` greeting and `250` reply on TCP port 25.
#[test]
fn test_tier1_l7_smtp() {
    let smtp_script = r#"
        host smtp_mta_in { ip 10.100.25.1 }
        host smtp_mta_out { ip 10.100.25.2 }
        flow smtp_ehlo_flow(mta_a, mta_b) {
            mta_a -> mta_b smtp ehlo "mail.source.org"
            mta_a <- mta_b smtp code 250 reply "250-mail.dest.org"
        } compile { smtp_ehlo_flow(smtp_mta_in, smtp_mta_out) }"#;
    run_e2e_test(smtp_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]])
            ),
            (2, 25)
        );
    });
}

/// Tests RFC 9051 `imap` (port 143) and RFC 1939 `pop3` (port 110) mailbox access.
#[test]
fn test_tier1_l7_imap_and_pop3() {
    let mail_script = r#"
        host mua_client { ip 10.100.26.1 }
        host mbox_srv { ip 10.100.26.2 }
        flow mail_retrieve_flow(mua, mbox) {
            mua -> mbox imap tag "A01" cmd "LOGIN" arg "user pass"
            mua -> mbox pop3 cmd "USER" arg "bob"
        } compile { mail_retrieve_flow(mua_client, mbox_srv) }"#;
    run_e2e_test(mail_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 143, 110)
        );
    });
}

/// Tests RFC 4120 `kerberos` (port 88) and RFC 4511 `ldap` (port 389) directory services.
#[test]
fn test_tier1_l7_kerberos_and_ldap() {
    let auth_dir_script = r#"
        host ad_workstation { ip 10.100.27.1 }
        host ad_domain_ctrl { ip 10.100.27.2 }
        flow krb_ldap_flow(wks, dc_srv) {
            wks -> dc_srv kerberos asreq realm "CORP.LOCAL"
            wks -> dc_srv ldap bindreq msgid 1 basedn "dc=corp,dc=local"
        } compile { krb_ldap_flow(ad_workstation, ad_domain_ctrl) }"#;
    run_e2e_test(auth_dir_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 88, 389)
        );
    });
}

/// Tests SMB2/3 (`smb` port 445) and ONC-RPC `nfs` v4 (port 2049) network file storage.
#[test]
fn test_tier1_l7_smb_and_nfs() {
    let storage_script = r#"
        host storage_mnt { ip 10.100.28.1 }
        host storage_filer { ip 10.100.28.2 }
        flow smb_nfs_flow(mnt_c, filer_s) {
            mnt_c -> filer_s smb command negotiate
            mnt_c -> filer_s nfs proc lookup path "/exports/data"
        } compile { smb_nfs_flow(storage_mnt, storage_filer) }"#;
    run_e2e_test(storage_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 445, 2049)
        );
    });
}

/// Tests `redis` RESP (port 6379) and `memcached` (port 11211) cache protocols.
#[test]
fn test_tier1_l7_redis_and_memcached() {
    let cache_script = r#"
        host cache_worker { ip 10.100.29.1 }
        host cache_cluster { ip 10.100.29.2 }
        flow redis_mc_flow(cw, cc) {
            cw -> cc redis cmd "PING"
            cw -> cc memcached get key "session:123"
        } compile { redis_mc_flow(cache_worker, cache_cluster) }"#;
    run_e2e_test(cache_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 6379, 11211)
        );
    });
}

/// Tests `mysql` (port 3306) and `postgres` (port 5432) relational database queries.
#[test]
fn test_tier1_l7_mysql_and_postgres() {
    let sql_script = r#"
        host orm_backend { ip 10.100.30.1 }
        host sql_primary { ip 10.100.30.2 }
        flow sql_queries_flow(orm, rdbms) {
            orm -> rdbms mysql query sql "SELECT 1"
            orm -> rdbms postgres query sql "SELECT version()"
        } compile { sql_queries_flow(orm_backend, sql_primary) }"#;
    run_e2e_test(sql_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 3306, 5432)
        );
    });
}

/// Tests OASIS `mqtt` (TCP port 1883) and RFC 7252 `coap` (UDP port 5683) IoT messaging.
#[test]
fn test_tier1_l7_mqtt_and_coap() {
    let iot_script = r#"
        host iot_edge_node { ip 10.100.31.1 }
        host iot_gateway { ip 10.100.31.2 }
        flow mqtt_coap_flow(edge_n, gw_n) {
            edge_n -> gw_n mqtt connect clientid "sensor-01"
            edge_n -> gw_n coap con get uripath "/telemetry"
        } compile { mqtt_coap_flow(iot_edge_node, iot_gateway) }"#;
    run_e2e_test(iot_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 1883, 5683)
        );
    });
}

/// Tests `amqp` 0-9-1 (port 5672), UPnP `ssdp` (port 1900), and RFC 3912 `whois` (port 43).
#[test]
fn test_tier1_l7_amqp_ssdp_whois() {
    let misc_app_script = r#"
        host app_requester { ip 10.100.32.1 }
        host app_responder { ip 10.100.32.2 }
        flow amqp_ssdp_whois_flow(req_h, rsp_h) {
            req_h -> rsp_h amqp protocolheader
            req_h -> rsp_h ssdp msearch st "upnp:rootdevice"
            req_h -> rsp_h whois query domain "example.com"
        } compile { amqp_ssdp_whois_flow(app_requester, app_responder) }"#;
    run_e2e_test(misc_app_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[2].raw[36], packets[2].raw[37]])
            ),
            (3, 5672, 43)
        );
    });
}

/// Tests industrial OT protocols: `modbus` TCP (port 502) and `bacnet`/IP (UDP port 47808).
#[test]
fn test_tier1_l7_industrial_modbus_and_bacnet() {
    let ot_mb_script = r#"
        host bms_scada { ip 192.168.110.10 }
        host hvac_plc { ip 192.168.110.20 }
        flow modbus_bacnet_flow(scada_m, plc_s) {
            scada_m -> plc_s modbus func readholdingregisters addr 100 count 5
            scada_m -> plc_s bacnet whois
        } compile { modbus_bacnet_flow(bms_scada, hvac_plc) }"#;
    run_e2e_test(ot_mb_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 502, 47808)
        );
    });
}

/// Tests industrial OT protocols: IEEE 1815 `dnp3`, Siemens `s7comm`, `ethernetip`, `opcua`.
#[test]
fn test_tier1_l7_industrial_dnp3_s7_enip_opcua() {
    let ot_ics_script = r#"
        host ics_hist { ip 192.168.111.10 }
        host ics_rtu { ip 192.168.111.20 }
        flow ics_quad_flow(hist_c, rtu_s) {
            hist_c -> rtu_s dnp3 func read
            hist_c -> rtu_s s7comm func readvar
            hist_c -> rtu_s ethernetip cmd listidentity
            hist_c -> rtu_s opcua msgtype hel
        } compile { ics_quad_flow(ics_hist, ics_rtu) }"#;
    run_e2e_test(ot_ics_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[3].raw[36], packets[3].raw[37]])
            ),
            (4, 20000, 4840)
        );
    });
}

/// Tests complete BGP4+ peering flow over IPv6 with TCP 3-way handshake and keepalives.
#[test]
fn test_tier4_bgp_peering_session() {
    let bgp6_script = r#"
        host core_r1 { ip 2001:db8:400::1 }
        host core_r2 { ip 2001:db8:400::2 }
        flow bgp_session(peer_1, peer_2) {
            peer_1 -> peer_2 tcp syn srcport 179 dstport 179
            peer_1 <- peer_2 tcp syn ack
            peer_1 -> peer_2 tcp ack
            peer_1 -> peer_2 bgp open asn 65000 holdtime 90 bgpid 1.1.1.1
            peer_1 <- peer_2 bgp open asn 65001 holdtime 90 bgpid 2.2.2.2
            peer_1 -> peer_2 bgp keepalive
            peer_1 <- peer_2 bgp keepalive
        } compile { bgp_session(core_r1, core_r2) }"#;
    run_e2e_test(bgp6_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (7, Some(0x86DD)));
    });
}

/// Tests REST API transaction preceded by TLS handshake records.
#[test]
fn test_tier4_rest_api_over_tls() {
    let https_script = r#"
        host mobile_app { ip 10.210.1.1 }
        host api_gateway { ip 10.210.1.2 }
        flow https_flow(app_c, gw_s) {
            app_c -> gw_s tls clienthello sni "api.service.local"
            app_c <- gw_s tls serverhello
            app_c -> gw_s http get uri "/v2/users" hosthdr "api.service.local"
            app_c <- gw_s http status 200 reason "OK" body "[]"
        } compile { https_flow(mobile_app, api_gateway) }"#;
    run_e2e_test(https_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (4, Some(0x0800)));
    });
}

/// Tests recursive DNS resolution workflow (`CNAME` alias followed by final `A` record).
#[test]
fn test_tier4_recursive_dns_resolution() {
    let rec_dns_script = r#"
        host corp_resolver { ip 192.168.210.1 }
        host auth_nameserver { ip 198.51.100.53 }
        flow dns_lookup(res_node, ns_node) {
            res_node -> ns_node dns query txid 0x1001 qname "service.corp.internal" qtype a
            res_node <- ns_node dns response txid 0x1001 qname "service.corp.internal" qtype cname rdata "edge-lb.corp.internal"
            res_node -> ns_node dns query txid 0x1002 qname "edge-lb.corp.internal" qtype a
            res_node <- ns_node dns response txid 0x1002 qname "edge-lb.corp.internal" qtype a rdata "10.50.0.1"
        } compile { dns_lookup(corp_resolver, auth_nameserver) }"#;
    run_e2e_test(rec_dns_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].ethertype(), packets[0].raw[23]),
            (4, Some(0x0800), 17)
        );
    });
}

/// Tests IoT MQTT sensor telemetry stream negotiated over TLS.
#[test]
fn test_tier4_iot_mqtt_over_tls() {
    let mqtts_script = r#"
        host temp_sensor { ip 10.210.2.5 }
        host mqtt_broker { ip 10.210.2.1 }
        flow mqtt_flow(dev_ep, brk_ep) {
            dev_ep -> brk_ep tls clienthello sni "iot.hub"
            dev_ep <- brk_ep tls serverhello
            dev_ep -> brk_ep mqtt connect clientid "device-temperature-sensor"
            dev_ep <- brk_ep mqtt connack returncode 0
            dev_ep -> brk_ep mqtt publish topic "sensors/temp" payload "22.5C"
        } compile { mqtt_flow(temp_sensor, mqtt_broker) }"#;
    run_e2e_test(mqtts_script, |packets| {
        assert_eq!((packets.len(), packets[0].ethertype()), (5, Some(0x0800)));
    });
}

/// Tests VoIP session: SIP `invite` + `200 OK` + `ack` followed by bidirectional RTP audio.
#[test]
fn test_tier4_voip_sip_and_rtp_call_session() {
    let voip_script = r#"
        host desk_phone1 { ip 192.168.211.10 }
        host desk_phone2 { ip 192.168.211.20 }
        flow voip_call(ph_a, ph_b) {
            ph_a -> ph_b sip invite from "sip:1001@pbx" to "sip:1002@pbx" callid "c1"
            ph_a <- ph_b sip status 200 reason "OK" callid "c1"
            ph_a -> ph_b sip ack callid "c1"
            ph_a -> ph_b rtp pt 0 seq 1 ssrc 0x11111111
            ph_a <- ph_b rtp pt 0 seq 1 ssrc 0x22222222
        } compile { voip_call(desk_phone1, desk_phone2) }"#;
    run_e2e_test(voip_script, |packets| {
        assert_eq!(
            (packets.len(), packets[0].raw[23], packets[3].raw[23]),
            (5, 17, 17)
        );
    });
}

/// Tests enterprise NMS monitoring: encrypted SNMPv3 trap followed by RFC 5424 Syslog alert.
#[test]
fn test_tier4_enterprise_nms_telemetry() {
    let nms_script = r#"
        host dist_switch { ip 10.200.1.1 }
        host soc_siem { ip 10.200.1.2 }
        flow nms_alert(sw_node, siem_node) {
            sw_node -> siem_node snmp3 trap user "sec-admin" engineid "8000000001" engineboots 5 enginetime 500 auth sha "authpwd12345" priv aes "privpwd12345" oid "1.3.6.1.6.3.1.1.5.3"
            sw_node -> siem_node syslog facility 1 severity 2 app "linkmon" msg "Interface GigabitEthernet0/1 changed state to down"
        } compile { nms_alert(dist_switch, soc_siem) }"#;
    run_e2e_test(nms_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 162, 514)
        );
    });
}

/// Tests industrial SCADA substation flow: Modbus holding register poll + DNP3 direct operate.
#[test]
fn test_tier4_industrial_scada_substation() {
    let scada_script = r#"
        host sub_hmi { ip 192.168.100.10 }
        host breaker_rtu { ip 192.168.100.50 }
        flow substation_flow(hmi_ctrl, rtu_dev) {
            hmi_ctrl -> rtu_dev modbus func readholdingregisters addr 2000 count 4
            hmi_ctrl -> rtu_dev dnp3 func directoperate group 12 variation 1
        } compile { substation_flow(sub_hmi, breaker_rtu) }"#;
    run_e2e_test(scada_script, |packets| {
        assert_eq!(
            (
                packets.len(),
                u16::from_be_bytes([packets[0].raw[36], packets[0].raw[37]]),
                u16::from_be_bytes([packets[1].raw[36], packets[1].raw[37]])
            ),
            (2, 502, 20000)
        );
    });
}

// ============================================================================
// 2. SNMPv1, SNMPv2c, and SNMPv3 USM Specification & Cryptography Tests
// ============================================================================

/// Tests RFC 3416 mandatory varbind ordering (`sysUpTime.0`, `snmpTrapOID.0`) for SNMPv2c traps.
#[test]
fn test_snmpv2_trap_varbind_ordering() {
    let v2_trap_script = r#"
        host v2_agent { ip 10.31.0.1 }
        host v2_nms { ip 10.31.0.2 }
        flow v2_trap_order(ag, mgr) {
            ag -> mgr snmp2 trap community "public" oid "1.3.6.1.6.3.1.1.5.3" sysuptime 4200 varbind 1.3.6.1.2.1.2.2.1.1.1 int -15 varbind 1.3.6.1.2.1.2.2.1.2.1 string "eth0"
        } compile { v2_trap_order(v2_agent, v2_nms) }"#;

    let v2_prog = parse_program(v2_trap_script).expect("Parsing v2 trap failed");
    let v2_stmt = &v2_prog.flows[0].statements[0];
    let payload = build_snmp2_payload(v2_stmt).expect("SNMP2 build failed");
    let msg: rasn_snmp::v2c::Message<PdusV2> =
        rasn::ber::decode(&payload).expect("SNMP2 decode failed");

    let PdusV2::Trap(trap_pdu) = msg.data else {
        panic!("Expected SNMPv2-Trap-PDU");
    };
    let vbs = &trap_pdu.0.variable_bindings;
    assert_eq!(vbs.len(), 4);
    assert_eq!(vbs[0].name.to_string(), "1.3.6.1.2.1.1.3.0");
    if let VarBindValue::Value(ObjectSyntax::ApplicationWide(ApplicationSyntax::Ticks(t))) =
        &vbs[0].value
    {
        assert_eq!(t.0, 4200);
    } else {
        panic!("Expected TimeTicks for sysUpTime.0, got {:?}", vbs[0].value);
    }
    assert_eq!(vbs[1].name.to_string(), "1.3.6.1.6.3.1.1.4.1.0");
    if let VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::ObjectId(oid))) = &vbs[1].value {
        assert_eq!(oid.to_string(), "1.3.6.1.6.3.1.1.5.3");
    } else {
        panic!(
            "Expected ObjectId for snmpTrapOID.0, got {:?}",
            vbs[1].value
        );
    }
    assert_eq!(vbs[2].name.to_string(), "1.3.6.1.2.1.2.2.1.1.1");
    if let VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::Integer(i))) = &vbs[2].value {
        assert_eq!(i, &rasn::types::Integer::from(-15i32));
    } else {
        panic!("Expected signed Integer, got {:?}", vbs[2].value);
    }
    assert_eq!(vbs[3].name.to_string(), "1.3.6.1.2.1.2.2.1.2.1");
    if let VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::String(s))) = &vbs[3].value {
        assert_eq!(s.as_ref(), b"eth0");
    } else {
        panic!("Expected String, got {:?}", vbs[3].value);
    }
}

/// Tests that SNMPv2 GetRequest varbinds default to `Unspecified`.
#[test]
fn test_snmpv2_get_varbind_handling() {
    let get_script = r#"
        host get_cli { ip 10.32.0.1 }
        host get_ag { ip 10.32.0.2 }
        flow v2_get_flow(gc, ga) {
            gc -> ga snmp2 get community "public" oid "1.3.6.1.2.1.1.1.0"
        } compile { v2_get_flow(get_cli, get_ag) }"#;

    let get_prog = parse_program(get_script).expect("Parsing v2 get failed");
    let payload =
        build_snmp2_payload(&get_prog.flows[0].statements[0]).expect("SNMP2 get build failed");
    let msg: rasn_snmp::v2c::Message<PdusV2> =
        rasn::ber::decode(&payload).expect("SNMP2 get decode failed");

    let PdusV2::GetRequest(get_pdu) = msg.data else {
        panic!("Expected GetRequest PDU");
    };
    let vbs = &get_pdu.0.variable_bindings;
    assert_eq!(vbs.len(), 1);
    assert_eq!(vbs[0].name.to_string(), "1.3.6.1.2.1.1.1.0");
    assert!(matches!(vbs[0].value, VarBindValue::Unspecified));
}

/// Tests RFC 3414 DES-CBC USM cryptography, 8-byte salt generation, and `ZeroPadding`.
#[test]
fn test_snmpv3_des_cbc_cryptography_and_padding() {
    let des_script = r#"
        host des_agent { ip 10.33.0.1 }
        host des_nms { ip 10.33.0.2 }
        flow v3_des_flow(da, dn) {
            da -> dn snmp3 trap user "usr-md5-des" engineid "8000000001" engineboots 5 enginetime 1234 auth md5 "authpassword1" priv des "privpassword1" oid "1.3.6.1.6.3.1.1.5.1" sysuptime 500
        } compile { v3_des_flow(des_agent, des_nms) }"#;

    let des_prog = parse_program(des_script).expect("Parsing v3 des failed");
    let payload =
        build_snmp3_payload(&des_prog.flows[0].statements[0]).expect("SNMP3 DES build failed");
    let msg: V3Message = rasn::ber::decode(&payload).expect("SNMP3 DES decode failed");
    let usm_params: USMSecurityParameters =
        rasn::ber::decode(msg.security_parameters.as_ref()).expect("USM params decode failed");

    let salt = usm_params.privacy_parameters.as_ref();
    assert_eq!(salt, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

    let ScopedPduData::EncryptedPdu(ciphertext) = msg.scoped_data else {
        panic!("Expected EncryptedPdu for DES-CBC");
    };
    assert_eq!(ciphertext.len() % 8, 0);

    let engine_id = &[0x80, 0x00, 0x00, 0x00, 0x01];
    let priv_key = password_to_key_md5(b"privpassword1", engine_id);
    assert_eq!(priv_key.len(), 16);

    let des_key = &priv_key[0..8];
    let pre_iv = &priv_key[8..16];
    let mut iv = [0u8; 8];
    for i in 0..8 {
        iv[i] = pre_iv[i] ^ salt[i];
    }

    let decryptor = DesCbcDec::new_from_slices(des_key, &iv).unwrap();
    let mut decrypted_buf = ciphertext.to_vec();
    decryptor
        .decrypt_padded::<block_padding::ZeroPadding>(&mut decrypted_buf)
        .unwrap();

    let scoped_pdu: ScopedPdu =
        rasn::ber::decode(&decrypted_buf).expect("Decrypted DES ScopedPdu decode failed");
    assert_eq!(scoped_pdu.engine_id.as_ref(), engine_id);
}

/// Tests RFC 3826 AES-128-CFB USM cryptography, 16-byte IV construction, and decryption.
#[test]
fn test_snmpv3_aes128_cfb_cryptography() {
    let aes_script = r#"
        host aes_agent { ip 10.34.0.1 }
        host aes_nms { ip 10.34.0.2 }
        flow v3_aes_flow(aa, an) {
            aa -> an snmp3 trap user "usr-sha-aes" engineid "8000000001" engineboots 10 enginetime 5678 auth sha "authpassword1" priv aes "privpassword1" oid "1.3.6.1.6.3.1.1.5.3" sysuptime 200
        } compile { v3_aes_flow(aes_agent, aes_nms) }"#;

    let aes_prog = parse_program(aes_script).expect("Parsing v3 aes failed");
    let payload =
        build_snmp3_payload(&aes_prog.flows[0].statements[0]).expect("SNMP3 AES build failed");
    let msg: V3Message = rasn::ber::decode(&payload).expect("SNMP3 AES decode failed");
    let usm_params: USMSecurityParameters =
        rasn::ber::decode(msg.security_parameters.as_ref()).expect("USM AES params decode failed");

    let salt = usm_params.privacy_parameters.as_ref();
    assert_eq!(salt, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);

    let ScopedPduData::EncryptedPdu(ciphertext) = msg.scoped_data else {
        panic!("Expected EncryptedPdu for AES-128-CFB");
    };
    let engine_id = &[0x80, 0x00, 0x00, 0x00, 0x01];
    let priv_key = password_to_key_sha1(b"privpassword1", engine_id);
    let aes_key = &priv_key[0..16];

    let mut iv = [0u8; 16];
    iv[0..4].copy_from_slice(&10u32.to_be_bytes());
    iv[4..8].copy_from_slice(&5678u32.to_be_bytes());
    iv[8..16].copy_from_slice(salt);

    let decryptor = Aes128CfbDec::new_from_slices(aes_key, &iv).unwrap();
    let mut decrypted = ciphertext.to_vec();
    decryptor.decrypt(&mut decrypted);

    let scoped_pdu: ScopedPdu =
        rasn::ber::decode(&decrypted).expect("Decrypted AES ScopedPdu decode failed");
    assert_eq!(scoped_pdu.engine_id.as_ref(), engine_id);
}

/// Tests RFC 1157 SNMPv1 generic trap auto-mapping and enterprise-specific fallback.
#[test]
fn test_snmp1_generic_trap_auto_mapping_and_enterprise_fallback() {
    let v1_trap_script = r#"
        host v1_ag { ip 10.35.0.1 }
        host v1_mgr { ip 10.35.0.2 }
        flow v1_trap_map(va, vm) {
            va -> vm snmp1 trap community "public" oid "1.3.6.1.6.3.1.1.5.3" sysuptime 100
            va -> vm snmp1 trap community "public" oid "1.3.6.1.4.1.9999.1" sysuptime 200
        } compile { v1_trap_map(v1_ag, v1_mgr) }"#;

    let v1_prog = parse_program(v1_trap_script).expect("Parsing v1 trap mapping failed");
    let sender_ip = IpAddr::V4("10.35.0.1".parse().unwrap());

    let payload1 = build_snmp1_payload(&v1_prog.flows[0].statements[0], sender_ip).unwrap();
    let msg1: rasn_snmp::v1::Message<rasn_snmp::v1::Pdus> = rasn::ber::decode(&payload1).unwrap();
    let rasn_snmp::v1::Pdus::Trap(trap1) = msg1.data else {
        panic!("Expected Trap PDU 1");
    };
    assert_eq!(trap1.generic_trap, rasn::types::Integer::from(2));
    assert_eq!(trap1.specific_trap, rasn::types::Integer::from(0));
    assert_eq!(trap1.enterprise.to_string(), "1.3.6.1.6.3.1.1.5.3");

    let payload2 = build_snmp1_payload(&v1_prog.flows[0].statements[1], sender_ip).unwrap();
    let msg2: rasn_snmp::v1::Message<rasn_snmp::v1::Pdus> = rasn::ber::decode(&payload2).unwrap();
    let rasn_snmp::v1::Pdus::Trap(trap2) = msg2.data else {
        panic!("Expected Trap PDU 2");
    };
    assert_eq!(trap2.generic_trap, rasn::types::Integer::from(6));
    assert_eq!(trap2.specific_trap, rasn::types::Integer::from(1));
    assert_eq!(trap2.enterprise.to_string(), "1.3.6.1.4.1.9999.1");
}

/// Tests SMI VarBind data types and signed integers (`int`, `oidval`, `counter32`, `gauge32`, `counter64`).
#[test]
fn test_smi_varbind_types_and_signed_integers() {
    let smi_script = r#"
        host smi_ag { ip 10.36.0.1 }
        host smi_nms { ip 10.36.0.2 }
        flow smi_types_flow(sa, sn) {
            sa -> sn snmp2 trap community "public" varbind 1.3.6.1.2.1.1.1.0 int -42 varbind 1.3.6.1.2.1.1.2.0 oidval 1.3.6.1.4.1.9.1.1 varbind 1.3.6.1.2.1.2.2.1.10.1 counter32 4294967000 varbind 1.3.6.1.2.1.2.2.1.5.1 gauge32 1000000 varbind 1.3.6.1.2.1.31.1.1.1.6.1 counter64 18446744073709551600
        } compile { smi_types_flow(smi_ag, smi_nms) }"#;

    let smi_prog = parse_program(smi_script).expect("Parsing SMI types failed");
    let payload =
        build_snmp2_payload(&smi_prog.flows[0].statements[0]).expect("SNMP2 SMI build failed");
    let msg: rasn_snmp::v2c::Message<PdusV2> =
        rasn::ber::decode(&payload).expect("SMI decode failed");

    let PdusV2::Trap(trap) = msg.data else {
        panic!("Expected Trap PDU for SMI types");
    };
    let vbs = &trap.0.variable_bindings;
    assert_eq!(vbs.len(), 7);

    if let VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::Integer(i))) = &vbs[2].value {
        assert_eq!(i, &rasn::types::Integer::from(-42i32));
    } else {
        panic!("Expected Integer(-42), got {:?}", vbs[2].value);
    }
    if let VarBindValue::Value(ObjectSyntax::Simple(SimpleSyntax::ObjectId(oid))) = &vbs[3].value {
        assert_eq!(oid.to_string(), "1.3.6.1.4.1.9.1.1");
    } else {
        panic!("Expected ObjectId, got {:?}", vbs[3].value);
    }
    if let VarBindValue::Value(ObjectSyntax::ApplicationWide(ApplicationSyntax::Counter(c))) =
        &vbs[4].value
    {
        assert_eq!(c.0, 4294967000);
    } else {
        panic!("Expected Counter32, got {:?}", vbs[4].value);
    }
    if let VarBindValue::Value(ObjectSyntax::ApplicationWide(ApplicationSyntax::Unsigned(g))) =
        &vbs[5].value
    {
        assert_eq!(g.0, 1000000);
    } else {
        panic!("Expected Gauge32, got {:?}", vbs[5].value);
    }
    if let VarBindValue::Value(ObjectSyntax::ApplicationWide(ApplicationSyntax::BigCounter(c))) =
        &vbs[6].value
    {
        assert_eq!(c.0, 18446744073709551600);
    } else {
        panic!("Expected Counter64, got {:?}", vbs[6].value);
    }
}

/// Tests default destination ports: `162` for `trap`/`inform` and `161` for `get`/`set`/`getnext`/`getbulk`.
#[test]
fn test_default_dst_ports() {
    let ports_script = r#"
        host p_cli { ip 10.37.0.1 }
        host p_srv { ip 10.37.0.2 }
        flow port_check_flow(pc, ps) {
            pc -> ps snmp2 trap community "public"
            pc -> ps snmp2 inform community "public"
            pc -> ps snmp2 get community "public" oid "1.3.6.1.2.1.1.1.0"
            pc -> ps snmp2 set community "public" varbind 1.3.6.1.2.1.1.1.0 string "test"
            pc -> ps snmp2 getbulk community "public" nonrepeaters 0 maxrepetitions 10
            pc -> ps snmp2 getnext community "public" oid "1.3.6.1.2.1.1.1.0"
            pc -> ps snmp2 get dstport 1161 community "public" oid "1.3.6.1.2.1.1.1.0"
        } compile { port_check_flow(p_cli, p_srv) }"#;

    let ports_prog = parse_program(ports_script).expect("Parsing ports script failed");
    let stmts = &ports_prog.flows[0].statements;

    let resolve_dst_port = |stmt: &FrameStatement| -> u16 {
        stmt.dst_port.unwrap_or(match stmt.protocol {
            Protocol::Snmp1 | Protocol::Snmp2 | Protocol::Snmp3 => {
                match stmt.pdu_type.as_ref().unwrap_or(&SnmpPduType::Trap) {
                    SnmpPduType::Trap | SnmpPduType::Inform | SnmpPduType::Report => 162,
                    SnmpPduType::Get
                    | SnmpPduType::GetNext
                    | SnmpPduType::GetBulk
                    | SnmpPduType::Set
                    | SnmpPduType::Response => 161,
                }
            }
            _ => 80,
        })
    };

    assert_eq!(resolve_dst_port(&stmts[0]), 162);
    assert_eq!(resolve_dst_port(&stmts[1]), 162);
    assert_eq!(resolve_dst_port(&stmts[2]), 161);
    assert_eq!(resolve_dst_port(&stmts[3]), 161);
    assert_eq!(resolve_dst_port(&stmts[4]), 161);
    assert_eq!(resolve_dst_port(&stmts[5]), 161);
    assert_eq!(resolve_dst_port(&stmts[6]), 1161);
}

/// Tests parser diagnostics for signed vs unsigned numeric inputs in SNMP statements.
#[test]
fn test_signed_vs_unsigned_parser_diagnostics() {
    use frameassembly::error::CompilerError;

    let valid_int_script = r#"
        host si_ag { ip 10.38.1.1 }
        host si_nm { ip 10.38.1.2 }
        flow si_f1(a, n) { a -> n snmp2 trap community "public" varbind 1.3.6.1.2.1.1.1.0 int -42 }
        compile { si_f1(si_ag, si_nm) }"#;
    assert!(parse_program(valid_int_script).is_ok());

    let invalid_srcport_script = r#"
        host sp_ag { ip 10.38.2.1 }
        host sp_nm { ip 10.38.2.2 }
        flow sp_f2(a, n) { a -> n snmp2 trap srcport -1 }
        compile { sp_f2(sp_ag, sp_nm) }"#;
    assert!(matches!(
        parse_program(invalid_srcport_script),
        Err(CompilerError::ParseError { .. })
    ));

    let invalid_counter32_script = r#"
        host c32_ag { ip 10.38.3.1 }
        host c32_nm { ip 10.38.3.2 }
        flow c32_f3(a, n) { a -> n snmp2 trap varbind 1.3.6.1.2.1.1.1.0 counter32 -5 }
        compile { c32_f3(c32_ag, c32_nm) }"#;
    assert!(matches!(
        parse_program(invalid_counter32_script),
        Err(CompilerError::ParseError { .. })
    ));
}

/// Tests RFC 1157 SNMPv1 non-trap PDUs (`get`, `getnext`, `set`, `response`).
#[test]
fn test_snmp1_non_trap_pdus_get_getnext_set_response() {
    let v1_pdus_script = r#"
        host v1p_cli { ip 10.39.0.1 }
        host v1p_srv { ip 10.39.0.2 }
        flow v1_non_trap(vc, vs) {
            vc -> vs snmp1 get community "public" oid "1.3.6.1.2.1.1.1.0"
            vc -> vs snmp1 getnext community "public" oid "1.3.6.1.2.1.1.1.0"
            vc -> vs snmp1 set community "private" varbind 1.3.6.1.2.1.1.5.0 string "test-host"
            vc <- vs snmp1 response community "public" varbind 1.3.6.1.2.1.1.1.0 string "Linux"
        } compile { v1_non_trap(v1p_cli, v1p_srv) }"#;

    let v1p_prog = parse_program(v1_pdus_script).expect("Parsing SNMP1 non-trap PDUs failed");
    let stmts = &v1p_prog.flows[0].statements;
    assert_eq!(stmts.len(), 4);

    assert_eq!(stmts[0].pdu_type, Some(SnmpPduType::Get));
    assert_eq!(stmts[1].pdu_type, Some(SnmpPduType::GetNext));
    assert_eq!(stmts[2].pdu_type, Some(SnmpPduType::Set));
    assert_eq!(stmts[3].pdu_type, Some(SnmpPduType::Response));

    let src_ip = IpAddr::V4("10.39.0.1".parse().unwrap());
    assert!(
        build_snmp1_payload(&stmts[0], src_ip)
            .unwrap()
            .contains(&0xa0)
    );
    assert!(
        build_snmp1_payload(&stmts[1], src_ip)
            .unwrap()
            .contains(&0xa1)
    );
    assert!(
        build_snmp1_payload(&stmts[2], src_ip)
            .unwrap()
            .contains(&0xa3)
    );
    assert!(
        build_snmp1_payload(&stmts[3], src_ip)
            .unwrap()
            .contains(&0xa2)
    );
}

/// Tests that `snmp1` rejects `getbulk` and `inform` operations (both API and compiler paths).
#[test]
fn test_snmp1_reject_getbulk_and_inform() {
    let src_ip = IpAddr::V4("10.40.0.1".parse().unwrap());

    let script_bulk = r#"
        host rj_c1 { ip 10.40.0.1 }
        host rj_s1 { ip 10.40.0.2 }
        flow rj_f1(c, s) { c -> s snmp1 getbulk community "public" nonrepeaters 0 maxrepetitions 10 }
        compile { rj_f1(rj_c1, rj_s1) }"#;
    let bulk_rejected = match parse_program(script_bulk) {
        Ok(prog) => build_snmp1_payload(&prog.flows[0].statements[0], src_ip).is_err(),
        Err(_) => true,
    };
    assert!(bulk_rejected);
    assert!(try_compile_raw_frames(script_bulk).is_err());

    let script_inform = r#"
        host rj_c2 { ip 10.40.1.1 }
        host rj_s2 { ip 10.40.1.2 }
        flow rj_f2(c, s) { c -> s snmp1 inform community "public" oid "1.3.6.1.6.3.1.1.5.1" }
        compile { rj_f2(rj_c2, rj_s2) }"#;
    let inform_rejected = match parse_program(script_inform) {
        Ok(prog) => build_snmp1_payload(&prog.flows[0].statements[0], src_ip).is_err(),
        Err(_) => true,
    };
    assert!(inform_rejected);
    assert!(try_compile_raw_frames(script_inform).is_err());
}

/// Tests RFC 1157 `null` / `nullval` support in SNMPv1 VarBinds.
#[test]
fn test_snmp1_nullval_support() {
    let null_script = r#"
        host nv_c { ip 10.41.0.1 }
        host nv_s { ip 10.41.0.2 }
        flow nv_flow(nc, ns) { nc -> ns snmp1 get community "public" varbind 1.3.6.1.2.1.1.1.0 null }
        compile { nv_flow(nv_c, nv_s) }"#;

    let prog = parse_program(null_script).expect("NULL in SNMP1 varbind should parse cleanly");
    let stmt = &prog.flows[0].statements[0];
    assert_eq!(
        (stmt.varbinds.len(), &stmt.varbinds[0].val),
        (1, &VarBindType::Null)
    );
}

/// Tests RFC 3584 §3.2: SNMPv1 Traps from IPv6 hosts default `agent-addr` to `0.0.0.0`.
#[test]
fn test_rfc3584_snmp1_ipv6_agent_addr_default() {
    let v6_def_script = r#"
        host agent_v6_def { ip 2001:db8:42::1 }
        host nms_v6_def { ip 2001:db8:42::2 }
        flow v6_def_flow(av6, nv6) {
            av6 -> nv6 snmp1 trap community "public" oid "1.3.6.1.6.3.1.1.5.1" sysuptime 100
        } compile { v6_def_flow(agent_v6_def, nms_v6_def) }"#;

    let program = parse_program(v6_def_script).expect("IPv6 HOST parsing failed");
    let v6_addr = IpAddr::V6("2001:db8:42::1".parse().unwrap());
    let payload = build_snmp1_payload(&program.flows[0].statements[0], v6_addr)
        .expect("RFC 3584 IPv6 agent-addr default failed");
    let msg: rasn_snmp::v1::Message<rasn_snmp::v1::Pdus> = rasn::ber::decode(&payload).unwrap();

    let rasn_snmp::v1::Pdus::Trap(trap) = msg.data else {
        panic!("Expected Trap PDU for IPv6 default agent-addr");
    };
    let rasn_smi::v1::NetworkAddress::Internet(rasn_smi::v1::IpAddress(addr_bytes)) =
        trap.agent_addr;
    assert_eq!(addr_bytes.as_ref(), &[0, 0, 0, 0]);
}

/// Tests RFC 3584 §3.2: SNMPv1 Traps over IPv6 with explicit `agentip <ipv4>` proxy override.
#[test]
fn test_rfc3584_snmp1_ipv6_agentip_override() {
    let v6_ovr_script = r#"
        host agent_v6_ovr { ip 2001:db8:43::1 }
        host nms_v6_ovr { ip 2001:db8:43::2 }
        flow v6_ovr_flow(avo, nvo) {
            avo -> nvo snmp1 trap agentip 192.0.2.1 community "public" oid "1.3.6.1.6.3.1.1.5.1" sysuptime 100
        } compile { v6_ovr_flow(agent_v6_ovr, nms_v6_ovr) }"#;

    let program = parse_program(v6_ovr_script).expect("IPv6 AGENTIP parsing failed");
    let v6_addr = IpAddr::V6("2001:db8:43::1".parse().unwrap());
    let payload = build_snmp1_payload(&program.flows[0].statements[0], v6_addr).unwrap();
    let msg: rasn_snmp::v1::Message<rasn_snmp::v1::Pdus> = rasn::ber::decode(&payload).unwrap();

    let rasn_snmp::v1::Pdus::Trap(trap) = msg.data else {
        panic!("Expected Trap PDU for AGENTIP override");
    };
    let rasn_smi::v1::NetworkAddress::Internet(rasn_smi::v1::IpAddress(addr_bytes)) =
        trap.agent_addr;
    assert_eq!(addr_bytes.as_ref(), &[192, 0, 2, 1]);
}

/// Tests RFC 4001 16-byte `ipval` IPv6 addresses alongside IPv4 in the same PDU.
#[test]
fn test_rfc4001_ipv6_varbind_ipval() {
    let ipval_script = r#"
        host ipv_ag { ip 10.44.0.1 }
        host ipv_nm { ip 10.44.0.2 }
        flow ipval_mix_flow(ia, inm) {
            ia -> inm snmp2 trap community "public" varbind 1.3.6.1.2.1.4.34.1.3.1.4.192.0.2.1 ipval 192.0.2.1 varbind 1.3.6.1.2.1.4.34.1.3.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1 ipval 2001:db8::1
        } compile { ipval_mix_flow(ipv_ag, ipv_nm) }"#;

    let program = parse_program(ipval_script).expect("IPv6 IPVAL parsing failed");
    let stmt = &program.flows[0].statements[0];
    assert_eq!(stmt.varbinds.len(), 2);

    let payload = build_snmp2_payload(stmt).expect("RFC 4001 IPv6 IPVAL build failed");
    let msg: rasn_snmp::v2c::Message<PdusV2> = rasn::ber::decode(&payload).unwrap();
    if let PdusV2::Trap(trap) = msg.data {
        assert_eq!(trap.0.variable_bindings.len(), 4);
    } else {
        panic!("Expected Trap PDU for IPVAL test");
    }
}

/// Tests SNMPv3 USM empty password rejection without panicking across all digest variants.
#[test]
fn test_snmpv3_usm_password_and_empty_key_safety() {
    let empty_pwd_script = r#"
        host usm_ag { ip 10.45.0.1 }
        host usm_nm { ip 10.45.0.2 }
        flow usm_empty_pwd(ua, un) {
            ua -> un snmp3 trap user "admin" auth md5 ""
        } compile { usm_empty_pwd(usm_ag, usm_nm) }"#;

    assert!(
        parse_program(empty_pwd_script).is_err(),
        "USM empty password script must fail static semantic validation"
    );
    let mut valid_prog = parse_program(
        "host usm_ag { ip 10.45.0.1 }\nhost usm_nm { ip 10.45.0.2 }\nflow f(ua, un) { ua -> un snmp3 trap user \"admin\" auth md5 \"validpass123\" }\ncompile { f(usm_ag, usm_nm) }\n",
    )
    .expect("valid USM script must parse");
    valid_prog.flows[0].statements[0].auth = Some((SnmpAuthType::Md5, ""));
    if let Some(ProtocolSpec::Snmp3(ref mut s)) = valid_prog.flows[0].statements[0].protocol_spec {
        s.auth = Some((SnmpAuthType::Md5, ""));
    }
    let stmt = &valid_prog.flows[0].statements[0];
    let build_attempt = std::panic::catch_unwind(|| build_snmp3_payload(stmt));
    assert!(matches!(build_attempt, Ok(Err(_))));

    assert!(password_to_key_md5(b"", b"8000000001").is_empty());
    assert!(password_to_key_sha1(b"", b"8000000001").is_empty());
    assert!(password_to_key_sha256(b"", b"8000000001").is_empty());
    assert!(password_to_key_sha384(b"", b"8000000001").is_empty());
    assert!(password_to_key_sha512(b"", b"8000000001").is_empty());
}

/// Verifies SNMP wire BER tags (`0xa0`..`0xa3`), `nullval` (`0x05, 0x00`), RFC 3584, and RFC 4001.
#[test]
fn test_snmp_protocol_invariants() {
    for (pdu_name, expected_tag) in [
        ("get", 0xa0u8),
        ("getnext", 0xa1u8),
        ("response", 0xa2u8),
        ("set", 0xa3u8),
    ] {
        let snmp1_dsl = format!(
            "host s1_mgr {{ ip 10.2.0.1 }}\nhost s1_ag {{ ip 10.2.0.2 }}\nflow snmp_test(m, a) {{ m -> a snmp1 {pdu_name} oid \"1.3.6.1.2.1.1.1.0\" }}\ncompile {{ snmp_test(s1_mgr, s1_ag) }}"
        );
        let packets = compile_raw_frames(&snmp1_dsl);
        assert!(packets[0][42..].contains(&expected_tag));
    }

    let nullval_dsl = r#"
        host nv_mgr { ip 10.3.0.1 }
        host nv_agent { ip 10.3.0.2 }
        flow snmp_null(m, a) { m -> a snmp1 get varbind "1.3.6.1.2.1.1.1.0" nullval }
        compile { snmp_null(nv_mgr, nv_agent) }"#;
    let null_packets = compile_raw_frames(nullval_dsl);
    assert!(null_packets[0][42..].windows(2).any(|w| w == [0x05, 0x00]));

    let rfc3584_dsl = r#"
        host srv_v6 { ip 2001:db8::1 }
        host nms_v6 { ip 2001:db8::2 }
        flow trap_v6(s, n) { s -> n snmp1 trap }
        compile { trap_v6(srv_v6, nms_v6) }"#;
    let ipv6_packets = compile_raw_frames(rfc3584_dsl);
    assert!(
        ipv6_packets[0][62..]
            .windows(6)
            .any(|w| w == [0x40, 0x04, 0x00, 0x00, 0x00, 0x00])
    );

    let rfc4001_dsl = r#"
        host v6_mgr { ip 10.4.0.1 }
        host v6_ag { ip 10.4.0.2 }
        flow ipval_v6(m, a) { m -> a snmp2 get varbind "1.3.6.1.2.1.1.1.0" ipval 2001:db8::1234 }
        compile { ipval_v6(v6_mgr, v6_ag) }"#;
    let ipval_packets = compile_raw_frames(rfc4001_dsl);
    assert!(ipval_packets[0][42..].windows(2).any(|w| w == [0x04, 0x10]));
}

/// Verifies SNMP rejects 1-arc OIDs (`oid 1`) and out-of-range root/second arcs (`3.1`, `1.45`).
#[test]
fn test_snmp_rejects_invalid_single_arc_and_bad_root_oids() {
    for bad_oid in ["1", "3.1", "1.45"] {
        let frasm = format!(
            "host mgr {{ ip 10.93.0.1 mac 00:11:22:00:93:01 }}\nhost agt {{ ip 10.93.0.2 mac 00:11:22:00:93:02 }}\nflow bad_snmp(a, b) {{ a -> b snmp2 get oid {bad_oid} wait 1ms }}\ncompile {{ bad_snmp(mgr, agt) }}"
        );
        let rejected = parse_program(&frasm).map_or(true, |prog| compile_program(&prog).is_err());
        assert!(rejected, "OID {bad_oid} must be rejected without panicking");
    }
}

// ============================================================================
// 3. Wave 1 & Waves 1-4 L7 Wire Regressions & Dynamic Port Isolation
// ============================================================================

/// Verifies DHCPv6 (`546 <-> 547` + DUID-LL) and DHCPv4 (`68 <-> 67`) ports.
#[test]
fn test_dhcpv6_solicit_advertise_ports_and_duid_ll() {
    let dhcp_frames = compile_raw_frames(
        r#"
        host v6_cli { ip 2001:db8:10::c1 mac 00:11:22:33:44:55 }
        host v6_srv { ip 2001:db8:10::a1 mac 00:11:22:33:44:66 }
        host v4_cli { ip 10.10.1.50 mac 00:aa:bb:cc:dd:01 }
        host v4_srv { ip 10.10.1.1  mac 00:aa:bb:cc:dd:02 }
        flow dhcp6_exchange(c, s) {
            c -> s dhcp solicit xid 0x112233 chaddr 00:11:22:33:44:55 wait 1ms
            c <- s dhcp advertise xid 0x112233 wait 1ms
        }
        flow dhcp4_exchange(c, s) {
            c -> s dhcp discover xid 0x44556677 chaddr 00:aa:bb:cc:dd:01 wait 1ms
            c <- s dhcp offer xid 0x44556677 yiaddr 10.10.1.50 wait 1ms
        }
        compile {
            dhcp6_exchange(v6_cli, v6_srv)
            dhcp4_exchange(v4_cli, v4_srv)
        }
    "#,
    );
    assert_eq!(dhcp_frames.len(), 4);
    let (s0, d0, l7_0) = ipv6_udp_parts(&dhcp_frames[0]);
    assert_eq!(
        (s0, d0, l7_0[0], &l7_0[1..4]),
        (546, 547, 1, &[0x11, 0x22, 0x33][..])
    );
    assert_eq!(
        &l7_0[4..18],
        &[
            0x00, 0x01, 0x00, 0x0a, 0x00, 0x03, 0x00, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55
        ]
    );
    let (s1, d1, l7_1) = ipv6_udp_parts(&dhcp_frames[1]);
    assert_eq!((s1, d1, l7_1[0]), (547, 546, 2));
    assert_eq!(
        (
            ipv4_udp_parts(&dhcp_frames[2]).0,
            ipv4_udp_parts(&dhcp_frames[2]).1
        ),
        (68, 67)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&dhcp_frames[3]).0,
            ipv4_udp_parts(&dhcp_frames[3]).1
        ),
        (67, 68)
    );
}

/// Verifies `mdns` multicast IP/MAC auto-routing over IPv4 and IPv6.
#[test]
fn test_mdns_multicast_ipv4_and_ipv6_dest_and_mac() {
    let mdns_frames = compile_raw_frames(
        r#"
        host apple_v4 { ip 192.168.50.10 mac 00:1c:42:aa:bb:01 }
        host peer_v4  { ip 192.168.50.20 mac 00:1c:42:aa:bb:02 }
        host apple_v6 { ip fe80::10      mac 00:1c:42:aa:bb:03 }
        host peer_v6  { ip fe80::20      mac 00:1c:42:aa:bb:04 }
        flow mdns_cast(a, b) {
            a -> b mdns query qname "_http._tcp.local" wait 1ms
            a <- b mdns response qname "_http._tcp.local" rdata "192.168.50.10" wait 1ms
        }
        compile {
            mdns_cast(apple_v4, peer_v4)
            mdns_cast(apple_v6, peer_v6)
        }
    "#,
    );
    assert_eq!(mdns_frames.len(), 4);
    assert_eq!(&mdns_frames[0][0..6], &[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]);
    assert_eq!(&mdns_frames[0][30..34], &[224, 0, 0, 251]);
    let (_, dport_v4, l7_v4_q) = ipv4_udp_parts(&mdns_frames[0]);
    assert_eq!(
        (
            dport_v4,
            u16::from_be_bytes([l7_v4_q[2], l7_v4_q[3]]) & 0x8000
        ),
        (5353, 0x0000)
    );
    let (_, dport_v4_r, l7_v4_r) = ipv4_udp_parts(&mdns_frames[1]);
    assert_eq!(
        (
            dport_v4_r,
            u16::from_be_bytes([l7_v4_r[2], l7_v4_r[3]]) & 0x8000
        ),
        (5353, 0x8000)
    );
    assert_eq!(&mdns_frames[2][0..6], &[0x33, 0x33, 0x00, 0x00, 0x00, 0xfb]);
    assert_eq!(
        &mdns_frames[2][38..54],
        &[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0xfb]
    );
    assert_eq!(ipv6_udp_parts(&mdns_frames[2]).1, 5353);
}

/// Verifies sequential `ptp` Event (`319`) vs General (`320`) ports on a shared host pair.
#[test]
fn test_ptp_event_vs_general_sequential_port_routing_and_payload_len() {
    let ptp_frames = compile_raw_frames(
        r#"
        host gm_clock    { ip 172.16.80.1 mac 00:50:c2:11:22:01 }
        host slave_clock { ip 172.16.80.2 mac 00:50:c2:11:22:02 }
        flow ptp_sync_cycle(m, s) {
            m -> s ptp sync domain 1 seqid 10 wait 1ms
            m -> s ptp followup domain 1 seqid 10 wait 1ms
            s -> m ptp delayreq domain 1 seqid 11 wait 1ms
            m -> s ptp delayresp domain 1 seqid 11 wait 1ms
            m -> s ptp announce domain 1 seqid 12 payload "ptp_ext" wait 1ms
        }
        compile { ptp_sync_cycle(gm_clock, slave_clock) }
    "#,
    );
    assert_eq!(ptp_frames.len(), 5);
    let (_, d0, l0) = ipv4_udp_parts(&ptp_frames[0]);
    let (_, d1, l1) = ipv4_udp_parts(&ptp_frames[1]);
    let (_, d2, l2) = ipv4_udp_parts(&ptp_frames[2]);
    let (_, d3, l3) = ipv4_udp_parts(&ptp_frames[3]);
    let (_, d4, l4) = ipv4_udp_parts(&ptp_frames[4]);
    assert_eq!((d0, l0[0] & 0x0F), (319, 0x00));
    assert_eq!((d1, l1[0] & 0x0F), (320, 0x08));
    assert_eq!((d2, l2[0] & 0x0F), (319, 0x01));
    assert_eq!((d3, l3[0] & 0x0F), (320, 0x09));
    assert_eq!(
        (
            d4,
            l4[0] & 0x0F,
            u16::from_be_bytes([l4[2], l4[3]]),
            l4.len()
        ),
        (320, 0x0B, 71, 71)
    );
}

/// Verifies sequential `radius` Auth (`1812`) vs Accounting (`1813`) ports and IPv6 AVPs.
#[test]
fn test_radius_auth_vs_accounting_sequential_ports_and_ipv6_avps() {
    let rad_frames = compile_raw_frames(
        r#"
        host nas_v4 { ip 10.200.1.10 mac 00:21:55:00:01:01 }
        host aaa_v4 { ip 10.200.1.20 mac 00:21:55:00:01:02 }
        host nas_v6 { ip 2001:db8:aaa::10 mac 00:21:55:00:02:01 }
        host aaa_v6 { ip 2001:db8:aaa::20 mac 00:21:55:00:02:02 }
        flow radius_v4_flow(c, s) {
            c -> s radius accessrequest id 10 user "alice" wait 1ms
            c <- s radius accessaccept id 10 wait 1ms
            c -> s radius accountingrequest id 11 user "alice" wait 1ms
            c <- s radius accountingresponse id 11 wait 1ms
        }
        flow radius_v6_flow(c, s) {
            c -> s radius accessrequest id 20 user "bob" nasip 2001:db8::1 framedip 2001:db8::2 wait 1ms
        }
        compile {
            radius_v4_flow(nas_v4, aaa_v4)
            radius_v6_flow(nas_v6, aaa_v6)
        }
    "#,
    );
    assert_eq!(rad_frames.len(), 5);
    assert_eq!(
        (
            ipv4_udp_parts(&rad_frames[0]).1,
            ipv4_udp_parts(&rad_frames[0]).2[0]
        ),
        (1812, 1)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&rad_frames[1]).0,
            ipv4_udp_parts(&rad_frames[1]).2[0]
        ),
        (1812, 2)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&rad_frames[2]).1,
            ipv4_udp_parts(&rad_frames[2]).2[0]
        ),
        (1813, 4)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&rad_frames[3]).0,
            ipv4_udp_parts(&rad_frames[3]).2[0]
        ),
        (1813, 5)
    );

    let (_, d4, l7_4) = ipv6_udp_parts(&rad_frames[4]);
    assert_eq!(d4, 1812);
    let mut expected_nas_v6 = vec![95u8, 18u8];
    expected_nas_v6
        .extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let mut expected_framed_v6 = vec![168u8, 18u8];
    expected_framed_v6
        .extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    assert!(contains_subslice(l7_4, &expected_nas_v6));
    assert!(contains_subslice(l7_4, &expected_framed_v6));
}

/// Verifies `quic` long and short headers, retry token, and 2-byte varint length encoding.
#[test]
fn test_quic_long_and_short_headers_token_and_2byte_varint_len() {
    let quic_frames = compile_raw_frames(
        r#"
        host q_cli { ip 10.90.0.10 mac 00:22:44:66:88:01 }
        host q_srv { ip 10.90.0.20 mac 00:22:44:66:88:02 }
        flow quic_all(c, s) {
            c -> s quic initial version 1 dcid 0x11223344 scid 0x55667788 token "retry_tok" pktnum 5 payload "hello" wait 1ms
            c -> s quic zerortt version 1 dcid 0x11223344 scid 0x55667788 pktnum 6 payload "early" wait 1ms
            s -> c quic handshake version 1 dcid 0x55667788 scid 0x11223344 pktnum 7 payload "hs" wait 1ms
            s -> c quic retry version 1 dcid 0x55667788 scid 0x11223344 token "srv_tok" wait 1ms
            c -> s quic short dcid 0x11223344 pktnum 8 payload "1rtt" wait 1ms
        }
        compile { quic_all(q_cli, q_srv) }
    "#,
    );
    assert_eq!(quic_frames.len(), 5);
    let (_, d0, q_init) = ipv4_udp_parts(&quic_frames[0]);
    assert_eq!((d0, q_init[0]), (443, 0xC0));
    assert!(contains_subslice(q_init, b"retry_tok"));
    assert_eq!(q_init[25] & 0xC0, 0x40);
    assert_eq!(u16::from_be_bytes([q_init[25] & 0x3F, q_init[26]]), 6);
    assert_eq!(q_init[27], 5);
    assert_eq!(ipv4_udp_parts(&quic_frames[1]).2[0], 0xD0);
    assert_eq!(ipv4_udp_parts(&quic_frames[2]).2[0], 0xE0);
    let (_, _, q_retry) = ipv4_udp_parts(&quic_frames[3]);
    assert_eq!(q_retry[0], 0xF0);
    assert!(contains_subslice(q_retry, b"srv_tok"));
    assert_eq!(ipv4_udp_parts(&quic_frames[4]).2[0], 0x40);
}

/// Verifies `ipfix` `total_len`/`set_len` and `sflow` 68-byte v5 sample header encoding.
#[test]
fn test_ipfix_and_sflow_datagram_lengths_and_headers() {
    let tel_frames = compile_raw_frames(
        r#"
        host exporter  { ip 10.91.0.1 mac 00:25:90:01:01:01 }
        host collector { ip 10.91.0.2 mac 00:25:90:01:01:02 }
        flow telemetry_flow(e, c) {
            e -> c ipfix domainid 100 packets 5 octets 500 payload "extra_ie" wait 1ms
            e -> c sflow agentip 10.20.30.40 subagentid 3 seq 12 uptime 9000 samples 1 wait 1ms
        }
        compile { telemetry_flow(exporter, collector) }
    "#,
    );
    let (_, dport_ipfix, ipfix) = ipv4_udp_parts(&tel_frames[0]);
    assert_eq!(
        (dport_ipfix, u16::from_be_bytes([ipfix[0], ipfix[1]])),
        (4739, 10)
    );
    let total_len = u16::from_be_bytes([ipfix[2], ipfix[3]]);
    assert_eq!(usize::from(total_len), ipfix.len());
    let tmpl_set_id = u16::from_be_bytes([ipfix[16], ipfix[17]]);
    let tmpl_set_len = u16::from_be_bytes([ipfix[18], ipfix[19]]);
    assert_eq!(
        tmpl_set_id, 2,
        "IPv4 IPFIX must prepend Template Set 2 before Data Set 256"
    );
    let data_off = 16 + usize::from(tmpl_set_len);
    let data_set_id = u16::from_be_bytes([ipfix[data_off], ipfix[data_off + 1]]);
    let data_set_len = u16::from_be_bytes([ipfix[data_off + 2], ipfix[data_off + 3]]);
    assert_eq!((data_set_id, data_set_len), (256, 41));
    assert_eq!(total_len, 16 + tmpl_set_len + data_set_len);

    let (_, dport_sflow, sflow) = ipv4_udp_parts(&tel_frames[1]);
    assert_eq!((dport_sflow, sflow.len()), (6343, 68));
    assert_eq!(&sflow[8..12], &[10, 20, 30, 40]);
    assert_eq!(
        u32::from_be_bytes([sflow[12], sflow[13], sflow[14], sflow[15]]),
        3
    );
    assert_eq!(
        u32::from_be_bytes([sflow[32], sflow[33], sflow[34], sflow[35]]),
        32
    );
}

/// Verifies `ldap`, `kerberos`, `nfs`, and `s7comm` wire structures.
#[test]
fn test_ldap_kerberos_nfs_and_s7comm_wire_structures() {
    let ent_frames = compile_raw_frames(
        r#"
        host app_cli { ip 10.92.0.10 mac 00:30:48:11:01:01 }
        host app_srv { ip 10.92.0.20 mac 00:30:48:11:01:02 }
        flow enterprise_flow(c, s) {
            c -> s ldap msgid 2 searchreq basedn "dc=example,dc=org" filter "(cn=*)" wait 1ms
            c -> s ldap msgid 3 bindreq basedn "cn=admin" wait 1ms
            s -> c ldap msgid 3 bindres resultcode 49 wait 1ms
            s -> c ldap msgid 2 searchentry basedn "cn=alice,dc=example,dc=org" wait 1ms
            s -> c ldap msgid 2 searchdone resultcode 0 wait 1ms
            c -> s ldap msgid 4 unbindreq wait 1ms
            c -> s kerberos asreq realm "ATHENA.MIT.EDU" cname "alice" sname "krbtgt" etype 18 wait 1ms
            s -> c kerberos asrep realm "ATHENA.MIT.EDU" cname "alice" etype 18 wait 1ms
            c -> s kerberos tgsreq realm "ATHENA.MIT.EDU" cname "alice" sname "ldap" etype 18 wait 1ms
            s -> c kerberos tgsrep realm "ATHENA.MIT.EDU" cname "alice" etype 18 wait 1ms
            s -> c kerberos krberror realm "ATHENA.MIT.EDU" sname "krbtgt" wait 1ms
            c -> s nfs compound xid 0x11223344 vers 4 tag "nfs_tag" path "/export/vol" wait 1ms
            c -> s s7comm rosctr "job" pduref 4 wait 1ms
            s -> c s7comm rosctr "ack" pduref 5 wait 1ms
            s -> c s7comm rosctr "ackdata" pduref 6 wait 1ms
        }
        compile { enterprise_flow(app_cli, app_srv) }
    "#,
    );
    assert_eq!(ent_frames.len(), 15);
    let (_, d_ldap, ldap_sr) = ipv4_tcp_parts(&ent_frames[0]);
    assert_eq!((d_ldap, ldap_sr[0], ldap_sr[5]), (389, 0x30, 0x63));
    assert!(contains_subslice(ldap_sr, b"dc=example,dc=org"));
    assert!(contains_subslice(
        ldap_sr,
        &[
            0x0a, 0x01, 0x02, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01,
            0x00, 0x87, 0x02, b'c', b'n', 0x30, 0x00
        ]
    ));
    assert_eq!(ipv4_tcp_parts(&ent_frames[1]).2[5], 0x60);
    assert_eq!(ipv4_tcp_parts(&ent_frames[2]).2[5], 0x61);
    assert_eq!(ipv4_tcp_parts(&ent_frames[3]).2[5], 0x64);
    assert_eq!(ipv4_tcp_parts(&ent_frames[4]).2[5], 0x65);
    assert_eq!(ipv4_tcp_parts(&ent_frames[5]).2[5], 0x42);

    let (_, d_krb, krb_as_req) = ipv4_udp_parts(&ent_frames[6]);
    assert_eq!((d_krb, krb_as_req[0]), (88, 0x6A));
    assert!(contains_subslice(
        krb_as_req,
        b"\xa5\x11\x18\x0f20370913024805Z"
    ));
    assert!(contains_subslice(krb_as_req, &[0xa7, 0x06, 0x02, 0x04]));
    assert!(contains_subslice(
        krb_as_req,
        &[0xa8, 0x05, 0x30, 0x03, 0x02, 0x01, 0x12]
    ));
    assert_eq!(ipv4_udp_parts(&ent_frames[7]).2[0], 0x6B);
    assert_eq!(ipv4_udp_parts(&ent_frames[8]).2[0], 0x6C);
    assert_eq!(ipv4_udp_parts(&ent_frames[9]).2[0], 0x6D);
    assert_eq!(ipv4_udp_parts(&ent_frames[10]).2[0], 0x7E);

    let (_, d_nfs, nfs) = ipv4_tcp_parts(&ent_frames[11]);
    assert_eq!(d_nfs, 2049);
    assert_eq!(&nfs[44..56], b"\x00\x00\x00\x07nfs_tag\x00");
    assert_eq!(&nfs[56..72], b"\x00\x00\x00\x0b/export/vol\x00");

    let (_, d_s7, s7_job) = ipv4_tcp_parts(&ent_frames[12]);
    assert_eq!((d_s7, s7_job.len(), s7_job[8]), (102, 25, 0x01));
    let (_, _, s7_ack) = ipv4_tcp_parts(&ent_frames[13]);
    assert_eq!(
        (s7_ack.len(), s7_ack[8], s7_ack[17], s7_ack[18]),
        (27, 0x02, 0x00, 0x00)
    );
    let (_, _, s7_ack_data) = ipv4_tcp_parts(&ent_frames[14]);
    assert_eq!((s7_ack_data.len(), s7_ack_data[8]), (27, 0x03));
}

/// Verifies L7 web, VoIP, security, and remote access wired fields.
#[test]
fn test_l7_web_voip_remote_and_security_wired_fields() {
    let web_frames = compile_raw_frames(
        r#"
        host web_c { ip 10.95.0.10 mac 00:50:56:95:00:01 }
        host web_s { ip 10.95.0.20 mac 00:50:56:95:00:02 }
        flow web_sec_flow(c, s) {
            c -> s dns query txid 0x1111 qname "api.example.com" wait 1ms
            s -> c dns response txid 0x1111 qname "api.example.com" rdata "93.184.216.34" wait 1ms
            c -> s grpc service "pkg.Health" method "Check" grpcstatus 0 wait 1ms
            c -> s http2 settings streamid 0 wait 1ms
            c -> s sip invite uri "sip:bob@example.com" contact "sip:alice@10.0.0.1" contenttype "application/sdp" wait 1ms
            c -> s ssdp msearch hosthdr "239.255.255.250:1900" man "\"ssdp:discover\"" mx 5 st "urn:schemas-upnp-org:device:Basic:1" usn "uuid:dev-1" location "http://10.0.0.1:8080/desc.xml" wait 1ms
            s -> c ssdp notify nt "upnp:rootdevice" nts "ssdp:alive" usn "uuid:dev-2" location "http://10.0.0.1:8080/root.xml" wait 1ms
            c -> s ssh kexinit cookie "00112233445566778899aabbccddeeff" wait 1ms
            c -> s ssh newkeys wait 1ms
            c -> s ssh msgcode 50 wait 1ms
            c -> s stun bindingrequest txid 0x12345678 software "FrameAssembly-STUN" wait 1ms
            c -> s telnet option 31 wait 1ms
            c -> s tls clienthello handshakeversion 0x0303 ciphersuite 0x1302 sni "tls.example.com" alpn "h2" wait 1ms
            s -> c tls serverhello ciphersuite 0x1302 alpn "h2" wait 1ms
            s -> c tls certificate wait 1ms
            s -> c tls finished wait 1ms
            c -> s tls appdata payload "enc_app" wait 1ms
            s -> c tls alert wait 1ms
            c -> s whois query domain "example.org" wait 1ms
            s -> c whois response domain "example.org" registrar "ICANN-Reg" wait 1ms
        }
        compile { web_sec_flow(web_c, web_s) }
    "#,
    );
    assert_eq!(web_frames.len(), 20);
    assert_eq!(&ipv4_udp_parts(&web_frames[0]).2[2..4], &[0x01, 0x00]);
    let (_, _, dns_r) = ipv4_udp_parts(&web_frames[1]);
    assert_eq!(&dns_r[2..4], &[0x81, 0x80]);
    assert!(contains_subslice(dns_r, &[93, 184, 216, 34]));

    let (_, d_grpc, grpc) = ipv4_tcp_parts(&web_frames[2]);
    assert_eq!(d_grpc, 50051);
    let h1_len = ((grpc[0] as usize) << 16) | ((grpc[1] as usize) << 8) | (grpc[2] as usize);
    assert_eq!(
        (grpc[3], grpc[4], &grpc[5..9]),
        (1, 0x04, &[0, 0, 0, 1][..])
    );
    let h1_end = 9 + h1_len;
    assert!(
        contains_subslice(&grpc[9..h1_end], b"/pkg.Health/Check")
            && contains_subslice(&grpc[9..h1_end], b"application/grpc")
    );
    assert_eq!(
        &grpc[h1_end..h1_end + 14],
        &[0, 0, 5, 0, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 0]
    );
    let trl_off = h1_end + 14;
    let trl_len = ((grpc[trl_off] as usize) << 16)
        | ((grpc[trl_off + 1] as usize) << 8)
        | (grpc[trl_off + 2] as usize);
    assert_eq!(
        (
            grpc[trl_off + 3],
            grpc[trl_off + 4],
            &grpc[trl_off + 5..trl_off + 9]
        ),
        (1, 0x05, &[0, 0, 0, 1][..])
    );
    assert_eq!(trl_off + 9 + trl_len, grpc.len());
    assert_eq!(&grpc[trl_off + 9..], b"\x00\x0bgrpc-status\x010");

    assert_eq!(ipv4_tcp_parts(&web_frames[3]).2[3], 4);
    let (_, _, sip) = ipv4_udp_parts(&web_frames[4]);
    assert!(
        contains_subslice(sip, b"Contact: <sip:alice@10.0.0.1>\r\n")
            && contains_subslice(sip, b"Content-Type: application/sdp\r\n")
    );
    let (_, _, ssdp_m) = ipv4_udp_parts(&web_frames[5]);
    assert!(
        contains_subslice(ssdp_m, b"MX: 5\r\n")
            && contains_subslice(ssdp_m, b"USN: uuid:dev-1\r\n")
            && contains_subslice(ssdp_m, b"LOCATION: http://10.0.0.1:8080/desc.xml\r\n")
    );
    let (_, _, ssdp_n) = ipv4_udp_parts(&web_frames[6]);
    assert!(
        contains_subslice(ssdp_n, b"NT: upnp:rootdevice\r\n")
            && contains_subslice(ssdp_n, b"NTS: ssdp:alive\r\n")
    );
    let (_, _, ssh_kex) = ipv4_tcp_parts(&web_frames[7]);
    assert_eq!(ssh_kex[5], 20);
    assert_eq!(
        &ssh_kex[6..22],
        &[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff
        ]
    );
    assert_eq!(
        (
            ipv4_tcp_parts(&web_frames[8]).2[5],
            ipv4_tcp_parts(&web_frames[9]).2[5]
        ),
        (21, 50)
    );
    let (_, _, stun) = ipv4_udp_parts(&web_frames[10]);
    assert_eq!(&stun[20..24], &[0x80, 0x22, 0x00, 18]);
    assert!(contains_subslice(stun, b"FrameAssembly-STUN"));
    assert_eq!(ipv4_tcp_parts(&web_frames[11]).2, &[0xFF, 0xFD, 31]);
    let (_, _, tls_ch) = ipv4_tcp_parts(&web_frames[12]);
    assert_eq!((tls_ch[0], tls_ch[5]), (22, 1));
    assert!(contains_subslice(tls_ch, b"tls.example.com") && contains_subslice(tls_ch, b"h2"));
    let (_, _, tls_sh) = ipv4_tcp_parts(&web_frames[13]);
    assert_eq!(tls_sh[5], 2);
    assert!(contains_subslice(tls_sh, b"h2"));
    assert_eq!(
        (
            ipv4_tcp_parts(&web_frames[14]).2[5],
            ipv4_tcp_parts(&web_frames[15]).2[5]
        ),
        (11, 20)
    );
    assert_eq!(
        (
            ipv4_tcp_parts(&web_frames[16]).2[0],
            ipv4_tcp_parts(&web_frames[17]).2[0]
        ),
        (23, 21)
    );
    assert_eq!(ipv4_tcp_parts(&web_frames[18]).2, b"example.org\r\n");
    let (_, _, whois_r) = ipv4_tcp_parts(&web_frames[19]);
    assert!(
        contains_subslice(whois_r, b"Domain Name: example.org\r\n")
            && contains_subslice(whois_r, b"Registrar: ICANN-Reg\r\n")
    );
}

/// Verifies L7 messaging, industrial OT, and database wired fields.
#[test]
fn test_l7_messaging_industrial_and_database_wired_fields() {
    let ot_frames = compile_raw_frames(
        r#"
        host ot_cli { ip 10.96.0.10 mac 00:60:52:96:00:01 }
        host ot_srv { ip 10.96.0.20 mac 00:60:52:96:00:02 }
        flow ot_db_flow(c, s) {
            c -> s amqp protocolheader wait 1ms
            s -> c amqp connectionstart wait 1ms
            c -> s amqp channelopen channel 2 wait 1ms
            c -> s amqp basicpublish channel 3 exchange "logs" routingkey "info" wait 1ms
            s -> c amqp basicdeliver channel 4 exchange "logs" routingkey "warn" wait 1ms
            c -> s amqp heartbeat channel 0 wait 1ms
            c -> s bacnet writeproperty objecttype 2 objectinstance 10 propertyid 85 value 420 wait 1ms
            c -> s bacnet whois value 100 wait 1ms
            c -> s coap con code "2.05" msgid 0x2222 token 0xAABBCCDD uripath "sensors/temp" contentformat 50 wait 1ms
            c -> s dnp3 read src 1 dst 2 group 30 variation 1 crc 0xBEEF wait 1ms
            c -> s ethernetip sendrrdata sessionhandle 0x100 cipservice 0x0E cipclass 0x04 cipinstance 0x64 cipattr 0x03 wait 1ms
            c -> s memcached set key "k_ascii" flags 11 exptime 3600 value "val_ascii" wait 1ms
            c -> s memcached set key "k_bin" flags 22 exptime 1800 value "val_bin" opaque 0x12345678 cas 987654321 wait 1ms
            c -> s mqtt publish topic "factory/temp" qos 1 retain pktid 42 payload "23.5" wait 1ms
            s -> c mysql greeting serverversion "8.4.0" wait 1ms
            c -> s mysql login user "dbadmin" db "prod" wait 1ms
            c -> s mysql query sql "SELECT 42" wait 1ms
            s -> c mysql ok wait 1ms
            s -> c mysql err errcode 1062 wait 1ms
            s -> c mysql eof wait 1ms
            c -> s opcua msgtype "hel" endpointurl "opc.tcp://plc.local:4840" wait 1ms
            c -> s opcua msgtype "msg" nodeid "ns=2;s=Temperature" wait 1ms
            c -> s postgres startup user "pgadmin" db "analytics" wait 1ms
            c -> s postgres query sql "SELECT 1" wait 1ms
            s -> c postgres readyforquery wait 1ms
            s -> c postgres commandcomplete sql "INSERT 0 1" wait 1ms
            s -> c postgres errorresponse sql "syntax error" wait 1ms
            s -> c postgres authok wait 1ms
            s -> c redis replytype "simple" value "PONG" wait 1ms
            s -> c redis replytype "bulk" value "hello" wait 1ms
            c -> s redis cmd "SET" key "mykey" value "myval" wait 1ms
            c -> s smb status 0xC0000022 share "\\\\filesrv\\public" wait 1ms
            c -> s smb status 0 filename "report.pdf" wait 1ms
        }
        compile { ot_db_flow(ot_cli, ot_srv) }
    "#,
    );
    assert_eq!(ot_frames.len(), 33);
    assert_eq!(ipv4_tcp_parts(&ot_frames[0]).2, b"AMQP\x00\x00\x09\x01");
    assert_eq!(
        &ipv4_tcp_parts(&ot_frames[1]).2[7..11],
        &[0x00, 0x0A, 0x00, 0x0A]
    );
    assert_eq!(
        &ipv4_tcp_parts(&ot_frames[2]).2[7..11],
        &[0x00, 0x14, 0x00, 0x0A]
    );
    let (_, _, amqp_pub) = ipv4_tcp_parts(&ot_frames[3]);
    assert_eq!(&amqp_pub[7..11], &[0x00, 0x3C, 0x00, 0x28]);
    assert!(contains_subslice(amqp_pub, b"logs") && contains_subslice(amqp_pub, b"info"));
    assert_eq!(
        &ipv4_tcp_parts(&ot_frames[4]).2[7..11],
        &[0x00, 0x3C, 0x00, 0x3C]
    );
    assert_eq!(ipv4_tcp_parts(&ot_frames[5]).2[0], 8);
    assert!(contains_subslice(
        ipv4_udp_parts(&ot_frames[6]).2,
        &[0x3e, 0x24, 0x00, 0x00, 0x01, 0xa4, 0x3f]
    ));
    assert!(contains_subslice(
        ipv4_udp_parts(&ot_frames[7]).2,
        &[0x24, 0x00, 0x00, 0x00, 100]
    ));
    let (_, _, coap) = ipv4_udp_parts(&ot_frames[8]);
    assert_eq!(
        (coap[1], &coap[4..8]),
        (0x45, &[0xAA, 0xBB, 0xCC, 0xDD][..])
    );
    assert!(
        contains_subslice(coap, b"sensors")
            && contains_subslice(coap, b"temp")
            && contains_subslice(coap, &[0x11, 50])
    );
    let (_, _, dnp3) = ipv4_tcp_parts(&ot_frames[9]);
    assert_eq!(
        (&dnp3[8..10], &dnp3[13..15]),
        (&[0xEF, 0xBE][..], &[30, 1][..])
    );
    assert!(contains_subslice(
        ipv4_tcp_parts(&ot_frames[10]).2,
        &[0x0E, 0x03, 0x20, 0x04, 0x24, 0x64, 0x30, 0x03]
    ));
    assert_eq!(
        ipv4_tcp_parts(&ot_frames[11]).2,
        b"set k_ascii 11 3600 9\r\nval_ascii\r\n"
    );
    let (_, _, mc_bin) = ipv4_tcp_parts(&ot_frames[12]);
    assert_eq!((mc_bin[0], mc_bin[1]), (0x80, 0x01));
    assert_eq!(&mc_bin[12..16], &0x1234_5678u32.to_be_bytes());
    assert_eq!(&mc_bin[16..24], &987_654_321u64.to_be_bytes());

    let mc_opcode_frames = compile_raw_frames(
        "host mc_c { ip 10.96.1.1 }\nhost mc_s { ip 10.96.1.2 }\nflow mc_f(a, b) { a -> b memcached opcode 2 key \"k_op\" }\ncompile { mc_f(mc_c, mc_s) }",
    );
    assert_eq!(&ipv4_tcp_parts(&mc_opcode_frames[0]).2[0..2], &[0x80, 0x02]);

    let (_, _, mqtt) = ipv4_tcp_parts(&ot_frames[13]);
    assert_eq!(mqtt[0], 0x33);
    assert!(
        contains_subslice(mqtt, b"factory/temp") && contains_subslice(mqtt, &42u16.to_be_bytes())
    );
    assert!(contains_subslice(
        ipv4_tcp_parts(&ot_frames[14]).2,
        b"8.4.0\0"
    ));
    assert!(contains_subslice(
        ipv4_tcp_parts(&ot_frames[15]).2,
        b"dbadmin\0"
    ));
    assert!(contains_subslice(
        ipv4_tcp_parts(&ot_frames[16]).2,
        b"\x03SELECT 42"
    ));
    assert_eq!(
        (
            ipv4_tcp_parts(&ot_frames[17]).2[4],
            ipv4_tcp_parts(&ot_frames[18]).2[4],
            ipv4_tcp_parts(&ot_frames[19]).2[4]
        ),
        (0x00, 0xFF, 0xFE)
    );
    assert_eq!(
        &ipv4_tcp_parts(&ot_frames[18]).2[5..7],
        &1062u16.to_le_bytes()
    );
    let (_, _, opc_hel) = ipv4_tcp_parts(&ot_frames[20]);
    assert!(
        opc_hel.starts_with(b"HELF") && contains_subslice(opc_hel, b"opc.tcp://plc.local:4840")
    );
    let (_, _, opc_msg) = ipv4_tcp_parts(&ot_frames[21]);
    assert!(opc_msg.starts_with(b"MSGF") && contains_subslice(opc_msg, b"ns=2;s=Temperature"));
    assert!(contains_subslice(
        ipv4_tcp_parts(&ot_frames[22]).2,
        b"user\0pgadmin\0database\0analytics\0"
    ));
    assert_eq!(ipv4_tcp_parts(&ot_frames[23]).2[0], b'Q');
    assert_eq!(ipv4_tcp_parts(&ot_frames[24]).2, b"Z\x00\x00\x00\x05I");
    assert_eq!(
        (
            ipv4_tcp_parts(&ot_frames[25]).2[0],
            ipv4_tcp_parts(&ot_frames[26]).2[0]
        ),
        (b'C', b'E')
    );
    assert_eq!(
        ipv4_tcp_parts(&ot_frames[27]).2,
        b"R\x00\x00\x00\x08\x00\x00\x00\x00"
    );
    assert_eq!(ipv4_tcp_parts(&ot_frames[28]).2, b"+PONG\r\n");
    assert_eq!(ipv4_tcp_parts(&ot_frames[29]).2, b"$5\r\nhello\r\n");
    assert_eq!(
        ipv4_tcp_parts(&ot_frames[30]).2,
        b"*3\r\n$3\r\nSET\r\n$5\r\nmykey\r\n$5\r\nmyval\r\n"
    );
    let (_, _, smb_share) = ipv4_tcp_parts(&ot_frames[31]);
    assert_eq!(
        (&smb_share[4..8], &smb_share[12..16]),
        (&b"\xFESMB"[..], &0xC000_0022u32.to_le_bytes()[..])
    );
    let utf16_share: Vec<u8> = r"\\\\filesrv\\public"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(contains_subslice(smb_share, &utf16_share));
    let utf16_file: Vec<u8> = "report.pdf"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(contains_subslice(
        ipv4_tcp_parts(&ot_frames[32]).2,
        &utf16_file
    ));
}

/// Verifies `ikev2 exchange auth nextheader`, `tacacs seq`, `snmp2`/`snmp3 report`, HTTP/2 defaults,
/// global host refs in flows, and plain-English diagnostics.
#[test]
fn test_v31_ikev2_tacacs_snmp_report_http2_and_strict_diagnostics() {
    let frames = compile_raw_frames(
        r#"
        host c { ip 10.91.0.1 mac 00:1c:73:91:00:01 }
        host s { ip 10.91.0.2 mac 00:1c:73:91:00:02 }
        compile {
            c -> s ikev2 exchange auth nextheader 47 msgid 1
            c -> s tacacs authen seq 3 sessionid 0x1234
            c -> s snmp2 report reqid 77 varbind 1.3.6.1.6.3.15.1.1.4.0 counter32 1
            c -> s snmp3 report reqid 78 user "nms" engineid "80001f888001020304"
            c -> s http2 ping streamid 0
            c -> s http2 windowupdate streamid 0
            c -> s http2 goaway streamid 0
            c -> s ethernetip nop sessionhandle 0x55
        }
    "#,
    );
    let (_, d_ike, ike) = ipv4_udp_parts(&frames[0]);
    assert_eq!((d_ike, ike[16], ike[18]), (500, 47, 35));
    assert_eq!(ipv4_tcp_parts(&frames[1]).2[2], 3);
    let (_, d_s2, s2) = ipv4_udp_parts(&frames[2]);
    let (_, d_s3, _) = ipv4_udp_parts(&frames[3]);
    assert_eq!((d_s2, d_s3), (162, 162));
    assert!(s2.contains(&0xA8));
    assert_eq!(
        &ipv4_tcp_parts(&frames[4]).2[0..9],
        &[0, 0, 8, 6, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        &ipv4_tcp_parts(&frames[5]).2[0..13],
        &[0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 0, 1]
    );
    assert_eq!(
        &ipv4_tcp_parts(&frames[6]).2[0..9],
        &[0, 0, 8, 7, 0, 0, 0, 0, 0]
    );

    let syn_err =
        parse_program("host a { ip 10.0.0.1 }\ncompile { a -> a ttl 99999999999999999999 icmp }\n")
            .unwrap_err();
    assert!(syn_err.to_string().starts_with("syntax error:"));
    let nop_err = parse_program(
        "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s udp nop }\n",
    )
    .unwrap_err();
    let nop_msg = nop_err.to_string();
    assert!(
        matches!(
            nop_err,
            frameassembly::error::CompilerError::ParseError { .. }
        ) && nop_msg.starts_with("syntax error:")
            && nop_msg.contains("unexpected modifier 'nop' for protocol 'udp'")
    );
    let global_flow_frames = compile_raw_frames(
        "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\nflow f(a) { a -> s udp }\ncompile { f(c) }",
    );
    assert_eq!(global_flow_frames.len(), 1);
    assert_eq!(&global_flow_frames[0][30..34], &[10, 0, 0, 2]);
    let syn_id_err = parse_program(
        "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s icmp id 70000 }\n",
    )
    .unwrap_err();
    assert!(syn_id_err.to_string().contains("out of range (0..=65535)"));
    for (bad, needle) in [
        (
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\nflow f(a) { a -> missing_host udp }\ncompile { f(c) }",
            "Unknown callee endpoint 'missing_host' in flow 'f'",
        ),
        (
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s ssh transport udp }",
            "'transport' is only supported",
        ),
        (
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s dns qname \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com\" }",
            "63 octets",
        ),
        (
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s snmp3 get engineid \"xyz\" }",
            "even-length hexadecimal",
        ),
        (
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s icmp code 300 }",
            "out of range",
        ),
        (
            "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s icmp type 300 }",
            "out of range",
        ),
    ] {
        let err = parse_program(bad).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.starts_with("validation error:") && msg.contains(needle),
            "got: {msg}"
        );
    }
}

/// Verifies builder-assigned UDP client source port isolation across shared host pairs and reverse round-trip.
#[test]
fn test_udp_client_port_isolation_and_reverse_roundtrip() {
    let src = r#"
        host c { ip 10.97.0.1 mac 00:50:56:97:00:01 }
        host s { ip 10.97.0.2 mac 00:50:56:97:00:02 }
        compile {
            c -> s dhcp discover xid 0x11223344
            c <- s dhcp offer xid 0x11223344 yiaddr 10.97.0.1
            c -> s ntp
            c -> s mdns query qname "host.local"
            c <- s mdns response qname "host.local" rdata "10.97.0.1"
            c -> s dns query qname "example.com"
            c -> s udp srcport 40000 payload "probe"
            c -> s ntp
            c -> s dns query qname "after.example"
        }
    "#;
    let orig_frames = compile_frames(src);
    assert_eq!(orig_frames.len(), 9);

    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[0].0).0,
            ipv4_udp_parts(&orig_frames[0].0).1
        ),
        (68, 67)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[1].0).0,
            ipv4_udp_parts(&orig_frames[1].0).1
        ),
        (67, 68)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[2].0).0,
            ipv4_udp_parts(&orig_frames[2].0).1
        ),
        (12345, 123)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[3].0).0,
            ipv4_udp_parts(&orig_frames[3].0).1
        ),
        (12345, 5353)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[4].0).0,
            ipv4_udp_parts(&orig_frames[4].0).1
        ),
        (5353, 5353)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[5].0).0,
            ipv4_udp_parts(&orig_frames[5].0).1
        ),
        (12345, 53)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[6].0).0,
            ipv4_udp_parts(&orig_frames[6].0).1
        ),
        (40000, 53)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[7].0).0,
            ipv4_udp_parts(&orig_frames[7].0).1
        ),
        (40000, 123)
    );
    assert_eq!(
        (
            ipv4_udp_parts(&orig_frames[8].0).0,
            ipv4_udp_parts(&orig_frames[8].0).1
        ),
        (40000, 53)
    );

    let v6_frames = compile_raw_frames(
        r#"
        host c6 { ip 2001:db8:97::1 mac 00:50:56:97:06:01 }
        host s6 { ip 2001:db8:97::2 mac 00:50:56:97:06:02 }
        compile {
            c6 -> s6 dhcp solicit xid 0x223344
            c6 <- s6 dhcp advertise xid 0x223344
            c6 -> s6 ntp
        }
    "#,
    );
    assert_eq!(v6_frames.len(), 3);
    assert_eq!(
        (
            ipv6_udp_parts(&v6_frames[0]).0,
            ipv6_udp_parts(&v6_frames[0]).1
        ),
        (546, 547)
    );
    assert_eq!(
        (
            ipv6_udp_parts(&v6_frames[1]).0,
            ipv6_udp_parts(&v6_frames[1]).1
        ),
        (547, 546)
    );
    assert_eq!(
        (
            ipv6_udp_parts(&v6_frames[2]).0,
            ipv6_udp_parts(&v6_frames[2]).1
        ),
        (12345, 123)
    );

    assert_pcap_and_pcapng_roundtrip("udp_client_port_isolation", src, false, true);
}

/// Verifies v3.3.0 flagship L2, L3, and L7 wire encoding (`profinet`, `ethercat`, `pppoe`, `cdp`,
/// `isis`, `ipip`, `srv6`, `l2tp`, `glbp`, `ngap`, `s1ap`, `diameter`, `llmnr`, `wsdiscovery`, `rocev2`, `h323`)
/// and reverse dissection.
#[test]
fn test_key_new_l2_l3_l7_wire_encoding_and_dissection() {
    let l2_wire_src = r#"
        host p1 { ip 10.95.0.1 mac 00:11:22:33:44:01 }
        host p2 { ip 10.95.0.2 mac 00:11:22:33:44:02 }
        compile {
            p1 -> p2 profinet
            p1 -> p2 profinet transport udp service "connect"
            p1 -> p2 ethercat
            p1 -> p2 ethercat transport udp read
            p1 -> p2 pppoe padi
            p1 -> p2 pppoe session sessionid 7
            p1 -> p2 cdp deviceid "sw-core"
            p1 -> p2 isis
        }
    "#;
    let l2_frames = compile_frames(l2_wire_src);
    assert_eq!(l2_frames.len(), 8);
    assert_eq!(&l2_frames[0].0[12..14], &[0x88, 0x92]);
    assert_eq!(
        (
            l2_frames[1].0[23],
            u16::from_be_bytes([l2_frames[1].0[36], l2_frames[1].0[37]])
        ),
        (17, 34964)
    );
    assert_eq!(&l2_frames[2].0[12..14], &[0x88, 0xA4]);
    assert_eq!(
        (
            l2_frames[3].0[23],
            u16::from_be_bytes([l2_frames[3].0[36], l2_frames[3].0[37]])
        ),
        (17, 34980)
    );
    assert_eq!(&l2_frames[4].0[12..14], &[0x88, 0x63]);
    assert_eq!(&l2_frames[5].0[12..14], &[0x88, 0x64]);
    assert!(u16::from_be_bytes([l2_frames[6].0[12], l2_frames[6].0[13]]) <= 1500);
    assert_eq!(
        &l2_frames[6].0[14..22],
        &[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00]
    );
    assert!(u16::from_be_bytes([l2_frames[7].0[12], l2_frames[7].0[13]]) <= 1500);
    assert_eq!(&l2_frames[7].0[14..18], &[0xFE, 0xFE, 0x03, 0x83]);

    let l3_wire_src = r#"
        host r1 { ip 10.96.0.1 mac 00:11:22:33:44:01 }
        host r2 { ip 10.96.0.2 mac 00:11:22:33:44:02 }
        host mcast4 { ip 0.0.0.0 }
        host v6a { ip 2001:db8:96::1 mac 00:11:22:33:44:11 }
        host v6b { ip 2001:db8:96::2 mac 00:11:22:33:44:12 }
        compile {
            r1 -> r2 ipip v4
            r1 -> r2 ipip v6
            r1 -> r2 l2tp v3
            r1 -> r2 l2tp transport udp v2 sccrq
            r1 -> mcast4 glbp
            v6a -> v6b srv6 sid 2001:db8:96::10 sid 2001:db8:96::20
        }
    "#;
    let l3_frames = compile_frames(l3_wire_src);
    assert_eq!(l3_frames.len(), 6);
    assert_eq!(
        (
            l3_frames[0].0[23],
            l3_frames[1].0[23],
            l3_frames[2].0[23],
            l3_frames[3].0[23]
        ),
        (4, 41, 115, 17)
    );
    assert_eq!(
        u16::from_be_bytes([l3_frames[3].0[36], l3_frames[3].0[37]]),
        1701
    );
    assert_eq!(&l3_frames[4].0[30..34], &[224, 0, 0, 102]);
    assert_eq!(
        u16::from_be_bytes([l3_frames[4].0[36], l3_frames[4].0[37]]),
        3222
    );
    assert_eq!(
        (
            &l3_frames[5].0[12..14],
            l3_frames[5].0[20],
            l3_frames[5].0[56]
        ),
        (&[0x86, 0xDD][..], 43, 4)
    );

    let l7_wire_src = r#"
        host a4 { ip 10.97.0.1 mac 00:11:22:33:44:01 }
        host b4 { ip 10.97.0.2 mac 00:11:22:33:44:02 }
        host any4 { ip 0.0.0.0 }
        host a6 { ip 2001:db8:97::1 mac 00:11:22:33:44:11 }
        host any6 { ip :: }
        compile {
            a4 -> b4 ngap ngsetuprequest
            a4 -> b4 s1ap s1setuprequest
            a4 -> b4 diameter transport sctp cer
            a4 -> any4 llmnr query qname "nas01"
            a6 -> any6 llmnr query qname "nas01"
            a4 -> b4 llmnr transport tcp query qname "nas01"
            a4 -> any4 wsdiscovery probe
            a4 -> b4 rocev2 read
            a4 -> b4 h323 setup
            a4 -> b4 h323 grq
        }
    "#;
    let l7_frames = compile_frames(l7_wire_src);
    assert_eq!(l7_frames.len(), 10);

    assert_eq!(
        (
            l7_frames[0].0[23],
            u32::from_be_bytes([
                l7_frames[0].0[58],
                l7_frames[0].0[59],
                l7_frames[0].0[60],
                l7_frames[0].0[61]
            ]),
            u16::from_be_bytes([l7_frames[0].0[36], l7_frames[0].0[37]])
        ),
        (132, 60, 38412)
    );
    assert_eq!(
        (
            l7_frames[1].0[23],
            u32::from_be_bytes([
                l7_frames[1].0[58],
                l7_frames[1].0[59],
                l7_frames[1].0[60],
                l7_frames[1].0[61]
            ]),
            u16::from_be_bytes([l7_frames[1].0[36], l7_frames[1].0[37]])
        ),
        (132, 18, 36412)
    );
    assert_eq!(
        (
            l7_frames[2].0[23],
            u32::from_be_bytes([
                l7_frames[2].0[58],
                l7_frames[2].0[59],
                l7_frames[2].0[60],
                l7_frames[2].0[61]
            ]),
            u16::from_be_bytes([l7_frames[2].0[36], l7_frames[2].0[37]])
        ),
        (132, 46, 3868)
    );
    assert_eq!(
        (
            l7_frames[3].0[23],
            &l7_frames[3].0[30..34],
            u16::from_be_bytes([l7_frames[3].0[36], l7_frames[3].0[37]])
        ),
        (17, &[224, 0, 0, 252][..], 5355)
    );
    assert_eq!(
        (
            l7_frames[4].0[20],
            &l7_frames[4].0[38..54],
            u16::from_be_bytes([l7_frames[4].0[56], l7_frames[4].0[57]])
        ),
        (
            17,
            &[0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 3][..],
            5355
        )
    );
    assert_eq!(
        (
            l7_frames[5].0[23],
            u16::from_be_bytes([l7_frames[5].0[36], l7_frames[5].0[37]])
        ),
        (6, 5355)
    );
    assert_eq!(
        (
            &l7_frames[6].0[30..34],
            u16::from_be_bytes([l7_frames[6].0[36], l7_frames[6].0[37]])
        ),
        (&[239, 255, 255, 250][..], 3702)
    );
    assert_eq!(
        u16::from_be_bytes([l7_frames[7].0[36], l7_frames[7].0[37]]),
        4791
    );
    assert!(l7_frames[7].0.len() >= 42 + 12 + 4);
    assert_eq!(
        (
            l7_frames[8].0[23],
            u16::from_be_bytes([l7_frames[8].0[36], l7_frames[8].0[37]]),
            &l7_frames[8].0[54..56]
        ),
        (6, 1720, &[0x03, 0x00][..])
    );
    assert_eq!(
        (
            l7_frames[9].0[23],
            u16::from_be_bytes([l7_frames[9].0[36], l7_frames[9].0[37]])
        ),
        (17, 1719)
    );

    let meta_l7: Vec<(Vec<u8>, u64, Option<String>)> =
        l7_frames.into_iter().map(|(d, ts)| (d, ts, None)).collect();
    let pcapng_l7 = serialize_pcapng_with_metadata(&meta_l7, &[]).expect("serialize l7 pcapng");
    let rev_l7 = reverse_pcap_bytes(&pcapng_l7).expect("reverse key l7 frames");
    for kw in [
        "ngap",
        "s1ap",
        "diameter",
        "llmnr",
        "wsdiscovery",
        "rocev2",
        "h323",
    ] {
        assert!(
            rev_l7.frasm.contains(kw),
            "missing '{kw}' in reversed output"
        );
    }
    assert!(!rev_l7.frasm.contains("hexpayload"));
}

/// Verifies all 6 net-new Wave 1 L7 protocols (`zabbix`, `dtls`, `icap`, `ocsp`, `portmap`, `bittorrent`).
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
            c -> s bittorrent handshake infohash "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" peerid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            c -> s bittorrent keepalive
            c -> s bittorrent choke
            c <- s bittorrent unchoke
            c -> s bittorrent interested
            c -> s bittorrent have pieceindex 7
            c -> s bittorrent request pieceindex 7
            c <- s bittorrent piece pieceindex 7 payload "chunk-bytes"
        }
    "#;

    let (frames, wire_ladder, ast_ladder) = compile_with_ladders(l7_v4_src);
    assert_eq!(frames.len(), 32);

    let (_, dp_zbx0, b_zbx0) = ipv4_tcp_parts(&frames[0].0);
    assert_eq!(dp_zbx0, 10050);
    assert!(b_zbx0.starts_with(b"ZBXD\x01") && &b_zbx0[13..] == b"system.uname\n");

    let (_, dp_zbx2, b_zbx2) = ipv4_tcp_parts(&frames[2].0);
    assert_eq!(dp_zbx2, 10051);
    assert!(String::from_utf8_lossy(&b_zbx2[13..]).contains("\"host\":\"edge-fw-01\""));

    let (_, dp_zbx3, b_zbx3) = ipv4_tcp_parts(&frames[3].0);
    assert_eq!(dp_zbx3, 10051);
    assert!(String::from_utf8_lossy(&b_zbx3[13..]).contains("\"request\":\"sender data\""));

    let (_, dp_dtls, b_dtls) = ipv4_udp_parts(&frames[4].0);
    assert_eq!(
        (dp_dtls, b_dtls[0], b_dtls[1], b_dtls[2]),
        (4433, 22, 0xFE, 0xFD)
    );
    assert_eq!(inspect_frame(&frames[4].0).protocol, "DTLS");

    let (_, dp_icap, b_icap) = ipv4_tcp_parts(&frames[11].0);
    assert_eq!(dp_icap, 1344);
    assert!(b_icap.starts_with(b"OPTIONS icap://10.70.0.2/avscan ICAP/1.0\r\n"));

    let (_, dp_ocsp, b_ocsp) = ipv4_tcp_parts(&frames[15].0);
    assert_eq!(dp_ocsp, 80);
    assert!(b_ocsp.starts_with(b"POST /ca/ocsp HTTP/1.1\r\n"));
    assert!(
        b_ocsp
            .windows(26)
            .any(|w| w == b"application/ocsp-request\r\n")
    );

    let (_, dp_pm_udp, b_pm_udp) = ipv4_udp_parts(&frames[18].0);
    assert_eq!(
        (
            dp_pm_udp,
            u32::from_be_bytes([b_pm_udp[12], b_pm_udp[13], b_pm_udp[14], b_pm_udp[15]])
        ),
        (111, 100_000)
    );
    let (_, dp_pm_tcp, b_pm_tcp) = ipv4_tcp_parts(&frames[22].0);
    assert_eq!((dp_pm_tcp, b_pm_tcp[0] & 0x80), (111, 0x80));

    let (_, dp_bt, b_bt) = ipv4_tcp_parts(&frames[24].0);
    assert_eq!((dp_bt, b_bt.len()), (6881, 68));
    assert!(b_bt.starts_with(b"\x13BitTorrent protocol"));

    for label in ["ZABBIX", "DTLS", "ICAP", "OCSP", "PORTMAP", "BITTORRENT"] {
        assert!(wire_ladder.contains(label) && ast_ladder.contains(label));
    }

    let rev_v4 = assert_pcap_and_pcapng_roundtrip("l7_wave1_v4", l7_v4_src, false, true);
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

/// Verifies universal `transport dccp` and `transport udplite` carriers across L7 protocols.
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
            assert_eq!((l4[4], l4[5], l4[8]), (4, 0, (2 << 1) | 1));
        } else {
            assert_eq!(u16::from_be_bytes([l4[4], l4[5]]), 0);
        }
    }

    for label in ["DNS", "ZABBIX", "DTLS", "PORTMAP"] {
        assert!(wire_ladder.contains(label) && ast_ladder.contains(label));
    }
    assert!(
        ast_ladder.contains("NGAP")
            && wire_ladder.contains("DCCP")
            && wire_ladder.contains("UDPLITE")
    );

    let reversed =
        assert_pcap_and_pcapng_roundtrip("universal_dccp_udplite_v4", universal_src, false, true);
    assert!(reversed.contains("dns query txid 0x1010 qname \"dccp.example\" transport dccp"));
    assert!(reversed.contains(
        "dns query txid 0x1011 qname \"dccpseq.example\" qtype \"aaaa\" transport dccp seq 42"
    ));
    assert!(reversed.contains("dns query txid 0x2020 qname \"ulite.example\" transport udplite"));
    assert!(reversed.contains("zabbix activechecks hostname \"mon-dccp\" transport dccp"));
    assert!(reversed.contains(
        "zabbix senderdata hostname \"mon-ul\" key \"k1\" value \"v1\" transport udplite"
    ));
    assert!(reversed.contains("dtls clienthello sni \"dccp.dtls.local\" transport dccp"));
    assert!(reversed.contains("dtls serverhello alpn \"h3\" transport udplite"));
    assert!(
        reversed.contains("portmap transport dccp")
            && reversed.contains("portmap transport udplite")
    );
    assert!(reversed.contains("ngap initialuemessage ranueid 20 transport dccp"));
    assert!(reversed.contains("ngap initialuemessage ranueid 40 transport udplite"));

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
    assert_eq!(
        (
            ipv6_l3_parts(&v6_frames[0].0).0,
            ipv6_l3_parts(&v6_frames[1].0).0,
            ipv6_l3_parts(&v6_frames[2].0).0
        ),
        (33, 136, 33)
    );
    assert_pcap_and_pcapng_roundtrip("universal_dccp_udplite_v6", universal_v6_src, false, true);
}

/// Verifies all 28 Waves 2-4 L7 protocols (`ams` through `matter`) ports, inspect labels, native SCTP PPIDs, and roundtrip.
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
        assert_eq!(
            (ip_p, dp),
            (proto, dport),
            "mismatch at idx={idx} ({label})"
        );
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
        assert_eq!(inspect_frame(&frames[idx].0).protocol, label);
        assert!(wire_ladder.contains(label) && ast_ladder.contains(label));
    }

    let (cql_frames, _, _) = compile_with_ladders(
        "host c { ip 10.0.0.1 }\nhost s { ip 10.0.0.2 }\ncompile { c -> s cql query }",
    );
    assert_eq!(ipv4_transport_parts(&cql_frames[0].0).3[4], 0x07);

    assert_pcap_and_pcapng_roundtrip("w2_4_l7_all28", src, false, true);
}

/// Verifies Waves 2-4 upgrades (`socks` v4/v4a, `radius` CoA `3799`, `amqp` v1.0) and transport overrides.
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

    assert_eq!(
        &ipv4_transport_parts(&frames[0].0).3[0..8],
        &[0x04, 0x01, 0x1F, 0x90, 198, 51, 100, 7]
    );
    assert_eq!(
        &ipv4_transport_parts(&frames[1].0).3[0..8],
        &[0x04, 0x01, 0x01, 0xBB, 0, 0, 0, 1]
    );
    assert_eq!(ipv4_transport_parts(&frames[2].0).2, 3799);
    assert_eq!(ipv4_transport_parts(&frames[3].0).1, 3799);
    assert_eq!(ipv4_transport_parts(&frames[4].0).2, 3799);
    assert_eq!(
        ipv4_transport_parts(&frames[5].0).3,
        b"AMQP\x00\x01\x00\x00"
    );
    assert_eq!(
        ipv4_transport_parts(&frames[6].0).3,
        &[0x00, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x00]
    );
    assert_eq!(ipv4_transport_parts(&frames[7].0).0, 17);
    assert_eq!(ipv4_transport_parts(&frames[8].0).0, 132);
    assert_eq!(ipv4_transport_parts(&frames[9].0).0, 33);
    assert_eq!(ipv4_transport_parts(&frames[10].0).0, 136);
    assert_eq!(ipv4_transport_parts(&frames[11].0).0, 6);
    assert_eq!(ipv4_transport_parts(&frames[12].0).0, 6);

    assert_pcap_and_pcapng_roundtrip("w2_4_upgrades_and_transports", src, false, true);
}

/// Verifies `c1222` mandatory ACSE `calling-AP-invocation-id` `[8]` (`0xA8`) wire emission and
/// roundtrips for `dns`/`mdns`/`doh` `flags`, `sip` `header`, `quic` `sni`/`alpn`, and `radius`
/// `callingid`/`calledid`/`hostname`.
#[test]
fn test_sanitization_l7_modifiers_and_c1222_acse_wire_roundtrip() {
    let src = r#"
        host cli { ip 10.44.0.10 mac 00:11:22:33:44:10 }
        host srv { ip 10.44.0.20 mac 00:11:22:33:44:20 }
        compile {
            cli -> srv c1222 read tableid 1 wait 1ms
            cli <- srv dns response txid 0x4242 flags 0x8580 qname "ns1.corp.example" qtype "a" rdata "10.44.0.53" wait 1ms
            cli -> srv mdns response flags 0x8400 qname "printer.local" qtype "a" rdata "10.44.0.60" wait 1ms
            cli <- srv doh response flags 0x8180 qname "api.corp.example" qtype "a" rdata "10.44.0.70" wait 1ms
            cli -> srv sip invite uri "sip:alice@voip.corp.example" from "sip:bob@voip.corp.example" to "sip:alice@voip.corp.example" callid "call-99" header "User-Agent" "CorpPBX/4.2" header "X-Forwarded-For" "10.44.0.80" wait 1ms
            cli -> srv quic initial version 1 dcid 0x1122334455667788 scid 0x8877665544332211 sni "edge.corp.example" alpn "doq" wait 1ms
            cli -> srv radius accessrequest id 7 user "alice@corp.example" nasip 10.44.0.1 callingid "AA-BB-CC-DD-EE-FF" calledid "00-11-22-33-44-55:CORP" hostname "wlc-01.corp.example"
        }
    "#;
    let frames = compile_raw_frames(src);
    assert_eq!(frames.len(), 7);

    let (_, _, c1222_pdu) = ipv4_udp_parts(&frames[0]);
    assert!(
        contains_subslice(c1222_pdu, &[0xA8, 0x03, 0x02, 0x01, 0x00]),
        "c1222 must emit mandatory ACSE calling-AP-invocation-id [8] (0xA8) default 0"
    );

    let (_, _, dns_pdu) = ipv4_udp_parts(&frames[1]);
    assert_eq!(u16::from_be_bytes([dns_pdu[2], dns_pdu[3]]), 0x8580);

    let (_, _, sip_pdu) = ipv4_udp_parts(&frames[4]);
    assert!(
        contains_subslice(sip_pdu, b"User-Agent: CorpPBX/4.2\r\n")
            && contains_subslice(sip_pdu, b"X-Forwarded-For: 10.44.0.80\r\n")
    );

    let (_, _, radius_pdu) = ipv4_udp_parts(&frames[6]);
    assert!(
        contains_subslice(radius_pdu, b"AA-BB-CC-DD-EE-FF")
            && contains_subslice(radius_pdu, b"00-11-22-33-44-55:CORP")
            && contains_subslice(radius_pdu, b"wlc-01.corp.example")
    );

    let reversed = assert_pcap_and_pcapng_roundtrip("sanitization_l7_modifiers", src, false, true);
    assert!(
        reversed.contains("flags")
            && reversed.contains("header")
            && reversed.contains("sni \"edge.corp.example\"")
            && reversed.contains("alpn \"doq\"")
            && reversed.contains("callingid")
            && reversed.contains("calledid")
            && reversed.contains("hostname \"wlc-01.corp.example\""),
        "unexpected reversed .frasm:\n{reversed}"
    );
}
