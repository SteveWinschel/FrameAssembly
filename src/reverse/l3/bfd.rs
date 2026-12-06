//! Bidirectional Forwarding Detection (BFD, RFC 5880 / S-BFD RFC 7880) Layer 3 PCAP-to-`.frasm` decompiler.
//!
//! This module implements the fuzz-safe PCAP and PCAPNG decompiler for RFC 5880 / RFC 5881 /
//! RFC 7880 Bidirectional Forwarding Detection (`bfd` / `bfd sbfd`) packets carried over UDP ports
//! `3784` (single-hop), `4784` (multi-hop), `6784`, and `7784` (S-BFD). It validates the 24-byte
//! BFD v1 control header and decodes `sbfd`, `state`, `diag`, `mult`, `mydisc`, `yourdisc`,
//! `mintx`, `minrx`, and 6-bit `flags`.

use alloc::string::String;

use crate::ast::Protocol;
use crate::reverse::{ProtocolDissection, be_u32, push_if, sd};

/// Decompiles an RFC 5880 / 7880 `bfd` UDP payload (`3784`/`4784`/`6784`/`7784`) into [`ProtocolDissection`].
pub(crate) fn dissect_bfd(b: &[u8], is_sbfd: bool) -> Option<ProtocolDissection> {
    if b.len() < 24 || (b[0] >> 5) != 1 {
        return None;
    }
    let mut t = String::from("bfd");
    if is_sbfd {
        t.push_str(" sbfd");
    }
    push_if(&mut t, "state", (b[1] >> 6) & 0x03, 3);
    push_if(&mut t, "diag", b[0] & 0x1F, 0);
    push_if(&mut t, "mult", b[2], 3);
    push_if(&mut t, "mydisc", be_u32(b, 4), 1);
    push_if(&mut t, "yourdisc", be_u32(b, 8), 0);
    push_if(&mut t, "mintx", be_u32(b, 12), 1_000_000);
    push_if(&mut t, "minrx", be_u32(b, 16), 1_000_000);
    push_if(&mut t, "flags", b[1] & 0x3F, 0);
    Some(sd(Protocol::Bfd, t, b[24..].to_vec()))
}

#[cfg(test)]
mod tests {
    use crate::backend::compile_program;
    use crate::parser::parse_program;
    use crate::pcap::serialize_pcapng;
    use crate::reverse::reverse_pcap_bytes;

    /// Verifies compile -> PCAPNG -> reverse -> re-compile roundtrip without `// [` fallbacks.
    fn assert_roundtrip_inner(src: &str, check_exact_bytes: bool) {
        let prog = parse_program(src).unwrap_or_else(|e| panic!("parse failed: {e:?}\n{src}"));
        let frames = compile_program(&prog).unwrap_or_else(|e| panic!("compile failed: {e}"));
        let pcapng = serialize_pcapng(&frames).unwrap_or_else(|e| panic!("pcapng failed: {e}"));
        let rev = reverse_pcap_bytes(&pcapng).unwrap_or_else(|e| panic!("reverse failed: {e:?}"));
        assert!(
            !rev.fasm.contains("// ["),
            "unexpected reverse fallback comment:\n{}",
            rev.fasm
        );
        let rev_prog = parse_program(&rev.fasm)
            .unwrap_or_else(|e| panic!("re-parse failed: {e:?}\n{}", rev.fasm));
        let rev_frames =
            compile_program(&rev_prog).unwrap_or_else(|e| panic!("re-compile failed: {e}"));
        assert_eq!(frames.len(), rev_frames.len(), "frame count mismatch");
        if check_exact_bytes {
            for (idx, ((orig, _), (rebuilt, _))) in frames.iter().zip(rev_frames.iter()).enumerate()
            {
                assert_eq!(
                    orig, rebuilt,
                    "wire mismatch at frame {idx}\nreversed fasm:\n{}",
                    rev.fasm
                );
            }
        }
    }

    #[test]
    /// Verifies 1:1 roundtrip fidelity across `cfm`, `eigrp`, `pcep`, `nhrp`, `babel`, `capwap`, `openvpn`, and `bfd sbfd`.
    fn test_w1_l2_l3_net_protocols_roundtrip() {
        let l2_cfm = r#"
host a { mac 00:11:22:33:44:01 }
host b { mac 00:11:22:33:44:02 }
compile {
    a -> b cfm
    a -> b cfm ccm mdlevel 3 mepid 42 maid "NETOPS" seqnum 9
    a -> b cfm lbm seqnum 7
    a <- b cfm lbr mdlevel 2 seqnum 7
    a -> b cfm ltm seqnum 12
    a <- b cfm ltr seqnum 12
    a -> b cfm dmm seqnum 21
    a <- b cfm dmr seqnum 21
    a -> b cfm raps mdlevel 5
}
"#;
        assert_roundtrip_inner(l2_cfm, true);

        let mcast_v4 = r#"
host h1 { ip 10.10.1.1 }
host eigrpmc { ip 224.0.0.10 }
host babelmc { ip 224.0.0.111 }
compile {
    h1 -> eigrpmc eigrp
    h1 -> babelmc babel
}
"#;
        assert_roundtrip_inner(mcast_v4, false);

        let v4_src = r#"
host h1 { ip 10.10.1.1 }
host h2 { ip 10.10.1.2 }
compile {
    h1 -> h2 eigrp
    h1 -> h2 eigrp hello asnum 65001 k1 2 holdtime 30
    h1 -> h2 eigrp update seq 10
    h1 -> h2 eigrp query seq 11
    h2 -> h1 eigrp reply seq 12
    h1 -> h2 eigrp ack acknum 5
    h1 -> h2 eigrp ack acknum 7 k1 1 holdtime 20
    h1 -> h2 pcep
    h1 <- h2 pcep open sid 3 keepalive 15 deadtimer 60
    h1 -> h2 pcep keepalive
    h1 -> h2 pcep pcreq
    h1 <- h2 pcep pcrep
    h1 -> h2 pcep pcinitiate
    h1 -> h2 pcep pcupd
    h1 <- h2 pcep pcrpt
    h1 -> h2 pcep close
    h1 -> h2 nhrp
    h1 <- h2 nhrp resolutionrep reqid 99
    h1 -> h2 nhrp registrationreq nbma 172.16.1.1 protoaddr 10.20.1.1
    h1 <- h2 nhrp registrationrep
    h1 -> h2 nhrp purgereq
    h1 -> h2 nhrp trafficind
    h1 -> h2 nhrp directip
    h1 -> h2 nhrp registrationreq directip reqid 77 nbma 172.16.1.2 protoaddr 10.20.1.2
    h1 -> h2 babel
    h1 -> h2 babel hello seqno 12 interval 200
    h1 -> h2 babel ihu metric 128 interval 300
    h1 -> h2 babel ihu prefix 10.20.30.1 metric 64
    h1 -> h2 babel update prefix 192.168.42.0 plen 24 seqno 5 metric 256 interval 400
    h1 -> h2 babel routereq
    h1 -> h2 babel routereq prefix 10.99.0.0 plen 16
    h1 -> h2 babel seqnoreq seqno 3 prefix 172.16.0.0 plen 16
    h1 -> h2 capwap
    h1 <- h2 capwap discoveryresp seqnum 2 wtpname "ap-floor3"
    h1 -> h2 capwap joinreq seqnum 3
    h1 <- h2 capwap joinresp seqnum 3
    h1 -> h2 capwap echoreq
    h1 <- h2 capwap echoresp
    h1 -> h2 capwap msgtype 7 seqnum 9 wtpname "ap-custom"
    h1 -> h2 capwap data
    h1 -> h2 openvpn
    h1 <- h2 openvpn hardresetserverv2
    h1 -> h2 openvpn controlv1 keyid 3 sessionid 123456789 pktid 42
    h1 <- h2 openvpn ackv1 keyid 1 sessionid 99 pktid 8
    h1 -> h2 openvpn datav1 pktid 101
    h1 -> h2 openvpn datav2 keyid 2 peerid 777 pktid 202
    h1 -> h2 openvpn hardresetclientv2 transport tcp
    h1 <- h2 openvpn hardresetserverv2 transport tcp
    h1 -> h2 openvpn controlv1 transport tcp keyid 1 sessionid 555 pktid 9
    h1 -> h2 openvpn datav2 transport tcp peerid 55 pktid 10
    h1 -> h2 bfd
    h1 -> h2 bfd sbfd
    h1 <- h2 bfd sbfd state 3 diag 0 mydisc 100 yourdisc 200 mintx 50000 minrx 50000 mult 5 flags 32
}
"#;
        assert_roundtrip_inner(v4_src, true);

        let mcast_v6 = r#"
host h1 { ip 2001:db8:10::1 }
host eigrpmc { ip ff02::a }
host babelmc { ip ff02::1:6 }
compile {
    h1 -> eigrpmc eigrp update seq 4 asnum 200
    h1 -> babelmc babel update prefix 2001:db8:42:: plen 48 seqno 2
}
"#;
        assert_roundtrip_inner(mcast_v6, false);

        let v6_src = r#"
host h1 { ip 2001:db8:10::1 }
host h2 { ip 2001:db8:10::2 }
compile {
    h1 -> h2 eigrp update seq 4 asnum 200
    h1 -> h2 pcep pcreq
    h1 -> h2 nhrp registrationreq nbma 2001:db8:20::1 protoaddr 2001:db8:30::1
    h1 -> h2 nhrp trafficind directip
    h1 -> h2 babel update prefix 2001:db8:42:: plen 48 seqno 2
    h1 -> h2 capwap echoreq
    h1 -> h2 openvpn datav2 transport tcp peerid 88 pktid 12
    h1 -> h2 bfd sbfd flags 16
}
"#;
        assert_roundtrip_inner(v6_src, true);
    }
}
