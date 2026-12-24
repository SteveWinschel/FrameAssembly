//! Layer 2 Data Link and Carrier Ethernet protocol wire builders.
//!
//! This module contains the binary packet synthesizers for all 34 IEEE 802, IETF, SAN, and
//! industrial Layer 2/2.5 protocols, assembling Ethernet II (`DIX`) and IEEE 802.3 LLC frames with
//! optional IEEE 802.1Q VLAN (`0x8100`), IEEE 802.1ad QinQ (`0x88A8`), and RFC 3032 MPLS
//! (`0x8847`) shim headers. Supported builders include ARP (`0x0806`), AVTP (`0x22F0`), CDP
//! (`0x2000` / 802.3 LLC), CFM (`0x8902`), DTP (`0x2004`), EAPOL (`0x888E`), EFM OAM (`0x8809`),
//! EPL (`0x88AB`), EtherCAT (`0x88A4` / UDP `34980`), FCoE (`0x8906`), FIP (`0x8914`), GOOSE
//! (`0x88B8`), gPTP (`0x88F7`), HSR (`0x892F`), IS-IS (`0xFEFE03` / 802.3 LLC), LACP (`0x8809`),
//! LLDP (`0x88CC`), MACsec (`0x88E5`), MKA (`0x888E`), MPLS (`0x8847`), MRP (`0x88E3`), NSH
//! (`0x894F`), PFC (`0x8808`), PPPoE (`0x8863` / `0x8864`), PROFINET (`0x8892` / UDP `34964`), PRP
//! (`0x88FB`), QinQ (`0x88A8`), R-TAG (`0xF1C1`), Sercos III (`0x88CD`), STP/RSTP (`0x424203`), SV
//! (`0x88BA`), UDLD (`0x0111`), VLAN (`0x8100`), and VTP (`0x2003`).

pub mod arp;
pub mod avtp;
pub mod cdp;
pub mod cfm;
pub mod dtp;
pub mod eapol;
pub mod efmoam;
pub mod epl;
pub mod ethercat;
pub mod fcoe;
pub mod fip;
pub mod goose;
pub mod gptp;
pub mod hsr;
pub mod isis;
pub mod lacp;
pub mod lldp;
pub mod macsec;
pub mod mka;
pub mod mpls;
pub mod mrp;
pub mod nsh;
pub mod pfc;
pub mod pppoe;
pub mod profinet;
pub mod prp;
pub mod qinq;
pub mod rtag;
pub mod sercosiii;
pub mod stp;
pub mod sv;
pub mod udld;
pub mod vlan;
pub mod vtp;

#[doc(inline)]
pub use arp::*;
#[doc(inline)]
pub use avtp::*;
#[doc(inline)]
pub use cdp::*;
#[doc(inline)]
pub use cfm::*;
#[doc(inline)]
pub use dtp::*;
#[doc(inline)]
pub use eapol::*;
#[doc(inline)]
pub use efmoam::*;
#[doc(inline)]
pub use epl::*;
#[doc(inline)]
pub use ethercat::*;
#[doc(inline)]
pub use fcoe::*;
#[doc(inline)]
pub use fip::*;
#[doc(inline)]
pub use goose::*;
#[doc(inline)]
pub use gptp::*;
#[doc(inline)]
pub use hsr::*;
#[doc(inline)]
pub use isis::*;
#[doc(inline)]
pub use lacp::*;
#[doc(inline)]
pub use lldp::*;
#[doc(inline)]
pub use macsec::*;
#[doc(inline)]
pub use mka::*;
#[doc(inline)]
pub use mpls::*;
#[doc(inline)]
pub use mrp::*;
#[doc(inline)]
pub use nsh::*;
#[doc(inline)]
pub use pfc::*;
#[doc(inline)]
pub use pppoe::*;
#[doc(inline)]
pub use profinet::*;
#[doc(inline)]
pub use prp::*;
#[doc(inline)]
pub use qinq::*;
#[doc(inline)]
pub use rtag::*;
#[doc(inline)]
pub use sercosiii::*;
#[doc(inline)]
pub use stp::*;
#[doc(inline)]
pub use sv::*;
#[doc(inline)]
pub use udld::*;
#[doc(inline)]
pub use vlan::*;
#[doc(inline)]
pub use vtp::*;

// Extended v3.8.0 L2 builders
pub mod aarp;
pub mod aoe;
pub mod asamcmp;
pub mod batadv;
pub mod brcmtag;
pub mod brdwlk;
pub mod cesoeth;
pub mod cfp;
pub mod cgmp;
pub mod ciscometadata;
pub mod clnp;
pub mod ddp;
pub mod decdna;
pub mod declat;
pub mod decstp;
pub mod dlr;
pub mod ecp;
pub mod ecpri;
pub mod ectp;
pub mod edp;
pub mod elmi;
pub mod esis;
pub mod etag;
pub mod fdp;
pub mod gmrp;
pub mod gnw;
pub mod gvrp;
pub mod homeplug;
pub mod homeplugav;
pub mod hyperscsi;
pub mod ibmrpl;
pub mod ieee1905;
pub mod ieee802a;
pub mod ipx;
pub mod ismp;
pub mod lacpmarker;
pub mod llt;
pub mod lltd;
pub mod macc;
pub mod mdshdr;
pub mod mih;
pub mod mmrp;
pub mod mrpmsrp;
pub mod msnlb;
pub mod mvrp;
pub mod ncsi;
pub mod ossp;
pub mod pagp;
pub mod pbb;
pub mod rldp;
pub mod rohc;
pub mod rrcp;
pub mod rtmac;
pub mod sonmp;
pub mod tecmp;
pub mod trill;
pub mod tte;
pub mod vinesip;
pub mod vntag;
pub mod wol;
pub mod wsmp;
pub mod xnsidp;

// Extended 1,175-protocol builder modules
pub mod acfcan;
pub mod acfcanbrief;
pub mod acfflexray;
pub mod acflin;
pub mod acfmost;
pub mod acfparallel;
pub mod acfsensor;
pub mod acfsensorbrief;
pub mod acfserial;
pub mod atcp;
pub mod avdeccacmp;
pub mod avdeccadp;
pub mod avdeccaecp;
pub mod avsp;
pub mod bacp;
pub mod bap;
pub mod bcpbpdu;
pub mod bcpncp;
pub mod bier;
pub mod bluecom;
pub mod bncp;
pub mod bofl;
pub mod bpq;
pub mod cbcp;
pub mod ccp;
pub mod cdpcp;
pub mod chap;
pub mod cl3;
pub mod crf;
pub mod csmencaps;
pub mod dectmitel;
pub mod dncp;
pub mod ecpppp;
pub mod eero;
pub mod eoe;
pub mod eth;
pub mod fgcphb;
pub mod fgcpsess;
pub mod foe;
pub mod hperm;
pub mod hpextllc;
pub mod intelans;
pub mod ipv6cp;
pub mod ipxcp;
pub mod ipxllc;
pub mod ipxspx;
pub mod l2isis;
pub mod lapbether;
pub mod lcp;
pub mod linx;
pub mod llap;
pub mod llc;
pub mod llcudp;
pub mod lqr;
pub mod mctp;
pub mod mctpc;
pub mod mopdl;
pub mod moprc;
pub mod mplscp;
pub mod mplsmac;
pub mod mplsmcc;
pub mod mplspmdlm;
pub mod mplspmdlmdm;
pub mod mplspmdm;
pub mod mplspmilm;
pub mod mplspmilmdm;
pub mod mplspsc;
pub mod mplstpfm;
pub mod mplstplock;
pub mod mplsy1711;
pub mod mpoa;
pub mod nbfcp;
pub mod netbiosllc;
pub mod nsrp;
pub mod ntscf;
pub mod nvmemi;
pub mod nwp;
pub mod oampdu;
pub mod oranfhcus;
pub mod osinlcp;
pub mod pap;
pub mod pldm;
pub mod pnmrrt;
pub mod pnptcp;
pub mod pppcomp;
pub mod pppeap;
pub mod pppeth;
pub mod pppipcp;
pub mod pppmp;
pub mod pppmux;
pub mod pppmuxcp;
pub mod pwcesopsn;
pub mod pwethcw;
pub mod pwethnocw;
pub mod pwoam;
pub mod pwsatopcw;
pub mod qnet;
pub mod rarp;
pub mod rawfr;
pub mod realtek;
pub mod realtekrep;
pub mod roce;
pub mod roofnet;
pub mod rplllc;
pub mod rtcfg;
pub mod siii;
pub mod slccp;
pub mod slmp;
pub mod snaeth;
pub mod snallc;
pub mod snap;
pub mod spap;
pub mod spdm;
pub mod tdmoe;
pub mod teb;
pub mod telkonet;
pub mod vinesecho;
pub mod vinesllc;
pub mod vjc;
pub mod vjuc;
pub mod vlacp;
pub mod vsncp;
pub mod vsnp;
pub mod wimaxm2m;
pub mod wpaneth;
pub mod x25llc;
pub mod xnsspp;

mod dispatch_a_m;
mod dispatch_n_z;

/// Attempts to build a complete Ethernet frame for any extended Layer 2 protocol.
pub(crate) fn try_build_ext_l2(
    stmt: &crate::ast::FrameStatement<'_>,
    ctx: &crate::builders::WireContext<'_>,
    payload_bytes: &[u8],
    src_port: u16,
    dst_port: u16,
    seq: Option<u32>,
    ack_num: Option<u32>,
) -> Option<Result<alloc::vec::Vec<u8>, alloc::string::String>> {
    dispatch_a_m::try_build_l2_a_m(stmt, ctx, payload_bytes, src_port, dst_port, seq, ack_num)
        .or_else(|| {
            dispatch_n_z::try_build_l2_n_z(
                stmt,
                ctx,
                payload_bytes,
                src_port,
                dst_port,
                seq,
                ack_num,
            )
        })
}
