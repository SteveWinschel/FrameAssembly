//! Layer 2 Data Link protocols and frame modifiers for FrameAssembly AST representation.
//!
//! This module defines the abstract syntax tree structures for IEEE 802.3 Ethernet framing
//! overrides and all 34 Data Link layer control, industrial, TSN, SAN, and encapsulation protocols:
//! - **ARP** (RFC 826 / RFC 5227, EtherType `0x0806`) with polymorphic IPv6 NDP adaptation
//! - **AVTP** (IEEE 1722 Audio Video Transport Protocol, EtherType `0x22F0`)
//! - **CDP** (Cisco Discovery Protocol v2 over 802.3 LLC/SNAP PID `0x2000`)
//! - **CFM** (IEEE 802.1ag Connectivity Fault Management / ITU-T Y.1731 Ethernet OAM, `0x8902`)
//! - **DTP** (Cisco Dynamic Trunking Protocol over 802.3 LLC/SNAP PID `0x2004`)
//! - **EAPOL** (IEEE 802.1X-2020 Port-Based Network Access Control, EtherType `0x888E`)
//! - **EFM OAM** (IEEE 802.3ah Clause 57 Ethernet in the First Mile OAM, `0x8809` subtype `0x03`)
//! - **EPL** (EPSG DS 301 Ethernet POWERLINK, EtherType `0x88AB`)
//! - **EtherCAT** (IEC 61158-4-12 real-time industrial Ethernet, EtherType `0x88A4` / UDP `34980`)
//! - **FCoE / FIP** (FC-BB-5 Fibre Channel over Ethernet `0x8906` & Initialization Protocol `0x8914`)
//! - **GOOSE** (IEC 61850-8-1 Generic Object Oriented Substation Event, EtherType `0x88B8`)
//! - **gPTP** (IEEE 802.1AS Generalized Precision Time Protocol, EtherType `0x88F7`)
//! - **HSR / PRP** (IEC 62439-3 High-availability Seamless Redundancy `0x892F` & Parallel Redundancy Protocol `0x88FB`)
//! - **IS-IS** (ISO/IEC 10589 Intermediate System to Intermediate System over 802.3 LLC `0xFEFE03`)
//! - **LACP** (IEEE 802.3ad / IEEE 802.1AX Link Aggregation Control Protocol, EtherType `0x8809`)
//! - **LLDP** (IEEE 802.1AB Station and Media Access Control Connectivity Discovery, EtherType `0x88CC`)
//! - **MACsec / MKA** (IEEE 802.1AE SecTAG `0x88E5` & IEEE 802.1X-2010 MKA Key Agreement `0x888E` v3)
//! - **MPLS** (RFC 3032 Multi-Protocol Label Switching label stack encoding, EtherType `0x8847`)
//! - **MRP** (IEC 62439-2 Media Redundancy Protocol, EtherType `0x88E3`)
//! - **NSH** (RFC 8300 Network Service Header for Service Function Chaining, EtherType `0x894F`)
//! - **PFC** (IEEE 802.1Qbb Priority-based Flow Control MAC Control frame, EtherType `0x8808`)
//! - **PPPoE** (RFC 2516 Point-to-Point Protocol over Ethernet Discovery/Session, `0x8863` / `0x8864`)
//! - **PROFINET** (IEC 61158-6-10 PROFINET IO Real-Time and Context Manager, `0x8892` / UDP `34964`)
//! - **QinQ** (IEEE 802.1ad Provider Bridges double VLAN tagging, outer TPID `0x88A8`, inner TPID `0x8100`)
//! - **R-TAG** (IEEE 802.1CB Frame Replication and Elimination for Reliability, EtherType `0xF1C1`)
//! - **Sercos III** (IEC 61784-2 real-time industrial Ethernet, EtherType `0x88CD`)
//! - **STP / RSTP** (IEEE 802.1D / IEEE 802.1w Spanning Tree Protocol BPDUs over 802.3 LLC `0x424203`)
//! - **SV** (IEC 61850-9-2LE Sampled Values substation telemetry, EtherType `0x88BA`)
//! - **UDLD / VTP** (Cisco Unidirectional Link Detection `0x0111` & VLAN Trunking Protocol `0x2003`)
//! - **VLAN** (IEEE 802.1Q Virtual Bridged Local Area Networks 32-bit tag, TPID `0x8100`)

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

use alloc::vec::Vec;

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

/// Layer 2 Ethernet header and shim encapsulation modifiers applied to any frame statement.
///
/// Syntax mapping: `[srcmac <mac>] [dstmac <mac>] [ethertype <u16>] [fcs] [badfcs] [vlan <vid> [pcp <pcp>] [dei <dei>]] [qinq <svid> [innervlan <cvid>]] [mpls <label> [exp <tc>] [bos <s_bit>] [mplsttl <ttl>]]...`
#[doc(alias = "Ethernet")]
#[doc(alias = "802.3")]
#[doc(alias = "802.1Q")]
#[doc(alias = "fcs")]
#[doc(alias = "badfcs")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct L2Modifiers {
    /// Source 48-bit IEEE 802 MAC address override (`srcmac <mac>`).
    pub src_mac: Option<[u8; 6]>,
    /// Destination 48-bit IEEE 802 MAC address override (`dstmac <mac>`).
    pub dst_mac: Option<[u8; 6]>,
    /// Custom 16-bit IEEE 802.3 EtherType override (`ethertype <u16>`).
    pub ethertype: Option<u16>,
    /// Optional IEEE 802.1Q single VLAN tag (`vlan <vid> [pcp <u8>] [dei <u8>]`).
    pub vlan: Option<VlanSpec>,
    /// Optional IEEE 802.1ad QinQ double VLAN tag (`qinq <outer> [innervlan <inner>]`).
    pub qinq: Option<QinqSpec>,
    /// Optional primary RFC 3032 MPLS shim label (`mpls <label> [exp <u8>] [bos <u8>] [mplsttl <u8>]`).
    pub mpls: Option<MplsSpec>,
    /// Ordered RFC 3032 MPLS label stack when one or more `mpls` entries are attached to a frame.
    pub mpls_stack: Vec<MplsSpec>,
    /// Appends a valid 4-byte IEEE 802.3 Ethernet FCS / CRC-32 trailer (`fcs`).
    pub fcs: bool,
    /// Appends a deliberately corrupted 4-byte Ethernet FCS / CRC-32 trailer for negative tests (`badfcs`).
    pub bad_fcs: bool,
}

// Extended v3.8.0 L2 protocols
pub mod aarp;
pub mod acfcan;
pub mod acfcanbrief;
pub mod acfflexray;
pub mod acflin;
pub mod acfmost;
pub mod acfparallel;
pub mod acfsensor;
pub mod acfsensorbrief;
pub mod acfserial;
pub mod aoe;
pub mod asamcmp;
pub mod atcp;
pub mod avdeccacmp;
pub mod avdeccadp;
pub mod avdeccaecp;
pub mod avsp;
pub mod bacp;
pub mod bap;
pub mod batadv;
pub mod bcpbpdu;
pub mod bcpncp;
pub mod bier;
pub mod bluecom;
pub mod bncp;
pub mod bofl;
pub mod bpq;
pub mod brcmtag;
pub mod brdwlk;
pub mod cbcp;
pub mod ccp;
pub mod cdpcp;
pub mod cesoeth;
pub mod cfp;
pub mod cgmp;
pub mod chap;
pub mod ciscometadata;
pub mod cl3;
pub mod clnp;
pub mod crf;
pub mod csmencaps;
pub mod ddp;
pub mod decdna;
pub mod declat;
pub mod decstp;
pub mod dectmitel;
pub mod dlr;
pub mod dncp;
pub mod ecp;
pub mod ecpppp;
pub mod ecpri;
pub mod ectp;
pub mod edp;
pub mod eero;
pub mod elmi;
pub mod eoe;
pub mod esis;
pub mod etag;
pub mod eth;
pub mod fdp;
pub mod fgcphb;
pub mod fgcpsess;
pub mod foe;
pub mod gmrp;
pub mod gnw;
pub mod gvrp;
pub mod homeplug;
pub mod homeplugav;
pub mod hperm;
pub mod hpextllc;
pub mod hyperscsi;
pub mod ibmrpl;
pub mod ieee1905;
pub mod ieee802a;
pub mod intelans;
pub mod ipv6cp;
pub mod ipx;
pub mod ipxcp;
pub mod ipxllc;
pub mod ipxspx;
pub mod ismp;
pub mod l2isis;
pub mod lacpmarker;
pub mod lapbether;
pub mod lcp;
pub mod linx;
pub mod llap;
pub mod llc;
pub mod llcudp;
pub mod llt;
pub mod lltd;
pub mod lqr;
pub mod macc;
pub mod mctp;
pub mod mctpc;
pub mod mdshdr;
pub mod mih;
pub mod mmrp;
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
pub mod mrpmsrp;
pub mod msnlb;
pub mod mvrp;
pub mod nbfcp;
pub mod ncsi;
pub mod netbiosllc;
pub mod nsrp;
pub mod ntscf;
pub mod nvmemi;
pub mod nwp;
pub mod oampdu;
pub mod oranfhcus;
pub mod osinlcp;
pub mod ossp;
pub mod pagp;
pub mod pap;
pub mod pbb;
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
pub mod rldp;
pub mod roce;
pub mod rohc;
pub mod roofnet;
pub mod rplllc;
pub mod rrcp;
pub mod rtcfg;
pub mod rtmac;
pub mod siii;
pub mod slccp;
pub mod slmp;
pub mod snaeth;
pub mod snallc;
pub mod snap;
pub mod sonmp;
pub mod spap;
pub mod spdm;
pub mod tdmoe;
pub mod teb;
pub mod tecmp;
pub mod telkonet;
pub mod trill;
pub mod tte;
pub mod vinesecho;
pub mod vinesip;
pub mod vinesllc;
pub mod vjc;
pub mod vjuc;
pub mod vlacp;
pub mod vntag;
pub mod vsncp;
pub mod vsnp;
pub mod wimaxm2m;
pub mod wol;
pub mod wpaneth;
pub mod wsmp;
pub mod x25llc;
pub mod xnsidp;
pub mod xnsspp;

#[doc(inline)]
pub use aarp::*;
#[doc(inline)]
pub use aoe::*;
#[doc(inline)]
pub use asamcmp::*;
#[doc(inline)]
pub use batadv::*;
#[doc(inline)]
pub use brcmtag::*;
#[doc(inline)]
pub use brdwlk::*;
#[doc(inline)]
pub use cesoeth::*;
#[doc(inline)]
pub use cfp::*;
#[doc(inline)]
pub use cgmp::*;
#[doc(inline)]
pub use ciscometadata::*;
#[doc(inline)]
pub use clnp::*;
#[doc(inline)]
pub use ddp::*;
#[doc(inline)]
pub use decdna::*;
#[doc(inline)]
pub use declat::*;
#[doc(inline)]
pub use decstp::*;
#[doc(inline)]
pub use dlr::*;
#[doc(inline)]
pub use ecp::*;
#[doc(inline)]
pub use ecpri::*;
#[doc(inline)]
pub use ectp::*;
#[doc(inline)]
pub use edp::*;
#[doc(inline)]
pub use elmi::*;
#[doc(inline)]
pub use esis::*;
#[doc(inline)]
pub use etag::*;
#[doc(inline)]
pub use fdp::*;
#[doc(inline)]
pub use gmrp::*;
#[doc(inline)]
pub use gnw::*;
#[doc(inline)]
pub use gvrp::*;
#[doc(inline)]
pub use homeplug::*;
#[doc(inline)]
pub use homeplugav::*;
#[doc(inline)]
pub use hyperscsi::*;
#[doc(inline)]
pub use ibmrpl::*;
#[doc(inline)]
pub use ieee802a::*;
#[doc(inline)]
pub use ieee1905::*;
#[doc(inline)]
pub use ipx::*;
#[doc(inline)]
pub use ismp::*;
#[doc(inline)]
pub use lacpmarker::*;
#[doc(inline)]
pub use llt::*;
#[doc(inline)]
pub use lltd::*;
#[doc(inline)]
pub use macc::*;
#[doc(inline)]
pub use mdshdr::*;
#[doc(inline)]
pub use mih::*;
#[doc(inline)]
pub use mmrp::*;
#[doc(inline)]
pub use mrpmsrp::*;
#[doc(inline)]
pub use msnlb::*;
#[doc(inline)]
pub use mvrp::*;
#[doc(inline)]
pub use ncsi::*;
#[doc(inline)]
pub use ossp::*;
#[doc(inline)]
pub use pagp::*;
#[doc(inline)]
pub use pbb::*;
#[doc(inline)]
pub use rldp::*;
#[doc(inline)]
pub use rohc::*;
#[doc(inline)]
pub use rrcp::*;
#[doc(inline)]
pub use rtmac::*;
#[doc(inline)]
pub use sonmp::*;
#[doc(inline)]
pub use tecmp::*;
#[doc(inline)]
pub use trill::*;
#[doc(inline)]
pub use tte::*;
#[doc(inline)]
pub use vinesip::*;
#[doc(inline)]
pub use vntag::*;
#[doc(inline)]
pub use wol::*;
#[doc(inline)]
pub use wsmp::*;
#[doc(inline)]
pub use xnsidp::*;

// Extended 1,175-protocol AST modules
#[doc(inline)]
pub use acfcan::*;
#[doc(inline)]
pub use acfcanbrief::*;
#[doc(inline)]
pub use acfflexray::*;
#[doc(inline)]
pub use acflin::*;
#[doc(inline)]
pub use acfmost::*;
#[doc(inline)]
pub use acfparallel::*;
#[doc(inline)]
pub use acfsensor::*;
#[doc(inline)]
pub use acfsensorbrief::*;
#[doc(inline)]
pub use acfserial::*;
#[doc(inline)]
pub use atcp::*;
#[doc(inline)]
pub use avdeccacmp::*;
#[doc(inline)]
pub use avdeccadp::*;
#[doc(inline)]
pub use avdeccaecp::*;
#[doc(inline)]
pub use avsp::*;
#[doc(inline)]
pub use bacp::*;
#[doc(inline)]
pub use bap::*;
#[doc(inline)]
pub use bcpbpdu::*;
#[doc(inline)]
pub use bcpncp::*;
#[doc(inline)]
pub use bier::*;
#[doc(inline)]
pub use bluecom::*;
#[doc(inline)]
pub use bncp::*;
#[doc(inline)]
pub use bofl::*;
#[doc(inline)]
pub use bpq::*;
#[doc(inline)]
pub use cbcp::*;
#[doc(inline)]
pub use ccp::*;
#[doc(inline)]
pub use cdpcp::*;
#[doc(inline)]
pub use chap::*;
#[doc(inline)]
pub use cl3::*;
#[doc(inline)]
pub use crf::*;
#[doc(inline)]
pub use csmencaps::*;
#[doc(inline)]
pub use dectmitel::*;
#[doc(inline)]
pub use dncp::*;
#[doc(inline)]
pub use ecpppp::*;
#[doc(inline)]
pub use eero::*;
#[doc(inline)]
pub use eoe::*;
#[doc(inline)]
pub use eth::*;
#[doc(inline)]
pub use fgcphb::*;
#[doc(inline)]
pub use fgcpsess::*;
#[doc(inline)]
pub use foe::*;
#[doc(inline)]
pub use hperm::*;
#[doc(inline)]
pub use hpextllc::*;
#[doc(inline)]
pub use intelans::*;
#[doc(inline)]
pub use ipv6cp::*;
#[doc(inline)]
pub use ipxcp::*;
#[doc(inline)]
pub use ipxllc::*;
#[doc(inline)]
pub use ipxspx::*;
#[doc(inline)]
pub use l2isis::*;
#[doc(inline)]
pub use lapbether::*;
#[doc(inline)]
pub use lcp::*;
#[doc(inline)]
pub use linx::*;
#[doc(inline)]
pub use llap::*;
#[doc(inline)]
pub use llc::*;
#[doc(inline)]
pub use llcudp::*;
#[doc(inline)]
pub use lqr::*;
#[doc(inline)]
pub use mctp::*;
#[doc(inline)]
pub use mctpc::*;
#[doc(inline)]
pub use mopdl::*;
#[doc(inline)]
pub use moprc::*;
#[doc(inline)]
pub use mplscp::*;
#[doc(inline)]
pub use mplsmac::*;
#[doc(inline)]
pub use mplsmcc::*;
#[doc(inline)]
pub use mplspmdlm::*;
#[doc(inline)]
pub use mplspmdlmdm::*;
#[doc(inline)]
pub use mplspmdm::*;
#[doc(inline)]
pub use mplspmilm::*;
#[doc(inline)]
pub use mplspmilmdm::*;
#[doc(inline)]
pub use mplspsc::*;
#[doc(inline)]
pub use mplstpfm::*;
#[doc(inline)]
pub use mplstplock::*;
#[doc(inline)]
pub use mplsy1711::*;
#[doc(inline)]
pub use mpoa::*;
#[doc(inline)]
pub use nbfcp::*;
#[doc(inline)]
pub use netbiosllc::*;
#[doc(inline)]
pub use nsrp::*;
#[doc(inline)]
pub use ntscf::*;
#[doc(inline)]
pub use nvmemi::*;
#[doc(inline)]
pub use nwp::*;
#[doc(inline)]
pub use oampdu::*;
#[doc(inline)]
pub use oranfhcus::*;
#[doc(inline)]
pub use osinlcp::*;
#[doc(inline)]
pub use pap::*;
#[doc(inline)]
pub use pldm::*;
#[doc(inline)]
pub use pnmrrt::*;
#[doc(inline)]
pub use pnptcp::*;
#[doc(inline)]
pub use pppcomp::*;
#[doc(inline)]
pub use pppeap::*;
#[doc(inline)]
pub use pppeth::*;
#[doc(inline)]
pub use pppipcp::*;
#[doc(inline)]
pub use pppmp::*;
#[doc(inline)]
pub use pppmux::*;
#[doc(inline)]
pub use pppmuxcp::*;
#[doc(inline)]
pub use pwcesopsn::*;
#[doc(inline)]
pub use pwethcw::*;
#[doc(inline)]
pub use pwethnocw::*;
#[doc(inline)]
pub use pwoam::*;
#[doc(inline)]
pub use pwsatopcw::*;
#[doc(inline)]
pub use qnet::*;
#[doc(inline)]
pub use rarp::*;
#[doc(inline)]
pub use rawfr::*;
#[doc(inline)]
pub use realtek::*;
#[doc(inline)]
pub use realtekrep::*;
#[doc(inline)]
pub use roce::*;
#[doc(inline)]
pub use roofnet::*;
#[doc(inline)]
pub use rplllc::*;
#[doc(inline)]
pub use rtcfg::*;
#[doc(inline)]
pub use siii::*;
#[doc(inline)]
pub use slccp::*;
#[doc(inline)]
pub use slmp::*;
#[doc(inline)]
pub use snaeth::*;
#[doc(inline)]
pub use snallc::*;
#[doc(inline)]
pub use snap::*;
#[doc(inline)]
pub use spap::*;
#[doc(inline)]
pub use spdm::*;
#[doc(inline)]
pub use tdmoe::*;
#[doc(inline)]
pub use teb::*;
#[doc(inline)]
pub use telkonet::*;
#[doc(inline)]
pub use vinesecho::*;
#[doc(inline)]
pub use vinesllc::*;
#[doc(inline)]
pub use vjc::*;
#[doc(inline)]
pub use vjuc::*;
#[doc(inline)]
pub use vlacp::*;
#[doc(inline)]
pub use vsncp::*;
#[doc(inline)]
pub use vsnp::*;
#[doc(inline)]
pub use wimaxm2m::*;
#[doc(inline)]
pub use wpaneth::*;
#[doc(inline)]
pub use x25llc::*;
#[doc(inline)]
pub use xnsspp::*;
