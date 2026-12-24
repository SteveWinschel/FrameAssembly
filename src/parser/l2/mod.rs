//! Layer 2 data-link protocol and Ethernet frame modifier parsers for FrameAssembly.
//!
//! This module coordinates syntactic combinators for Layer 2 Ethernet headers and all 34 native
//! data-link protocols: `arp`, `vlan`, `qinq`, `mpls`, `lldp`, `stp`/`rstp`, `lacp`, `eapol`,
//! `cdp`, `isis`, `macsec`, `pfc`, `pppoe`, `nsh`, `profinet`, `goose`, `sv`, `ethercat`, `cfm`,
//! `hsr`, `prp`, `mrp`, `epl`, `sercosiii`, `gptp`, `rtag`, `avtp`, `mka`, `efmoam`, `fcoe`,
//! `fip`, `udld`, `vtp`, and `dtp`, alongside link-layer source/destination MAC overrides (`srcmac`,
//! `dstmac`), explicit `ethertype`, and trailing `fcs`/`badfcs` Frame Check Sequence directives.

use winnow::ModalResult as PResult;
use winnow::combinator::alt;
use winnow::prelude::*;

use crate::parser::{ParsedField, Stream};

pub(crate) mod arp;
pub(crate) mod avtp;
pub(crate) mod cdp;
pub(crate) mod cfm;
pub(crate) mod dtp;
pub(crate) mod eapol;
pub(crate) mod efmoam;
pub(crate) mod epl;
pub(crate) mod ethercat;
pub(crate) mod fcoe;
pub(crate) mod fip;
pub(crate) mod goose;
pub(crate) mod gptp;
pub(crate) mod hsr;
pub(crate) mod isis;
pub(crate) mod lacp;
pub(crate) mod lldp;
pub(crate) mod macsec;
pub(crate) mod mka;
pub(crate) mod mpls;
pub(crate) mod mrp;
pub(crate) mod nsh;
pub(crate) mod pfc;
pub(crate) mod pppoe;
pub(crate) mod profinet;
pub(crate) mod prp;
pub(crate) mod qinq;
pub(crate) mod rtag;
pub(crate) mod sercosiii;
pub(crate) mod stp;
pub(crate) mod sv;
pub(crate) mod udld;
pub(crate) mod vlan;
pub(crate) mod vtp;

pub(crate) use arp::*;
pub(crate) use avtp::*;
pub(crate) use cdp::*;
pub(crate) use cfm::*;
pub(crate) use dtp::*;
pub(crate) use eapol::*;
pub(crate) use efmoam::*;
pub(crate) use epl::*;
pub(crate) use ethercat::*;
pub(crate) use fcoe::*;
pub(crate) use fip::*;
pub(crate) use goose::*;
pub(crate) use gptp::*;
pub(crate) use hsr::*;
pub(crate) use isis::*;
pub(crate) use lacp::*;
pub(crate) use lldp::*;
pub(crate) use macsec::*;
pub(crate) use mka::*;
pub(crate) use mpls::*;
pub(crate) use mrp::*;
pub(crate) use nsh::*;
pub(crate) use pfc::*;
pub(crate) use pppoe::*;
pub(crate) use profinet::*;
pub(crate) use prp::*;
pub(crate) use qinq::*;
pub(crate) use rtag::*;
pub(crate) use sercosiii::*;
pub(crate) use stp::*;
pub(crate) use sv::*;
pub(crate) use udld::*;
pub(crate) use vlan::*;
pub(crate) use vtp::*;

/// Parses core Layer 2 protocol fields (`<= 8` `alt` arms; universal L2 headers run first).
pub(crate) fn parse_legacy_l2_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        parse_arp_field,
        parse_vlan_field,
        parse_qinq_field,
        parse_lldp_field,
        parse_stp_field,
        parse_lacp_field,
        parse_eapol_field,
        parse_mpls_field,
    ))
    .parse_next(input)
}

/// Parses extended Layer 2 enterprise, fabric, and industrial fieldbus protocols (`<= 8` `alt` arms).
pub(crate) fn parse_ext_l2_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            parse_cdp_field,
            parse_isis_field,
            parse_macsec_field,
            parse_pfc_field,
            parse_pppoe_field,
            parse_nsh_field,
            parse_profinet_field,
            parse_goose_field,
        )),
        alt((
            parse_sv_field,
            parse_ethercat_field,
            parse_cfm_field,
            parse_hsr_field,
            parse_prp_field,
            parse_mrp_field,
            parse_epl_field,
            parse_sercosiii_field,
        )),
        alt((
            parse_gptp_field,
            parse_rtag_field,
            parse_avtp_field,
            parse_mka_field,
            parse_efmoam_field,
            parse_fcoe_field,
            parse_fip_field,
            parse_udld_field,
        )),
        alt((parse_vtp_field, parse_dtp_field)),
    ))
    .parse_next(input)
}

// Extended v3.8.0 L2 parsers
pub(crate) mod aarp;
pub(crate) mod aoe;
pub(crate) mod asamcmp;
pub(crate) mod batadv;
pub(crate) mod brcmtag;
pub(crate) mod brdwlk;
pub(crate) mod cesoeth;
pub(crate) mod cfp;
pub(crate) mod cgmp;
pub(crate) mod ciscometadata;
pub(crate) mod clnp;
pub(crate) mod ddp;
pub(crate) mod decdna;
pub(crate) mod declat;
pub(crate) mod decstp;
pub(crate) mod dlr;
pub(crate) mod ecp;
pub(crate) mod ecpri;
pub(crate) mod ectp;
pub(crate) mod edp;
pub(crate) mod elmi;
pub(crate) mod esis;
pub(crate) mod etag;
pub(crate) mod fdp;
pub(crate) mod gmrp;
pub(crate) mod gnw;
pub(crate) mod gvrp;
pub(crate) mod homeplug;
pub(crate) mod homeplugav;
pub(crate) mod hyperscsi;
pub(crate) mod ibmrpl;
pub(crate) mod ieee1905;
pub(crate) mod ieee802a;
pub(crate) mod ipx;
pub(crate) mod ismp;
pub(crate) mod lacpmarker;
pub(crate) mod llt;
pub(crate) mod lltd;
pub(crate) mod macc;
pub(crate) mod mdshdr;
pub(crate) mod mih;
pub(crate) mod mmrp;
pub(crate) mod mrpmsrp;
pub(crate) mod msnlb;
pub(crate) mod mvrp;
pub(crate) mod ncsi;
pub(crate) mod ossp;
pub(crate) mod pagp;
pub(crate) mod pbb;
pub(crate) mod rldp;
pub(crate) mod rohc;
pub(crate) mod rrcp;
pub(crate) mod rtmac;
pub(crate) mod sonmp;
pub(crate) mod tecmp;
pub(crate) mod trill;
pub(crate) mod tte;
pub(crate) mod vinesip;
pub(crate) mod vntag;
pub(crate) mod wol;
pub(crate) mod wsmp;
pub(crate) mod xnsidp;

// Extended 1,175-protocol parser modules
pub(crate) mod acfcan;
pub(crate) mod acfcanbrief;
pub(crate) mod acfflexray;
pub(crate) mod acflin;
pub(crate) mod acfmost;
pub(crate) mod acfparallel;
pub(crate) mod acfsensor;
pub(crate) mod acfsensorbrief;
pub(crate) mod acfserial;
pub(crate) mod atcp;
pub(crate) mod avdeccacmp;
pub(crate) mod avdeccadp;
pub(crate) mod avdeccaecp;
pub(crate) mod avsp;
pub(crate) mod bacp;
pub(crate) mod bap;
pub(crate) mod bcpbpdu;
pub(crate) mod bcpncp;
pub(crate) mod bier;
pub(crate) mod bluecom;
pub(crate) mod bncp;
pub(crate) mod bofl;
pub(crate) mod bpq;
pub(crate) mod cbcp;
pub(crate) mod ccp;
pub(crate) mod cdpcp;
pub(crate) mod chap;
pub(crate) mod cl3;
pub(crate) mod crf;
pub(crate) mod csmencaps;
pub(crate) mod dectmitel;
pub(crate) mod dncp;
pub(crate) mod ecpppp;
pub(crate) mod eero;
pub(crate) mod eoe;
pub(crate) mod eth;
pub(crate) mod fgcphb;
pub(crate) mod fgcpsess;
pub(crate) mod foe;
pub(crate) mod hperm;
pub(crate) mod hpextllc;
pub(crate) mod intelans;
pub(crate) mod ipv6cp;
pub(crate) mod ipxcp;
pub(crate) mod ipxllc;
pub(crate) mod ipxspx;
pub(crate) mod l2isis;
pub(crate) mod lapbether;
pub(crate) mod lcp;
pub(crate) mod linx;
pub(crate) mod llap;
pub(crate) mod llc;
pub(crate) mod llcudp;
pub(crate) mod lqr;
pub(crate) mod mctp;
pub(crate) mod mctpc;
pub(crate) mod mopdl;
pub(crate) mod moprc;
pub(crate) mod mplscp;
pub(crate) mod mplsmac;
pub(crate) mod mplsmcc;
pub(crate) mod mplspmdlm;
pub(crate) mod mplspmdlmdm;
pub(crate) mod mplspmdm;
pub(crate) mod mplspmilm;
pub(crate) mod mplspmilmdm;
pub(crate) mod mplspsc;
pub(crate) mod mplstpfm;
pub(crate) mod mplstplock;
pub(crate) mod mplsy1711;
pub(crate) mod mpoa;
pub(crate) mod nbfcp;
pub(crate) mod netbiosllc;
pub(crate) mod nsrp;
pub(crate) mod ntscf;
pub(crate) mod nvmemi;
pub(crate) mod nwp;
pub(crate) mod oampdu;
pub(crate) mod oranfhcus;
pub(crate) mod osinlcp;
pub(crate) mod pap;
pub(crate) mod pldm;
pub(crate) mod pnmrrt;
pub(crate) mod pnptcp;
pub(crate) mod pppcomp;
pub(crate) mod pppeap;
pub(crate) mod pppeth;
pub(crate) mod pppipcp;
pub(crate) mod pppmp;
pub(crate) mod pppmux;
pub(crate) mod pppmuxcp;
pub(crate) mod pwcesopsn;
pub(crate) mod pwethcw;
pub(crate) mod pwethnocw;
pub(crate) mod pwoam;
pub(crate) mod pwsatopcw;
pub(crate) mod qnet;
pub(crate) mod rarp;
pub(crate) mod rawfr;
pub(crate) mod realtek;
pub(crate) mod realtekrep;
pub(crate) mod roce;
pub(crate) mod roofnet;
pub(crate) mod rplllc;
pub(crate) mod rtcfg;
pub(crate) mod siii;
pub(crate) mod slccp;
pub(crate) mod slmp;
pub(crate) mod snaeth;
pub(crate) mod snallc;
pub(crate) mod snap;
pub(crate) mod spap;
pub(crate) mod spdm;
pub(crate) mod tdmoe;
pub(crate) mod teb;
pub(crate) mod telkonet;
pub(crate) mod vinesecho;
pub(crate) mod vinesllc;
pub(crate) mod vjc;
pub(crate) mod vjuc;
pub(crate) mod vlacp;
pub(crate) mod vsncp;
pub(crate) mod vsnp;
pub(crate) mod wimaxm2m;
pub(crate) mod wpaneth;
pub(crate) mod x25llc;
pub(crate) mod xnsspp;

pub(crate) mod dispatch;
