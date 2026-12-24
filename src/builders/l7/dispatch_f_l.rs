//! Alphabetical dispatch shard (`f`–`l`) for extended Layer 7 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Synthesizes payload bytes for Layer 7 protocols in this shard.
#[inline(never)]
pub(super) fn build_l7_f_l(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
) -> Option<Vec<u8>> {
    match stmt.protocol {
        Protocol::Fc00 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fc00(spec)) => {
                super::fc00::build_fc00_payload(ctx, spec, payload_bytes)
            }
            _ => super::fc00::build_fc00_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fcgi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fcgi(spec)) => {
                super::fcgi::build_fcgi_payload(ctx, spec, payload_bytes)
            }
            _ => super::fcgi::build_fcgi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ff => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ff(spec)) => super::ff::build_ff_payload(ctx, spec, payload_bytes),
            _ => super::ff::build_ff_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fhir => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fhir(spec)) => {
                super::fhir::build_fhir_payload(ctx, spec, payload_bytes)
            }
            _ => super::fhir::build_fhir_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Findnd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Findnd(spec)) => {
                super::findnd::build_findnd_payload(ctx, spec, payload_bytes)
            }
            _ => super::findnd::build_findnd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Finger => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Finger(spec)) => {
                super::finger::build_finger_payload(ctx, spec, payload_bytes)
            }
            _ => super::finger::build_finger_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fivecolegacy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fivecolegacy(spec)) => {
                super::fivecolegacy::build_fivecolegacy_payload(ctx, spec, payload_bytes)
            }
            _ => super::fivecolegacy::build_fivecolegacy_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Fix => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fix(spec)) => {
                super::fix::build_fix_payload(ctx, spec, payload_bytes)
            }
            _ => super::fix::build_fix_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fixsbe => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fixsbe(spec)) => {
                super::fixsbe::build_fixsbe_payload(ctx, spec, payload_bytes)
            }
            _ => super::fixsbe::build_fixsbe_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fluentd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fluentd(spec)) => {
                super::fluentd::build_fluentd_payload(ctx, spec, payload_bytes)
            }
            _ => super::fluentd::build_fluentd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fmp(spec)) => {
                super::fmp::build_fmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::fmp::build_fmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fmtp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fmtp(spec)) => {
                super::fmtp::build_fmtp_payload(ctx, spec, payload_bytes)
            }
            _ => super::fmtp::build_fmtp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Forces => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Forces(spec)) => {
                super::forces::build_forces_payload(ctx, spec, payload_bytes)
            }
            _ => super::forces::build_forces_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fortinetsso => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fortinetsso(spec)) => {
                super::fortinetsso::build_fortinetsso_payload(ctx, spec, payload_bytes)
            }
            _ => super::fortinetsso::build_fortinetsso_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Fpmux => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fpmux(spec)) => {
                super::fpmux::build_fpmux_payload(ctx, spec, payload_bytes)
            }
            _ => super::fpmux::build_fpmux_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Frsapi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Frsapi(spec)) => {
                super::frsapi::build_frsapi_payload(ctx, spec, payload_bytes)
            }
            _ => super::frsapi::build_frsapi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Frsrpc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Frsrpc(spec)) => {
                super::frsrpc::build_frsrpc_payload(ctx, spec, payload_bytes)
            }
            _ => super::frsrpc::build_frsrpc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Frstrans => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Frstrans(spec)) => {
                super::frstrans::build_frstrans_payload(ctx, spec, payload_bytes)
            }
            _ => super::frstrans::build_frstrans_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Fsrvp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Fsrvp(spec)) => {
                super::fsrvp::build_fsrvp_payload(ctx, spec, payload_bytes)
            }
            _ => super::fsrvp::build_fsrvp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ftam => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ftam(spec)) => {
                super::ftam::build_ftam_payload(ctx, spec, payload_bytes)
            }
            _ => super::ftam::build_ftam_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gadugadu => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gadugadu(spec)) => {
                super::gadugadu::build_gadugadu_payload(ctx, spec, payload_bytes)
            }
            _ => super::gadugadu::build_gadugadu_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gdb(spec)) => {
                super::gdb::build_gdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::gdb::build_gdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gdsdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gdsdb(spec)) => {
                super::gdsdb::build_gdsdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::gdsdb::build_gdsdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gearman => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gearman(spec)) => {
                super::gearman::build_gearman_payload(ctx, spec, payload_bytes)
            }
            _ => super::gearman::build_gearman_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ged125 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ged125(spec)) => {
                super::ged125::build_ged125_payload(ctx, spec, payload_bytes)
            }
            _ => super::ged125::build_ged125_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gemini => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gemini(spec)) => {
                super::gemini::build_gemini_payload(ctx, spec, payload_bytes)
            }
            _ => super::gemini::build_gemini_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gift => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gift(spec)) => {
                super::gift::build_gift_payload(ctx, spec, payload_bytes)
            }
            _ => super::gift::build_gift_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Giop => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Giop(spec)) => {
                super::giop::build_giop_payload(ctx, spec, payload_bytes)
            }
            _ => super::giop::build_giop_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Git => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Git(spec)) => {
                super::git::build_git_payload(ctx, spec, payload_bytes)
            }
            _ => super::git::build_git_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Glustercbk => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Glustercbk(spec)) => {
                super::glustercbk::build_glustercbk_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::glustercbk::build_glustercbk_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Glusterdump => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Glusterdump(spec)) => {
                super::glusterdump::build_glusterdump_payload(ctx, spec, payload_bytes)
            }
            _ => super::glusterdump::build_glusterdump_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Glusterfs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Glusterfs(spec)) => {
                super::glusterfs::build_glusterfs_payload(ctx, spec, payload_bytes)
            }
            _ => super::glusterfs::build_glusterfs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Glusterhnd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Glusterhnd(spec)) => {
                super::glusterhnd::build_glusterhnd_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::glusterhnd::build_glusterhnd_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Glustermgmt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Glustermgmt(spec)) => {
                super::glustermgmt::build_glustermgmt_payload(ctx, spec, payload_bytes)
            }
            _ => super::glustermgmt::build_glustermgmt_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Glusterpmap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Glusterpmap(spec)) => {
                super::glusterpmap::build_glusterpmap_payload(ctx, spec, payload_bytes)
            }
            _ => super::glusterpmap::build_glusterpmap_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Gmr1bcch => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gmr1bcch(spec)) => {
                super::gmr1bcch::build_gmr1bcch_payload(ctx, spec, payload_bytes)
            }
            _ => super::gmr1bcch::build_gmr1bcch_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gnmi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gnmi(spec)) => {
                super::gnmi::build_gnmi_payload(ctx, spec, payload_bytes)
            }
            _ => super::gnmi::build_gnmi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gnutella => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gnutella(spec)) => {
                super::gnutella::build_gnutella_payload(ctx, spec, payload_bytes)
            }
            _ => super::gnutella::build_gnutella_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gopher => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gopher(spec)) => {
                super::gopher::build_gopher_payload(ctx, spec, payload_bytes)
            }
            _ => super::gopher::build_gopher_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gopherplus => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gopherplus(spec)) => {
                super::gopherplus::build_gopherplus_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::gopherplus::build_gopherplus_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Gprsllc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gprsllc(spec)) => {
                super::gprsllc::build_gprsllc_payload(ctx, spec, payload_bytes)
            }
            _ => super::gprsllc::build_gprsllc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gprsns => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gprsns(spec)) => {
                super::gprsns::build_gprsns_payload(ctx, spec, payload_bytes)
            }
            _ => super::gprsns::build_gprsns_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gprssndcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gprssndcp(spec)) => {
                super::gprssndcp::build_gprssndcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::gprssndcp::build_gprssndcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gquic => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gquic(spec)) => {
                super::gquic::build_gquic_payload(ctx, spec, payload_bytes)
            }
            _ => super::gquic::build_gquic_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Graphite => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Graphite(spec)) => {
                super::graphite::build_graphite_payload(ctx, spec, payload_bytes)
            }
            _ => super::graphite::build_graphite_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Graphql => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Graphql(spec)) => {
                super::graphql::build_graphql_payload(ctx, spec, payload_bytes)
            }
            _ => super::graphql::build_graphql_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gryphon => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gryphon(spec)) => {
                super::gryphon::build_gryphon_payload(ctx, spec, payload_bytes)
            }
            _ => super::gryphon::build_gryphon_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gsmipa => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gsmipa(spec)) => {
                super::gsmipa::build_gsmipa_payload(ctx, spec, payload_bytes)
            }
            _ => super::gsmipa::build_gsmipa_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gsmrlp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gsmrlp(spec)) => {
                super::gsmrlp::build_gsmrlp_payload(ctx, spec, payload_bytes)
            }
            _ => super::gsmrlp::build_gsmrlp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gsmsim => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gsmsim(spec)) => {
                super::gsmsim::build_gsmsim_payload(ctx, spec, payload_bytes)
            }
            _ => super::gsmsim::build_gsmsim_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gsmtap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gsmtap(spec)) => {
                super::gsmtap::build_gsmtap_payload(ctx, spec, payload_bytes)
            }
            _ => super::gsmtap::build_gsmtap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gsmtaplapd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gsmtaplapd(spec)) => {
                super::gsmtaplapd::build_gsmtaplapd_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::gsmtaplapd::build_gsmtaplapd_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Gsmtaplog => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gsmtaplog(spec)) => {
                super::gsmtaplog::build_gsmtaplog_payload(ctx, spec, payload_bytes)
            }
            _ => super::gsmtaplog::build_gsmtaplog_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gsup => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gsup(spec)) => {
                super::gsup::build_gsup_payload(ctx, spec, payload_bytes)
            }
            _ => super::gsup::build_gsup_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gtpprime => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gtpprime(spec)) => {
                super::gtpprime::build_gtpprime_payload(ctx, spec, payload_bytes)
            }
            _ => super::gtpprime::build_gtpprime_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gvcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gvcp(spec)) => {
                super::gvcp::build_gvcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::gvcp::build_gvcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Gvsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Gvsp(spec)) => {
                super::gvsp::build_gvsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::gvsp::build_gvsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::H1 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::H1(spec)) => super::h1::build_h1_payload(ctx, spec, payload_bytes),
            _ => super::h1::build_h1_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::H223 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::H223(spec)) => {
                super::h223::build_h223_payload(ctx, spec, payload_bytes)
            }
            _ => super::h223::build_h223_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::H245 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::H245(spec)) => {
                super::h245::build_h245_payload(ctx, spec, payload_bytes)
            }
            _ => super::h245::build_h245_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::H248 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::H248(spec)) => {
                super::h248::build_h248_payload(ctx, spec, payload_bytes)
            }
            _ => super::h248::build_h248_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::H501 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::H501(spec)) => {
                super::h501::build_h501_payload(ctx, spec, payload_bytes)
            }
            _ => super::h501::build_h501_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Haystack => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Haystack(spec)) => {
                super::haystack::build_haystack_payload(ctx, spec, payload_bytes)
            }
            _ => super::haystack::build_haystack_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hcrt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hcrt(spec)) => {
                super::hcrt::build_hcrt_payload(ctx, spec, payload_bytes)
            }
            _ => super::hcrt::build_hcrt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hdfs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hdfs(spec)) => {
                super::hdfs::build_hdfs_payload(ctx, spec, payload_bytes)
            }
            _ => super::hdfs::build_hdfs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hdfsdata => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hdfsdata(spec)) => {
                super::hdfsdata::build_hdfsdata_payload(ctx, spec, payload_bytes)
            }
            _ => super::hdfsdata::build_hdfsdata_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hessian => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hessian(spec)) => {
                super::hessian::build_hessian_payload(ctx, spec, payload_bytes)
            }
            _ => super::hessian::build_hessian_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hiqnet => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hiqnet(spec)) => {
                super::hiqnet::build_hiqnet_payload(ctx, spec, payload_bytes)
            }
            _ => super::hiqnet::build_hiqnet_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hislip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hislip(spec)) => {
                super::hislip::build_hislip_payload(ctx, spec, payload_bytes)
            }
            _ => super::hislip::build_hislip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hkp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hkp(spec)) => {
                super::hkp::build_hkp_payload(ctx, spec, payload_bytes)
            }
            _ => super::hkp::build_hkp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hl7 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hl7(spec)) => {
                super::hl7::build_hl7_payload(ctx, spec, payload_bytes)
            }
            _ => super::hl7::build_hl7_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hnbap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hnbap(spec)) => {
                super::hnbap::build_hnbap_payload(ctx, spec, payload_bytes)
            }
            _ => super::hnbap::build_hnbap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hpfeeds => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hpfeeds(spec)) => {
                super::hpfeeds::build_hpfeeds_payload(ctx, spec, payload_bytes)
            }
            _ => super::hpfeeds::build_hpfeeds_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hpjpl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hpjpl(spec)) => {
                super::hpjpl::build_hpjpl_payload(ctx, spec, payload_bytes)
            }
            _ => super::hpjpl::build_hpjpl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hsfz => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hsfz(spec)) => {
                super::hsfz::build_hsfz_payload(ctx, spec, payload_bytes)
            }
            _ => super::hsfz::build_hsfz_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hsms => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hsms(spec)) => {
                super::hsms::build_hsms_payload(ctx, spec, payload_bytes)
            }
            _ => super::hsms::build_hsms_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Hzlcst => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Hzlcst(spec)) => {
                super::hzlcst::build_hzlcst_payload(ctx, spec, payload_bytes)
            }
            _ => super::hzlcst::build_hzlcst_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iapp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iapp(spec)) => {
                super::iapp::build_iapp_payload(ctx, spec, payload_bytes)
            }
            _ => super::iapp::build_iapp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iax2 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iax2(spec)) => {
                super::iax2::build_iax2_payload(ctx, spec, payload_bytes)
            }
            _ => super::iax2::build_iax2_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Icep => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Icep(spec)) => {
                super::icep::build_icep_payload(ctx, spec, payload_bytes)
            }
            _ => super::icep::build_icep_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Icp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Icp(spec)) => {
                super::icp::build_icp_payload(ctx, spec, payload_bytes)
            }
            _ => super::icp::build_icp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Icpr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Icpr(spec)) => {
                super::icpr::build_icpr_payload(ctx, spec, payload_bytes)
            }
            _ => super::icpr::build_icpr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Icq => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Icq(spec)) => {
                super::icq::build_icq_payload(ctx, spec, payload_bytes)
            }
            _ => super::icq::build_icq_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Idispatch => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Idispatch(spec)) => {
                super::idispatch::build_idispatch_payload(ctx, spec, payload_bytes)
            }
            _ => super::idispatch::build_idispatch_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Idmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Idmp(spec)) => {
                super::idmp::build_idmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::idmp::build_idmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Idn => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Idn(spec)) => {
                super::idn::build_idn_payload(ctx, spec, payload_bytes)
            }
            _ => super::idn::build_idn_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iec101 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iec101(spec)) => {
                super::iec101::build_iec101_payload(ctx, spec, payload_bytes)
            }
            _ => super::iec101::build_iec101_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iec103 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iec103(spec)) => {
                super::iec103::build_iec103_payload(ctx, spec, payload_bytes)
            }
            _ => super::iec103::build_iec103_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iec61162450 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iec61162450(spec)) => {
                super::iec61162450::build_iec61162450_payload(ctx, spec, payload_bytes)
            }
            _ => super::iec61162450::build_iec61162450_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Ieee20305 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ieee20305(spec)) => {
                super::ieee20305::build_ieee20305_payload(ctx, spec, payload_bytes)
            }
            _ => super::ieee20305::build_ieee20305_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ieee802154 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ieee802154(spec)) => {
                super::ieee802154::build_ieee802154_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::ieee802154::build_ieee802154_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Iexdeep => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iexdeep(spec)) => {
                super::iexdeep::build_iexdeep_payload(ctx, spec, payload_bytes)
            }
            _ => super::iexdeep::build_iexdeep_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ifcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ifcp(spec)) => {
                super::ifcp::build_ifcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ifcp::build_ifcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ignite => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ignite(spec)) => {
                super::ignite::build_ignite_payload(ctx, spec, payload_bytes)
            }
            _ => super::ignite::build_ignite_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ilp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ilp(spec)) => {
                super::ilp::build_ilp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ilp::build_ilp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Influxline => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Influxline(spec)) => {
                super::influxline::build_influxline_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::influxline::build_influxline_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Initshutdown => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Initshutdown(spec)) => {
                super::initshutdown::build_initshutdown_payload(ctx, spec, payload_bytes)
            }
            _ => super::initshutdown::build_initshutdown_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Interlink => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Interlink(spec)) => {
                super::interlink::build_interlink_payload(ctx, spec, payload_bytes)
            }
            _ => super::interlink::build_interlink_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ipdc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ipdc(spec)) => {
                super::ipdc::build_ipdc_payload(ctx, spec, payload_bytes)
            }
            _ => super::ipdc::build_ipdc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ipdr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ipdr(spec)) => {
                super::ipdr::build_ipdr_payload(ctx, spec, payload_bytes)
            }
            _ => super::ipdr::build_ipdr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iperf2 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iperf2(spec)) => {
                super::iperf2::build_iperf2_payload(ctx, spec, payload_bytes)
            }
            _ => super::iperf2::build_iperf2_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iperf3 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iperf3(spec)) => {
                super::iperf3::build_iperf3_payload(ctx, spec, payload_bytes)
            }
            _ => super::iperf3::build_iperf3_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ipp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ipp(spec)) => {
                super::ipp::build_ipp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ipp::build_ipp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iprovclass => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iprovclass(spec)) => {
                super::iprovclass::build_iprovclass_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::iprovclass::build_iprovclass_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Ipvs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ipvs(spec)) => {
                super::ipvs::build_ipvs_payload(ctx, spec, payload_bytes)
            }
            _ => super::ipvs::build_ipvs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iremotewinspool => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iremotewinspool(spec)) => {
                super::iremotewinspool::build_iremotewinspool_payload(ctx, spec, payload_bytes)
            }
            _ => super::iremotewinspool::build_iremotewinspool_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Iremunknown => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iremunknown(spec)) => {
                super::iremunknown::build_iremunknown_payload(ctx, spec, payload_bytes)
            }
            _ => super::iremunknown::build_iremunknown_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Iremunknown2 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iremunknown2(spec)) => {
                super::iremunknown2::build_iremunknown2_payload(ctx, spec, payload_bytes)
            }
            _ => super::iremunknown2::build_iremunknown2_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Iso15118 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iso15118(spec)) => {
                super::iso15118::build_iso15118_payload(ctx, spec, payload_bytes)
            }
            _ => super::iso15118::build_iso15118_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iso8583 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iso8583(spec)) => {
                super::iso8583::build_iso8583_payload(ctx, spec, payload_bytes)
            }
            _ => super::iso8583::build_iso8583_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Isystemactivator => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Isystemactivator(spec)) => {
                super::isystemactivator::build_isystemactivator_payload(ctx, spec, payload_bytes)
            }
            _ => super::isystemactivator::build_isystemactivator_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Itypeinfo => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Itypeinfo(spec)) => {
                super::itypeinfo::build_itypeinfo_payload(ctx, spec, payload_bytes)
            }
            _ => super::itypeinfo::build_itypeinfo_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iua => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iua(spec)) => {
                super::iua::build_iua_payload(ctx, spec, payload_bytes)
            }
            _ => super::iua::build_iua_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iwarpmpa => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iwarpmpa(spec)) => {
                super::iwarpmpa::build_iwarpmpa_payload(ctx, spec, payload_bytes)
            }
            _ => super::iwarpmpa::build_iwarpmpa_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iwbem => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iwbem(spec)) => {
                super::iwbem::build_iwbem_payload(ctx, spec, payload_bytes)
            }
            _ => super::iwbem::build_iwbem_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iwbemcid => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iwbemcid(spec)) => {
                super::iwbemcid::build_iwbemcid_payload(ctx, spec, payload_bytes)
            }
            _ => super::iwbemcid::build_iwbemcid_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iwbemcidx => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iwbemcidx(spec)) => {
                super::iwbemcidx::build_iwbemcidx_payload(ctx, spec, payload_bytes)
            }
            _ => super::iwbemcidx::build_iwbemcidx_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Iwbemservices => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Iwbemservices(spec)) => {
                super::iwbemservices::build_iwbemservices_payload(ctx, spec, payload_bytes)
            }
            _ => super::iwbemservices::build_iwbemservices_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Jdwp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Jdwp(spec)) => {
                super::jdwp::build_jdwp_payload(ctx, spec, payload_bytes)
            }
            _ => super::jdwp::build_jdwp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Jgroups => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Jgroups(spec)) => {
                super::jgroups::build_jgroups_payload(ctx, spec, payload_bytes)
            }
            _ => super::jgroups::build_jgroups_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Jmap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Jmap(spec)) => {
                super::jmap::build_jmap_payload(ctx, spec, payload_bytes)
            }
            _ => super::jmap::build_jmap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Jsonrpc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Jsonrpc(spec)) => {
                super::jsonrpc::build_jsonrpc_payload(ctx, spec, payload_bytes)
            }
            _ => super::jsonrpc::build_jsonrpc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Jxta => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Jxta(spec)) => {
                super::jxta::build_jxta_payload(ctx, spec, payload_bytes)
            }
            _ => super::jxta::build_jxta_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Kdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Kdp(spec)) => {
                super::kdp::build_kdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::kdp::build_kdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Kdsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Kdsp(spec)) => {
                super::kdsp::build_kdsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::kdsp::build_kdsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Kermit => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Kermit(spec)) => {
                super::kermit::build_kermit_payload(ctx, spec, payload_bytes)
            }
            _ => super::kermit::build_kermit_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Kink => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Kink(spec)) => {
                super::kink::build_kink_payload(ctx, spec, payload_bytes)
            }
            _ => super::kink::build_kink_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Kismet => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Kismet(spec)) => {
                super::kismet::build_kismet_payload(ctx, spec, payload_bytes)
            }
            _ => super::kismet::build_kismet_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Klm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Klm(spec)) => {
                super::klm::build_klm_payload(ctx, spec, payload_bytes)
            }
            _ => super::klm::build_klm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Knet => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Knet(spec)) => {
                super::knet::build_knet_payload(ctx, spec, payload_bytes)
            }
            _ => super::knet::build_knet_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Krb4 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Krb4(spec)) => {
                super::krb4::build_krb4_payload(ctx, spec, payload_bytes)
            }
            _ => super::krb4::build_krb4_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Kt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Kt(spec)) => super::kt::build_kt_payload(ctx, spec, payload_bytes),
            _ => super::kt::build_kt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lapd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lapd(spec)) => {
                super::lapd::build_lapd_payload(ctx, spec, payload_bytes)
            }
            _ => super::lapd::build_lapd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lapdm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lapdm(spec)) => {
                super::lapdm::build_lapdm_payload(ctx, spec, payload_bytes)
            }
            _ => super::lapdm::build_lapdm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Laplink => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Laplink(spec)) => {
                super::laplink::build_laplink_payload(ctx, spec, payload_bytes)
            }
            _ => super::laplink::build_laplink_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lbmr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lbmr(spec)) => {
                super::lbmr::build_lbmr_payload(ctx, spec, payload_bytes)
            }
            _ => super::lbmr::build_lbmr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lbmsrs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lbmsrs(spec)) => {
                super::lbmsrs::build_lbmsrs_payload(ctx, spec, payload_bytes)
            }
            _ => super::lbmsrs::build_lbmsrs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lbtrm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lbtrm(spec)) => {
                super::lbtrm::build_lbtrm_payload(ctx, spec, payload_bytes)
            }
            _ => super::lbtrm::build_lbtrm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lbtru => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lbtru(spec)) => {
                super::lbtru::build_lbtru_payload(ctx, spec, payload_bytes)
            }
            _ => super::lbtru::build_lbtru_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lcsap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lcsap(spec)) => {
                super::lcsap::build_lcsap_payload(ctx, spec, payload_bytes)
            }
            _ => super::lcsap::build_lcsap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lct => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lct(spec)) => {
                super::lct::build_lct_payload(ctx, spec, payload_bytes)
            }
            _ => super::lct::build_lct_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lg8979 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lg8979(spec)) => {
                super::lg8979::build_lg8979_payload(ctx, spec, payload_bytes)
            }
            _ => super::lg8979::build_lg8979_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Li5g => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Li5g(spec)) => {
                super::li5g::build_li5g_payload(ctx, spec, payload_bytes)
            }
            _ => super::li5g::build_li5g_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Libp2p => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Libp2p(spec)) => {
                super::libp2p::build_libp2p_payload(ctx, spec, payload_bytes)
            }
            _ => super::libp2p::build_libp2p_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lifx => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lifx(spec)) => {
                super::lifx::build_lifx_payload(ctx, spec, payload_bytes)
            }
            _ => super::lifx::build_lifx_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Linxtcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Linxtcp(spec)) => {
                super::linxtcp::build_linxtcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::linxtcp::build_linxtcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Llrp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Llrp(spec)) => {
                super::llrp::build_llrp_payload(ctx, spec, payload_bytes)
            }
            _ => super::llrp::build_llrp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lls => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lls(spec)) => {
                super::lls::build_lls_payload(ctx, spec, payload_bytes)
            }
            _ => super::lls::build_lls_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lmp(spec)) => {
                super::lmp::build_lmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::lmp::build_lmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lmtp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lmtp(spec)) => {
                super::lmtp::build_lmtp_payload(ctx, spec, payload_bytes)
            }
            _ => super::lmtp::build_lmtp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Loki => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Loki(spec)) => {
                super::loki::build_loki_payload(ctx, spec, payload_bytes)
            }
            _ => super::loki::build_loki_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lorapktfwd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lorapktfwd(spec)) => {
                super::lorapktfwd::build_lorapktfwd_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::lorapktfwd::build_lorapktfwd_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Lpd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lpd(spec)) => {
                super::lpd::build_lpd_payload(ctx, spec, payload_bytes)
            }
            _ => super::lpd::build_lpd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lsarpc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lsarpc(spec)) => {
                super::lsarpc::build_lsarpc_payload(ctx, spec, payload_bytes)
            }
            _ => super::lsarpc::build_lsarpc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lsc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lsc(spec)) => {
                super::lsc::build_lsc_payload(ctx, spec, payload_bytes)
            }
            _ => super::lsc::build_lsc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lsd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lsd(spec)) => {
                super::lsd::build_lsd_payload(ctx, spec, payload_bytes)
            }
            _ => super::lsd::build_lsd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lsdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lsdp(spec)) => {
                super::lsdp::build_lsdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::lsdp::build_lsdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ltenas => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ltenas(spec)) => {
                super::ltenas::build_ltenas_payload(ctx, spec, payload_bytes)
            }
            _ => super::ltenas::build_ltenas_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lterrc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lterrc(spec)) => {
                super::lterrc::build_lterrc_payload(ctx, spec, payload_bytes)
            }
            _ => super::lterrc::build_lterrc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lterrcudp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lterrcudp(spec)) => {
                super::lterrcudp::build_lterrcudp_payload(ctx, spec, payload_bytes)
            }
            _ => super::lterrcudp::build_lterrcudp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ltp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ltp(spec)) => {
                super::ltp::build_ltp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ltp::build_ltp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lwapp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lwapp(spec)) => {
                super::lwapp::build_lwapp_payload(ctx, spec, payload_bytes)
            }
            _ => super::lwapp::build_lwapp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Lwres => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Lwres(spec)) => {
                super::lwres::build_lwres_payload(ctx, spec, payload_bytes)
            }
            _ => super::lwres::build_lwres_payload(ctx, &Default::default(), payload_bytes),
        }),
        _ => None,
    }
}
