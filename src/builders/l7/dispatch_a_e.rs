//! Alphabetical dispatch shard (`a`–`e`) for extended Layer 7 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Synthesizes payload bytes for Layer 7 protocols in this shard.
#[inline(never)]
pub(super) fn build_l7_a_e(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
) -> Option<Vec<u8>> {
    match stmt.protocol {
        Protocol::A11 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::A11(spec)) => {
                super::a11::build_a11_payload(ctx, spec, payload_bytes)
            }
            _ => super::a11::build_a11_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::A21 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::A21(spec)) => {
                super::a21::build_a21_payload(ctx, spec, payload_bytes)
            }
            _ => super::a21::build_a21_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::A2s => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::A2s(spec)) => {
                super::a2s::build_a2s_payload(ctx, spec, payload_bytes)
            }
            _ => super::a2s::build_a2s_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Acap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Acap(spec)) => {
                super::acap::build_acap_payload(ctx, spec, payload_bytes)
            }
            _ => super::acap::build_acap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Acdr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Acdr(spec)) => {
                super::acdr::build_acdr_payload(ctx, spec, payload_bytes)
            }
            _ => super::acdr::build_acdr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Acme => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Acme(spec)) => {
                super::acme::build_acme_payload(ctx, spec, payload_bytes)
            }
            _ => super::acme::build_acme_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Acn => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Acn(spec)) => {
                super::acn::build_acn_payload(ctx, spec, payload_bytes)
            }
            _ => super::acn::build_acn_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Acse => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Acse(spec)) => {
                super::acse::build_acse_payload(ctx, spec, payload_bytes)
            }
            _ => super::acse::build_acse_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Adb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Adb(spec)) => {
                super::adb::build_adb_payload(ctx, spec, payload_bytes)
            }
            _ => super::adb::build_adb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Adbcs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Adbcs(spec)) => {
                super::adbcs::build_adbcs_payload(ctx, spec, payload_bytes)
            }
            _ => super::adbcs::build_adbcs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Adwin => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Adwin(spec)) => {
                super::adwin::build_adwin_payload(ctx, spec, payload_bytes)
            }
            _ => super::adwin::build_adwin_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Aeron => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Aeron(spec)) => {
                super::aeron::build_aeron_payload(ctx, spec, payload_bytes)
            }
            _ => super::aeron::build_aeron_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Aerospike => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Aerospike(spec)) => {
                super::aerospike::build_aerospike_payload(ctx, spec, payload_bytes)
            }
            _ => super::aerospike::build_aerospike_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Afp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Afp(spec)) => {
                super::afp::build_afp_payload(ctx, spec, payload_bytes)
            }
            _ => super::afp::build_afp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Afs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Afs(spec)) => {
                super::afs::build_afs_payload(ctx, spec, payload_bytes)
            }
            _ => super::afs::build_afs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Aim => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Aim(spec)) => {
                super::aim::build_aim_payload(ctx, spec, payload_bytes)
            }
            _ => super::aim::build_aim_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ajns => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ajns(spec)) => {
                super::ajns::build_ajns_payload(ctx, spec, payload_bytes)
            }
            _ => super::ajns::build_ajns_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ajp13 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ajp13(spec)) => {
                super::ajp13::build_ajp13_payload(ctx, spec, payload_bytes)
            }
            _ => super::ajp13::build_ajp13_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Alc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Alc(spec)) => {
                super::alc::build_alc_payload(ctx, spec, payload_bytes)
            }
            _ => super::alc::build_alc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Amp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Amp(spec)) => {
                super::amp::build_amp_payload(ctx, spec, payload_bytes)
            }
            _ => super::amp::build_amp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Applemidi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Applemidi(spec)) => {
                super::applemidi::build_applemidi_payload(ctx, spec, payload_bytes)
            }
            _ => super::applemidi::build_applemidi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ardp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ardp(spec)) => {
                super::ardp::build_ardp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ardp::build_ardp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ardrone => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ardrone(spec)) => {
                super::ardrone::build_ardrone_payload(ctx, spec, payload_bytes)
            }
            _ => super::ardrone::build_ardrone_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Armagetronad => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Armagetronad(spec)) => {
                super::armagetronad::build_armagetronad_payload(ctx, spec, payload_bytes)
            }
            _ => super::armagetronad::build_armagetronad_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Artemis => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Artemis(spec)) => {
                super::artemis::build_artemis_payload(ctx, spec, payload_bytes)
            }
            _ => super::artemis::build_artemis_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Artnet => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Artnet(spec)) => {
                super::artnet::build_artnet_payload(ctx, spec, payload_bytes)
            }
            _ => super::artnet::build_artnet_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Arubaerm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Arubaerm(spec)) => {
                super::arubaerm::build_arubaerm_payload(ctx, spec, payload_bytes)
            }
            _ => super::arubaerm::build_arubaerm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ath => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ath(spec)) => {
                super::ath::build_ath_payload(ctx, spec, payload_bytes)
            }
            _ => super::ath::build_ath_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Atmtcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Atmtcp(spec)) => {
                super::atmtcp::build_atmtcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::atmtcp::build_atmtcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Atnbp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Atnbp(spec)) => {
                super::atnbp::build_atnbp_payload(ctx, spec, payload_bytes)
            }
            _ => super::atnbp::build_atnbp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Atsvc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Atsvc(spec)) => {
                super::atsvc::build_atsvc_payload(ctx, spec, payload_bytes)
            }
            _ => super::atsvc::build_atsvc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Autosarnm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Autosarnm(spec)) => {
                super::autosarnm::build_autosarnm_payload(ctx, spec, payload_bytes)
            }
            _ => super::autosarnm::build_autosarnm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ax4000 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ax4000(spec)) => {
                super::ax4000::build_ax4000_payload(ctx, spec, payload_bytes)
            }
            _ => super::ax4000::build_ax4000_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Banana => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Banana(spec)) => {
                super::banana::build_banana_payload(ctx, spec, payload_bytes)
            }
            _ => super::banana::build_banana_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Beanstalkd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Beanstalkd(spec)) => {
                super::beanstalkd::build_beanstalkd_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::beanstalkd::build_beanstalkd_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Beegfs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Beegfs(spec)) => {
                super::beegfs::build_beegfs_payload(ctx, spec, payload_bytes)
            }
            _ => super::beegfs::build_beegfs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Beep => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Beep(spec)) => {
                super::beep::build_beep_payload(ctx, spec, payload_bytes)
            }
            _ => super::beep::build_beep_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bfcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bfcp(spec)) => {
                super::bfcp::build_bfcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::bfcp::build_bfcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bicc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bicc(spec)) => {
                super::bicc::build_bicc_payload(ctx, spec, payload_bytes)
            }
            _ => super::bicc::build_bicc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bitcoin => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bitcoin(spec)) => {
                super::bitcoin::build_bitcoin_payload(ctx, spec, payload_bytes)
            }
            _ => super::bitcoin::build_bitcoin_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bjnp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bjnp(spec)) => {
                super::bjnp::build_bjnp_payload(ctx, spec, payload_bytes)
            }
            _ => super::bjnp::build_bjnp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bolt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bolt(spec)) => {
                super::bolt::build_bolt_payload(ctx, spec, payload_bytes)
            }
            _ => super::bolt::build_bolt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bootparams => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bootparams(spec)) => {
                super::bootparams::build_bootparams_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::bootparams::build_bootparams_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Bpv6 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bpv6(spec)) => {
                super::bpv6::build_bpv6_payload(ctx, spec, payload_bytes)
            }
            _ => super::bpv6::build_bpv6_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bpv7 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bpv7(spec)) => {
                super::bpv7::build_bpv7_payload(ctx, spec, payload_bytes)
            }
            _ => super::bpv7::build_bpv7_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Brp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Brp(spec)) => {
                super::brp::build_brp_payload(ctx, spec, payload_bytes)
            }
            _ => super::brp::build_brp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Btdht => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Btdht(spec)) => {
                super::btdht::build_btdht_payload(ctx, spec, payload_bytes)
            }
            _ => super::btdht::build_btdht_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bttracker => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bttracker(spec)) => {
                super::bttracker::build_bttracker_payload(ctx, spec, payload_bytes)
            }
            _ => super::bttracker::build_bttracker_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Btutp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Btutp(spec)) => {
                super::btutp::build_btutp_payload(ctx, spec, payload_bytes)
            }
            _ => super::btutp::build_btutp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Busmirroring => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Busmirroring(spec)) => {
                super::busmirroring::build_busmirroring_payload(ctx, spec, payload_bytes)
            }
            _ => super::busmirroring::build_busmirroring_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Bzr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bzr(spec)) => {
                super::bzr::build_bzr_payload(ctx, spec, payload_bytes)
            }
            _ => super::bzr::build_bzr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Caldav => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Caldav(spec)) => {
                super::caldav::build_caldav_payload(ctx, spec, payload_bytes)
            }
            _ => super::caldav::build_caldav_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Caneth => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Caneth(spec)) => {
                super::caneth::build_caneth_payload(ctx, spec, payload_bytes)
            }
            _ => super::caneth::build_caneth_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cannelloni => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cannelloni(spec)) => {
                super::cannelloni::build_cannelloni_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::cannelloni::build_cannelloni_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Capnp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Capnp(spec)) => {
                super::capnp::build_capnp_payload(ctx, spec, payload_bytes)
            }
            _ => super::capnp::build_capnp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Carddav => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Carddav(spec)) => {
                super::carddav::build_carddav_payload(ctx, spec, payload_bytes)
            }
            _ => super::carddav::build_carddav_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cast => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cast(spec)) => {
                super::cast::build_cast_payload(ctx, spec, payload_bytes)
            }
            _ => super::cast::build_cast_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cattp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cattp(spec)) => {
                super::cattp::build_cattp_payload(ctx, spec, payload_bytes)
            }
            _ => super::cattp::build_cattp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cboeboe => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cboeboe(spec)) => {
                super::cboeboe::build_cboeboe_payload(ctx, spec, payload_bytes)
            }
            _ => super::cboeboe::build_cboeboe_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cbsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cbsp(spec)) => {
                super::cbsp::build_cbsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::cbsp::build_cbsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ccsds => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ccsds(spec)) => {
                super::ccsds::build_ccsds_payload(ctx, spec, payload_bytes)
            }
            _ => super::ccsds::build_ccsds_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cdsclerk => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cdsclerk(spec)) => {
                super::cdsclerk::build_cdsclerk_payload(ctx, spec, payload_bytes)
            }
            _ => super::cdsclerk::build_cdsclerk_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cdssolicit => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cdssolicit(spec)) => {
                super::cdssolicit::build_cdssolicit_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::cdssolicit::build_cdssolicit_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Ceph => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ceph(spec)) => {
                super::ceph::build_ceph_payload(ctx, spec, payload_bytes)
            }
            _ => super::ceph::build_ceph_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cfdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cfdp(spec)) => {
                super::cfdp::build_cfdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::cfdp::build_cfdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Chargen => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Chargen(spec)) => {
                super::chargen::build_chargen_payload(ctx, spec, payload_bytes)
            }
            _ => super::chargen::build_chargen_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cia3093 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cia3093(spec)) => {
                super::cia3093::build_cia3093_payload(ctx, spec, payload_bytes)
            }
            _ => super::cia3093::build_cia3093_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cigi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cigi(spec)) => {
                super::cigi::build_cigi_payload(ctx, spec, payload_bytes)
            }
            _ => super::cigi::build_cigi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cimd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cimd(spec)) => {
                super::cimd::build_cimd_payload(ctx, spec, payload_bytes)
            }
            _ => super::cimd::build_cimd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cldap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cldap(spec)) => {
                super::cldap::build_cldap_payload(ctx, spec, payload_bytes)
            }
            _ => super::cldap::build_cldap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Clickhouse => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Clickhouse(spec)) => {
                super::clickhouse::build_clickhouse_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::clickhouse::build_clickhouse_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Clusapi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Clusapi(spec)) => {
                super::clusapi::build_clusapi_payload(ctx, spec, payload_bytes)
            }
            _ => super::clusapi::build_clusapi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cmip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cmip(spec)) => {
                super::cmip::build_cmip_payload(ctx, spec, payload_bytes)
            }
            _ => super::cmip::build_cmip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cmp(spec)) => {
                super::cmp::build_cmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::cmp::build_cmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cmpp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cmpp(spec)) => {
                super::cmpp::build_cmpp_payload(ctx, spec, payload_bytes)
            }
            _ => super::cmpp::build_cmpp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Compstatus => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Compstatus(spec)) => {
                super::compstatus::build_compstatus_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::compstatus::build_compstatus_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Comsat => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Comsat(spec)) => {
                super::comsat::build_comsat_payload(ctx, spec, payload_bytes)
            }
            _ => super::comsat::build_comsat_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Conv => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Conv(spec)) => {
                super::conv::build_conv_payload(ctx, spec, payload_bytes)
            }
            _ => super::conv::build_conv_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cops => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cops(spec)) => {
                super::cops::build_cops_payload(ctx, spec, payload_bytes)
            }
            _ => super::cops::build_cops_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Corosync => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Corosync(spec)) => {
                super::corosync::build_corosync_payload(ctx, spec, payload_bytes)
            }
            _ => super::corosync::build_corosync_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cotp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cotp(spec)) => {
                super::cotp::build_cotp_payload(ctx, spec, payload_bytes)
            }
            _ => super::cotp::build_cotp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Couchbase => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Couchbase(spec)) => {
                super::couchbase::build_couchbase_payload(ctx, spec, payload_bytes)
            }
            _ => super::couchbase::build_couchbase_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cp2179 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cp2179(spec)) => {
                super::cp2179::build_cp2179_payload(ctx, spec, payload_bytes)
            }
            _ => super::cp2179::build_cp2179_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Crl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Crl(spec)) => {
                super::crl::build_crl_payload(ctx, spec, payload_bytes)
            }
            _ => super::crl::build_crl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Csta => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Csta(spec)) => {
                super::csta::build_csta_payload(ctx, spec, payload_bytes)
            }
            _ => super::csta::build_csta_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ctdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ctdb(spec)) => {
                super::ctdb::build_ctdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::ctdb::build_ctdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cups => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cups(spec)) => {
                super::cups::build_cups_payload(ctx, spec, payload_bytes)
            }
            _ => super::cups::build_cups_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cvspserver => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cvspserver(spec)) => {
                super::cvspserver::build_cvspserver_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::cvspserver::build_cvspserver_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Cwids => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cwids(spec)) => {
                super::cwids::build_cwids_payload(ctx, spec, payload_bytes)
            }
            _ => super::cwids::build_cwids_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dap(spec)) => {
                super::dap::build_dap_payload(ctx, spec, payload_bytes)
            }
            _ => super::dap::build_dap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Daytime => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Daytime(spec)) => {
                super::daytime::build_daytime_payload(ctx, spec, payload_bytes)
            }
            _ => super::daytime::build_daytime_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dblsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dblsp(spec)) => {
                super::dblsp::build_dblsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::dblsp::build_dblsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dblspdisc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dblspdisc(spec)) => {
                super::dblspdisc::build_dblspdisc_payload(ctx, spec, payload_bytes)
            }
            _ => super::dblspdisc::build_dblspdisc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dbus => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dbus(spec)) => {
                super::dbus::build_dbus_payload(ctx, spec, payload_bytes)
            }
            _ => super::dbus::build_dbus_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dcc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dcc(spec)) => {
                super::dcc::build_dcc_payload(ctx, spec, payload_bytes)
            }
            _ => super::dcc::build_dcc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dcomoxid => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dcomoxid(spec)) => {
                super::dcomoxid::build_dcomoxid_payload(ctx, spec, payload_bytes)
            }
            _ => super::dcomoxid::build_dcomoxid_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ddtp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ddtp(spec)) => {
                super::ddtp::build_ddtp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ddtp::build_ddtp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dectmitelrfp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dectmitelrfp(spec)) => {
                super::dectmitelrfp::build_dectmitelrfp_payload(ctx, spec, payload_bytes)
            }
            _ => super::dectmitelrfp::build_dectmitelrfp_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Dectnr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dectnr(spec)) => {
                super::dectnr::build_dectnr_payload(ctx, spec, payload_bytes)
            }
            _ => super::dectnr::build_dectnr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Devp2p => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Devp2p(spec)) => {
                super::devp2p::build_devp2p_payload(ctx, spec, payload_bytes)
            }
            _ => super::devp2p::build_devp2p_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dhcpv6bulk => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dhcpv6bulk(spec)) => {
                super::dhcpv6bulk::build_dhcpv6bulk_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::dhcpv6bulk::build_dhcpv6bulk_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Dicom => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dicom(spec)) => {
                super::dicom::build_dicom_payload(ctx, spec, payload_bytes)
            }
            _ => super::dicom::build_dicom_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dictp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dictp(spec)) => {
                super::dictp::build_dictp_payload(ctx, spec, payload_bytes)
            }
            _ => super::dictp::build_dictp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dis => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dis(spec)) => {
                super::dis::build_dis_payload(ctx, spec, payload_bytes)
            }
            _ => super::dis::build_dis_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Discard => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Discard(spec)) => {
                super::discard::build_discard_payload(ctx, spec, payload_bytes)
            }
            _ => super::discard::build_discard_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Disp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Disp(spec)) => {
                super::disp::build_disp_payload(ctx, spec, payload_bytes)
            }
            _ => super::disp::build_disp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Distcc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Distcc(spec)) => {
                super::distcc::build_distcc_payload(ctx, spec, payload_bytes)
            }
            _ => super::distcc::build_distcc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Djiuav => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Djiuav(spec)) => {
                super::djiuav::build_djiuav_payload(ctx, spec, payload_bytes)
            }
            _ => super::djiuav::build_djiuav_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dlm3 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dlm3(spec)) => {
                super::dlm3::build_dlm3_payload(ctx, spec, payload_bytes)
            }
            _ => super::dlm3::build_dlm3_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dlsw => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dlsw(spec)) => {
                super::dlsw::build_dlsw_payload(ctx, spec, payload_bytes)
            }
            _ => super::dlsw::build_dlsw_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dlt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dlt(spec)) => {
                super::dlt::build_dlt_payload(ctx, spec, payload_bytes)
            }
            _ => super::dlt::build_dlt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dlt645 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dlt645(spec)) => {
                super::dlt645::build_dlt645_payload(ctx, spec, payload_bytes)
            }
            _ => super::dlt645::build_dlt645_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dmp(spec)) => {
                super::dmp::build_dmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::dmp::build_dmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dmrd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dmrd(spec)) => {
                super::dmrd::build_dmrd_payload(ctx, spec, payload_bytes)
            }
            _ => super::dmrd::build_dmrd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dnp3sa => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dnp3sa(spec)) => {
                super::dnp3sa::build_dnp3sa_payload(ctx, spec, payload_bytes)
            }
            _ => super::dnp3sa::build_dnp3sa_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dnscrypt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dnscrypt(spec)) => {
                super::dnscrypt::build_dnscrypt_payload(ctx, spec, payload_bytes)
            }
            _ => super::dnscrypt::build_dnscrypt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dnsserverrpc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dnsserverrpc(spec)) => {
                super::dnsserverrpc::build_dnsserverrpc_payload(ctx, spec, payload_bytes)
            }
            _ => super::dnsserverrpc::build_dnsserverrpc_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Dof => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dof(spec)) => {
                super::dof::build_dof_payload(ctx, spec, payload_bytes)
            }
            _ => super::dof::build_dof_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Doirp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Doirp(spec)) => {
                super::doirp::build_doirp_payload(ctx, spec, payload_bytes)
            }
            _ => super::doirp::build_doirp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dop => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dop(spec)) => {
                super::dop::build_dop_payload(ctx, spec, payload_bytes)
            }
            _ => super::dop::build_dop_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Doq => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Doq(spec)) => {
                super::doq::build_doq_payload(ctx, spec, payload_bytes)
            }
            _ => super::doq::build_doq_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dot => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dot(spec)) => {
                super::dot::build_dot_payload(ctx, spec, payload_bytes)
            }
            _ => super::dot::build_dot_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dpnet => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dpnet(spec)) => {
                super::dpnet::build_dpnet_payload(ctx, spec, payload_bytes)
            }
            _ => super::dpnet::build_dpnet_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dpp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dpp(spec)) => {
                super::dpp::build_dpp_payload(ctx, spec, payload_bytes)
            }
            _ => super::dpp::build_dpp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Drb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Drb(spec)) => {
                super::drb::build_drb_payload(ctx, spec, payload_bytes)
            }
            _ => super::drb::build_drb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Drsuapi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Drsuapi(spec)) => {
                super::drsuapi::build_drsuapi_payload(ctx, spec, payload_bytes)
            }
            _ => super::drsuapi::build_drsuapi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dsi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dsi(spec)) => {
                super::dsi::build_dsi_payload(ctx, spec, payload_bytes)
            }
            _ => super::dsi::build_dsi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dsmcc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dsmcc(spec)) => {
                super::dsmcc::build_dsmcc_payload(ctx, spec, payload_bytes)
            }
            _ => super::dsmcc::build_dsmcc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dsp(spec)) => {
                super::dsp::build_dsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::dsp::build_dsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dssetup => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dssetup(spec)) => {
                super::dssetup::build_dssetup_payload(ctx, spec, payload_bytes)
            }
            _ => super::dssetup::build_dssetup_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dstar => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dstar(spec)) => {
                super::dstar::build_dstar_payload(ctx, spec, payload_bytes)
            }
            _ => super::dstar::build_dstar_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dtcpip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dtcpip(spec)) => {
                super::dtcpip::build_dtcpip_payload(ctx, spec, payload_bytes)
            }
            _ => super::dtcpip::build_dtcpip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dtps => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dtps(spec)) => {
                super::dtps::build_dtps_payload(ctx, spec, payload_bytes)
            }
            _ => super::dtps::build_dtps_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dtpt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dtpt(spec)) => {
                super::dtpt::build_dtpt_payload(ctx, spec, payload_bytes)
            }
            _ => super::dtpt::build_dtpt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dua => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dua(spec)) => {
                super::dua::build_dua_payload(ctx, spec, payload_bytes)
            }
            _ => super::dua::build_dua_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dubbo => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dubbo(spec)) => {
                super::dubbo::build_dubbo_payload(ctx, spec, payload_bytes)
            }
            _ => super::dubbo::build_dubbo_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dvbipdc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dvbipdc(spec)) => {
                super::dvbipdc::build_dvbipdc_payload(ctx, spec, payload_bytes)
            }
            _ => super::dvbipdc::build_dvbipdc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Dvcs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Dvcs(spec)) => {
                super::dvcs::build_dvcs_payload(ctx, spec, payload_bytes)
            }
            _ => super::dvcs::build_dvcs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::E2ap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::E2ap(spec)) => {
                super::e2ap::build_e2ap_payload(ctx, spec, payload_bytes)
            }
            _ => super::e2ap::build_e2ap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Echonetlite => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Echonetlite(spec)) => {
                super::echonetlite::build_echonetlite_payload(ctx, spec, payload_bytes)
            }
            _ => super::echonetlite::build_echonetlite_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Echoproto => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Echoproto(spec)) => {
                super::echoproto::build_echoproto_payload(ctx, spec, payload_bytes)
            }
            _ => super::echoproto::build_echoproto_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ecmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ecmp(spec)) => {
                super::ecmp::build_ecmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ecmp::build_ecmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Edonkey => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Edonkey(spec)) => {
                super::edonkey::build_edonkey_payload(ctx, spec, payload_bytes)
            }
            _ => super::edonkey::build_edonkey_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Efsrpc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Efsrpc(spec)) => {
                super::efsrpc::build_efsrpc_payload(ctx, spec, payload_bytes)
            }
            _ => super::efsrpc::build_efsrpc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Egd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Egd(spec)) => {
                super::egd::build_egd_payload(ctx, spec, payload_bytes)
            }
            _ => super::egd::build_egd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ehs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ehs(spec)) => {
                super::ehs::build_ehs_payload(ctx, spec, payload_bytes)
            }
            _ => super::ehs::build_ehs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Elasticsearch => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Elasticsearch(spec)) => {
                super::elasticsearch::build_elasticsearch_payload(ctx, spec, payload_bytes)
            }
            _ => super::elasticsearch::build_elasticsearch_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Elcom => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Elcom(spec)) => {
                super::elcom::build_elcom_payload(ctx, spec, payload_bytes)
            }
            _ => super::elcom::build_elcom_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Emsmdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Emsmdb(spec)) => {
                super::emsmdb::build_emsmdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::emsmdb::build_emsmdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Enrp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Enrp(spec)) => {
                super::enrp::build_enrp_payload(ctx, spec, payload_bytes)
            }
            _ => super::enrp::build_enrp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Enttec => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Enttec(spec)) => {
                super::enttec::build_enttec_payload(ctx, spec, payload_bytes)
            }
            _ => super::enttec::build_enttec_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Epicsca => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Epicsca(spec)) => {
                super::epicsca::build_epicsca_payload(ctx, spec, payload_bytes)
            }
            _ => super::epicsca::build_epicsca_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Epm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Epm(spec)) => {
                super::epm::build_epm_payload(ctx, spec, payload_bytes)
            }
            _ => super::epm::build_epm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Epm4 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Epm4(spec)) => {
                super::epm4::build_epm4_payload(ctx, spec, payload_bytes)
            }
            _ => super::epm4::build_epm4_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Epmd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Epmd(spec)) => {
                super::epmd::build_epmd_payload(ctx, spec, payload_bytes)
            }
            _ => super::epmd::build_epmd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Erldp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Erldp(spec)) => {
                super::erldp::build_erldp_payload(ctx, spec, payload_bytes)
            }
            _ => super::erldp::build_erldp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Erspanmarker => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Erspanmarker(spec)) => {
                super::erspanmarker::build_erspanmarker_payload(ctx, spec, payload_bytes)
            }
            _ => super::erspanmarker::build_erspanmarker_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Escpos => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Escpos(spec)) => {
                super::escpos::build_escpos_payload(ctx, spec, payload_bytes)
            }
            _ => super::escpos::build_escpos_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Esio => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Esio(spec)) => {
                super::esio::build_esio_payload(ctx, spec, payload_bytes)
            }
            _ => super::esio::build_esio_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Est => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Est(spec)) => {
                super::est::build_est_payload(ctx, spec, payload_bytes)
            }
            _ => super::est::build_est_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Etch => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Etch(spec)) => {
                super::etch::build_etch_payload(ctx, spec, payload_bytes)
            }
            _ => super::etch::build_etch_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ethdiscv4 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ethdiscv4(spec)) => {
                super::ethdiscv4::build_ethdiscv4_payload(ctx, spec, payload_bytes)
            }
            _ => super::ethdiscv4::build_ethdiscv4_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ethdiscv5 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ethdiscv5(spec)) => {
                super::ethdiscv5::build_ethdiscv5_payload(ctx, spec, payload_bytes)
            }
            _ => super::ethdiscv5::build_ethdiscv5_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Eventlog => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Eventlog(spec)) => {
                super::eventlog::build_eventlog_payload(ctx, spec, payload_bytes)
            }
            _ => super::eventlog::build_eventlog_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Eventlog6 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Eventlog6(spec)) => {
                super::eventlog6::build_eventlog6_payload(ctx, spec, payload_bytes)
            }
            _ => super::eventlog6::build_eventlog6_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Bhttp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Bhttp(spec)) => {
                super::bhttp::build_bhttp_payload(ctx, spec, payload_bytes)
            }
            _ => super::bhttp::build_bhttp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Edhoc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Edhoc(spec)) => {
                super::edhoc::build_edhoc_payload(ctx, spec, payload_bytes)
            }
            _ => super::edhoc::build_edhoc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Cose => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Cose(spec)) => {
                super::cose::build_cose_payload(ctx, spec, payload_bytes)
            }
            _ => super::cose::build_cose_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Derp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Derp(spec)) => {
                super::derp::build_derp_payload(ctx, spec, payload_bytes)
            }
            _ => super::derp::build_derp_payload(ctx, &Default::default(), payload_bytes),
        }),
        _ => None,
    }
}
