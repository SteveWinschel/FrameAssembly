//! Alphabetical dispatch shard (`s`–`z`) for extended Layer 7 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Synthesizes payload bytes for Layer 7 protocols in this shard.
#[inline(never)]
pub(super) fn build_l7_s_z(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
) -> Option<Vec<u8>> {
    match stmt.protocol {
        Protocol::S101 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::S101(spec)) => {
                super::s101::build_s101_payload(ctx, spec, payload_bytes)
            }
            _ => super::s101::build_s101_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::S5066sis => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::S5066sis(spec)) => {
                super::s5066sis::build_s5066sis_payload(ctx, spec, payload_bytes)
            }
            _ => super::s5066sis::build_s5066sis_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sabp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sabp(spec)) => {
                super::sabp::build_sabp_payload(ctx, spec, payload_bytes)
            }
            _ => super::sabp::build_sabp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sadmind => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sadmind(spec)) => {
                super::sadmind::build_sadmind_payload(ctx, spec, payload_bytes)
            }
            _ => super::sadmind::build_sadmind_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sametime => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sametime(spec)) => {
                super::sametime::build_sametime_payload(ctx, spec, payload_bytes)
            }
            _ => super::sametime::build_sametime_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Samr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Samr(spec)) => {
                super::samr::build_samr_payload(ctx, spec, payload_bytes)
            }
            _ => super::samr::build_samr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sane => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sane(spec)) => {
                super::sane::build_sane_payload(ctx, spec, payload_bytes)
            }
            _ => super::sane::build_sane_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sap(spec)) => {
                super::sap::build_sap_payload(ctx, spec, payload_bytes)
            }
            _ => super::sap::build_sap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sapdiag => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sapdiag(spec)) => {
                super::sapdiag::build_sapdiag_payload(ctx, spec, payload_bytes)
            }
            _ => super::sapdiag::build_sapdiag_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Saphdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Saphdb(spec)) => {
                super::saphdb::build_saphdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::saphdb::build_saphdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sapigs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sapigs(spec)) => {
                super::sapigs::build_sapigs_payload(ctx, spec, payload_bytes)
            }
            _ => super::sapigs::build_sapigs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sapni => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sapni(spec)) => {
                super::sapni::build_sapni_payload(ctx, spec, payload_bytes)
            }
            _ => super::sapni::build_sapni_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Saprfc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Saprfc(spec)) => {
                super::saprfc::build_saprfc_payload(ctx, spec, payload_bytes)
            }
            _ => super::saprfc::build_saprfc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sbcap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sbcap(spec)) => {
                super::sbcap::build_sbcap_payload(ctx, spec, payload_bytes)
            }
            _ => super::sbcap::build_sbcap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sbus => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sbus(spec)) => {
                super::sbus::build_sbus_payload(ctx, spec, payload_bytes)
            }
            _ => super::sbus::build_sbus_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Scep => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Scep(spec)) => {
                super::scep::build_scep_payload(ctx, spec, payload_bytes)
            }
            _ => super::scep::build_scep_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Scim => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Scim(spec)) => {
                super::scim::build_scim_payload(ctx, spec, payload_bytes)
            }
            _ => super::scim::build_scim_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Scop => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Scop(spec)) => {
                super::scop::build_scop_payload(ctx, spec, payload_bytes)
            }
            _ => super::scop::build_scop_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Scvp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Scvp(spec)) => {
                super::scvp::build_scvp_payload(ctx, spec, payload_bytes)
            }
            _ => super::scvp::build_scvp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Scylla => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Scylla(spec)) => {
                super::scylla::build_scylla_payload(ctx, spec, payload_bytes)
            }
            _ => super::scylla::build_scylla_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sebek => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sebek(spec)) => {
                super::sebek::build_sebek_payload(ctx, spec, payload_bytes)
            }
            _ => super::sebek::build_sebek_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Seedlink => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Seedlink(spec)) => {
                super::seedlink::build_seedlink_payload(ctx, spec, payload_bytes)
            }
            _ => super::seedlink::build_seedlink_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Selfm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Selfm(spec)) => {
                super::selfm::build_selfm_payload(ctx, spec, payload_bytes)
            }
            _ => super::selfm::build_selfm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Serf => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Serf(spec)) => {
                super::serf::build_serf_payload(ctx, spec, payload_bytes)
            }
            _ => super::serf::build_serf_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sgimount => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sgimount(spec)) => {
                super::sgimount::build_sgimount_payload(ctx, spec, payload_bytes)
            }
            _ => super::sgimount::build_sgimount_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sgsap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sgsap(spec)) => {
                super::sgsap::build_sgsap_payload(ctx, spec, payload_bytes)
            }
            _ => super::sgsap::build_sgsap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sickcolaa => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sickcolaa(spec)) => {
                super::sickcolaa::build_sickcolaa_payload(ctx, spec, payload_bytes)
            }
            _ => super::sickcolaa::build_sickcolaa_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sickcolab => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sickcolab(spec)) => {
                super::sickcolab::build_sickcolab_payload(ctx, spec, payload_bytes)
            }
            _ => super::sickcolab::build_sickcolab_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sieve => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sieve(spec)) => {
                super::sieve::build_sieve_payload(ctx, spec, payload_bytes)
            }
            _ => super::sieve::build_sieve_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sigcomp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sigcomp(spec)) => {
                super::sigcomp::build_sigcomp_payload(ctx, spec, payload_bytes)
            }
            _ => super::sigcomp::build_sigcomp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Simple => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Simple(spec)) => {
                super::simple::build_simple_payload(ctx, spec, payload_bytes)
            }
            _ => super::simple::build_simple_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Simulcrypt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Simulcrypt(spec)) => {
                super::simulcrypt::build_simulcrypt_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::simulcrypt::build_simulcrypt_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Sixlowpan => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sixlowpan(spec)) => {
                super::sixlowpan::build_sixlowpan_payload(ctx, spec, payload_bytes)
            }
            _ => super::sixlowpan::build_sixlowpan_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Skype => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Skype(spec)) => {
                super::skype::build_skype_payload(ctx, spec, payload_bytes)
            }
            _ => super::skype::build_skype_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Slimp3 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Slimp3(spec)) => {
                super::slimp3::build_slimp3_payload(ctx, spec, payload_bytes)
            }
            _ => super::slimp3::build_slimp3_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Slsk => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Slsk(spec)) => {
                super::slsk::build_slsk_payload(ctx, spec, payload_bytes)
            }
            _ => super::slsk::build_slsk_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Slurm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Slurm(spec)) => {
                super::slurm::build_slurm_payload(ctx, spec, payload_bytes)
            }
            _ => super::slurm::build_slurm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sml => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sml(spec)) => {
                super::sml::build_sml_payload(ctx, spec, payload_bytes)
            }
            _ => super::sml::build_sml_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Smux => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Smux(spec)) => {
                super::smux::build_smux_payload(ctx, spec, payload_bytes)
            }
            _ => super::smux::build_smux_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Snpp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Snpp(spec)) => {
                super::snpp::build_snpp_payload(ctx, spec, payload_bytes)
            }
            _ => super::snpp::build_snpp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Soap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Soap(spec)) => {
                super::soap::build_soap_payload(ctx, spec, payload_bytes)
            }
            _ => super::soap::build_soap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Socketcand => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Socketcand(spec)) => {
                super::socketcand::build_socketcand_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::socketcand::build_socketcand_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Solr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Solr(spec)) => {
                super::solr::build_solr_payload(ctx, spec, payload_bytes)
            }
            _ => super::solr::build_solr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Soupbintcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Soupbintcp(spec)) => {
                super::soupbintcp::build_soupbintcp_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::soupbintcp::build_soupbintcp_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Spartan => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Spartan(spec)) => {
                super::spartan::build_spartan_payload(ctx, spec, payload_bytes)
            }
            _ => super::spartan::build_spartan_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Spdy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Spdy(spec)) => {
                super::spdy::build_spdy_payload(ctx, spec, payload_bytes)
            }
            _ => super::spdy::build_spdy_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Spice => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Spice(spec)) => {
                super::spice::build_spice_payload(ctx, spec, payload_bytes)
            }
            _ => super::spice::build_spice_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Spoolss => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Spoolss(spec)) => {
                super::spoolss::build_spoolss_payload(ctx, spec, payload_bytes)
            }
            _ => super::spoolss::build_spoolss_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Spray => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Spray(spec)) => {
                super::spray::build_spray_payload(ctx, spec, payload_bytes)
            }
            _ => super::spray::build_spray_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sprt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sprt(spec)) => {
                super::sprt::build_sprt_payload(ctx, spec, payload_bytes)
            }
            _ => super::sprt::build_sprt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Srtcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Srtcp(spec)) => {
                super::srtcp::build_srtcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::srtcp::build_srtcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Srvsvc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Srvsvc(spec)) => {
                super::srvsvc::build_srvsvc_payload(ctx, spec, payload_bytes)
            }
            _ => super::srvsvc::build_srvsvc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sscop => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sscop(spec)) => {
                super::sscop::build_sscop_payload(ctx, spec, payload_bytes)
            }
            _ => super::sscop::build_sscop_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Statnotify => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Statnotify(spec)) => {
                super::statnotify::build_statnotify_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::statnotify::build_statnotify_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Statsd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Statsd(spec)) => {
                super::statsd::build_statsd_payload(ctx, spec, payload_bytes)
            }
            _ => super::statsd::build_statsd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Steamihsdiscovery => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Steamihsdiscovery(spec)) => {
                super::steamihsdiscovery::build_steamihsdiscovery_payload(ctx, spec, payload_bytes)
            }
            _ => super::steamihsdiscovery::build_steamihsdiscovery_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Stomp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Stomp(spec)) => {
                super::stomp::build_stomp_payload(ctx, spec, payload_bytes)
            }
            _ => super::stomp::build_stomp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Stratumv1 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Stratumv1(spec)) => {
                super::stratumv1::build_stratumv1_payload(ctx, spec, payload_bytes)
            }
            _ => super::stratumv1::build_stratumv1_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sua => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sua(spec)) => {
                super::sua::build_sua_payload(ctx, spec, payload_bytes)
            }
            _ => super::sua::build_sua_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Svcctl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Svcctl(spec)) => {
                super::svcctl::build_svcctl_payload(ctx, spec, payload_bytes)
            }
            _ => super::svcctl::build_svcctl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Syncthing => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Syncthing(spec)) => {
                super::syncthing::build_syncthing_payload(ctx, spec, payload_bytes)
            }
            _ => super::syncthing::build_syncthing_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Synergy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Synergy(spec)) => {
                super::synergy::build_synergy_payload(ctx, spec, payload_bytes)
            }
            _ => super::synergy::build_synergy_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Syslogtls => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Syslogtls(spec)) => {
                super::syslogtls::build_syslogtls_payload(ctx, spec, payload_bytes)
            }
            _ => super::syslogtls::build_syslogtls_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Systat => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Systat(spec)) => {
                super::systat::build_systat_payload(ctx, spec, payload_bytes)
            }
            _ => super::systat::build_systat_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::T124 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::T124(spec)) => {
                super::t124::build_t124_payload(ctx, spec, payload_bytes)
            }
            _ => super::t124::build_t124_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::T125 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::T125(spec)) => {
                super::t125::build_t125_payload(ctx, spec, payload_bytes)
            }
            _ => super::t125::build_t125_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tacacsudp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tacacsudp(spec)) => {
                super::tacacsudp::build_tacacsudp_payload(ctx, spec, payload_bytes)
            }
            _ => super::tacacsudp::build_tacacsudp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tali => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tali(spec)) => {
                super::tali::build_tali_payload(ctx, spec, payload_bytes)
            }
            _ => super::tali::build_tali_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Talk => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Talk(spec)) => {
                super::talk::build_talk_payload(ctx, spec, payload_bytes)
            }
            _ => super::talk::build_talk_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tapa => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tapa(spec)) => {
                super::tapa::build_tapa_payload(ctx, spec, payload_bytes)
            }
            _ => super::tapa::build_tapa_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tapi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tapi(spec)) => {
                super::tapi::build_tapi_payload(ctx, spec, payload_bytes)
            }
            _ => super::tapi::build_tapi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tarantool => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tarantool(spec)) => {
                super::tarantool::build_tarantool_payload(ctx, spec, payload_bytes)
            }
            _ => super::tarantool::build_tarantool_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tcpcl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tcpcl(spec)) => {
                super::tcpcl::build_tcpcl_payload(ctx, spec, payload_bytes)
            }
            _ => super::tcpcl::build_tcpcl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tcpros => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tcpros(spec)) => {
                super::tcpros::build_tcpros_payload(ctx, spec, payload_bytes)
            }
            _ => super::tcpros::build_tcpros_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tetra => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tetra(spec)) => {
                super::tetra::build_tetra_payload(ctx, spec, payload_bytes)
            }
            _ => super::tetra::build_tetra_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tfp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tfp(spec)) => {
                super::tfp::build_tfp_payload(ctx, spec, payload_bytes)
            }
            _ => super::tfp::build_tfp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Thrift => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Thrift(spec)) => {
                super::thrift::build_thrift_payload(ctx, spec, payload_bytes)
            }
            _ => super::thrift::build_thrift_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tibia => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tibia(spec)) => {
                super::tibia::build_tibia_payload(ctx, spec, payload_bytes)
            }
            _ => super::tibia::build_tibia_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Timeproto => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Timeproto(spec)) => {
                super::timeproto::build_timeproto_payload(ctx, spec, payload_bytes)
            }
            _ => super::timeproto::build_timeproto_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tipc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tipc(spec)) => {
                super::tipc::build_tipc_payload(ctx, spec, payload_bytes)
            }
            _ => super::tipc::build_tipc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tivoconnect => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tivoconnect(spec)) => {
                super::tivoconnect::build_tivoconnect_payload(ctx, spec, payload_bytes)
            }
            _ => super::tivoconnect::build_tivoconnect_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Tor => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tor(spec)) => {
                super::tor::build_tor_payload(ctx, spec, payload_bytes)
            }
            _ => super::tor::build_tor_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tpcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tpcp(spec)) => {
                super::tpcp::build_tpcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::tpcp::build_tpcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tpkt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tpkt(spec)) => {
                super::tpkt::build_tpkt_payload(ctx, spec, payload_bytes)
            }
            _ => super::tpkt::build_tpkt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tplinksmarthome => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tplinksmarthome(spec)) => {
                super::tplinksmarthome::build_tplinksmarthome_payload(ctx, spec, payload_bytes)
            }
            _ => super::tplinksmarthome::build_tplinksmarthome_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Tpm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tpm(spec)) => {
                super::tpm::build_tpm_payload(ctx, spec, payload_bytes)
            }
            _ => super::tpm::build_tpm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Trdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Trdp(spec)) => {
                super::trdp::build_trdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::trdp::build_trdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Trel => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Trel(spec)) => {
                super::trel::build_trel_payload(ctx, spec, payload_bytes)
            }
            _ => super::trel::build_trel_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Trksvr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Trksvr(spec)) => {
                super::trksvr::build_trksvr_payload(ctx, spec, payload_bytes)
            }
            _ => super::trksvr::build_trksvr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ts2 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ts2(spec)) => {
                super::ts2::build_ts2_payload(ctx, spec, payload_bytes)
            }
            _ => super::ts2::build_ts2_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tsch => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tsch(spec)) => {
                super::tsch::build_tsch_payload(ctx, spec, payload_bytes)
            }
            _ => super::tsch::build_tsch_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tsdisco => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tsdisco(spec)) => {
                super::tsdisco::build_tsdisco_payload(ctx, spec, payload_bytes)
            }
            _ => super::tsdisco::build_tsdisco_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tsdns => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tsdns(spec)) => {
                super::tsdns::build_tsdns_payload(ctx, spec, payload_bytes)
            }
            _ => super::tsdns::build_tsdns_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tsp(spec)) => {
                super::tsp::build_tsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::tsp::build_tsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Turnchannel => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Turnchannel(spec)) => {
                super::turnchannel::build_turnchannel_payload(ctx, spec, payload_bytes)
            }
            _ => super::turnchannel::build_turnchannel_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Tuxedo => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tuxedo(spec)) => {
                super::tuxedo::build_tuxedo_payload(ctx, spec, payload_bytes)
            }
            _ => super::tuxedo::build_tuxedo_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Tzsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Tzsp(spec)) => {
                super::tzsp::build_tzsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::tzsp::build_tzsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Uaudp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Uaudp(spec)) => {
                super::uaudp::build_uaudp_payload(ctx, spec, payload_bytes)
            }
            _ => super::uaudp::build_uaudp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ubdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ubdp(spec)) => {
                super::ubdp::build_ubdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ubdp::build_ubdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ucp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ucp(spec)) => {
                super::ucp::build_ucp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ucp::build_ucp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Udt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Udt(spec)) => {
                super::udt::build_udt_payload(ctx, spec, payload_bytes)
            }
            _ => super::udt::build_udt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Uftp4 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Uftp4(spec)) => {
                super::uftp4::build_uftp4_payload(ctx, spec, payload_bytes)
            }
            _ => super::uftp4::build_uftp4_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Uftp5 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Uftp5(spec)) => {
                super::uftp5::build_uftp5_payload(ctx, spec, payload_bytes)
            }
            _ => super::uftp5::build_uftp5_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Uhd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Uhd(spec)) => {
                super::uhd::build_uhd_payload(ctx, spec, payload_bytes)
            }
            _ => super::uhd::build_uhd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ulp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ulp(spec)) => {
                super::ulp::build_ulp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ulp::build_ulp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Uma => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Uma(spec)) => {
                super::uma::build_uma_payload(ctx, spec, payload_bytes)
            }
            _ => super::uma::build_uma_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Umtsrrc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Umtsrrc(spec)) => {
                super::umtsrrc::build_umtsrrc_payload(ctx, spec, payload_bytes)
            }
            _ => super::umtsrrc::build_umtsrrc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Unistim => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Unistim(spec)) => {
                super::unistim::build_unistim_payload(ctx, spec, payload_bytes)
            }
            _ => super::unistim::build_unistim_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Usbip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Usbip(spec)) => {
                super::usbip::build_usbip_payload(ctx, spec, payload_bytes)
            }
            _ => super::usbip::build_usbip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Userlog => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Userlog(spec)) => {
                super::userlog::build_userlog_payload(ctx, spec, payload_bytes)
            }
            _ => super::userlog::build_userlog_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Uucp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Uucp(spec)) => {
                super::uucp::build_uucp_payload(ctx, spec, payload_bytes)
            }
            _ => super::uucp::build_uucp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::V5ua => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::V5ua(spec)) => {
                super::v5ua::build_v5ua_payload(ctx, spec, payload_bytes)
            }
            _ => super::v5ua::build_v5ua_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vban => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vban(spec)) => {
                super::vban::build_vban_payload(ctx, spec, payload_bytes)
            }
            _ => super::vban::build_vban_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vicp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vicp(spec)) => {
                super::vicp::build_vicp_payload(ctx, spec, payload_bytes)
            }
            _ => super::vicp::build_vicp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vmwarehb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vmwarehb(spec)) => {
                super::vmwarehb::build_vmwarehb_payload(ctx, spec, payload_bytes)
            }
            _ => super::vmwarehb::build_vmwarehb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vrt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vrt(spec)) => {
                super::vrt::build_vrt_payload(ctx, spec, payload_bytes)
            }
            _ => super::vrt::build_vrt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vsip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vsip(spec)) => {
                super::vsip::build_vsip_payload(ctx, spec, payload_bytes)
            }
            _ => super::vsip::build_vsip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vsomeip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vsomeip(spec)) => {
                super::vsomeip::build_vsomeip_payload(ctx, spec, payload_bytes)
            }
            _ => super::vsomeip::build_vsomeip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vxi11async => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vxi11async(spec)) => {
                super::vxi11async::build_vxi11async_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::vxi11async::build_vxi11async_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Vxi11core => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vxi11core(spec)) => {
                super::vxi11core::build_vxi11core_payload(ctx, spec, payload_bytes)
            }
            _ => super::vxi11core::build_vxi11core_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Vxi11intr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Vxi11intr(spec)) => {
                super::vxi11intr::build_vxi11intr_payload(ctx, spec, payload_bytes)
            }
            _ => super::vxi11intr::build_vxi11intr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::W1ap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::W1ap(spec)) => {
                super::w1ap::build_w1ap_payload(ctx, spec, payload_bytes)
            }
            _ => super::w1ap::build_w1ap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wassp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wassp(spec)) => {
                super::wassp::build_wassp_payload(ctx, spec, payload_bytes)
            }
            _ => super::wassp::build_wassp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Webdav => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Webdav(spec)) => {
                super::webdav::build_webdav_payload(ctx, spec, payload_bytes)
            }
            _ => super::webdav::build_webdav_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Who => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Who(spec)) => {
                super::who::build_who_payload(ctx, spec, payload_bytes)
            }
            _ => super::who::build_who_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wimaxasncp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wimaxasncp(spec)) => {
                super::wimaxasncp::build_wimaxasncp_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::wimaxasncp::build_wimaxasncp_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Wimaxmacphy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wimaxmacphy(spec)) => {
                super::wimaxmacphy::build_wimaxmacphy_payload(ctx, spec, payload_bytes)
            }
            _ => super::wimaxmacphy::build_wimaxmacphy_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Winreg => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Winreg(spec)) => {
                super::winreg::build_winreg_payload(ctx, spec, payload_bytes)
            }
            _ => super::winreg::build_winreg_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Winsrepl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Winsrepl(spec)) => {
                super::winsrepl::build_winsrepl_payload(ctx, spec, payload_bytes)
            }
            _ => super::winsrepl::build_winsrepl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Witness => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Witness(spec)) => {
                super::witness::build_witness_payload(ctx, spec, payload_bytes)
            }
            _ => super::witness::build_witness_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wkssvc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wkssvc(spec)) => {
                super::wkssvc::build_wkssvc_payload(ctx, spec, payload_bytes)
            }
            _ => super::wkssvc::build_wkssvc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wlan => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wlan(spec)) => {
                super::wlan::build_wlan_payload(ctx, spec, payload_bytes)
            }
            _ => super::wlan::build_wlan_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wow => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wow(spec)) => {
                super::wow::build_wow_payload(ctx, spec, payload_bytes)
            }
            _ => super::wow::build_wow_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wsp(spec)) => {
                super::wsp::build_wsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::wsp::build_wsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wtls => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wtls(spec)) => {
                super::wtls::build_wtls_payload(ctx, spec, payload_bytes)
            }
            _ => super::wtls::build_wtls_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Wtp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Wtp(spec)) => {
                super::wtp::build_wtp_payload(ctx, spec, payload_bytes)
            }
            _ => super::wtp::build_wtp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::X11 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::X11(spec)) => {
                super::x11::build_x11_payload(ctx, spec, payload_bytes)
            }
            _ => super::x11::build_x11_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::X400p1 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::X400p1(spec)) => {
                super::x400p1::build_x400p1_payload(ctx, spec, payload_bytes)
            }
            _ => super::x400p1::build_x400p1_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::X400p22 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::X400p22(spec)) => {
                super::x400p22::build_x400p22_payload(ctx, spec, payload_bytes)
            }
            _ => super::x400p22::build_x400p22_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::X400p3 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::X400p3(spec)) => {
                super::x400p3::build_x400p3_payload(ctx, spec, payload_bytes)
            }
            _ => super::x400p3::build_x400p3_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::X400p7 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::X400p7(spec)) => {
                super::x400p7::build_x400p7_payload(ctx, spec, payload_bytes)
            }
            _ => super::x400p7::build_x400p7_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xdmcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xdmcp(spec)) => {
                super::xdmcp::build_xdmcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::xdmcp::build_xdmcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xmcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xmcp(spec)) => {
                super::xmcp::build_xmcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::xmcp::build_xmcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xmlrpc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xmlrpc(spec)) => {
                super::xmlrpc::build_xmlrpc_payload(ctx, spec, payload_bytes)
            }
            _ => super::xmlrpc::build_xmlrpc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xmpp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xmpp(spec)) => {
                super::xmpp::build_xmpp_payload(ctx, spec, payload_bytes)
            }
            _ => super::xmpp::build_xmpp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xot => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xot(spec)) => {
                super::xot::build_xot_payload(ctx, spec, payload_bytes)
            }
            _ => super::xot::build_xot_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xti => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xti(spec)) => {
                super::xti::build_xti_payload(ctx, spec, payload_bytes)
            }
            _ => super::xti::build_xti_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xyplex => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xyplex(spec)) => {
                super::xyplex::build_xyplex_payload(ctx, spec, payload_bytes)
            }
            _ => super::xyplex::build_xyplex_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Yami => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Yami(spec)) => {
                super::yami::build_yami_payload(ctx, spec, payload_bytes)
            }
            _ => super::yami::build_yami_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ymsg => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ymsg(spec)) => {
                super::ymsg::build_ymsg_payload(ctx, spec, payload_bytes)
            }
            _ => super::ymsg::build_ymsg_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ypbind => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ypbind(spec)) => {
                super::ypbind::build_ypbind_payload(ctx, spec, payload_bytes)
            }
            _ => super::ypbind::build_ypbind_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Yppasswd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Yppasswd(spec)) => {
                super::yppasswd::build_yppasswd_payload(ctx, spec, payload_bytes)
            }
            _ => super::yppasswd::build_yppasswd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ypserv => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ypserv(spec)) => {
                super::ypserv::build_ypserv_payload(ctx, spec, payload_bytes)
            }
            _ => super::ypserv::build_ypserv_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ypxfr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ypxfr(spec)) => {
                super::ypxfr::build_ypxfr_payload(ctx, spec, payload_bytes)
            }
            _ => super::ypxfr::build_ypxfr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Z21 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Z21(spec)) => {
                super::z21::build_z21_payload(ctx, spec, payload_bytes)
            }
            _ => super::z21::build_z21_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Z3950 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Z3950(spec)) => {
                super::z3950::build_z3950_payload(ctx, spec, payload_bytes)
            }
            _ => super::z3950::build_z3950_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zbeeaps => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zbeeaps(spec)) => {
                super::zbeeaps::build_zbeeaps_payload(ctx, spec, payload_bytes)
            }
            _ => super::zbeeaps::build_zbeeaps_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zbeebeacon => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zbeebeacon(spec)) => {
                super::zbeebeacon::build_zbeebeacon_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::zbeebeacon::build_zbeebeacon_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Zbeegp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zbeegp(spec)) => {
                super::zbeegp::build_zbeegp_payload(ctx, spec, payload_bytes)
            }
            _ => super::zbeegp::build_zbeegp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zbeenwk => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zbeenwk(spec)) => {
                super::zbeenwk::build_zbeenwk_payload(ctx, spec, payload_bytes)
            }
            _ => super::zbeenwk::build_zbeenwk_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zbeezcl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zbeezcl(spec)) => {
                super::zbeezcl::build_zbeezcl_payload(ctx, spec, payload_bytes)
            }
            _ => super::zbeezcl::build_zbeezcl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zbeezdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zbeezdp(spec)) => {
                super::zbeezdp::build_zbeezdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::zbeezdp::build_zbeezdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zbipbeacon => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zbipbeacon(spec)) => {
                super::zbipbeacon::build_zbipbeacon_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::zbipbeacon::build_zbipbeacon_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Zebra => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zebra(spec)) => {
                super::zebra::build_zebra_payload(ctx, spec, payload_bytes)
            }
            _ => super::zebra::build_zebra_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zenoh => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zenoh(spec)) => {
                super::zenoh::build_zenoh_payload(ctx, spec, payload_bytes)
            }
            _ => super::zenoh::build_zenoh_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ziop => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ziop(spec)) => {
                super::ziop::build_ziop_payload(ctx, spec, payload_bytes)
            }
            _ => super::ziop::build_ziop_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zipkin => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zipkin(spec)) => {
                super::zipkin::build_zipkin_payload(ctx, spec, payload_bytes)
            }
            _ => super::zipkin::build_zipkin_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zmtp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zmtp(spec)) => {
                super::zmtp::build_zmtp_payload(ctx, spec, payload_bytes)
            }
            _ => super::zmtp::build_zmtp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zookeeper => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zookeeper(spec)) => {
                super::zookeeper::build_zookeeper_payload(ctx, spec, payload_bytes)
            }
            _ => super::zookeeper::build_zookeeper_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zpl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zpl(spec)) => {
                super::zpl::build_zpl_payload(ctx, spec, payload_bytes)
            }
            _ => super::zpl::build_zpl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zrtp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zrtp(spec)) => {
                super::zrtp::build_zrtp_payload(ctx, spec, payload_bytes)
            }
            _ => super::zrtp::build_zrtp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Zvt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Zvt(spec)) => {
                super::zvt::build_zvt_payload(ctx, spec, payload_bytes)
            }
            _ => super::zvt::build_zvt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Someipsd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Someipsd(spec)) => {
                super::someipsd::build_someipsd_payload(ctx, spec, payload_bytes)
            }
            _ => super::someipsd::build_someipsd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Uds => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Uds(spec)) => {
                super::uds::build_uds_payload(ctx, spec, payload_bytes)
            }
            _ => super::uds::build_uds_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Xcp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Xcp(spec)) => {
                super::xcp::build_xcp_payload(ctx, spec, payload_bytes)
            }
            _ => super::xcp::build_xcp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sgp22 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sgp22(spec)) => {
                super::sgp22::build_sgp22_payload(ctx, spec, payload_bytes)
            }
            _ => super::sgp22::build_sgp22_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Sgp32 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Sgp32(spec)) => {
                super::sgp32::build_sgp32_payload(ctx, spec, payload_bytes)
            }
            _ => super::sgp32::build_sgp32_payload(ctx, &Default::default(), payload_bytes),
        }),
        _ => None,
    }
}
