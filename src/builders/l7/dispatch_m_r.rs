//! Alphabetical dispatch shard (`m`–`r`) for extended Layer 7 protocol builders.

use crate::ast::{FrameStatement, Protocol, ProtocolSpec};
use crate::builders::WireContext;
use alloc::vec::Vec;

/// Synthesizes payload bytes for Layer 7 protocols in this shard.
#[inline(never)]
pub(super) fn build_l7_m_r(
    stmt: &FrameStatement<'_>,
    ctx: &WireContext<'_>,
    payload_bytes: &[u8],
) -> Option<Vec<u8>> {
    match stmt.protocol {
        Protocol::M17 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::M17(spec)) => {
                super::m17::build_m17_payload(ctx, spec, payload_bytes)
            }
            _ => super::m17::build_m17_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::M2ap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::M2ap(spec)) => {
                super::m2ap::build_m2ap_payload(ctx, spec, payload_bytes)
            }
            _ => super::m2ap::build_m2ap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::M2pa => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::M2pa(spec)) => {
                super::m2pa::build_m2pa_payload(ctx, spec, payload_bytes)
            }
            _ => super::m2pa::build_m2pa_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::M2ua => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::M2ua(spec)) => {
                super::m2ua::build_m2ua_payload(ctx, spec, payload_bytes)
            }
            _ => super::m2ua::build_m2ua_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::M3ap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::M3ap(spec)) => {
                super::m3ap::build_m3ap_payload(ctx, spec, payload_bytes)
            }
            _ => super::m3ap::build_m3ap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Manolito => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Manolito(spec)) => {
                super::manolito::build_manolito_payload(ctx, spec, payload_bytes)
            }
            _ => super::manolito::build_manolito_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mapi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mapi(spec)) => {
                super::mapi::build_mapi_payload(ctx, spec, payload_bytes)
            }
            _ => super::mapi::build_mapi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mausb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mausb(spec)) => {
                super::mausb::build_mausb_payload(ctx, spec, payload_bytes)
            }
            _ => super::mausb::build_mausb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mbmssync => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mbmssync(spec)) => {
                super::mbmssync::build_mbmssync_payload(ctx, spec, payload_bytes)
            }
            _ => super::mbmssync::build_mbmssync_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mbrtu => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mbrtu(spec)) => {
                super::mbrtu::build_mbrtu_payload(ctx, spec, payload_bytes)
            }
            _ => super::mbrtu::build_mbrtu_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mbus => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mbus(spec)) => {
                super::mbus::build_mbus_payload(ctx, spec, payload_bytes)
            }
            _ => super::mbus::build_mbus_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mdssvc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mdssvc(spec)) => {
                super::mdssvc::build_mdssvc_payload(ctx, spec, payload_bytes)
            }
            _ => super::mdssvc::build_mdssvc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Megaco => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Megaco(spec)) => {
                super::megaco::build_megaco_payload(ctx, spec, payload_bytes)
            }
            _ => super::megaco::build_megaco_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Messenger => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Messenger(spec)) => {
                super::messenger::build_messenger_payload(ctx, spec, payload_bytes)
            }
            _ => super::messenger::build_messenger_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mgmt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mgmt(spec)) => {
                super::mgmt::build_mgmt_payload(ctx, spec, payload_bytes)
            }
            _ => super::mgmt::build_mgmt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mikey => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mikey(spec)) => {
                super::mikey::build_mikey_payload(ctx, spec, payload_bytes)
            }
            _ => super::mikey::build_mikey_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mint => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mint(spec)) => {
                super::mint::build_mint_payload(ctx, spec, payload_bytes)
            }
            _ => super::mint::build_mint_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Miop => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Miop(spec)) => {
                super::miop::build_miop_payload(ctx, spec, payload_bytes)
            }
            _ => super::miop::build_miop_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mle => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mle(spec)) => {
                super::mle::build_mle_payload(ctx, spec, payload_bytes)
            }
            _ => super::mle::build_mle_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Moldudp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Moldudp(spec)) => {
                super::moldudp::build_moldudp_payload(ctx, spec, payload_bytes)
            }
            _ => super::moldudp::build_moldudp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Moldudp64 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Moldudp64(spec)) => {
                super::moldudp64::build_moldudp64_payload(ctx, spec, payload_bytes)
            }
            _ => super::moldudp64::build_moldudp64_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Monero => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Monero(spec)) => {
                super::monero::build_monero_payload(ctx, spec, payload_bytes)
            }
            _ => super::monero::build_monero_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mp2t => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mp2t(spec)) => {
                super::mp2t::build_mp2t_payload(ctx, spec, payload_bytes)
            }
            _ => super::mp2t::build_mp2t_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mq => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mq(spec)) => super::mq::build_mq_payload(ctx, spec, payload_bytes),
            _ => super::mq::build_mq_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mqttsn => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mqttsn(spec)) => {
                super::mqttsn::build_mqttsn_payload(ctx, spec, payload_bytes)
            }
            _ => super::mqttsn::build_mqttsn_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mrcpv2 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mrcpv2(spec)) => {
                super::mrcpv2::build_mrcpv2_payload(ctx, spec, payload_bytes)
            }
            _ => super::mrcpv2::build_mrcpv2_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Msmms => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Msmms(spec)) => {
                super::msmms::build_msmms_payload(ctx, spec, payload_bytes)
            }
            _ => super::msmms::build_msmms_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Msnms => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Msnms(spec)) => {
                super::msnms::build_msnms_payload(ctx, spec, payload_bytes)
            }
            _ => super::msnms::build_msnms_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Msp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Msp(spec)) => {
                super::msp::build_msp_payload(ctx, spec, payload_bytes)
            }
            _ => super::msp::build_msp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Msproxy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Msproxy(spec)) => {
                super::msproxy::build_msproxy_payload(ctx, spec, payload_bytes)
            }
            _ => super::msproxy::build_msproxy_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Msrp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Msrp(spec)) => {
                super::msrp::build_msrp_payload(ctx, spec, payload_bytes)
            }
            _ => super::msrp::build_msrp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mtconnect => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mtconnect(spec)) => {
                super::mtconnect::build_mtconnect_payload(ctx, spec, payload_bytes)
            }
            _ => super::mtconnect::build_mtconnect_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nameserver => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nameserver(spec)) => {
                super::nameserver::build_nameserver_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::nameserver::build_nameserver_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Nano => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nano(spec)) => {
                super::nano::build_nano_payload(ctx, spec, payload_bytes)
            }
            _ => super::nano::build_nano_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nasdaqsoup => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nasdaqsoup(spec)) => {
                super::nasdaqsoup::build_nasdaqsoup_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::nasdaqsoup::build_nasdaqsoup_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Nats => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nats(spec)) => {
                super::nats::build_nats_payload(ctx, spec, payload_bytes)
            }
            _ => super::nats::build_nats_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nbap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nbap(spec)) => {
                super::nbap::build_nbap_payload(ctx, spec, payload_bytes)
            }
            _ => super::nbap::build_nbap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nbd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nbd(spec)) => {
                super::nbd::build_nbd_payload(ctx, spec, payload_bytes)
            }
            _ => super::nbd::build_nbd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nbrtpmux => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nbrtpmux(spec)) => {
                super::nbrtpmux::build_nbrtpmux_payload(ctx, spec, payload_bytes)
            }
            _ => super::nbrtpmux::build_nbrtpmux_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ncp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ncp(spec)) => {
                super::ncp::build_ncp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ncp::build_ncp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ndmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ndmp(spec)) => {
                super::ndmp::build_ndmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ndmp::build_ndmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ndps => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ndps(spec)) => {
                super::ndps::build_ndps_payload(ctx, spec, payload_bytes)
            }
            _ => super::ndps::build_ndps_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nebula => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nebula(spec)) => {
                super::nebula::build_nebula_payload(ctx, spec, payload_bytes)
            }
            _ => super::nebula::build_nebula_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Netdfs => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Netdfs(spec)) => {
                super::netdfs::build_netdfs_payload(ctx, spec, payload_bytes)
            }
            _ => super::netdfs::build_netdfs_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Netdump => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Netdump(spec)) => {
                super::netdump::build_netdump_payload(ctx, spec, payload_bytes)
            }
            _ => super::netdump::build_netdump_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Netlogon => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Netlogon(spec)) => {
                super::netlogon::build_netlogon_payload(ctx, spec, payload_bytes)
            }
            _ => super::netlogon::build_netlogon_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Netstat => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Netstat(spec)) => {
                super::netstat::build_netstat_payload(ctx, spec, payload_bytes)
            }
            _ => super::netstat::build_netstat_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Netsync => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Netsync(spec)) => {
                super::netsync::build_netsync_payload(ctx, spec, payload_bytes)
            }
            _ => super::netsync::build_netsync_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nex => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nex(spec)) => {
                super::nex::build_nex_payload(ctx, spec, payload_bytes)
            }
            _ => super::nex::build_nex_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nfsacl => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nfsacl(spec)) => {
                super::nfsacl::build_nfsacl_payload(ctx, spec, payload_bytes)
            }
            _ => super::nfsacl::build_nfsacl_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nfsauth => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nfsauth(spec)) => {
                super::nfsauth::build_nfsauth_payload(ctx, spec, payload_bytes)
            }
            _ => super::nfsauth::build_nfsauth_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nfsmount => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nfsmount(spec)) => {
                super::nfsmount::build_nfsmount_payload(ctx, spec, payload_bytes)
            }
            _ => super::nfsmount::build_nfsmount_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nisplus => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nisplus(spec)) => {
                super::nisplus::build_nisplus_payload(ctx, spec, payload_bytes)
            }
            _ => super::nisplus::build_nisplus_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nispluscb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nispluscb(spec)) => {
                super::nispluscb::build_nispluscb_payload(ctx, spec, payload_bytes)
            }
            _ => super::nispluscb::build_nispluscb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Njack => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Njack(spec)) => {
                super::njack::build_njack_payload(ctx, spec, payload_bytes)
            }
            _ => super::njack::build_njack_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nlm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nlm(spec)) => {
                super::nlm::build_nlm_payload(ctx, spec, payload_bytes)
            }
            _ => super::nlm::build_nlm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nmea0183 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nmea0183(spec)) => {
                super::nmea0183::build_nmea0183_payload(ctx, spec, payload_bytes)
            }
            _ => super::nmea0183::build_nmea0183_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nmf => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nmf(spec)) => {
                super::nmf::build_nmf_payload(ctx, spec, payload_bytes)
            }
            _ => super::nmf::build_nmf_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nng => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nng(spec)) => {
                super::nng::build_nng_payload(ctx, spec, payload_bytes)
            }
            _ => super::nng::build_nng_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nntp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nntp(spec)) => {
                super::nntp::build_nntp_payload(ctx, spec, payload_bytes)
            }
            _ => super::nntp::build_nntp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nostr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nostr(spec)) => {
                super::nostr::build_nostr_payload(ctx, spec, payload_bytes)
            }
            _ => super::nostr::build_nostr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nsm => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nsm(spec)) => {
                super::nsm::build_nsm_payload(ctx, spec, payload_bytes)
            }
            _ => super::nsm::build_nsm_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nspi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nspi(spec)) => {
                super::nspi::build_nspi_payload(ctx, spec, payload_bytes)
            }
            _ => super::nspi::build_nspi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ntalk => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ntalk(spec)) => {
                super::ntalk::build_ntalk_payload(ctx, spec, payload_bytes)
            }
            _ => super::ntalk::build_ntalk_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ntrip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ntrip(spec)) => {
                super::ntrip::build_ntrip_payload(ctx, spec, payload_bytes)
            }
            _ => super::ntrip::build_ntrip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Nxp802154sniffer => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Nxp802154sniffer(spec)) => {
                super::nxp802154sniffer::build_nxp802154sniffer_payload(ctx, spec, payload_bytes)
            }
            _ => super::nxp802154sniffer::build_nxp802154sniffer_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Obex => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Obex(spec)) => {
                super::obex::build_obex_payload(ctx, spec, payload_bytes)
            }
            _ => super::obex::build_obex_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ocfs2 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ocfs2(spec)) => {
                super::ocfs2::build_ocfs2_payload(ctx, spec, payload_bytes)
            }
            _ => super::ocfs2::build_ocfs2_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ocp1 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ocp1(spec)) => {
                super::ocp1::build_ocp1_payload(ctx, spec, payload_bytes)
            }
            _ => super::ocp1::build_ocp1_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ocpi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ocpi(spec)) => {
                super::ocpi::build_ocpi_payload(ctx, spec, payload_bytes)
            }
            _ => super::ocpi::build_ocpi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ocpp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ocpp(spec)) => {
                super::ocpp::build_ocpp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ocpp::build_ocpp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Odmr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Odmr(spec)) => {
                super::odmr::build_odmr_payload(ctx, spec, payload_bytes)
            }
            _ => super::odmr::build_odmr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Odoh => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Odoh(spec)) => {
                super::odoh::build_odoh_payload(ctx, spec, payload_bytes)
            }
            _ => super::odoh::build_odoh_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Oicq => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Oicq(spec)) => {
                super::oicq::build_oicq_payload(ctx, spec, payload_bytes)
            }
            _ => super::oicq::build_oicq_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Omapi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Omapi(spec)) => {
                super::omapi::build_omapi_payload(ctx, spec, payload_bytes)
            }
            _ => super::omapi::build_omapi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Opafe => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Opafe(spec)) => {
                super::opafe::build_opafe_payload(ctx, spec, payload_bytes)
            }
            _ => super::opafe::build_opafe_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Openadr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Openadr(spec)) => {
                super::openadr::build_openadr_payload(ctx, spec, payload_bytes)
            }
            _ => super::openadr::build_openadr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Opensafetyudp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Opensafetyudp(spec)) => {
                super::opensafetyudp::build_opensafetyudp_payload(ctx, spec, payload_bytes)
            }
            _ => super::opensafetyudp::build_opensafetyudp_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Opentsdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Opentsdb(spec)) => {
                super::opentsdb::build_opentsdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::opentsdb::build_opentsdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Openwire => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Openwire(spec)) => {
                super::openwire::build_openwire_payload(ctx, spec, payload_bytes)
            }
            _ => super::openwire::build_openwire_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Opsi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Opsi(spec)) => {
                super::opsi::build_opsi_payload(ctx, spec, payload_bytes)
            }
            _ => super::opsi::build_opsi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Optommp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Optommp(spec)) => {
                super::optommp::build_optommp_payload(ctx, spec, payload_bytes)
            }
            _ => super::optommp::build_optommp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Osc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Osc(spec)) => {
                super::osc::build_osc_payload(ctx, spec, payload_bytes)
            }
            _ => super::osc::build_osc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Osdp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Osdp(spec)) => {
                super::osdp::build_osdp_payload(ctx, spec, payload_bytes)
            }
            _ => super::osdp::build_osdp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Osipres => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Osipres(spec)) => {
                super::osipres::build_osipres_payload(ctx, spec, payload_bytes)
            }
            _ => super::osipres::build_osipres_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Osises => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Osises(spec)) => {
                super::osises::build_osises_payload(ctx, spec, payload_bytes)
            }
            _ => super::osises::build_osises_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Osmux => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Osmux(spec)) => {
                super::osmux::build_osmux_payload(ctx, spec, payload_bytes)
            }
            _ => super::osmux::build_osmux_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Otlp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Otlp(spec)) => {
                super::otlp::build_otlp_payload(ctx, spec, payload_bytes)
            }
            _ => super::otlp::build_otlp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ouch => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ouch(spec)) => {
                super::ouch::build_ouch_payload(ctx, spec, payload_bytes)
            }
            _ => super::ouch::build_ouch_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ovsdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ovsdb(spec)) => {
                super::ovsdb::build_ovsdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::ovsdb::build_ovsdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::P772 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::P772(spec)) => {
                super::p772::build_p772_payload(ctx, spec, payload_bytes)
            }
            _ => super::p772::build_p772_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Packetbb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Packetbb(spec)) => {
                super::packetbb::build_packetbb_payload(ctx, spec, payload_bytes)
            }
            _ => super::packetbb::build_packetbb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pana => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pana(spec)) => {
                super::pana::build_pana_payload(ctx, spec, payload_bytes)
            }
            _ => super::pana::build_pana_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pathport => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pathport(spec)) => {
                super::pathport::build_pathport_payload(ctx, spec, payload_bytes)
            }
            _ => super::pathport::build_pathport_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pcli => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pcli(spec)) => {
                super::pcli::build_pcli_payload(ctx, spec, payload_bytes)
            }
            _ => super::pcli::build_pcli_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pcnfsd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pcnfsd(spec)) => {
                super::pcnfsd::build_pcnfsd_payload(ctx, spec, payload_bytes)
            }
            _ => super::pcnfsd::build_pcnfsd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pdc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pdc(spec)) => {
                super::pdc::build_pdc_payload(ctx, spec, payload_bytes)
            }
            _ => super::pdc::build_pdc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pdutransport => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pdutransport(spec)) => {
                super::pdutransport::build_pdutransport_payload(ctx, spec, payload_bytes)
            }
            _ => super::pdutransport::build_pdutransport_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Peekremote => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Peekremote(spec)) => {
                super::peekremote::build_peekremote_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::peekremote::build_peekremote_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Pkixtsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pkixtsp(spec)) => {
                super::pkixtsp::build_pkixtsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::pkixtsp::build_pkixtsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pktc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pktc(spec)) => {
                super::pktc::build_pktc_payload(ctx, spec, payload_bytes)
            }
            _ => super::pktc::build_pktc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pktccc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pktccc(spec)) => {
                super::pktccc::build_pktccc_payload(ctx, spec, payload_bytes)
            }
            _ => super::pktccc::build_pktccc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pktcmtafqdn => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pktcmtafqdn(spec)) => {
                super::pktcmtafqdn::build_pktcmtafqdn_payload(ctx, spec, payload_bytes)
            }
            _ => super::pktcmtafqdn::build_pktcmtafqdn_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Pmcd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pmcd(spec)) => {
                super::pmcd::build_pmcd_payload(ctx, spec, payload_bytes)
            }
            _ => super::pmcd::build_pmcd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pmproxy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pmproxy(spec)) => {
                super::pmproxy::build_pmproxy_payload(ctx, spec, payload_bytes)
            }
            _ => super::pmproxy::build_pmproxy_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pmul => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pmul(spec)) => {
                super::pmul::build_pmul_payload(ctx, spec, payload_bytes)
            }
            _ => super::pmul::build_pmul_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pnp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pnp(spec)) => {
                super::pnp::build_pnp_payload(ctx, spec, payload_bytes)
            }
            _ => super::pnp::build_pnp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Poppassd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Poppassd(spec)) => {
                super::poppassd::build_poppassd_payload(ctx, spec, payload_bytes)
            }
            _ => super::poppassd::build_poppassd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pptp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pptp(spec)) => {
                super::pptp::build_pptp_payload(ctx, spec, payload_bytes)
            }
            _ => super::pptp::build_pptp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Prometheus => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Prometheus(spec)) => {
                super::prometheus::build_prometheus_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::prometheus::build_prometheus_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Proxy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Proxy(spec)) => {
                super::proxy::build_proxy_payload(ctx, spec, payload_bytes)
            }
            _ => super::proxy::build_proxy_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ptpip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ptpip(spec)) => {
                super::ptpip::build_ptpip_payload(ctx, spec, payload_bytes)
            }
            _ => super::ptpip::build_ptpip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Pulsar => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Pulsar(spec)) => {
                super::pulsar::build_pulsar_payload(ctx, spec, payload_bytes)
            }
            _ => super::pulsar::build_pulsar_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Q931 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Q931(spec)) => {
                super::q931::build_q931_payload(ctx, spec, payload_bytes)
            }
            _ => super::q931::build_q931_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Qotd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Qotd(spec)) => {
                super::qotd::build_qotd_payload(ctx, spec, payload_bytes)
            }
            _ => super::qotd::build_qotd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Quake => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Quake(spec)) => {
                super::quake::build_quake_payload(ctx, spec, payload_bytes)
            }
            _ => super::quake::build_quake_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Quake2 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Quake2(spec)) => {
                super::quake2::build_quake2_payload(ctx, spec, payload_bytes)
            }
            _ => super::quake2::build_quake2_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Quake3 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Quake3(spec)) => {
                super::quake3::build_quake3_payload(ctx, spec, payload_bytes)
            }
            _ => super::quake3::build_quake3_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Quakeworld => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Quakeworld(spec)) => {
                super::quakeworld::build_quakeworld_payload(ctx, spec, payload_bytes)
            }
            _ => {
                super::quakeworld::build_quakeworld_payload(ctx, &Default::default(), payload_bytes)
            }
        }),
        Protocol::Radsec => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Radsec(spec)) => {
                super::radsec::build_radsec_payload(ctx, spec, payload_bytes)
            }
            _ => super::radsec::build_radsec_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Raknet => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Raknet(spec)) => {
                super::raknet::build_raknet_payload(ctx, spec, payload_bytes)
            }
            _ => super::raknet::build_raknet_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rdaclif => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rdaclif(spec)) => {
                super::rdaclif::build_rdaclif_payload(ctx, spec, payload_bytes)
            }
            _ => super::rdaclif::build_rdaclif_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rdpudp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rdpudp(spec)) => {
                super::rdpudp::build_rdpudp_payload(ctx, spec, payload_bytes)
            }
            _ => super::rdpudp::build_rdpudp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rdt => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rdt(spec)) => {
                super::rdt::build_rdt_payload(ctx, spec, payload_bytes)
            }
            _ => super::rdt::build_rdt_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Realmrsip => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Realmrsip(spec)) => {
                super::realmrsip::build_realmrsip_payload(ctx, spec, payload_bytes)
            }
            _ => super::realmrsip::build_realmrsip_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Redbackli => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Redbackli(spec)) => {
                super::redbackli::build_redbackli_payload(ctx, spec, payload_bytes)
            }
            _ => super::redbackli::build_redbackli_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Reloadframing => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Reloadframing(spec)) => {
                super::reloadframing::build_reloadframing_payload(ctx, spec, payload_bytes)
            }
            _ => super::reloadframing::build_reloadframing_payload(
                ctx,
                &Default::default(),
                payload_bytes,
            ),
        }),
        Protocol::Remact => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Remact(spec)) => {
                super::remact::build_remact_payload(ctx, spec, payload_bytes)
            }
            _ => super::remact::build_remact_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Restconf => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Restconf(spec)) => {
                super::restconf::build_restconf_payload(ctx, spec, payload_bytes)
            }
            _ => super::restconf::build_restconf_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rethinkdb => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rethinkdb(spec)) => {
                super::rethinkdb::build_rethinkdb_payload(ctx, spec, payload_bytes)
            }
            _ => super::rethinkdb::build_rethinkdb_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rexd => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rexd(spec)) => {
                super::rexd::build_rexd_payload(ctx, spec, payload_bytes)
            }
            _ => super::rexd::build_rexd_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rexec => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rexec(spec)) => {
                super::rexec::build_rexec_payload(ctx, spec, payload_bytes)
            }
            _ => super::rexec::build_rexec_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rfc1413 => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rfc1413(spec)) => {
                super::rfc1413::build_rfc1413_payload(ctx, spec, payload_bytes)
            }
            _ => super::rfc1413::build_rfc1413_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rfr => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rfr(spec)) => {
                super::rfr::build_rfr_payload(ctx, spec, payload_bytes)
            }
            _ => super::rfr::build_rfr_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rftap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rftap(spec)) => {
                super::rftap::build_rftap_payload(ctx, spec, payload_bytes)
            }
            _ => super::rftap::build_rftap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Riemann => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Riemann(spec)) => {
                super::riemann::build_riemann_payload(ctx, spec, payload_bytes)
            }
            _ => super::riemann::build_riemann_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rje => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rje(spec)) => {
                super::rje::build_rje_payload(ctx, spec, payload_bytes)
            }
            _ => super::rje::build_rje_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rlogin => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rlogin(spec)) => {
                super::rlogin::build_rlogin_payload(ctx, spec, payload_bytes)
            }
            _ => super::rlogin::build_rlogin_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rmi => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rmi(spec)) => {
                super::rmi::build_rmi_payload(ctx, spec, payload_bytes)
            }
            _ => super::rmi::build_rmi_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ros => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ros(spec)) => {
                super::ros::build_ros_payload(ctx, spec, payload_bytes)
            }
            _ => super::ros::build_ros_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Roughtime => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Roughtime(spec)) => {
                super::roughtime::build_roughtime_payload(ctx, spec, payload_bytes)
            }
            _ => super::roughtime::build_roughtime_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rpcap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rpcap(spec)) => {
                super::rpcap::build_rpcap_payload(ctx, spec, payload_bytes)
            }
            _ => super::rpcap::build_rpcap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rpcecho => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rpcecho(spec)) => {
                super::rpcecho::build_rpcecho_payload(ctx, spec, payload_bytes)
            }
            _ => super::rpcecho::build_rpcecho_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rquota => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rquota(spec)) => {
                super::rquota::build_rquota_payload(ctx, spec, payload_bytes)
            }
            _ => super::rquota::build_rquota_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rras => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rras(spec)) => {
                super::rras::build_rras_payload(ctx, spec, payload_bytes)
            }
            _ => super::rras::build_rras_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rsacct => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rsacct(spec)) => {
                super::rsacct::build_rsacct_payload(ctx, spec, payload_bytes)
            }
            _ => super::rsacct::build_rsacct_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rsh => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rsh(spec)) => {
                super::rsh::build_rsh_payload(ctx, spec, payload_bytes)
            }
            _ => super::rsh::build_rsh_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rsmisc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rsmisc(spec)) => {
                super::rsmisc::build_rsmisc_payload(ctx, spec, payload_bytes)
            }
            _ => super::rsmisc::build_rsmisc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rsp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rsp(spec)) => {
                super::rsp::build_rsp_payload(ctx, spec, payload_bytes)
            }
            _ => super::rsp::build_rsp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rspgo => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rspgo(spec)) => {
                super::rspgo::build_rspgo_payload(ctx, spec, payload_bytes)
            }
            _ => super::rspgo::build_rspgo_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rsplcy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rsplcy(spec)) => {
                super::rsplcy::build_rsplcy_payload(ctx, spec, payload_bytes)
            }
            _ => super::rsplcy::build_rsplcy_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rstat => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rstat(spec)) => {
                super::rstat::build_rstat_payload(ctx, spec, payload_bytes)
            }
            _ => super::rstat::build_rstat_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rsv => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rsv(spec)) => {
                super::rsv::build_rsv_payload(ctx, spec, payload_bytes)
            }
            _ => super::rsv::build_rsv_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rsync => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rsync(spec)) => {
                super::rsync::build_rsync_payload(ctx, spec, payload_bytes)
            }
            _ => super::rsync::build_rsync_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rtcdc => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rtcdc(spec)) => {
                super::rtcdc::build_rtcdc_payload(ctx, spec, payload_bytes)
            }
            _ => super::rtcdc::build_rtcdc_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rtls => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rtls(spec)) => {
                super::rtls::build_rtls_payload(ctx, spec, payload_bytes)
            }
            _ => super::rtls::build_rtls_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rtmp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rtmp(spec)) => {
                super::rtmp::build_rtmp_payload(ctx, spec, payload_bytes)
            }
            _ => super::rtmp::build_rtmp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rtpproxy => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rtpproxy(spec)) => {
                super::rtpproxy::build_rtpproxy_payload(ctx, spec, payload_bytes)
            }
            _ => super::rtpproxy::build_rtpproxy_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rtse => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rtse(spec)) => {
                super::rtse::build_rtse_payload(ctx, spec, payload_bytes)
            }
            _ => super::rtse::build_rtse_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rua => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rua(spec)) => {
                super::rua::build_rua_payload(ctx, spec, payload_bytes)
            }
            _ => super::rua::build_rua_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rudp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rudp(spec)) => {
                super::rudp::build_rudp_payload(ctx, spec, payload_bytes)
            }
            _ => super::rudp::build_rudp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rusers => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rusers(spec)) => {
                super::rusers::build_rusers_payload(ctx, spec, payload_bytes)
            }
            _ => super::rusers::build_rusers_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rwall => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rwall(spec)) => {
                super::rwall::build_rwall_payload(ctx, spec, payload_bytes)
            }
            _ => super::rwall::build_rwall_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rwhois => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rwhois(spec)) => {
                super::rwhois::build_rwhois_payload(ctx, spec, payload_bytes)
            }
            _ => super::rwhois::build_rwhois_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rx => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rx(spec)) => super::rx::build_rx_payload(ctx, spec, payload_bytes),
            _ => super::rx::build_rx_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ntske => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ntske(spec)) => {
                super::ntske::build_ntske_payload(ctx, spec, payload_bytes)
            }
            _ => super::ntske::build_ntske_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Ohttp => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Ohttp(spec)) => {
                super::ohttp::build_ohttp_payload(ctx, spec, payload_bytes)
            }
            _ => super::ohttp::build_ohttp_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Masque => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Masque(spec)) => {
                super::masque::build_masque_payload(ctx, spec, payload_bytes)
            }
            _ => super::masque::build_masque_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Oscore => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Oscore(spec)) => {
                super::oscore::build_oscore_payload(ctx, spec, payload_bytes)
            }
            _ => super::oscore::build_oscore_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Rdmap => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Rdmap(spec)) => {
                super::rdmap::build_rdmap_payload(ctx, spec, payload_bytes)
            }
            _ => super::rdmap::build_rdmap_payload(ctx, &Default::default(), payload_bytes),
        }),
        Protocol::Mavlink => Some(match &stmt.protocol_spec {
            Some(ProtocolSpec::Mavlink(spec)) => {
                super::mavlink::build_mavlink_payload(ctx, spec, payload_bytes)
            }
            _ => super::mavlink::build_mavlink_payload(ctx, &Default::default(), payload_bytes),
        }),
        _ => None,
    }
}
