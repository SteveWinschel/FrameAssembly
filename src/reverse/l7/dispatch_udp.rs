//! UDP Layer 7 reverse protocol dispatch (DCE/RPC, wireless, telecom, media, OT, and primary UDP ports).

use crate::reverse::ProtocolDissection;

/// Dissects extended UDP Layer 7 protocols preserving port and magic precedence.
pub(crate) fn dissect_udp_protocols(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    dissect_udp_dcerpc_and_wireless(src_port, dst_port, payload)
        .or_else(|| dissect_udp_media_and_ot(src_port, dst_port, payload))
        .or_else(|| dissect_udp_primary(src_port, dst_port, payload))
}

/// Dissects UDP DCE/RPC, Zigbee/6LoWPAN, GSMTAP, and ONC-RPC protocols (part 1).
#[inline(never)]
fn dissect_udp_dcerpc_and_wireless(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if (src_port == 5683 || dst_port == 5683)
        && let Some(d) = super::edhoc::dissect_edhoc(payload)
    {
        return Some(d);
    }
    if (src_port == 5683 || dst_port == 5683)
        && let Some(d) = super::oscore::dissect_oscore(payload)
    {
        return Some(d);
    }
    if (src_port == 30490 || dst_port == 30490)
        && let Some(d) = super::someipsd::dissect_someipsd(payload)
    {
        return Some(d);
    }
    if (src_port == 13400 || dst_port == 13400)
        && let Some(d) = super::uds::dissect_uds(crate::ast::TransportProto::Udp, payload)
    {
        return Some(d);
    }
    if (src_port == 5555 || dst_port == 5555)
        && let Some(d) = super::xcp::dissect_xcp(crate::ast::TransportProto::Udp, payload)
    {
        return Some(d);
    }
    if (src_port == 14550 || dst_port == 14550)
        && let Some(d) = super::mavlink::dissect_mavlink(payload)
    {
        return Some(d);
    }
    if (src_port == 443 || dst_port == 443)
        && let Some(d) = super::masque::dissect_masque_udp(payload)
    {
        return Some(d);
    }
    if (src_port == 6881 || dst_port == 6881)
        && let Some(d) = super::btdht::dissect_btdht(payload)
    {
        return Some(d);
    }
    if (src_port == 8000 || dst_port == 8000)
        && let Some(d) = super::oicq::dissect_oicq(payload)
    {
        return Some(d);
    }
    if (src_port == 8000 || dst_port == 8000)
        && let Some(d) = super::fortinetsso::dissect_fortinetsso(payload)
    {
        return Some(d);
    }
    if (src_port == 6881 || dst_port == 6881)
        && let Some(d) = super::btutp::dissect_btutp(payload)
    {
        return Some(d);
    }
    if (src_port == 2960 || dst_port == 2960)
        && let Some(d) = super::compstatus::dissect_compstatus(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::remact::dissect_remact(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iremotewinspool::dissect_iremotewinspool(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::mapi::dissect_mapi(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::netlogon::dissect_netlogon(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::messenger::dissect_messenger(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rspgo::dissect_rspgo(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::nspi::dissect_nspi(payload)
    {
        return Some(d);
    }
    if (src_port == 42017 || dst_port == 42017)
        && let Some(d) = super::fc00::dissect_fc00(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::mdssvc::dissect_mdssvc(payload)
    {
        return Some(d);
    }
    if (src_port == 6771 || dst_port == 6771)
        && let Some(d) = super::lsd::dissect_lsd(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::efsrpc::dissect_efsrpc(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::frstrans::dissect_frstrans(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rfr::dissect_rfr(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::atsvc::dissect_atsvc(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::conv::dissect_conv(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gsmtaplog::dissect_gsmtaplog(payload)
    {
        return Some(d);
    }
    if (src_port == 30303 || dst_port == 30303)
        && let Some(d) = super::ethdiscv4::dissect_ethdiscv4(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::emsmdb::dissect_emsmdb(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::epm::dissect_epm(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::epm4::dissect_epm4(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::eventlog::dissect_eventlog(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::lsarpc::dissect_lsarpc(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rsmisc::dissect_rsmisc(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::samr::dissect_samr(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::spoolss::dissect_spoolss(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::svcctl::dissect_svcctl(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::tapi::dissect_tapi(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::mle::dissect_mle(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::frsrpc::dissect_frsrpc(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::drsuapi::dissect_drsuapi(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::srvsvc::dissect_srvsvc(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::winreg::dissect_winreg(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::wkssvc::dissect_wkssvc(payload)
    {
        return Some(d);
    }
    if (src_port == 45224 || dst_port == 45224)
        && let Some(d) = super::userlog::dissect_userlog(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::dssetup::dissect_dssetup(payload)
    {
        return Some(d);
    }
    if (src_port == 518 || dst_port == 518)
        && let Some(d) = super::ntalk::dissect_ntalk(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::sixlowpan::dissect_sixlowpan(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::cdsclerk::dissect_cdsclerk(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::cdssolicit::dissect_cdssolicit(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::clusapi::dissect_clusapi(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::dcomoxid::dissect_dcomoxid(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::dnsserverrpc::dissect_dnsserverrpc(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::eventlog6::dissect_eventlog6(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::frsapi::dissect_frsapi(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::fsrvp::dissect_fsrvp(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::icpr::dissect_icpr(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::idispatch::dissect_idispatch(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::initshutdown::dissect_initshutdown(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iprovclass::dissect_iprovclass(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iremunknown::dissect_iremunknown(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iremunknown2::dissect_iremunknown2(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::isystemactivator::dissect_isystemactivator(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::itypeinfo::dissect_itypeinfo(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iwbem::dissect_iwbem(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iwbemcid::dissect_iwbemcid(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iwbemcidx::dissect_iwbemcidx(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::iwbemservices::dissect_iwbemservices(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::mgmt::dissect_mgmt(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::netdfs::dissect_netdfs(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::pnp::dissect_pnp(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rdaclif::dissect_rdaclif(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rpcecho::dissect_rpcecho(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rras::dissect_rras(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rsacct::dissect_rsacct(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::rsplcy::dissect_rsplcy(payload)
    {
        return Some(d);
    }
    if (src_port == 517 || dst_port == 517)
        && let Some(d) = super::talk::dissect_talk(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::trksvr::dissect_trksvr(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::tsch::dissect_tsch(payload)
    {
        return Some(d);
    }
    if (src_port == 135 || dst_port == 135)
        && let Some(d) = super::witness::dissect_witness(payload)
    {
        return Some(d);
    }
    if (src_port == 17500 || dst_port == 17500)
        && let Some(d) = super::dblspdisc::dissect_dblspdisc(payload)
    {
        return Some(d);
    }
    if (src_port == 41641 || dst_port == 41641)
        && let Some(d) = super::tsdisco::dissect_tsdisco(payload)
    {
        return Some(d);
    }
    if (src_port == 60001 || dst_port == 60001)
        && let Some(d) = super::iec61162450::dissect_iec61162450(payload)
    {
        return Some(d);
    }
    if (src_port == 8443 || dst_port == 8443)
        && let Some(d) = super::dnscrypt::dissect_dnscrypt(payload)
    {
        return Some(d);
    }
    if (src_port == 8212 || dst_port == 8212)
        && let Some(d) = super::rtls::dissect_rtls(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::zbeezdp::dissect_zbeezdp(payload)
    {
        return Some(d);
    }
    if (src_port == 10110 || dst_port == 10110)
        && let Some(d) = super::nmea0183::dissect_nmea0183(payload)
    {
        return Some(d);
    }
    if (src_port == 42015 || dst_port == 42015)
        && let Some(d) = super::erspanmarker::dissect_erspanmarker(payload)
    {
        return Some(d);
    }
    if (src_port == 45223 || dst_port == 45223)
        && let Some(d) = super::udt::dissect_udt(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::zbeezcl::dissect_zbeezcl(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::zbipbeacon::dissect_zbipbeacon(payload)
    {
        return Some(d);
    }
    if (src_port == 40123 || dst_port == 40123)
        && let Some(d) = super::aeron::dissect_aeron(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::rsv::dissect_rsv(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::zbeebeacon::dissect_zbeebeacon(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::zbeeaps::dissect_zbeeaps(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::zbeenwk::dissect_zbeenwk(payload)
    {
        return Some(d);
    }
    if (src_port == 30001 || dst_port == 30001)
        && let Some(d) = super::dstar::dissect_dstar(payload)
    {
        return Some(d);
    }
    if (src_port == 41007 || dst_port == 41007)
        && let Some(d) = super::rquota::dissect_rquota(payload)
    {
        return Some(d);
    }
    if (src_port == 41004 || dst_port == 41004)
        && let Some(d) = super::ypbind::dissect_ypbind(payload)
    {
        return Some(d);
    }
    if (src_port == 41002 || dst_port == 41002)
        && let Some(d) = super::ypserv::dissect_ypserv(payload)
    {
        return Some(d);
    }
    if (src_port == 62031 || dst_port == 62031)
        && let Some(d) = super::dmrd::dissect_dmrd(payload)
    {
        return Some(d);
    }
    if (src_port == 17000 || dst_port == 17000)
        && let Some(d) = super::m17::dissect_m17(payload)
    {
        return Some(d);
    }
    if (src_port == 41011 || dst_port == 41011)
        && let Some(d) = super::nsm::dissect_nsm(payload)
    {
        return Some(d);
    }
    if (src_port == 41005 || dst_port == 41005)
        && let Some(d) = super::rwall::dissect_rwall(payload)
    {
        return Some(d);
    }
    if (src_port == 5001 || dst_port == 5001)
        && let Some(d) = super::iperf2::dissect_iperf2(payload)
    {
        return Some(d);
    }
    if (src_port == 37008 || dst_port == 37008)
        && let Some(d) = super::wlan::dissect_wlan(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::zbeegp::dissect_zbeegp(payload)
    {
        return Some(d);
    }
    if (src_port == 17754 || dst_port == 17754)
        && let Some(d) = super::ieee802154::dissect_ieee802154(payload)
    {
        return Some(d);
    }
    if (src_port == 2641 || dst_port == 2641)
        && let Some(d) = super::doirp::dissect_doirp(payload)
    {
        return Some(d);
    }
    if (src_port == 1745 || dst_port == 1745)
        && let Some(d) = super::msproxy::dissect_msproxy(payload)
    {
        return Some(d);
    }
    if (src_port == 45238 || dst_port == 45238)
        && let Some(d) = super::peekremote::dissect_peekremote(payload)
    {
        return Some(d);
    }
    if (src_port == 45230 || dst_port == 45230)
        && let Some(d) = super::srtcp::dissect_srtcp(payload)
    {
        return Some(d);
    }
    if (src_port == 41012 || dst_port == 41012)
        && let Some(d) = super::bootparams::dissect_bootparams(payload)
    {
        return Some(d);
    }
    if (src_port == 41020 || dst_port == 41020)
        && let Some(d) = super::fmp::dissect_fmp(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gsmrlp::dissect_gsmrlp(payload)
    {
        return Some(d);
    }
    if (src_port == 40004 || dst_port == 40004)
        && let Some(d) = super::iexdeep::dissect_iexdeep(payload)
    {
        return Some(d);
    }
    if (src_port == 41009 || dst_port == 41009)
        && let Some(d) = super::klm::dissect_klm(payload)
    {
        return Some(d);
    }
    if (src_port == 2049 || dst_port == 2049)
        && let Some(d) = super::nfsacl::dissect_nfsacl(payload)
    {
        return Some(d);
    }
    if (src_port == 41003 || dst_port == 41003)
        && let Some(d) = super::nfsmount::dissect_nfsmount(payload)
    {
        return Some(d);
    }
    if (src_port == 41019 || dst_port == 41019)
        && let Some(d) = super::nisplus::dissect_nisplus(payload)
    {
        return Some(d);
    }
    if (src_port == 41026 || dst_port == 41026)
        && let Some(d) = super::nispluscb::dissect_nispluscb(payload)
    {
        return Some(d);
    }
    if (src_port == 41010 || dst_port == 41010)
        && let Some(d) = super::nlm::dissect_nlm(payload)
    {
        return Some(d);
    }
    if (src_port == 41016 || dst_port == 41016)
        && let Some(d) = super::pcnfsd::dissect_pcnfsd(payload)
    {
        return Some(d);
    }
    if (src_port == 41001 || dst_port == 41001)
        && let Some(d) = super::rstat::dissect_rstat(payload)
    {
        return Some(d);
    }
    None
}

/// Dissects UDP media, gaming, IoT, industrial, and telecom protocols (part 2).
#[inline(never)]
fn dissect_udp_media_and_ot(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if (src_port == 41024 || dst_port == 41024)
        && let Some(d) = super::rusers::dissect_rusers(payload)
    {
        return Some(d);
    }
    if (src_port == 41015 || dst_port == 41015)
        && let Some(d) = super::sadmind::dissect_sadmind(payload)
    {
        return Some(d);
    }
    if (src_port == 41018 || dst_port == 41018)
        && let Some(d) = super::sgimount::dissect_sgimount(payload)
    {
        return Some(d);
    }
    if (src_port == 41008 || dst_port == 41008)
        && let Some(d) = super::spray::dissect_spray(payload)
    {
        return Some(d);
    }
    if (src_port == 41017 || dst_port == 41017)
        && let Some(d) = super::statnotify::dissect_statnotify(payload)
    {
        return Some(d);
    }
    if (src_port == 45221 || dst_port == 45221)
        && let Some(d) = super::trel::dissect_trel(payload)
    {
        return Some(d);
    }
    if (src_port == 41006 || dst_port == 41006)
        && let Some(d) = super::yppasswd::dissect_yppasswd(payload)
    {
        return Some(d);
    }
    if (src_port == 9000 || dst_port == 9000)
        && let Some(d) = super::ethdiscv5::dissect_ethdiscv5(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gmr1bcch::dissect_gmr1bcch(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gprssndcp::dissect_gprssndcp(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::lapdm::dissect_lapdm(payload)
    {
        return Some(d);
    }
    if (src_port == 5568 || dst_port == 5568)
        && let Some(d) = super::acn::dissect_acn(payload)
    {
        return Some(d);
    }
    if (src_port == 5405 || dst_port == 5405)
        && let Some(d) = super::corosync::dissect_corosync(payload)
    {
        return Some(d);
    }
    if (src_port == 42010 || dst_port == 42010)
        && let Some(d) = super::cwids::dissect_cwids(payload)
    {
        return Some(d);
    }
    if (src_port == 56700 || dst_port == 56700)
        && let Some(d) = super::lifx::dissect_lifx(payload)
    {
        return Some(d);
    }
    if (src_port == 45233 || dst_port == 45233)
        && let Some(d) = super::pktccc::dissect_pktccc(payload)
    {
        return Some(d);
    }
    if (src_port == 45218 || dst_port == 45218)
        && let Some(d) = super::sml::dissect_sml(payload)
    {
        return Some(d);
    }
    if (src_port == 45229 || dst_port == 45229)
        && let Some(d) = super::zrtp::dissect_zrtp(payload)
    {
        return Some(d);
    }
    if (src_port == 6543 || dst_port == 6543)
        && let Some(d) = super::adwin::dissect_adwin(payload)
    {
        return Some(d);
    }
    if (src_port == 42011 || dst_port == 42011)
        && let Some(d) = super::dectnr::dissect_dectnr(payload)
    {
        return Some(d);
    }
    if (src_port == 6666 || dst_port == 6666)
        && let Some(d) = super::netdump::dissect_netdump(payload)
    {
        return Some(d);
    }
    if (src_port == 45210 || dst_port == 45210)
        && let Some(d) = super::pcli::dissect_pcli(payload)
    {
        return Some(d);
    }
    if (src_port == 45211 || dst_port == 45211)
        && let Some(d) = super::redbackli::dissect_redbackli(payload)
    {
        return Some(d);
    }
    if (src_port == 6980 || dst_port == 6980)
        && let Some(d) = super::vban::dissect_vban(payload)
    {
        return Some(d);
    }
    if (src_port == 902 || dst_port == 902)
        && let Some(d) = super::vmwarehb::dissect_vmwarehb(payload)
    {
        return Some(d);
    }
    if (src_port == 1700 || dst_port == 1700)
        && let Some(d) = super::lorapktfwd::dissect_lorapktfwd(payload)
    {
        return Some(d);
    }
    if (src_port == 18 || dst_port == 18)
        && let Some(d) = super::msp::dissect_msp(payload)
    {
        return Some(d);
    }
    if (src_port == 443 || dst_port == 443)
        && let Some(d) = super::gquic::dissect_gquic(payload)
    {
        return Some(d);
    }
    if (src_port == 2784 || dst_port == 2784)
        && let Some(d) = super::pmul::dissect_pmul(payload)
    {
        return Some(d);
    }
    if (src_port == 3792 || dst_port == 3792)
        && let Some(d) = super::pathport::dissect_pathport(payload)
    {
        return Some(d);
    }
    if (src_port == 525 || dst_port == 525)
        && let Some(d) = super::tsp::dissect_tsp(payload)
    {
        return Some(d);
    }
    if (src_port == 3490 || dst_port == 3490)
        && let Some(d) = super::dlt::dissect_dlt(payload)
    {
        return Some(d);
    }
    if (src_port == 45236 || dst_port == 45236)
        && let Some(d) = super::rftap::dissect_rftap(payload)
    {
        return Some(d);
    }
    if (src_port == 27015 || dst_port == 27015)
        && let Some(d) = super::a2s::dissect_a2s(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gsmsim::dissect_gsmsim(payload)
    {
        return Some(d);
    }
    if (src_port == 45588 || dst_port == 45588)
        && let Some(d) = super::jgroups::dissect_jgroups(payload)
    {
        return Some(d);
    }
    if (src_port == 42006 || dst_port == 42006)
        && let Some(d) = super::brp::dissect_brp(payload)
    {
        return Some(d);
    }
    if (src_port == 512 || dst_port == 512)
        && let Some(d) = super::comsat::dissect_comsat(payload)
    {
        return Some(d);
    }
    if (src_port == 1052 || dst_port == 1052)
        && let Some(d) = super::ddtp::dissect_ddtp(payload)
    {
        return Some(d);
    }
    if (src_port == 44113 || dst_port == 44113)
        && let Some(d) = super::miop::dissect_miop(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gprsllc::dissect_gprsllc(payload)
    {
        return Some(d);
    }
    if (src_port == 853 || dst_port == 853)
        && let Some(d) = super::doq::dissect_doq(payload)
    {
        return Some(d);
    }
    if (src_port == 1001 || dst_port == 1001)
        && let Some(d) = super::findnd::dissect_findnd(payload)
    {
        return Some(d);
    }
    if (src_port == 45237 || dst_port == 45237)
        && let Some(d) = super::mbmssync::dissect_mbmssync(payload)
    {
        return Some(d);
    }
    if (src_port == 6073 || dst_port == 6073)
        && let Some(d) = super::dpnet::dissect_dpnet(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gsmtaplapd::dissect_gsmtaplapd(payload)
    {
        return Some(d);
    }
    if (src_port == 14400 || dst_port == 14400)
        && let Some(d) = super::lbtrm::dissect_lbtrm(payload)
    {
        return Some(d);
    }
    if (src_port == 14360 || dst_port == 14360)
        && let Some(d) = super::lbtru::dissect_lbtru(payload)
    {
        return Some(d);
    }
    if (src_port == 41170 || dst_port == 41170)
        && let Some(d) = super::manolito::dissect_manolito(payload)
    {
        return Some(d);
    }
    if (src_port == 44116 || dst_port == 44116)
        && let Some(d) = super::moldudp64::dissect_moldudp64(payload)
    {
        return Some(d);
    }
    if (src_port == 44123 || dst_port == 44123)
        && let Some(d) = super::nbrtpmux::dissect_nbrtpmux(payload)
    {
        return Some(d);
    }
    if (src_port == 4242 || dst_port == 4242)
        && let Some(d) = super::nebula::dissect_nebula(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::umtsrrc::dissect_umtsrrc(payload)
    {
        return Some(d);
    }
    if (src_port == 5556 || dst_port == 5556)
        && let Some(d) = super::ardrone::dissect_ardrone(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::ltenas::dissect_ltenas(payload)
    {
        return Some(d);
    }
    if (src_port == 42007 || dst_port == 42007)
        && let Some(d) = super::cattp::dissect_cattp(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::lterrc::dissect_lterrc(payload)
    {
        return Some(d);
    }
    if (src_port == 7946 || dst_port == 7946)
        && let Some(d) = super::serf::dissect_serf(payload)
    {
        return Some(d);
    }
    if (src_port == 8125 || dst_port == 8125)
        && let Some(d) = super::statsd::dissect_statsd(payload)
    {
        return Some(d);
    }
    if (src_port == 5000 || dst_port == 5000)
        && let Some(d) = super::unistim::dissect_unistim(payload)
    {
        return Some(d);
    }
    if (src_port == 42008 || dst_port == 42008)
        && let Some(d) = super::cfdp::dissect_cfdp(payload)
    {
        return Some(d);
    }
    if (src_port == 17 || dst_port == 17)
        && let Some(d) = super::qotd::dissect_qotd(payload)
    {
        return Some(d);
    }
    if (src_port == 30491 || dst_port == 30491)
        && let Some(d) = super::vsomeip::dissect_vsomeip(payload)
    {
        return Some(d);
    }
    if (src_port == 42003 || dst_port == 42003)
        && let Some(d) = super::alc::dissect_alc(payload)
    {
        return Some(d);
    }
    if (src_port == 5555 || dst_port == 5555)
        && let Some(d) = super::arubaerm::dissect_arubaerm(payload)
    {
        return Some(d);
    }
    if (src_port == 3357 || dst_port == 3357)
        && let Some(d) = super::ax4000::dissect_ax4000(payload)
    {
        return Some(d);
    }
    if (src_port == 6969 || dst_port == 6969)
        && let Some(d) = super::bttracker::dissect_bttracker(payload)
    {
        return Some(d);
    }
    if (src_port == 42001 || dst_port == 42001)
        && let Some(d) = super::ccsds::dissect_ccsds(payload)
    {
        return Some(d);
    }
    if (src_port == 8004 || dst_port == 8004)
        && let Some(d) = super::cigi::dissect_cigi(payload)
    {
        return Some(d);
    }
    if (src_port == 42013 || dst_port == 42013)
        && let Some(d) = super::ehs::dissect_ehs(payload)
    {
        return Some(d);
    }
    if (src_port == 20202 || dst_port == 20202)
        && let Some(d) = super::gvsp::dissect_gvsp(payload)
    {
        return Some(d);
    }
    if (src_port == 47000 || dst_port == 47000)
        && let Some(d) = super::hcrt::dissect_hcrt(payload)
    {
        return Some(d);
    }
    if (src_port == 44125 || dst_port == 44125)
        && let Some(d) = super::interlink::dissect_interlink(payload)
    {
        return Some(d);
    }
    if (src_port == 44121 || dst_port == 44121)
        && let Some(d) = super::lct::dissect_lct(payload)
    {
        return Some(d);
    }
    if (src_port == 44115 || dst_port == 44115)
        && let Some(d) = super::moldudp::dissect_moldudp(payload)
    {
        return Some(d);
    }
    if (src_port == 49999 || dst_port == 49999)
        && let Some(d) = super::nxp802154sniffer::dissect_nxp802154sniffer(payload)
    {
        return Some(d);
    }
    if (src_port == 2001 || dst_port == 2001)
        && let Some(d) = super::optommp::dissect_optommp(payload)
    {
        return Some(d);
    }
    if (src_port == 1984 || dst_port == 1984)
        && let Some(d) = super::osmux::dissect_osmux(payload)
    {
        return Some(d);
    }
    if (src_port == 664 || dst_port == 664)
        && let Some(d) = super::rsp::dissect_rsp(payload)
    {
        return Some(d);
    }
    if (src_port == 45217 || dst_port == 45217)
        && let Some(d) = super::simple::dissect_simple(payload)
    {
        return Some(d);
    }
    if (src_port == 49 || dst_port == 49)
        && let Some(d) = super::tacacsudp::dissect_tacacsudp(payload)
    {
        return Some(d);
    }
    if (src_port == 49153 || dst_port == 49153)
        && let Some(d) = super::uhd::dissect_uhd(payload)
    {
        return Some(d);
    }
    if (src_port == 4991 || dst_port == 4991)
        && let Some(d) = super::vrt::dissect_vrt(payload)
    {
        return Some(d);
    }
    if (src_port == 173 || dst_port == 173)
        && let Some(d) = super::xyplex::dissect_xyplex(payload)
    {
        return Some(d);
    }
    if (src_port == 30511 || dst_port == 30511)
        && let Some(d) = super::busmirroring::dissect_busmirroring(payload)
    {
        return Some(d);
    }
    if (src_port == 20000 || dst_port == 20000)
        && let Some(d) = super::cannelloni::dissect_cannelloni(payload)
    {
        return Some(d);
    }
    if (src_port == 3610 || dst_port == 3610)
        && let Some(d) = super::echonetlite::dissect_echonetlite(payload)
    {
        return Some(d);
    }
    if (src_port == 42 || dst_port == 42)
        && let Some(d) = super::nameserver::dissect_nameserver(payload)
    {
        return Some(d);
    }
    if (src_port == 45225 || dst_port == 45225)
        && let Some(d) = super::vsip::dissect_vsip(payload)
    {
        return Some(d);
    }
    if (src_port == 13907 || dst_port == 13907)
        && let Some(d) = super::wassp::dissect_wassp(payload)
    {
        return Some(d);
    }
    if (src_port == 44118 || dst_port == 44118)
        && let Some(d) = super::atnbp::dissect_atnbp(payload)
    {
        return Some(d);
    }
    if (src_port == 5070 || dst_port == 5070)
        && let Some(d) = super::bfcp::dissect_bfcp(payload)
    {
        return Some(d);
    }
    if (src_port == 11898 || dst_port == 11898)
        && let Some(d) = super::caneth::dissect_caneth(payload)
    {
        return Some(d);
    }
    if (src_port == 45214 || dst_port == 45214)
        && let Some(d) = super::pdutransport::dissect_pdutransport(payload)
    {
        return Some(d);
    }
    if (src_port == 45215 || dst_port == 45215)
        && let Some(d) = super::rudp::dissect_rudp(payload)
    {
        return Some(d);
    }
    if (src_port == 45228 || dst_port == 45228)
        && let Some(d) = super::ziop::dissect_ziop(payload)
    {
        return Some(d);
    }
    if (src_port == 15118 || dst_port == 15118)
        && let Some(d) = super::iso15118::dissect_iso15118(payload)
    {
        return Some(d);
    }
    if (src_port == 17755 || dst_port == 17755)
        && let Some(d) = super::scop::dissect_scop(payload)
    {
        return Some(d);
    }
    if (src_port == 7447 || dst_port == 7447)
        && let Some(d) = super::zenoh::dissect_zenoh(payload)
    {
        return Some(d);
    }
    if (src_port == 4534 || dst_port == 4534)
        && let Some(d) = super::armagetronad::dissect_armagetronad(payload)
    {
        return Some(d);
    }
    if (src_port == 42004 || dst_port == 42004)
        && let Some(d) = super::autosarnm::dissect_autosarnm(payload)
    {
        return Some(d);
    }
    if (src_port == 7010 || dst_port == 7010)
        && let Some(d) = super::fivecolegacy::dissect_fivecolegacy(payload)
    {
        return Some(d);
    }
    if (src_port == 2099 || dst_port == 2099)
        && let Some(d) = super::h501::dissect_h501(payload)
    {
        return Some(d);
    }
    if (src_port == 12965 || dst_port == 12965)
        && let Some(d) = super::lbmr::dissect_lbmr(payload)
    {
        return Some(d);
    }
    if (src_port == 45219 || dst_port == 45219)
        && let Some(d) = super::sprt::dissect_sprt(payload)
    {
        return Some(d);
    }
    if (src_port == 45220 || dst_port == 45220)
        && let Some(d) = super::sscop::dissect_sscop(payload)
    {
        return Some(d);
    }
    if (src_port == 3478 || dst_port == 3478)
        && let Some(d) = super::turnchannel::dissect_turnchannel(payload)
    {
        return Some(d);
    }
    if (src_port == 2949 || dst_port == 2949)
        && let Some(d) = super::wtls::dissect_wtls(payload)
    {
        return Some(d);
    }
    if (src_port == 1884 || dst_port == 1884)
        && let Some(d) = super::mqttsn::dissect_mqttsn(payload)
    {
        return Some(d);
    }
    if (src_port == 9956 || dst_port == 9956)
        && let Some(d) = super::ajns::dissect_ajns(payload)
    {
        return Some(d);
    }
    if (src_port == 42019 || dst_port == 42019)
        && let Some(d) = super::fpmux::dissect_fpmux(payload)
    {
        return Some(d);
    }
    if (src_port == 7255 || dst_port == 7255)
        && let Some(d) = super::idn::dissect_idn(payload)
    {
        return Some(d);
    }
    if (src_port == 44101 || dst_port == 44101)
        && let Some(d) = super::lapd::dissect_lapd(payload)
    {
        return Some(d);
    }
    if (src_port == 44129 || dst_port == 44129)
        && let Some(d) = super::lterrcudp::dissect_lterrcudp(payload)
    {
        return Some(d);
    }
    if (src_port == 37 || dst_port == 37)
        && let Some(d) = super::timeproto::dissect_timeproto(payload)
    {
        return Some(d);
    }
    if (src_port == 10001 || dst_port == 10001)
        && let Some(d) = super::ubdp::dissect_ubdp(payload)
    {
        return Some(d);
    }
    if (src_port == 45226 || dst_port == 45226)
        && let Some(d) = super::wimaxmacphy::dissect_wimaxmacphy(payload)
    {
        return Some(d);
    }
    if (src_port == 32000 || dst_port == 32000)
        && let Some(d) = super::uaudp::dissect_uaudp(payload)
    {
        return Some(d);
    }
    if (src_port == 4557 || dst_port == 4557)
        && let Some(d) = super::amp::dissect_amp(payload)
    {
        return Some(d);
    }
    None
}

/// Dissects primary UDP application, telecom, gaming, and telemetry protocols.
#[inline(never)]
fn dissect_udp_primary(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<ProtocolDissection> {
    if (src_port == 9955 || dst_port == 9955)
        && let Some(d) = super::ardp::dissect_ardp(payload)
    {
        return Some(d);
    }
    if (src_port == 8611 || dst_port == 8611)
        && let Some(d) = super::bjnp::dissect_bjnp(payload)
    {
        return Some(d);
    }
    if (src_port == 389 || dst_port == 389)
        && let Some(d) = super::cldap::dissect_cldap(payload)
    {
        return Some(d);
    }
    if (src_port == 1090 || dst_port == 1090)
        && let Some(d) = super::ff::dissect_ff(payload)
    {
        return Some(d);
    }
    if (src_port == 18246 || dst_port == 18246)
        && let Some(d) = super::egd::dissect_egd(payload)
    {
        return Some(d);
    }
    if (src_port == 6060 || dst_port == 6060)
        && let Some(d) = super::esio::dissect_esio(payload)
    {
        return Some(d);
    }
    if (src_port == 5050 || dst_port == 5050)
        && let Some(d) = super::sbus::dissect_sbus(payload)
    {
        return Some(d);
    }
    if (src_port == 17224 || dst_port == 17224)
        && let Some(d) = super::trdp::dissect_trdp(payload)
    {
        return Some(d);
    }
    if (src_port == 9877 || dst_port == 9877)
        && let Some(d) = super::opensafetyudp::dissect_opensafetyudp(payload)
    {
        return Some(d);
    }
    if (src_port == 6160 || dst_port == 6160)
        && let Some(d) = super::ecmp::dissect_ecmp(payload)
    {
        return Some(d);
    }
    if (src_port == 3567 || dst_port == 3567)
        && let Some(d) = super::dof::dissect_dof(payload)
    {
        return Some(d);
    }
    if (src_port == 2065 || dst_port == 2065)
        && let Some(d) = super::dlsw::dissect_dlsw(payload)
    {
        return Some(d);
    }
    if (src_port == 9901 || dst_port == 9901)
        && let Some(d) = super::enrp::dissect_enrp(payload)
    {
        return Some(d);
    }
    if (src_port == 3452 || dst_port == 3452)
        && let Some(d) = super::sabp::dissect_sabp(payload)
    {
        return Some(d);
    }
    if (src_port == 3386 || dst_port == 3386)
        && let Some(d) = super::gtpprime::dissect_gtpprime(payload)
    {
        return Some(d);
    }
    if (src_port == 2157 || dst_port == 2157)
        && let Some(d) = super::gprsns::dissect_gprsns(payload)
    {
        return Some(d);
    }
    if (src_port == 4729 || dst_port == 4729)
        && let Some(d) = super::gsmtap::dissect_gsmtap(payload)
    {
        return Some(d);
    }
    if (src_port == 699 || dst_port == 699)
        && let Some(d) = super::a11::dissect_a11(payload)
    {
        return Some(d);
    }
    if (src_port == 23272 || dst_port == 23272)
        && let Some(d) = super::a21::dissect_a21(payload)
    {
        return Some(d);
    }
    if (src_port == 2231 || dst_port == 2231)
        && let Some(d) = super::wimaxasncp::dissect_wimaxasncp(payload)
    {
        return Some(d);
    }
    if (src_port == 7275 || dst_port == 7275)
        && let Some(d) = super::ulp::dissect_ulp(payload)
    {
        return Some(d);
    }
    if (src_port == 5555 || dst_port == 5555)
        && let Some(d) = super::sigcomp::dissect_sigcomp(payload)
    {
        return Some(d);
    }
    if (src_port == 925 || dst_port == 925)
        && let Some(d) = super::acdr::dissect_acdr(payload)
    {
        return Some(d);
    }
    if (src_port == 9200 || dst_port == 9200)
        && let Some(d) = super::wsp::dissect_wsp(payload)
    {
        return Some(d);
    }
    if (src_port == 9201 || dst_port == 9201)
        && let Some(d) = super::wtp::dissect_wtp(payload)
    {
        return Some(d);
    }
    if (src_port == 2944 || dst_port == 2944)
        && let Some(d) = super::megaco::dissect_megaco(payload)
    {
        return Some(d);
    }
    if (src_port == 2945 || dst_port == 2945)
        && let Some(d) = super::h248::dissect_h248(payload)
    {
        return Some(d);
    }
    if (src_port == 4569 || dst_port == 4569)
        && let Some(d) = super::iax2::dissect_iax2(payload)
    {
        return Some(d);
    }
    if (src_port == 22222 || dst_port == 22222)
        && let Some(d) = super::rtpproxy::dissect_rtpproxy(payload)
    {
        return Some(d);
    }
    if (src_port == 701 || dst_port == 701)
        && let Some(d) = super::lmp::dissect_lmp(payload)
    {
        return Some(d);
    }
    if (src_port == 2313 || dst_port == 2313)
        && let Some(d) = super::iapp::dissect_iapp(payload)
    {
        return Some(d);
    }
    if (src_port == 12223 || dst_port == 12223)
        && let Some(d) = super::lwapp::dissect_lwapp(payload)
    {
        return Some(d);
    }
    if (src_port == 1293 || dst_port == 1293)
        && let Some(d) = super::pktc::dissect_pktc(payload)
    {
        return Some(d);
    }
    if (src_port == 2246 || dst_port == 2246)
        && let Some(d) = super::pktcmtafqdn::dissect_pktcmtafqdn(payload)
    {
        return Some(d);
    }
    if (src_port == 4555 || dst_port == 4555)
        && let Some(d) = super::realmrsip::dissect_realmrsip(payload)
    {
        return Some(d);
    }
    if (src_port == 3804 || dst_port == 3804)
        && let Some(d) = super::hiqnet::dissect_hiqnet(payload)
    {
        return Some(d);
    }
    if (src_port == 3130 || dst_port == 3130)
        && let Some(d) = super::icp::dissect_icp(payload)
    {
        return Some(d);
    }
    if (src_port == 5201 || dst_port == 5201)
        && let Some(d) = super::iperf3::dissect_iperf3(payload)
    {
        return Some(d);
    }
    if (src_port == 8848 || dst_port == 8848)
        && let Some(d) = super::ipvs::dissect_ipvs(payload)
    {
        return Some(d);
    }
    if (src_port == 19948 || dst_port == 19948)
        && let Some(d) = super::kdp::dissect_kdp(payload)
    {
        return Some(d);
    }
    if (src_port == 910 || dst_port == 910)
        && let Some(d) = super::kink::dissect_kink(payload)
    {
        return Some(d);
    }
    if (src_port == 2345 || dst_port == 2345)
        && let Some(d) = super::knet::dissect_knet(payload)
    {
        return Some(d);
    }
    if (src_port == 750 || dst_port == 750)
        && let Some(d) = super::krb4::dissect_krb4(payload)
    {
        return Some(d);
    }
    if (src_port == 4937 || dst_port == 4937)
        && let Some(d) = super::lls::dissect_lls(payload)
    {
        return Some(d);
    }
    if (src_port == 921 || dst_port == 921)
        && let Some(d) = super::lwres::dissect_lwres(payload)
    {
        return Some(d);
    }
    if (src_port == 6454 || dst_port == 6454)
        && let Some(d) = super::artnet::dissect_artnet(payload)
    {
        return Some(d);
    }
    if (src_port == 3000 || dst_port == 3000)
        && let Some(d) = super::dis::dissect_dis(payload)
    {
        return Some(d);
    }
    if (src_port == 3956 || dst_port == 3956)
        && let Some(d) = super::gvcp::dissect_gvcp(payload)
    {
        return Some(d);
    }
    if (src_port == 4556 || dst_port == 4556)
        && let Some(d) = super::bpv6::dissect_bpv6(payload)
    {
        return Some(d);
    }
    if (src_port == 4556 || dst_port == 4556)
        && let Some(d) = super::bpv7::dissect_bpv7(payload)
    {
        return Some(d);
    }
    if (src_port == 1113 || dst_port == 1113)
        && let Some(d) = super::ltp::dissect_ltp(payload)
    {
        return Some(d);
    }
    if (src_port == 9875 || dst_port == 9875)
        && let Some(d) = super::sap::dissect_sap(payload)
    {
        return Some(d);
    }
    if (src_port == 5031 || dst_port == 5031)
        && let Some(d) = super::dmp::dissect_dmp(payload)
    {
        return Some(d);
    }
    if (src_port == 3333 || dst_port == 3333)
        && let Some(d) = super::enttec::dissect_enttec(payload)
    {
        return Some(d);
    }
    if (src_port == 65000 || dst_port == 65000)
        && let Some(d) = super::ocp1::dissect_ocp1(payload)
    {
        return Some(d);
    }
    if (src_port == 5004 || dst_port == 5004)
        && let Some(d) = super::applemidi::dissect_applemidi(payload)
    {
        return Some(d);
    }
    if (src_port == 9214 || dst_port == 9214)
        && let Some(d) = super::dvbipdc::dissect_dvbipdc(payload)
    {
        return Some(d);
    }
    if (src_port == 11430 || dst_port == 11430)
        && let Some(d) = super::lsdp::dissect_lsdp(payload)
    {
        return Some(d);
    }
    if (src_port == 12340 || dst_port == 12340)
        && let Some(d) = super::mp2t::dissect_mp2t(payload)
    {
        return Some(d);
    }
    if (src_port == 13819 || dst_port == 13819)
        && let Some(d) = super::dsmcc::dissect_dsmcc(payload)
    {
        return Some(d);
    }
    if (src_port == 2269 || dst_port == 2269)
        && let Some(d) = super::mikey::dissect_mikey(payload)
    {
        return Some(d);
    }
    if (src_port == 24576 || dst_port == 24576)
        && let Some(d) = super::mint::dissect_mint(payload)
    {
        return Some(d);
    }
    if (src_port == 1755 || dst_port == 1755)
        && let Some(d) = super::msmms::dissect_msmms(payload)
    {
        return Some(d);
    }
    if (src_port == 7075 || dst_port == 7075)
        && let Some(d) = super::nano::dissect_nano(payload)
    {
        return Some(d);
    }
    if (src_port == 5264 || dst_port == 5264)
        && let Some(d) = super::njack::dissect_njack(payload)
    {
        return Some(d);
    }
    if (src_port == 269 || dst_port == 269)
        && let Some(d) = super::packetbb::dissect_packetbb(payload)
    {
        return Some(d);
    }
    if (src_port == 716 || dst_port == 716)
        && let Some(d) = super::pana::dissect_pana(payload)
    {
        return Some(d);
    }
    if (src_port == 7000 || dst_port == 7000)
        && let Some(d) = super::rx::dissect_rx(payload)
    {
        return Some(d);
    }
    if (src_port == 7003 || dst_port == 7003)
        && let Some(d) = super::afs::dissect_afs(payload)
    {
        return Some(d);
    }
    if (src_port == 1044 || dst_port == 1044)
        && let Some(d) = super::uftp4::dissect_uftp4(payload)
    {
        return Some(d);
    }
    if (src_port == 1044 || dst_port == 1044)
        && let Some(d) = super::uftp5::dissect_uftp5(payload)
    {
        return Some(d);
    }
    if (src_port == 631 || dst_port == 631)
        && let Some(d) = super::cups::dissect_cups(payload)
    {
        return Some(d);
    }
    if (src_port == 3389 || dst_port == 3389)
        && let Some(d) = super::rdpudp::dissect_rdpudp(payload)
    {
        return Some(d);
    }
    if (src_port == 6970 || dst_port == 6970)
        && let Some(d) = super::rdt::dissect_rdt(payload)
    {
        return Some(d);
    }
    if (src_port == 5000 || dst_port == 5000)
        && let Some(d) = super::tapa::dissect_tapa(payload)
    {
        return Some(d);
    }
    if (src_port == 6118 || dst_port == 6118)
        && let Some(d) = super::tipc::dissect_tipc(payload)
    {
        return Some(d);
    }
    if (src_port == 2190 || dst_port == 2190)
        && let Some(d) = super::tivoconnect::dissect_tivoconnect(payload)
    {
        return Some(d);
    }
    if (src_port == 3121 || dst_port == 3121)
        && let Some(d) = super::tpcp::dissect_tpcp(payload)
    {
        return Some(d);
    }
    if (src_port == 37008 || dst_port == 37008)
        && let Some(d) = super::tzsp::dissect_tzsp(payload)
    {
        return Some(d);
    }
    if (src_port == 45564 || dst_port == 45564)
        && let Some(d) = super::ath::dissect_ath(payload)
    {
        return Some(d);
    }
    if (src_port == 2002 || dst_port == 2002)
        && let Some(d) = super::roughtime::dissect_roughtime(payload)
    {
        return Some(d);
    }
    if (src_port == 1101 || dst_port == 1101)
        && let Some(d) = super::sebek::dissect_sebek(payload)
    {
        return Some(d);
    }
    if (src_port == 6277 || dst_port == 6277)
        && let Some(d) = super::dcc::dissect_dcc(payload)
    {
        return Some(d);
    }
    if (src_port == 4000 || dst_port == 4000)
        && let Some(d) = super::icq::dissect_icq(payload)
    {
        return Some(d);
    }
    if (src_port == 9999 || dst_port == 9999)
        && let Some(d) = super::tplinksmarthome::dissect_tplinksmarthome(payload)
    {
        return Some(d);
    }
    if (src_port == 3483 || dst_port == 3483)
        && let Some(d) = super::slimp3::dissect_slimp3(payload)
    {
        return Some(d);
    }
    if (src_port == 21105 || dst_port == 21105)
        && let Some(d) = super::z21::dissect_z21(payload)
    {
        return Some(d);
    }
    if (src_port == 177 || dst_port == 177)
        && let Some(d) = super::xdmcp::dissect_xdmcp(payload)
    {
        return Some(d);
    }
    if (src_port == 513 || dst_port == 513)
        && let Some(d) = super::who::dissect_who(payload)
    {
        return Some(d);
    }
    if (src_port == 19132 || dst_port == 19132)
        && let Some(d) = super::raknet::dissect_raknet(payload)
    {
        return Some(d);
    }
    if (src_port == 26000 || dst_port == 26000)
        && let Some(d) = super::quake::dissect_quake(payload)
    {
        return Some(d);
    }
    if (src_port == 27910 || dst_port == 27910)
        && let Some(d) = super::quake2::dissect_quake2(payload)
    {
        return Some(d);
    }
    if (src_port == 27960 || dst_port == 27960)
        && let Some(d) = super::quake3::dissect_quake3(payload)
    {
        return Some(d);
    }
    if (src_port == 27500 || dst_port == 27500)
        && let Some(d) = super::quakeworld::dissect_quakeworld(payload)
    {
        return Some(d);
    }
    if (src_port == 27036 || dst_port == 27036)
        && let Some(d) = super::steamihsdiscovery::dissect_steamihsdiscovery(payload)
    {
        return Some(d);
    }
    if (src_port == 8767 || dst_port == 8767)
        && let Some(d) = super::ts2::dissect_ts2(payload)
    {
        return Some(d);
    }
    if (src_port == 7074 || dst_port == 7074)
        && let Some(d) = super::tetra::dissect_tetra(payload)
    {
        return Some(d);
    }
    if (src_port == 4661 || dst_port == 4661)
        && let Some(d) = super::edonkey::dissect_edonkey(payload)
    {
        return Some(d);
    }
    if (src_port == 44109 || dst_port == 44109)
        && let Some(d) = super::li5g::dissect_li5g(payload)
    {
        return Some(d);
    }
    if (src_port == 11 || dst_port == 11)
        && let Some(d) = super::systat::dissect_systat(payload)
    {
        return Some(d);
    }
    if (src_port == 44110 || dst_port == 44110)
        && let Some(d) = super::lsc::dissect_lsc(payload)
    {
        return Some(d);
    }
    if (src_port == 4061 || dst_port == 4061)
        && let Some(d) = super::icep::dissect_icep(payload)
    {
        return Some(d);
    }
    if (src_port == 6801 || dst_port == 6801)
        && let Some(d) = super::hsfz::dissect_hsfz(payload)
    {
        return Some(d);
    }
    if (src_port == 44103 || dst_port == 44103)
        && let Some(d) = super::h245::dissect_h245(payload)
    {
        return Some(d);
    }
    if (src_port == 1547 || dst_port == 1547)
        && let Some(d) = super::laplink::dissect_laplink(payload)
    {
        return Some(d);
    }
    None
}
