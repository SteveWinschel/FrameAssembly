//! TCP Layer 7 reverse protocol dispatch (web/OSI/RPC, storage/messaging, and primary TCP ports).

use crate::reverse::ProtocolDissection;

/// Dissects extended TCP Layer 7 protocols preserving port and magic precedence.
pub(crate) fn dissect_tcp_protocols(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    dissect_tcp_web_osi_and_rpc(src_port, dst_port, payload)
        .or_else(|| dissect_tcp_storage_and_misc(src_port, dst_port, payload))
        .or_else(|| dissect_tcp_primary(src_port, dst_port, payload))
}

/// Dissects TCP web, OSI, RPC, observability, and messaging protocols (part 1).
#[inline(never)]
fn dissect_tcp_web_osi_and_rpc(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if (src_port == 4460 || dst_port == 4460)
        && let Some(d) = super::ntske::dissect_ntske(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::bhttp::dissect_bhttp(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::ohttp::dissect_ohttp(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::cose::dissect_cose(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::sgp32::dissect_sgp32(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::sgp22::dissect_sgp22(payload)
    {
        return Some(d);
    }
    if (src_port == 443 || dst_port == 443)
        && let Some(d) = super::masque::dissect_masque_tcp(payload)
    {
        return Some(d);
    }
    if (src_port == 4210 || dst_port == 4210)
        && let Some(d) = super::rdmap::dissect_rdmap(payload)
    {
        return Some(d);
    }
    if (src_port == 13400 || dst_port == 13400)
        && let Some(d) = super::uds::dissect_uds(crate::ast::TransportProto::Tcp, payload)
    {
        return Some(d);
    }
    if (src_port == 5555 || dst_port == 5555)
        && let Some(d) = super::xcp::dissect_xcp(crate::ast::TransportProto::Tcp, payload)
    {
        return Some(d);
    }
    if (src_port == 3340 || dst_port == 3340)
        && let Some(d) = super::derp::dissect_derp(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::caldav::dissect_caldav(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::nostr::dissect_nostr(payload)
    {
        return Some(d);
    }
    if (src_port == 5555 || dst_port == 5555)
        && let Some(d) = super::adb::dissect_adb(payload)
    {
        return Some(d);
    }
    if (src_port == 70 || dst_port == 70)
        && let Some(d) = super::gopherplus::dissect_gopherplus(payload)
    {
        return Some(d);
    }
    if (src_port == 4222 || dst_port == 4222)
        && let Some(d) = super::gsup::dissect_gsup(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::carddav::dissect_carddav(payload)
    {
        return Some(d);
    }
    if (src_port == 4222 || dst_port == 4222)
        && let Some(d) = super::nats::dissect_nats(payload)
    {
        return Some(d);
    }
    if (src_port == 5555 || dst_port == 5555)
        && let Some(d) = super::riemann::dissect_riemann(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::webdav::dissect_webdav(payload)
    {
        return Some(d);
    }
    if (src_port == 6789 || dst_port == 6789)
        && let Some(d) = super::ceph::dissect_ceph(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::soap::dissect_soap(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::openadr::dissect_openadr(payload)
    {
        return Some(d);
    }
    if (src_port == 8086 || dst_port == 8086)
        && let Some(d) = super::influxline::dissect_influxline(payload)
    {
        return Some(d);
    }
    if (src_port == 3100 || dst_port == 3100)
        && let Some(d) = super::loki::dissect_loki(payload)
    {
        return Some(d);
    }
    if (src_port == 9411 || dst_port == 9411)
        && let Some(d) = super::zipkin::dissect_zipkin(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::jmap::dissect_jmap(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::odoh::dissect_odoh(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::xmlrpc::dissect_xmlrpc(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::acme::dissect_acme(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::jsonrpc::dissect_jsonrpc(payload)
    {
        return Some(d);
    }
    if (src_port == 2083 || dst_port == 2083)
        && let Some(d) = super::radsec::dissect_radsec(payload)
    {
        return Some(d);
    }
    if (src_port == 1965 || dst_port == 1965)
        && let Some(d) = super::gemini::dissect_gemini(payload)
    {
        return Some(d);
    }
    if (src_port == 6514 || dst_port == 6514)
        && let Some(d) = super::syslogtls::dissect_syslogtls(payload)
    {
        return Some(d);
    }
    if (src_port == 853 || dst_port == 853)
        && let Some(d) = super::dot::dissect_dot(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::haystack::dissect_haystack(payload)
    {
        return Some(d);
    }
    if (src_port == 4318 || dst_port == 4318)
        && let Some(d) = super::otlp::dissect_otlp(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::graphql::dissect_graphql(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::restconf::dissect_restconf(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::scvp::dissect_scvp(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::hessian::dissect_hessian(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::ocpi::dissect_ocpi(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::ftam::dissect_ftam(payload)
    {
        return Some(d);
    }
    if (src_port == 2101 || dst_port == 2101)
        && let Some(d) = super::ntrip::dissect_ntrip(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::x400p1::dissect_x400p1(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::dvcs::dissect_dvcs(payload)
    {
        return Some(d);
    }
    if (src_port == 9100 || dst_port == 9100)
        && let Some(d) = super::prometheus::dissect_prometheus(payload)
    {
        return Some(d);
    }
    if (src_port == 3389 || dst_port == 3389)
        && let Some(d) = super::t124::dissect_t124(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::p772::dissect_p772(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::x400p3::dissect_x400p3(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::x400p7::dissect_x400p7(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::dap::dissect_dap(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::cmip::dissect_cmip(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::disp::dissect_disp(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::dop::dissect_dop(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::dsp::dissect_dsp(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::x400p22::dissect_x400p22(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::fhir::dissect_fhir(payload)
    {
        return Some(d);
    }
    if (src_port == 8983 || dst_port == 8983)
        && let Some(d) = super::solr::dissect_solr(payload)
    {
        return Some(d);
    }
    if (src_port == 11371 || dst_port == 11371)
        && let Some(d) = super::hkp::dissect_hkp(payload)
    {
        return Some(d);
    }
    if (src_port == 28015 || dst_port == 28015)
        && let Some(d) = super::rethinkdb::dissect_rethinkdb(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::scim::dissect_scim(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::scep::dissect_scep(payload)
    {
        return Some(d);
    }
    if (src_port == 3389 || dst_port == 3389)
        && let Some(d) = super::t125::dissect_t125(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::crl::dissect_crl(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::ieee20305::dissect_ieee20305(payload)
    {
        return Some(d);
    }
    if (src_port == 8080 || dst_port == 8080)
        && let Some(d) = super::ocpp::dissect_ocpp(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::rtse::dissect_rtse(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::est::dissect_est(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::acse::dissect_acse(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::ros::dissect_ros(payload)
    {
        return Some(d);
    }
    if (src_port == 41021 || dst_port == 41021)
        && let Some(d) = super::vxi11core::dissect_vxi11core(payload)
    {
        return Some(d);
    }
    if (src_port == 5001 || dst_port == 5001)
        && let Some(d) = super::mtconnect::dissect_mtconnect(payload)
    {
        return Some(d);
    }
    if (src_port == 9701 || dst_port == 9701)
        && let Some(d) = super::jxta::dissect_jxta(payload)
    {
        return Some(d);
    }
    if (src_port == 4379 || dst_port == 4379)
        && let Some(d) = super::ctdb::dissect_ctdb(payload)
    {
        return Some(d);
    }
    if (src_port == 3420 || dst_port == 3420)
        && let Some(d) = super::ifcp::dissect_ifcp(payload)
    {
        return Some(d);
    }
    if (src_port == 45202 || dst_port == 45202)
        && let Some(d) = super::zmtp::dissect_zmtp(payload)
    {
        return Some(d);
    }
    if (src_port == 61613 || dst_port == 61613)
        && let Some(d) = super::stomp::dissect_stomp(payload)
    {
        return Some(d);
    }
    if (src_port == 3333 || dst_port == 3333)
        && let Some(d) = super::stratumv1::dissect_stratumv1(payload)
    {
        return Some(d);
    }
    if (src_port == 8009 || dst_port == 8009)
        && let Some(d) = super::ajp13::dissect_ajp13(payload)
    {
        return Some(d);
    }
    if (src_port == 41023 || dst_port == 41023)
        && let Some(d) = super::vxi11intr::dissect_vxi11intr(payload)
    {
        return Some(d);
    }
    if (src_port == 4721 || dst_port == 4721)
        && let Some(d) = super::csta::dissect_csta(payload)
    {
        return Some(d);
    }
    if (src_port == 5701 || dst_port == 5701)
        && let Some(d) = super::hzlcst::dissect_hzlcst(payload)
    {
        return Some(d);
    }
    if (src_port == 45242 || dst_port == 45242)
        && let Some(d) = super::ouch::dissect_ouch(payload)
    {
        return Some(d);
    }
    if (src_port == 2181 || dst_port == 2181)
        && let Some(d) = super::zookeeper::dissect_zookeeper(payload)
    {
        return Some(d);
    }
    if (src_port == 15 || dst_port == 15)
        && let Some(d) = super::netstat::dissect_netstat(payload)
    {
        return Some(d);
    }
    if (src_port == 41022 || dst_port == 41022)
        && let Some(d) = super::vxi11async::dissect_vxi11async(payload)
    {
        return Some(d);
    }
    if (src_port == 24007 || dst_port == 24007)
        && let Some(d) = super::glustercbk::dissect_glustercbk(payload)
    {
        return Some(d);
    }
    if (src_port == 24007 || dst_port == 24007)
        && let Some(d) = super::glusterdump::dissect_glusterdump(payload)
    {
        return Some(d);
    }
    if (src_port == 24007 || dst_port == 24007)
        && let Some(d) = super::glusterfs::dissect_glusterfs(payload)
    {
        return Some(d);
    }
    if (src_port == 24007 || dst_port == 24007)
        && let Some(d) = super::glusterhnd::dissect_glusterhnd(payload)
    {
        return Some(d);
    }
    if (src_port == 24007 || dst_port == 24007)
        && let Some(d) = super::glustermgmt::dissect_glustermgmt(payload)
    {
        return Some(d);
    }
    if (src_port == 24007 || dst_port == 24007)
        && let Some(d) = super::glusterpmap::dissect_glusterpmap(payload)
    {
        return Some(d);
    }
    if (src_port == 50010 || dst_port == 50010)
        && let Some(d) = super::hdfsdata::dissect_hdfsdata(payload)
    {
        return Some(d);
    }
    if (src_port == 41014 || dst_port == 41014)
        && let Some(d) = super::nfsauth::dissect_nfsauth(payload)
    {
        return Some(d);
    }
    if (src_port == 4242 || dst_port == 4242)
        && let Some(d) = super::opentsdb::dissect_opentsdb(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::osipres::dissect_osipres(payload)
    {
        return Some(d);
    }
    if (src_port == 41025 || dst_port == 41025)
        && let Some(d) = super::rexd::dissect_rexd(payload)
    {
        return Some(d);
    }
    if (src_port == 41013 || dst_port == 41013)
        && let Some(d) = super::ypxfr::dissect_ypxfr(payload)
    {
        return Some(d);
    }
    if (src_port == 18080 || dst_port == 18080)
        && let Some(d) = super::monero::dissect_monero(payload)
    {
        return Some(d);
    }
    if (src_port == 44109 || dst_port == 44109)
        && let Some(d) = super::li5g::dissect_li5g(payload)
    {
        return Some(d);
    }
    if (src_port == 6640 || dst_port == 6640)
        && let Some(d) = super::ovsdb::dissect_ovsdb(payload)
    {
        return Some(d);
    }
    if (src_port == 1213 || dst_port == 1213)
        && let Some(d) = super::gift::dissect_gift(payload)
    {
        return Some(d);
    }
    if (src_port == 5910 || dst_port == 5910)
        && let Some(d) = super::spice::dissect_spice(payload)
    {
        return Some(d);
    }
    if (src_port == 20000 || dst_port == 20000)
        && let Some(d) = super::dnp3sa::dissect_dnp3sa(payload)
    {
        return Some(d);
    }
    if (src_port == 9000 || dst_port == 9000)
        && let Some(d) = super::clickhouse::dissect_clickhouse(payload)
    {
        return Some(d);
    }
    if (src_port == 9100 || dst_port == 9100)
        && let Some(d) = super::zpl::dissect_zpl(payload)
    {
        return Some(d);
    }
    if (src_port == 9339 || dst_port == 9339)
        && let Some(d) = super::gnmi::dissect_gnmi(payload)
    {
        return Some(d);
    }
    if (src_port == 7777 || dst_port == 7777)
        && let Some(d) = super::ocfs2::dissect_ocfs2(payload)
    {
        return Some(d);
    }
    if (src_port == 444 || dst_port == 444)
        && let Some(d) = super::snpp::dissect_snpp(payload)
    {
        return Some(d);
    }
    if (src_port == 2003 || dst_port == 2003)
        && let Some(d) = super::graphite::dissect_graphite(payload)
    {
        return Some(d);
    }
    if (src_port == 8787 || dst_port == 8787)
        && let Some(d) = super::drb::dissect_drb(payload)
    {
        return Some(d);
    }
    if (src_port == 42018 || dst_port == 42018)
        && let Some(d) = super::forces::dissect_forces(payload)
    {
        return Some(d);
    }
    if (src_port == 1414 || dst_port == 1414)
        && let Some(d) = super::mq::dissect_mq(payload)
    {
        return Some(d);
    }
    if (src_port == 45234 || dst_port == 45234)
        && let Some(d) = super::proxy::dissect_proxy(payload)
    {
        return Some(d);
    }
    if (src_port == 19 || dst_port == 19)
        && let Some(d) = super::chargen::dissect_chargen(payload)
    {
        return Some(d);
    }
    if (src_port == 11 || dst_port == 11)
        && let Some(d) = super::systat::dissect_systat(payload)
    {
        return Some(d);
    }
    None
}

/// Dissects TCP storage, broker, database, terminal, and legacy protocols (part 2).
#[inline(never)]
fn dissect_tcp_storage_and_misc(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<ProtocolDissection> {
    if (src_port == 13 || dst_port == 13)
        && let Some(d) = super::daytime::dissect_daytime(payload)
    {
        return Some(d);
    }
    if (src_port == 30000 || dst_port == 30000)
        && let Some(d) = super::cia3093::dissect_cia3093(payload)
    {
        return Some(d);
    }
    if (src_port == 8333 || dst_port == 8333)
        && let Some(d) = super::bitcoin::dissect_bitcoin(payload)
    {
        return Some(d);
    }
    if (src_port == 24 || dst_port == 24)
        && let Some(d) = super::lmtp::dissect_lmtp(payload)
    {
        return Some(d);
    }
    if (src_port == 44110 || dst_port == 44110)
        && let Some(d) = super::lsc::dissect_lsc(payload)
    {
        return Some(d);
    }
    if (src_port == 45227 || dst_port == 45227)
        && let Some(d) = super::yami::dissect_yami(payload)
    {
        return Some(d);
    }
    if (src_port == 24224 || dst_port == 24224)
        && let Some(d) = super::fluentd::dissect_fluentd(payload)
    {
        return Some(d);
    }
    if (src_port == 9100 || dst_port == 9100)
        && let Some(d) = super::hpjpl::dissect_hpjpl(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::cotp::dissect_cotp(payload)
    {
        return Some(d);
    }
    if (src_port == 44107 || dst_port == 44107)
        && let Some(d) = super::iso8583::dissect_iso8583(payload)
    {
        return Some(d);
    }
    if (src_port == 44120 || dst_port == 44120)
        && let Some(d) = super::iwarpmpa::dissect_iwarpmpa(payload)
    {
        return Some(d);
    }
    if (src_port == 11300 || dst_port == 11300)
        && let Some(d) = super::beanstalkd::dissect_beanstalkd(payload)
    {
        return Some(d);
    }
    if (src_port == 10001 || dst_port == 10001)
        && let Some(d) = super::mbus::dissect_mbus(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::osises::dissect_osises(payload)
    {
        return Some(d);
    }
    if (src_port == 7687 || dst_port == 7687)
        && let Some(d) = super::bolt::dissect_bolt(payload)
    {
        return Some(d);
    }
    if (src_port == 9 || dst_port == 9)
        && let Some(d) = super::discard::dissect_discard(payload)
    {
        return Some(d);
    }
    if (src_port == 10002 || dst_port == 10002)
        && let Some(d) = super::dlt645::dissect_dlt645(payload)
    {
        return Some(d);
    }
    if (src_port == 5721 || dst_port == 5721)
        && let Some(d) = super::dtpt::dissect_dtpt(payload)
    {
        return Some(d);
    }
    if (src_port == 4001 || dst_port == 4001)
        && let Some(d) = super::libp2p::dissect_libp2p(payload)
    {
        return Some(d);
    }
    if (src_port == 366 || dst_port == 366)
        && let Some(d) = super::odmr::dissect_odmr(payload)
    {
        return Some(d);
    }
    if (src_port == 41144 || dst_port == 41144)
        && let Some(d) = super::tsdns::dissect_tsdns(payload)
    {
        return Some(d);
    }
    if (src_port == 30303 || dst_port == 30303)
        && let Some(d) = super::devp2p::dissect_devp2p(payload)
    {
        return Some(d);
    }
    if (src_port == 20880 || dst_port == 20880)
        && let Some(d) = super::dubbo::dissect_dubbo(payload)
    {
        return Some(d);
    }
    if (src_port == 42014 || dst_port == 42014)
        && let Some(d) = super::erldp::dissect_erldp(payload)
    {
        return Some(d);
    }
    if (src_port == 512 || dst_port == 512)
        && let Some(d) = super::rexec::dissect_rexec(payload)
    {
        return Some(d);
    }
    if (src_port == 300 || dst_port == 300)
        && let Some(d) = super::spartan::dissect_spartan(payload)
    {
        return Some(d);
    }
    if (src_port == 2628 || dst_port == 2628)
        && let Some(d) = super::dictp::dissect_dictp(payload)
    {
        return Some(d);
    }
    if (src_port == 44122 || dst_port == 44122)
        && let Some(d) = super::lbmsrs::dissect_lbmsrs(payload)
    {
        return Some(d);
    }
    if (src_port == 61616 || dst_port == 61616)
        && let Some(d) = super::openwire::dissect_openwire(payload)
    {
        return Some(d);
    }
    if (src_port == 5037 || dst_port == 5037)
        && let Some(d) = super::adbcs::dissect_adbcs(payload)
    {
        return Some(d);
    }
    if (src_port == 8008 || dst_port == 8008)
        && let Some(d) = super::beegfs::dissect_beegfs(payload)
    {
        return Some(d);
    }
    if (src_port == 40001 || dst_port == 40001)
        && let Some(d) = super::capnp::dissect_capnp(payload)
    {
        return Some(d);
    }
    if (src_port == 4224 || dst_port == 4224)
        && let Some(d) = super::cast::dissect_cast(payload)
    {
        return Some(d);
    }
    if (src_port == 42002 || dst_port == 42002)
        && let Some(d) = super::dbus::dissect_dbus(payload)
    {
        return Some(d);
    }
    if (src_port == 5064 || dst_port == 5064)
        && let Some(d) = super::epicsca::dissect_epicsca(payload)
    {
        return Some(d);
    }
    if (src_port == 44130 || dst_port == 44130)
        && let Some(d) = super::linxtcp::dissect_linxtcp(payload)
    {
        return Some(d);
    }
    if (src_port == 45240 || dst_port == 45240)
        && let Some(d) = super::osc::dissect_osc(payload)
    {
        return Some(d);
    }
    if (src_port == 6650 || dst_port == 6650)
        && let Some(d) = super::pulsar::dissect_pulsar(payload)
    {
        return Some(d);
    }
    if (src_port == 45201 || dst_port == 45201)
        && let Some(d) = super::scylla::dissect_scylla(payload)
    {
        return Some(d);
    }
    if (src_port == 11311 || dst_port == 11311)
        && let Some(d) = super::tcpros::dissect_tcpros(payload)
    {
        return Some(d);
    }
    if (src_port == 45222 || dst_port == 45222)
        && let Some(d) = super::tuxedo::dissect_tuxedo(payload)
    {
        return Some(d);
    }
    if (src_port == 3000 || dst_port == 3000)
        && let Some(d) = super::aerospike::dissect_aerospike(payload)
    {
        return Some(d);
    }
    if (src_port == 44105 || dst_port == 44105)
        && let Some(d) = super::iec101::dissect_iec101(payload)
    {
        return Some(d);
    }
    if (src_port == 44106 || dst_port == 44106)
        && let Some(d) = super::iec103::dissect_iec103(payload)
    {
        return Some(d);
    }
    if (src_port == 547 || dst_port == 547)
        && let Some(d) = super::dhcpv6bulk::dissect_dhcpv6bulk(payload)
    {
        return Some(d);
    }
    if (src_port == 42016 || dst_port == 42016)
        && let Some(d) = super::etch::dissect_etch(payload)
    {
        return Some(d);
    }
    if (src_port == 40002 || dst_port == 40002)
        && let Some(d) = super::fixsbe::dissect_fixsbe(payload)
    {
        return Some(d);
    }
    if (src_port == 10000 || dst_port == 10000)
        && let Some(d) = super::hpfeeds::dissect_hpfeeds(payload)
    {
        return Some(d);
    }
    if (src_port == 5001 || dst_port == 5001)
        && let Some(d) = super::hsms::dissect_hsms(payload)
    {
        return Some(d);
    }
    if (src_port == 4061 || dst_port == 4061)
        && let Some(d) = super::icep::dissect_icep(payload)
    {
        return Some(d);
    }
    if (src_port == 45216 || dst_port == 45216)
        && let Some(d) = super::selfm::dissect_selfm(payload)
    {
        return Some(d);
    }
    if (src_port == 6817 || dst_port == 6817)
        && let Some(d) = super::slurm::dissect_slurm(payload)
    {
        return Some(d);
    }
    if (src_port == 9100 || dst_port == 9100)
        && let Some(d) = super::escpos::dissect_escpos(payload)
    {
        return Some(d);
    }
    if (src_port == 4321 || dst_port == 4321)
        && let Some(d) = super::rwhois::dissect_rwhois(payload)
    {
        return Some(d);
    }
    if (src_port == 29536 || dst_port == 29536)
        && let Some(d) = super::socketcand::dissect_socketcand(payload)
    {
        return Some(d);
    }
    if (src_port == 22000 || dst_port == 22000)
        && let Some(d) = super::syncthing::dissect_syncthing(payload)
    {
        return Some(d);
    }
    if (src_port == 1861 || dst_port == 1861)
        && let Some(d) = super::vicp::dissect_vicp(payload)
    {
        return Some(d);
    }
    if (src_port == 42027 || dst_port == 42027)
        && let Some(d) = super::ged125::dissect_ged125(payload)
    {
        return Some(d);
    }
    if (src_port == 2809 || dst_port == 2809)
        && let Some(d) = super::giop::dissect_giop(payload)
    {
        return Some(d);
    }
    if (src_port == 10800 || dst_port == 10800)
        && let Some(d) = super::ignite::dissect_ignite(payload)
    {
        return Some(d);
    }
    if (src_port == 2502 || dst_port == 2502)
        && let Some(d) = super::kdsp::dissect_kdsp(payload)
    {
        return Some(d);
    }
    if (src_port == 44111 || dst_port == 44111)
        && let Some(d) = super::mausb::dissect_mausb(payload)
    {
        return Some(d);
    }
    if (src_port == 106 || dst_port == 106)
        && let Some(d) = super::poppassd::dissect_poppassd(payload)
    {
        return Some(d);
    }
    if (src_port == 5 || dst_port == 5)
        && let Some(d) = super::rje::dissect_rje(payload)
    {
        return Some(d);
    }
    if (src_port == 4190 || dst_port == 4190)
        && let Some(d) = super::sieve::dissect_sieve(payload)
    {
        return Some(d);
    }
    if (src_port == 45231 || dst_port == 45231)
        && let Some(d) = super::skype::dissect_skype(payload)
    {
        return Some(d);
    }
    if (src_port == 540 || dst_port == 540)
        && let Some(d) = super::uucp::dissect_uucp(payload)
    {
        return Some(d);
    }
    if (src_port == 42012 || dst_port == 42012)
        && let Some(d) = super::dtcpip::dissect_dtcpip(payload)
    {
        return Some(d);
    }
    if (src_port == 1649 || dst_port == 1649)
        && let Some(d) = super::kermit::dissect_kermit(payload)
    {
        return Some(d);
    }
    if (src_port == 5253 || dst_port == 5253)
        && let Some(d) = super::netsync::dissect_netsync(payload)
    {
        return Some(d);
    }
    if (src_port == 113 || dst_port == 113)
        && let Some(d) = super::rfc1413::dissect_rfc1413(payload)
    {
        return Some(d);
    }
    if (src_port == 5190 || dst_port == 5190)
        && let Some(d) = super::aim::dissect_aim(payload)
    {
        return Some(d);
    }
    if (src_port == 40003 || dst_port == 40003)
        && let Some(d) = super::cboeboe::dissect_cboeboe(payload)
    {
        return Some(d);
    }
    if (src_port == 7 || dst_port == 7)
        && let Some(d) = super::echoproto::dissect_echoproto(payload)
    {
        return Some(d);
    }
    if (src_port == 6801 || dst_port == 6801)
        && let Some(d) = super::hsfz::dissect_hsfz(payload)
    {
        return Some(d);
    }
    if (src_port == 8601 || dst_port == 8601)
        && let Some(d) = super::simulcrypt::dissect_simulcrypt(payload)
    {
        return Some(d);
    }
    if (src_port == 45235 || dst_port == 45235)
        && let Some(d) = super::tali::dissect_tali(payload)
    {
        return Some(d);
    }
    if (src_port == 3301 || dst_port == 3301)
        && let Some(d) = super::tarantool::dissect_tarantool(payload)
    {
        return Some(d);
    }
    if (src_port == 44102 || dst_port == 44102)
        && let Some(d) = super::h223::dissect_h223(payload)
    {
        return Some(d);
    }
    if (src_port == 44108 || dst_port == 44108)
        && let Some(d) = super::lg8979::dissect_lg8979(payload)
    {
        return Some(d);
    }
    if (src_port == 9001 || dst_port == 9001)
        && let Some(d) = super::tor::dissect_tor(payload)
    {
        return Some(d);
    }
    if (src_port == 42009 || dst_port == 42009)
        && let Some(d) = super::cp2179::dissect_cp2179(payload)
    {
        return Some(d);
    }
    if (src_port == 9000 || dst_port == 9000)
        && let Some(d) = super::fcgi::dissect_fcgi(payload)
    {
        return Some(d);
    }
    if (src_port == 8020 || dst_port == 8020)
        && let Some(d) = super::hdfs::dissect_hdfs(payload)
    {
        return Some(d);
    }
    if (src_port == 44112 || dst_port == 44112)
        && let Some(d) = super::mbrtu::dissect_mbrtu(payload)
    {
        return Some(d);
    }
    if (src_port == 5557 || dst_port == 5557)
        && let Some(d) = super::nng::dissect_nng(payload)
    {
        return Some(d);
    }
    if (src_port == 4002 || dst_port == 4002)
        && let Some(d) = super::opsi::dissect_opsi(payload)
    {
        return Some(d);
    }
    if (src_port == 4401 || dst_port == 4401)
        && let Some(d) = super::osdp::dissect_osdp(payload)
    {
        return Some(d);
    }
    if (src_port == 45232 || dst_port == 45232)
        && let Some(d) = super::pdc::dissect_pdc(payload)
    {
        return Some(d);
    }
    if (src_port == 2002 || dst_port == 2002)
        && let Some(d) = super::rpcap::dissect_rpcap(payload)
    {
        return Some(d);
    }
    if (src_port == 3240 || dst_port == 3240)
        && let Some(d) = super::usbip::dissect_usbip(payload)
    {
        return Some(d);
    }
    if (src_port == 1900 || dst_port == 1900)
        && let Some(d) = super::nex::dissect_nex(payload)
    {
        return Some(d);
    }
    if (src_port == 650 || dst_port == 650)
        && let Some(d) = super::obex::dissect_obex(payload)
    {
        return Some(d);
    }
    if (src_port == 18000 || dst_port == 18000)
        && let Some(d) = super::seedlink::dissect_seedlink(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::tpkt::dissect_tpkt(payload)
    {
        return Some(d);
    }
    if (src_port == 20007 || dst_port == 20007)
        && let Some(d) = super::zvt::dissect_zvt(payload)
    {
        return Some(d);
    }
    if (src_port == 79 || dst_port == 79)
        && let Some(d) = super::finger::dissect_finger(payload)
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
    if (src_port == 4556 || dst_port == 4556)
        && let Some(d) = super::tcpcl::dissect_tcpcl(payload)
    {
        return Some(d);
    }
    if (src_port == 8567 || dst_port == 8567)
        && let Some(d) = super::dtps::dissect_dtps(payload)
    {
        return Some(d);
    }
    if (src_port == 1234 || dst_port == 1234)
        && let Some(d) = super::gdb::dissect_gdb(payload)
    {
        return Some(d);
    }
    if (src_port == 3724 || dst_port == 3724)
        && let Some(d) = super::wow::dissect_wow(payload)
    {
        return Some(d);
    }
    if (src_port == 70 || dst_port == 70)
        && let Some(d) = super::gopher::dissect_gopher(payload)
    {
        return Some(d);
    }
    if (src_port == 45241 || dst_port == 45241)
        && let Some(d) = super::soupbintcp::dissect_soupbintcp(payload)
    {
        return Some(d);
    }
    if (src_port == 42005 || dst_port == 42005)
        && let Some(d) = super::banana::dissect_banana(payload)
    {
        return Some(d);
    }
    if (src_port == 44117 || dst_port == 44117)
        && let Some(d) = super::nasdaqsoup::dissect_nasdaqsoup(payload)
    {
        return Some(d);
    }
    None
}

/// Dissects primary TCP application, telecom, industrial, and remote-access protocols.
#[inline(never)]
fn dissect_tcp_primary(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<ProtocolDissection> {
    if (src_port == 674 || dst_port == 674)
        && let Some(d) = super::acap::dissect_acap(payload)
    {
        return Some(d);
    }
    if (src_port == 9955 || dst_port == 9955)
        && let Some(d) = super::ardp::dissect_ardp(payload)
    {
        return Some(d);
    }
    if (src_port == 10288 || dst_port == 10288)
        && let Some(d) = super::beep::dissect_beep(payload)
    {
        return Some(d);
    }
    if (src_port == 7890 || dst_port == 7890)
        && let Some(d) = super::cmpp::dissect_cmpp(payload)
    {
        return Some(d);
    }
    if (src_port == 2401 || dst_port == 2401)
        && let Some(d) = super::cvspserver::dissect_cvspserver(payload)
    {
        return Some(d);
    }
    if (src_port == 5445 || dst_port == 5445)
        && let Some(d) = super::artemis::dissect_artemis(payload)
    {
        return Some(d);
    }
    if (src_port == 2812 || dst_port == 2812)
        && let Some(d) = super::atmtcp::dissect_atmtcp(payload)
    {
        return Some(d);
    }
    if (src_port == 1090 || dst_port == 1090)
        && let Some(d) = super::ff::dissect_ff(payload)
    {
        return Some(d);
    }
    if (src_port == 5997 || dst_port == 5997)
        && let Some(d) = super::elcom::dissect_elcom(payload)
    {
        return Some(d);
    }
    if (src_port == 6160 || dst_port == 6160)
        && let Some(d) = super::ecmp::dissect_ecmp(payload)
    {
        return Some(d);
    }
    if (src_port == 7000 || dst_port == 7000)
        && let Some(d) = super::gryphon::dissect_gryphon(payload)
    {
        return Some(d);
    }
    if (src_port == 102 || dst_port == 102)
        && let Some(d) = super::h1::dissect_h1(payload)
    {
        return Some(d);
    }
    if (src_port == 2065 || dst_port == 2065)
        && let Some(d) = super::dlsw::dissect_dlsw(payload)
    {
        return Some(d);
    }
    if (src_port == 21064 || dst_port == 21064)
        && let Some(d) = super::dlm3::dissect_dlm3(payload)
    {
        return Some(d);
    }
    if (src_port == 3050 || dst_port == 3050)
        && let Some(d) = super::gdsdb::dissect_gdsdb(payload)
    {
        return Some(d);
    }
    if (src_port == 9300 || dst_port == 9300)
        && let Some(d) = super::elasticsearch::dissect_elasticsearch(payload)
    {
        return Some(d);
    }
    if (src_port == 4369 || dst_port == 4369)
        && let Some(d) = super::epmd::dissect_epmd(payload)
    {
        return Some(d);
    }
    if (src_port == 7871 || dst_port == 7871)
        && let Some(d) = super::dpp::dissect_dpp(payload)
    {
        return Some(d);
    }
    if (src_port == 8074 || dst_port == 8074)
        && let Some(d) = super::gadugadu::dissect_gadugadu(payload)
    {
        return Some(d);
    }
    if (src_port == 6346 || dst_port == 6346)
        && let Some(d) = super::gnutella::dissect_gnutella(payload)
    {
        return Some(d);
    }
    if (src_port == 3386 || dst_port == 3386)
        && let Some(d) = super::gtpprime::dissect_gtpprime(payload)
    {
        return Some(d);
    }
    if (src_port == 3002 || dst_port == 3002)
        && let Some(d) = super::gsmipa::dissect_gsmipa(payload)
    {
        return Some(d);
    }
    if (src_port == 48049 || dst_port == 48049)
        && let Some(d) = super::cbsp::dissect_cbsp(payload)
    {
        return Some(d);
    }
    if (src_port == 14001 || dst_port == 14001)
        && let Some(d) = super::uma::dissect_uma(payload)
    {
        return Some(d);
    }
    if (src_port == 16321 || dst_port == 16321)
        && let Some(d) = super::dectmitelrfp::dissect_dectmitelrfp(payload)
    {
        return Some(d);
    }
    if (src_port == 7275 || dst_port == 7275)
        && let Some(d) = super::ulp::dissect_ulp(payload)
    {
        return Some(d);
    }
    if (src_port == 7276 || dst_port == 7276)
        && let Some(d) = super::ilp::dissect_ilp(payload)
    {
        return Some(d);
    }
    if (src_port == 5555 || dst_port == 5555)
        && let Some(d) = super::sigcomp::dissect_sigcomp(payload)
    {
        return Some(d);
    }
    if (src_port == 8010 || dst_port == 8010)
        && let Some(d) = super::ucp::dissect_ucp(payload)
    {
        return Some(d);
    }
    if (src_port == 9971 || dst_port == 9971)
        && let Some(d) = super::cimd::dissect_cimd(payload)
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
    if (src_port == 3288 || dst_port == 3288)
        && let Some(d) = super::cops::dissect_cops(payload)
    {
        return Some(d);
    }
    if (src_port == 2855 || dst_port == 2855)
        && let Some(d) = super::msrp::dissect_msrp(payload)
    {
        return Some(d);
    }
    if (src_port == 6075 || dst_port == 6075)
        && let Some(d) = super::mrcpv2::dissect_mrcpv2(payload)
    {
        return Some(d);
    }
    if (src_port == 22222 || dst_port == 22222)
        && let Some(d) = super::rtpproxy::dissect_rtpproxy(payload)
    {
        return Some(d);
    }
    if (src_port == 6668 || dst_port == 6668)
        && let Some(d) = super::ipdc::dissect_ipdc(payload)
    {
        return Some(d);
    }
    if (src_port == 4737 || dst_port == 4737)
        && let Some(d) = super::ipdr::dissect_ipdr(payload)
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
    if (src_port == 5201 || dst_port == 5201)
        && let Some(d) = super::iperf3::dissect_iperf3(payload)
    {
        return Some(d);
    }
    if (src_port == 9009 || dst_port == 9009)
        && let Some(d) = super::jdwp::dissect_jdwp(payload)
    {
        return Some(d);
    }
    if (src_port == 2501 || dst_port == 2501)
        && let Some(d) = super::kismet::dissect_kismet(payload)
    {
        return Some(d);
    }
    if (src_port == 2345 || dst_port == 2345)
        && let Some(d) = super::knet::dissect_knet(payload)
    {
        return Some(d);
    }
    if (src_port == 1978 || dst_port == 1978)
        && let Some(d) = super::kt::dissect_kt(payload)
    {
        return Some(d);
    }
    if (src_port == 5084 || dst_port == 5084)
        && let Some(d) = super::llrp::dissect_llrp(payload)
    {
        return Some(d);
    }
    if (src_port == 2111 || dst_port == 2111)
        && let Some(d) = super::sickcolaa::dissect_sickcolaa(payload)
    {
        return Some(d);
    }
    if (src_port == 2112 || dst_port == 2112)
        && let Some(d) = super::sickcolab::dissect_sickcolab(payload)
    {
        return Some(d);
    }
    if (src_port == 2001 || dst_port == 2001)
        && let Some(d) = super::djiuav::dissect_djiuav(payload)
    {
        return Some(d);
    }
    if (src_port == 4880 || dst_port == 4880)
        && let Some(d) = super::hislip::dissect_hislip(payload)
    {
        return Some(d);
    }
    if (src_port == 9000 || dst_port == 9000)
        && let Some(d) = super::s101::dissect_s101(payload)
    {
        return Some(d);
    }
    if (src_port == 5066 || dst_port == 5066)
        && let Some(d) = super::s5066sis::dissect_s5066sis(payload)
    {
        return Some(d);
    }
    if (src_port == 8500 || dst_port == 8500)
        && let Some(d) = super::fmtp::dissect_fmtp(payload)
    {
        return Some(d);
    }
    if (src_port == 1935 || dst_port == 1935)
        && let Some(d) = super::rtmp::dissect_rtmp(payload)
    {
        return Some(d);
    }
    if (src_port == 65000 || dst_port == 65000)
        && let Some(d) = super::ocp1::dissect_ocp1(payload)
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
    if (src_port == 15740 || dst_port == 15740)
        && let Some(d) = super::ptpip::dissect_ptpip(payload)
    {
        return Some(d);
    }
    if (src_port == 2269 || dst_port == 2269)
        && let Some(d) = super::mikey::dissect_mikey(payload)
    {
        return Some(d);
    }
    if (src_port == 1755 || dst_port == 1755)
        && let Some(d) = super::msmms::dissect_msmms(payload)
    {
        return Some(d);
    }
    if (src_port == 1863 || dst_port == 1863)
        && let Some(d) = super::msnms::dissect_msnms(payload)
    {
        return Some(d);
    }
    if (src_port == 7075 || dst_port == 7075)
        && let Some(d) = super::nano::dissect_nano(payload)
    {
        return Some(d);
    }
    if (src_port == 9389 || dst_port == 9389)
        && let Some(d) = super::nmf::dissect_nmf(payload)
    {
        return Some(d);
    }
    if (src_port == 7911 || dst_port == 7911)
        && let Some(d) = super::omapi::dissect_omapi(payload)
    {
        return Some(d);
    }
    if (src_port == 44321 || dst_port == 44321)
        && let Some(d) = super::pmcd::dissect_pmcd(payload)
    {
        return Some(d);
    }
    if (src_port == 44322 || dst_port == 44322)
        && let Some(d) = super::pmproxy::dissect_pmproxy(payload)
    {
        return Some(d);
    }
    if (src_port == 1723 || dst_port == 1723)
        && let Some(d) = super::pptp::dissect_pptp(payload)
    {
        return Some(d);
    }
    if (src_port == 9876 || dst_port == 9876)
        && let Some(d) = super::fix::dissect_fix(payload)
    {
        return Some(d);
    }
    if (src_port == 19042 || dst_port == 19042)
        && let Some(d) = super::xti::dissect_xti(payload)
    {
        return Some(d);
    }
    if (src_port == 3200 || dst_port == 3200)
        && let Some(d) = super::sapni::dissect_sapni(payload)
    {
        return Some(d);
    }
    if (src_port == 3200 || dst_port == 3200)
        && let Some(d) = super::sapdiag::dissect_sapdiag(payload)
    {
        return Some(d);
    }
    if (src_port == 40000 || dst_port == 40000)
        && let Some(d) = super::sapigs::dissect_sapigs(payload)
    {
        return Some(d);
    }
    if (src_port == 3300 || dst_port == 3300)
        && let Some(d) = super::saprfc::dissect_saprfc(payload)
    {
        return Some(d);
    }
    if (src_port == 30015 || dst_port == 30015)
        && let Some(d) = super::saphdb::dissect_saphdb(payload)
    {
        return Some(d);
    }
    if (src_port == 10000 || dst_port == 10000)
        && let Some(d) = super::ndmp::dissect_ndmp(payload)
    {
        return Some(d);
    }
    if (src_port == 10809 || dst_port == 10809)
        && let Some(d) = super::nbd::dissect_nbd(payload)
    {
        return Some(d);
    }
    if (src_port == 548 || dst_port == 548)
        && let Some(d) = super::dsi::dissect_dsi(payload)
    {
        return Some(d);
    }
    if (src_port == 548 || dst_port == 548)
        && let Some(d) = super::afp::dissect_afp(payload)
    {
        return Some(d);
    }
    if (src_port == 524 || dst_port == 524)
        && let Some(d) = super::ncp::dissect_ncp(payload)
    {
        return Some(d);
    }
    if (src_port == 873 || dst_port == 873)
        && let Some(d) = super::rsync::dissect_rsync(payload)
    {
        return Some(d);
    }
    if (src_port == 9418 || dst_port == 9418)
        && let Some(d) = super::git::dissect_git(payload)
    {
        return Some(d);
    }
    if (src_port == 3632 || dst_port == 3632)
        && let Some(d) = super::distcc::dissect_distcc(payload)
    {
        return Some(d);
    }
    if (src_port == 4155 || dst_port == 4155)
        && let Some(d) = super::bzr::dissect_bzr(payload)
    {
        return Some(d);
    }
    if (src_port == 17500 || dst_port == 17500)
        && let Some(d) = super::dblsp::dissect_dblsp(payload)
    {
        return Some(d);
    }
    if (src_port == 3245 || dst_port == 3245)
        && let Some(d) = super::opafe::dissect_opafe(payload)
    {
        return Some(d);
    }
    if (src_port == 104 || dst_port == 104)
        && let Some(d) = super::dicom::dissect_dicom(payload)
    {
        return Some(d);
    }
    if (src_port == 2575 || dst_port == 2575)
        && let Some(d) = super::hl7::dissect_hl7(payload)
    {
        return Some(d);
    }
    if (src_port == 631 || dst_port == 631)
        && let Some(d) = super::ipp::dissect_ipp(payload)
    {
        return Some(d);
    }
    if (src_port == 515 || dst_port == 515)
        && let Some(d) = super::lpd::dissect_lpd(payload)
    {
        return Some(d);
    }
    if (src_port == 3014 || dst_port == 3014)
        && let Some(d) = super::ndps::dissect_ndps(payload)
    {
        return Some(d);
    }
    if (src_port == 6566 || dst_port == 6566)
        && let Some(d) = super::sane::dissect_sane(payload)
    {
        return Some(d);
    }
    if (src_port == 6084 || dst_port == 6084)
        && let Some(d) = super::reloadframing::dissect_reloadframing(payload)
    {
        return Some(d);
    }
    if (src_port == 199 || dst_port == 199)
        && let Some(d) = super::smux::dissect_smux(payload)
    {
        return Some(d);
    }
    if (src_port == 6121 || dst_port == 6121)
        && let Some(d) = super::spdy::dissect_spdy(payload)
    {
        return Some(d);
    }
    if (src_port == 2321 || dst_port == 2321)
        && let Some(d) = super::tpm::dissect_tpm(payload)
    {
        return Some(d);
    }
    if (src_port == 4730 || dst_port == 4730)
        && let Some(d) = super::gearman::dissect_gearman(payload)
    {
        return Some(d);
    }
    if (src_port == 11210 || dst_port == 11210)
        && let Some(d) = super::couchbase::dissect_couchbase(payload)
    {
        return Some(d);
    }
    if (src_port == 1099 || dst_port == 1099)
        && let Some(d) = super::rmi::dissect_rmi(payload)
    {
        return Some(d);
    }
    if (src_port == 4788 || dst_port == 4788)
        && let Some(d) = super::xmcp::dissect_xmcp(payload)
    {
        return Some(d);
    }
    if (src_port == 2600 || dst_port == 2600)
        && let Some(d) = super::zebra::dissect_zebra(payload)
    {
        return Some(d);
    }
    if (src_port == 9090 || dst_port == 9090)
        && let Some(d) = super::thrift::dissect_thrift(payload)
    {
        return Some(d);
    }
    if (src_port == 829 || dst_port == 829)
        && let Some(d) = super::cmp::dissect_cmp(payload)
    {
        return Some(d);
    }
    if (src_port == 80 || dst_port == 80)
        && let Some(d) = super::pkixtsp::dissect_pkixtsp(payload)
    {
        return Some(d);
    }
    if (src_port == 5222 || dst_port == 5222)
        && let Some(d) = super::xmpp::dissect_xmpp(payload)
    {
        return Some(d);
    }
    if (src_port == 119 || dst_port == 119)
        && let Some(d) = super::nntp::dissect_nntp(payload)
    {
        return Some(d);
    }
    if (src_port == 1102 || dst_port == 1102)
        && let Some(d) = super::idmp::dissect_idmp(payload)
    {
        return Some(d);
    }
    if (src_port == 42 || dst_port == 42)
        && let Some(d) = super::winsrepl::dissect_winsrepl(payload)
    {
        return Some(d);
    }
    if (src_port == 1533 || dst_port == 1533)
        && let Some(d) = super::sametime::dissect_sametime(payload)
    {
        return Some(d);
    }
    if (src_port == 5050 || dst_port == 5050)
        && let Some(d) = super::ymsg::dissect_ymsg(payload)
    {
        return Some(d);
    }
    if (src_port == 4223 || dst_port == 4223)
        && let Some(d) = super::tfp::dissect_tfp(payload)
    {
        return Some(d);
    }
    if (src_port == 6000 || dst_port == 6000)
        && let Some(d) = super::x11::dissect_x11(payload)
    {
        return Some(d);
    }
    if (src_port == 513 || dst_port == 513)
        && let Some(d) = super::rlogin::dissect_rlogin(payload)
    {
        return Some(d);
    }
    if (src_port == 514 || dst_port == 514)
        && let Some(d) = super::rsh::dissect_rsh(payload)
    {
        return Some(d);
    }
    if (src_port == 210 || dst_port == 210)
        && let Some(d) = super::z3950::dissect_z3950(payload)
    {
        return Some(d);
    }
    if (src_port == 1998 || dst_port == 1998)
        && let Some(d) = super::xot::dissect_xot(payload)
    {
        return Some(d);
    }
    if (src_port == 7171 || dst_port == 7171)
        && let Some(d) = super::tibia::dissect_tibia(payload)
    {
        return Some(d);
    }
    if (src_port == 24800 || dst_port == 24800)
        && let Some(d) = super::synergy::dissect_synergy(payload)
    {
        return Some(d);
    }
    if (src_port == 4661 || dst_port == 4661)
        && let Some(d) = super::edonkey::dissect_edonkey(payload)
    {
        return Some(d);
    }
    if (src_port == 2234 || dst_port == 2234)
        && let Some(d) = super::slsk::dissect_slsk(payload)
    {
        return Some(d);
    }
    if (src_port == 2641 || dst_port == 2641)
        && let Some(d) = super::doirp::dissect_doirp(payload)
    {
        return Some(d);
    }
    if (src_port == 3490 || dst_port == 3490)
        && let Some(d) = super::dlt::dissect_dlt(payload)
    {
        return Some(d);
    }
    if (src_port == 3357 || dst_port == 3357)
        && let Some(d) = super::ax4000::dissect_ax4000(payload)
    {
        return Some(d);
    }
    if (src_port == 7447 || dst_port == 7447)
        && let Some(d) = super::zenoh::dissect_zenoh(payload)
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
    if (src_port == 9956 || dst_port == 9956)
        && let Some(d) = super::ajns::dissect_ajns(payload)
    {
        return Some(d);
    }
    None
}
