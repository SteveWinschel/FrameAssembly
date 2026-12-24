//! Layer 7 application, infrastructure, telemetry, enterprise, 5G/4G telecom, storage, and OT parsers.
//!
//! This module organizes the syntactic combinator parsers for all 128 Layer 7 protocols supported by
//! FrameAssembly across infrastructure services (`dns`, `mdns`, `llmnr`, `nbns`, `nbss`, `nbdgm`,
//! `dhcp`, `ntp`, `ptp`, `slp`, `portmap`), management (`SNMPv1`/`v2c`/`v3`, `radius`, `tacacs+`,
//! `Syslog`, `netconf`, `ipmi`, `twamp`, `collectd`, `agentx`, `zabbix`), web/RPC (`http`,
//! `http2`, `doh`, `ocsp`, `icap`, `proxyproto`, `grpc`, `websocket`, `tls`, `dtls`, `quic`,
//! `dcerpc`, `ntlm`, `rdp`, `socks`, `vnc`, `wsdiscovery`), media (`stun`, `turn`, `sip`, `rtp`,
//! `rtcp`, `rtsp`, `srt`, `h323`, `sccp`, `mgcp`), databases/queues/IoT (`mssql`, `cql`, `drda`,
//! `kafka`, `mongodb`, `tns`, `mysql`, `postgres`, `redis`, `memcached`, `mqtt`, `coap`, `amqp`,
//! `rtps`, `zep`, `matter`), storage (`iscsi`, `isns`, `smb`, `smb1`, `nfs`, `p9`), telecom
//! (`diameter`, `gtpc`, `pfcp`, `ngap`, `s1ap`, `m3ua`, `smpp`, `xnap`, `f1ap`, `e1ap`, `x2ap`),
//! and OT/ICS/ATM (`modbus`, `bacnet`, `dnp3`, `s7comm`, `s7commplus`, `iec104`, `mms`,
//! `synchrophasor`, `hartip`, `fins`, `melsec`, `someip`, `doip`, `c1222`, `gesrtp`, `rocplus`,
//! `bsap`, `knxnetip`, `rocev2`, `ams`, `dlms`, `rgoose`, `pcom`, `lon`, `asterix`).

use winnow::ModalResult as PResult;
use winnow::combinator::alt;
use winnow::prelude::*;

use crate::parser::{ParsedField, Stream};

pub(crate) mod agentx;
pub(crate) mod amqp;
pub(crate) mod ams;
pub(crate) mod asterix;
pub(crate) mod bacnet;
pub(crate) mod bittorrent;
pub(crate) mod bsap;
pub(crate) mod c1222;
pub(crate) mod coap;
pub(crate) mod collectd;
pub(crate) mod cql;
pub(crate) mod dcerpc;
pub(crate) mod dhcp;
pub(crate) mod diameter;
pub(crate) mod dlms;
pub(crate) mod dnp3;
pub(crate) mod dns;
pub(crate) mod doh;
pub(crate) mod doip;
pub(crate) mod drda;
pub(crate) mod dtls;
pub(crate) mod e1ap;
pub(crate) mod ethernetip;
pub(crate) mod f1ap;
pub(crate) mod fins;
pub(crate) mod ftp;
pub(crate) mod gesrtp;
pub(crate) mod grpc;
pub(crate) mod gtpc;
pub(crate) mod h323;
pub(crate) mod hartip;
pub(crate) mod http;
pub(crate) mod http2;
pub(crate) mod icap;
pub(crate) mod iec104;
pub(crate) mod imap;
pub(crate) mod ipfix;
pub(crate) mod ipmi;
pub(crate) mod irc;
pub(crate) mod iscsi;
pub(crate) mod isns;
pub(crate) mod kafka;
pub(crate) mod kerberos;
pub(crate) mod knxnetip;
pub(crate) mod kpasswd;
pub(crate) mod ldap;
pub(crate) mod llmnr;
pub(crate) mod lon;
pub(crate) mod m3ua;
pub(crate) mod matter;
pub(crate) mod mdns;
pub(crate) mod melsec;
pub(crate) mod memcached;
pub(crate) mod mgcp;
pub(crate) mod mms;
pub(crate) mod modbus;
pub(crate) mod mongodb;
pub(crate) mod mqtt;
pub(crate) mod mssql;
pub(crate) mod mysql;
pub(crate) mod nbdgm;
pub(crate) mod nbns;
pub(crate) mod nbss;
pub(crate) mod netconf;
pub(crate) mod netflow;
pub(crate) mod nfs;
pub(crate) mod ngap;
pub(crate) mod ntlm;
pub(crate) mod ntp;
pub(crate) mod nvmetcp;
pub(crate) mod ocsp;
pub(crate) mod opcua;
pub(crate) mod p9;
pub(crate) mod pcom;
pub(crate) mod pfcp;
pub(crate) mod pop3;
pub(crate) mod portmap;
pub(crate) mod postgres;
pub(crate) mod proxyproto;
pub(crate) mod ptp;
pub(crate) mod quic;
pub(crate) mod radius;
pub(crate) mod rdp;
pub(crate) mod redis;
pub(crate) mod rgoose;
pub(crate) mod rocev2;
pub(crate) mod rocplus;
pub(crate) mod rtcp;
pub(crate) mod rtp;
pub(crate) mod rtps;
pub(crate) mod rtsp;
pub(crate) mod s1ap;
pub(crate) mod s7comm;
pub(crate) mod s7commplus;
pub(crate) mod sccp;
pub(crate) mod sflow;
pub(crate) mod sip;
pub(crate) mod slp;
pub(crate) mod smb;
pub(crate) mod smb1;
pub(crate) mod smpp;
pub(crate) mod smtp;
pub(crate) mod snmp;
pub(crate) mod socks;
pub(crate) mod someip;
pub(crate) mod srt;
pub(crate) mod ssdp;
pub(crate) mod ssh;
pub(crate) mod stun;
pub(crate) mod synchrophasor;
pub(crate) mod syslog;
pub(crate) mod tacacs;
pub(crate) mod telnet;
pub(crate) mod tftp;
pub(crate) mod tls;
pub(crate) mod tns;
pub(crate) mod turn;
pub(crate) mod twamp;
pub(crate) mod vnc;
pub(crate) mod websocket;
pub(crate) mod whois;
pub(crate) mod wsdiscovery;
pub(crate) mod x2ap;
pub(crate) mod xnap;
pub(crate) mod zabbix;
pub(crate) mod zep;

pub(crate) use agentx::*;
pub(crate) use amqp::*;
pub(crate) use ams::*;
pub(crate) use asterix::*;
pub(crate) use bacnet::*;
pub(crate) use bittorrent::*;
pub(crate) use bsap::*;
pub(crate) use c1222::*;
pub(crate) use coap::*;
pub(crate) use collectd::*;
pub(crate) use cql::*;
pub(crate) use dcerpc::*;
pub(crate) use dhcp::*;
pub(crate) use diameter::*;
pub(crate) use dlms::*;
pub(crate) use dnp3::*;
pub(crate) use dns::*;
pub(crate) use doh::*;
pub(crate) use doip::*;
pub(crate) use drda::*;
pub(crate) use dtls::*;
pub(crate) use e1ap::*;
pub(crate) use ethernetip::*;
pub(crate) use f1ap::*;
pub(crate) use fins::*;
pub(crate) use ftp::*;
pub(crate) use gesrtp::*;
pub(crate) use grpc::*;
pub(crate) use gtpc::*;
pub(crate) use h323::*;
pub(crate) use hartip::*;
pub(crate) use http::*;
pub(crate) use http2::*;
pub(crate) use icap::*;
pub(crate) use iec104::*;
pub(crate) use imap::*;
pub(crate) use ipfix::*;
pub(crate) use ipmi::*;
pub(crate) use irc::*;
pub(crate) use iscsi::*;
pub(crate) use isns::*;
pub(crate) use kafka::*;
pub(crate) use kerberos::*;
pub(crate) use knxnetip::*;
pub(crate) use kpasswd::*;
pub(crate) use ldap::*;
pub(crate) use llmnr::*;
pub(crate) use lon::*;
pub(crate) use m3ua::*;
pub(crate) use matter::*;
pub(crate) use mdns::*;
pub(crate) use melsec::*;
pub(crate) use memcached::*;
pub(crate) use mgcp::*;
pub(crate) use mms::*;
pub(crate) use modbus::*;
pub(crate) use mongodb::*;
pub(crate) use mqtt::*;
pub(crate) use mssql::*;
pub(crate) use mysql::*;
pub(crate) use nbdgm::*;
pub(crate) use nbns::*;
pub(crate) use nbss::*;
pub(crate) use netconf::*;
pub(crate) use netflow::*;
pub(crate) use nfs::*;
pub(crate) use ngap::*;
pub(crate) use ntlm::*;
pub(crate) use ntp::*;
pub(crate) use nvmetcp::*;
pub(crate) use ocsp::*;
pub(crate) use opcua::*;
pub(crate) use p9::*;
pub(crate) use pcom::*;
pub(crate) use pfcp::*;
pub(crate) use pop3::*;
pub(crate) use portmap::*;
pub(crate) use postgres::*;
pub(crate) use proxyproto::*;
pub(crate) use ptp::*;
pub(crate) use quic::*;
pub(crate) use radius::*;
pub(crate) use rdp::*;
pub(crate) use redis::*;
pub(crate) use rgoose::*;
pub(crate) use rocev2::*;
pub(crate) use rocplus::*;
pub(crate) use rtcp::*;
pub(crate) use rtp::*;
pub(crate) use rtps::*;
pub(crate) use rtsp::*;
pub(crate) use s1ap::*;
pub(crate) use s7comm::*;
pub(crate) use s7commplus::*;
pub(crate) use sccp::*;
pub(crate) use sflow::*;
pub(crate) use sip::*;
pub(crate) use slp::*;
pub(crate) use smb::*;
pub(crate) use smb1::*;
pub(crate) use smpp::*;
pub(crate) use smtp::*;
pub(crate) use snmp::*;
pub(crate) use socks::*;
pub(crate) use someip::*;
pub(crate) use srt::*;
pub(crate) use ssdp::*;
pub(crate) use ssh::*;
pub(crate) use stun::*;
pub(crate) use synchrophasor::*;
pub(crate) use syslog::*;
pub(crate) use tacacs::*;
pub(crate) use telnet::*;
pub(crate) use tftp::*;
pub(crate) use tls::*;
pub(crate) use tns::*;
pub(crate) use turn::*;
pub(crate) use twamp::*;
pub(crate) use vnc::*;
pub(crate) use websocket::*;
pub(crate) use whois::*;
pub(crate) use wsdiscovery::*;
pub(crate) use x2ap::*;
pub(crate) use xnap::*;
pub(crate) use zabbix::*;
pub(crate) use zep::*;

/// Parses core Layer 7 protocol declarations and attribute fields (`<= 8` `alt` arms per tuple).
pub(crate) fn parse_legacy_l7_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            parse_amqp_field,
            parse_bacnet_field,
            parse_coap_field,
            parse_dhcp_field,
            parse_dnp3_field,
            parse_dns_field,
            parse_ethernetip_field,
            parse_ftp_field,
        )),
        alt((
            parse_grpc_field,
            parse_http_field,
            parse_http2_field,
            parse_imap_field,
            parse_ipfix_field,
            parse_kerberos_field,
            parse_ldap_field,
            parse_mdns_field,
        )),
        alt((
            parse_memcached_field,
            parse_modbus_field,
            parse_mqtt_field,
            parse_mysql_field,
            parse_netflow_field,
            parse_nfs_field,
            parse_ntp_field,
            parse_opcua_field,
        )),
        alt((
            parse_pop3_field,
            parse_postgres_field,
            parse_ptp_field,
            parse_quic_field,
            parse_radius_field,
            parse_redis_field,
            parse_rtp_field,
            parse_rtsp_field,
        )),
        alt((
            parse_s7comm_field,
            parse_sflow_field,
            parse_sip_field,
            parse_smb_field,
            parse_smtp_field,
            parse_snmp_field,
            parse_ssdp_field,
            parse_ssh_field,
        )),
        alt((
            parse_stun_field,
            parse_syslog_field,
            parse_tacacs_field,
            parse_telnet_field,
            parse_tftp_field,
            parse_tls_field,
            parse_websocket_field,
            parse_whois_field,
        )),
    ))
    .parse_next(input)
}

/// Parses extended Layer 7 enterprise, telecom, storage, and OT/ICS protocol fields (`<= 8` `alt` arms).
pub(crate) fn parse_ext_l7_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    alt((
        alt((
            alt((
                parse_bsap_field,
                parse_c1222_field,
                parse_dcerpc_field,
                parse_diameter_field,
                parse_doh_field,
                parse_doip_field,
                parse_fins_field,
                parse_gesrtp_field,
            )),
            alt((
                parse_gtpc_field,
                parse_h323_field,
                parse_hartip_field,
                parse_iec104_field,
                parse_ipmi_field,
                parse_irc_field,
                parse_iscsi_field,
                parse_kafka_field,
            )),
            alt((
                parse_knxnetip_field,
                parse_llmnr_field,
                parse_melsec_field,
                parse_mgcp_field,
                parse_mms_field,
                parse_mongodb_field,
                parse_mssql_field,
                parse_nbns_field,
            )),
            alt((
                parse_netconf_field,
                parse_ngap_field,
                parse_ntlm_field,
                parse_nvmetcp_field,
                parse_pfcp_field,
                parse_rdp_field,
                parse_rocev2_field,
                parse_rocplus_field,
            )),
            alt((
                parse_rtcp_field,
                parse_s1ap_field,
                parse_s7commplus_field,
                parse_sccp_field,
                parse_socks_field,
                parse_someip_field,
                parse_synchrophasor_field,
                parse_tns_field,
            )),
        )),
        alt((
            alt((
                parse_turn_field,
                parse_twamp_field,
                parse_vnc_field,
                parse_wsdiscovery_field,
                parse_ocsp_field,
                parse_portmap_field,
                parse_bittorrent_field,
                parse_zabbix_field,
            )),
            alt((
                parse_dtls_field,
                parse_icap_field,
                parse_ams_field,
                parse_rtps_field,
                parse_dlms_field,
                parse_rgoose_field,
                parse_pcom_field,
                parse_lon_field,
            )),
            alt((
                parse_asterix_field,
                parse_nbss_field,
                parse_nbdgm_field,
                parse_smb1_field,
                parse_collectd_field,
                parse_agentx_field,
                parse_kpasswd_field,
                parse_m3ua_field,
            )),
            alt((
                parse_smpp_field,
                parse_xnap_field,
                parse_f1ap_field,
                parse_e1ap_field,
                parse_x2ap_field,
                parse_cql_field,
                parse_drda_field,
                parse_p9_field,
            )),
            alt((
                parse_isns_field,
                parse_srt_field,
                parse_proxyproto_field,
                parse_slp_field,
                parse_zep_field,
                parse_matter_field,
            )),
        )),
    ))
    .parse_next(input)
}

// Extended v3.8.0 L7 parsers
pub(crate) mod a11;
pub(crate) mod a21;
pub(crate) mod acap;
pub(crate) mod acdr;
pub(crate) mod afp;
pub(crate) mod afs;
pub(crate) mod applemidi;
pub(crate) mod ardp;
pub(crate) mod artemis;
pub(crate) mod artnet;
pub(crate) mod ath;
pub(crate) mod atmtcp;
pub(crate) mod beep;
pub(crate) mod bicc;
pub(crate) mod bjnp;
pub(crate) mod bpv6;
pub(crate) mod bpv7;
pub(crate) mod bzr;
pub(crate) mod cbsp;
pub(crate) mod cimd;
pub(crate) mod cldap;
pub(crate) mod cmp;
pub(crate) mod cmpp;
pub(crate) mod cops;
pub(crate) mod couchbase;
pub(crate) mod cups;
pub(crate) mod cvspserver;
pub(crate) mod dblsp;
pub(crate) mod dcc;
pub(crate) mod dectmitelrfp;
pub(crate) mod dicom;
pub(crate) mod dis;
pub(crate) mod distcc;
pub(crate) mod djiuav;
pub(crate) mod dlm3;
pub(crate) mod dlsw;
pub(crate) mod dmp;
pub(crate) mod dof;
pub(crate) mod dpp;
pub(crate) mod dsi;
pub(crate) mod dsmcc;
pub(crate) mod dua;
pub(crate) mod dvbipdc;
pub(crate) mod e2ap;
pub(crate) mod ecmp;
pub(crate) mod edonkey;
pub(crate) mod egd;
pub(crate) mod elasticsearch;
pub(crate) mod elcom;
pub(crate) mod enrp;
pub(crate) mod enttec;
pub(crate) mod epmd;
pub(crate) mod esio;
pub(crate) mod ff;
pub(crate) mod fix;
pub(crate) mod fmtp;
pub(crate) mod gadugadu;
pub(crate) mod gdsdb;
pub(crate) mod gearman;
pub(crate) mod git;
pub(crate) mod gnutella;
pub(crate) mod gprsns;
pub(crate) mod gryphon;
pub(crate) mod gsmipa;
pub(crate) mod gsmtap;
pub(crate) mod gtpprime;
pub(crate) mod gvcp;
pub(crate) mod h1;
pub(crate) mod h248;
pub(crate) mod hiqnet;
pub(crate) mod hislip;
pub(crate) mod hl7;
pub(crate) mod hnbap;
pub(crate) mod iapp;
pub(crate) mod iax2;
pub(crate) mod icp;
pub(crate) mod icq;
pub(crate) mod idmp;
pub(crate) mod ilp;
pub(crate) mod ipdc;
pub(crate) mod ipdr;
pub(crate) mod iperf3;
pub(crate) mod ipp;
pub(crate) mod ipvs;
pub(crate) mod iua;
pub(crate) mod jdwp;
pub(crate) mod kdp;
pub(crate) mod kink;
pub(crate) mod kismet;
pub(crate) mod knet;
pub(crate) mod krb4;
pub(crate) mod kt;
pub(crate) mod lcsap;
pub(crate) mod llrp;
pub(crate) mod lls;
pub(crate) mod lmp;
pub(crate) mod lpd;
pub(crate) mod lsdp;
pub(crate) mod ltp;
pub(crate) mod lwapp;
pub(crate) mod lwres;
pub(crate) mod m2ap;
pub(crate) mod m2pa;
pub(crate) mod m2ua;
pub(crate) mod m3ap;
pub(crate) mod megaco;
pub(crate) mod mikey;
pub(crate) mod mint;
pub(crate) mod mp2t;
pub(crate) mod mrcpv2;
pub(crate) mod msmms;
pub(crate) mod msnms;
pub(crate) mod msrp;
pub(crate) mod nano;
pub(crate) mod nbap;
pub(crate) mod nbd;
pub(crate) mod ncp;
pub(crate) mod ndmp;
pub(crate) mod ndps;
pub(crate) mod njack;
pub(crate) mod nmf;
pub(crate) mod nntp;
pub(crate) mod ocp1;
pub(crate) mod omapi;
pub(crate) mod opafe;
pub(crate) mod opensafetyudp;
pub(crate) mod packetbb;
pub(crate) mod pana;
pub(crate) mod pkixtsp;
pub(crate) mod pktc;
pub(crate) mod pktcmtafqdn;
pub(crate) mod pmcd;
pub(crate) mod pmproxy;
pub(crate) mod pptp;
pub(crate) mod ptpip;
pub(crate) mod q931;
pub(crate) mod quake;
pub(crate) mod quake2;
pub(crate) mod quake3;
pub(crate) mod quakeworld;
pub(crate) mod raknet;
pub(crate) mod rdpudp;
pub(crate) mod rdt;
pub(crate) mod realmrsip;
pub(crate) mod reloadframing;
pub(crate) mod rlogin;
pub(crate) mod rmi;
pub(crate) mod roughtime;
pub(crate) mod rsh;
pub(crate) mod rsync;
pub(crate) mod rtcdc;
pub(crate) mod rtmp;
pub(crate) mod rtpproxy;
pub(crate) mod rua;
pub(crate) mod rx;
pub(crate) mod s101;
pub(crate) mod s5066sis;
pub(crate) mod sabp;
pub(crate) mod sametime;
pub(crate) mod sane;
pub(crate) mod sap;
pub(crate) mod sapdiag;
pub(crate) mod saphdb;
pub(crate) mod sapigs;
pub(crate) mod sapni;
pub(crate) mod saprfc;
pub(crate) mod sbcap;
pub(crate) mod sbus;
pub(crate) mod sebek;
pub(crate) mod sgsap;
pub(crate) mod sickcolaa;
pub(crate) mod sickcolab;
pub(crate) mod sigcomp;
pub(crate) mod slimp3;
pub(crate) mod slsk;
pub(crate) mod smux;
pub(crate) mod spdy;
pub(crate) mod steamihsdiscovery;
pub(crate) mod sua;
pub(crate) mod synergy;
pub(crate) mod tapa;
pub(crate) mod tetra;
pub(crate) mod tfp;
pub(crate) mod thrift;
pub(crate) mod tibia;
pub(crate) mod tipc;
pub(crate) mod tivoconnect;
pub(crate) mod tpcp;
pub(crate) mod tplinksmarthome;
pub(crate) mod tpm;
pub(crate) mod trdp;
pub(crate) mod ts2;
pub(crate) mod tzsp;
pub(crate) mod ucp;
pub(crate) mod uftp4;
pub(crate) mod uftp5;
pub(crate) mod ulp;
pub(crate) mod uma;
pub(crate) mod v5ua;
pub(crate) mod who;
pub(crate) mod wimaxasncp;
pub(crate) mod winsrepl;
pub(crate) mod wsp;
pub(crate) mod wtp;
pub(crate) mod x11;
pub(crate) mod xdmcp;
pub(crate) mod xmcp;
pub(crate) mod xmpp;
pub(crate) mod xot;
pub(crate) mod xti;
pub(crate) mod ymsg;
pub(crate) mod z21;
pub(crate) mod z3950;
pub(crate) mod zebra;

// Extended 1,175-protocol parser modules
pub(crate) mod a2s;
pub(crate) mod acme;
pub(crate) mod acn;
pub(crate) mod acse;
pub(crate) mod adb;
pub(crate) mod adbcs;
pub(crate) mod adwin;
pub(crate) mod aeron;
pub(crate) mod aerospike;
pub(crate) mod aim;
pub(crate) mod ajns;
pub(crate) mod ajp13;
pub(crate) mod alc;
pub(crate) mod amp;
pub(crate) mod ardrone;
pub(crate) mod armagetronad;
pub(crate) mod arubaerm;
pub(crate) mod atnbp;
pub(crate) mod atsvc;
pub(crate) mod autosarnm;
pub(crate) mod ax4000;
pub(crate) mod banana;
pub(crate) mod beanstalkd;
pub(crate) mod beegfs;
pub(crate) mod bfcp;
pub(crate) mod bhttp;
pub(crate) mod bitcoin;
pub(crate) mod bolt;
pub(crate) mod bootparams;
pub(crate) mod brp;
pub(crate) mod btdht;
pub(crate) mod bttracker;
pub(crate) mod btutp;
pub(crate) mod busmirroring;
pub(crate) mod caldav;
pub(crate) mod caneth;
pub(crate) mod cannelloni;
pub(crate) mod capnp;
pub(crate) mod carddav;
pub(crate) mod cast;
pub(crate) mod cattp;
pub(crate) mod cboeboe;
pub(crate) mod ccsds;
pub(crate) mod cdsclerk;
pub(crate) mod cdssolicit;
pub(crate) mod ceph;
pub(crate) mod cfdp;
pub(crate) mod chargen;
pub(crate) mod cia3093;
pub(crate) mod cigi;
pub(crate) mod clickhouse;
pub(crate) mod clusapi;
pub(crate) mod cmip;
pub(crate) mod compstatus;
pub(crate) mod comsat;
pub(crate) mod conv;
pub(crate) mod corosync;
pub(crate) mod cose;
pub(crate) mod cotp;
pub(crate) mod cp2179;
pub(crate) mod crl;
pub(crate) mod csta;
pub(crate) mod ctdb;
pub(crate) mod cwids;
pub(crate) mod dap;
pub(crate) mod daytime;
pub(crate) mod dblspdisc;
pub(crate) mod dbus;
pub(crate) mod dcomoxid;
pub(crate) mod ddtp;
pub(crate) mod dectnr;
pub(crate) mod derp;
pub(crate) mod devp2p;
pub(crate) mod dhcpv6bulk;
pub(crate) mod dictp;
pub(crate) mod discard;
pub(crate) mod disp;
pub(crate) mod dlt;
pub(crate) mod dlt645;
pub(crate) mod dmrd;
pub(crate) mod dnp3sa;
pub(crate) mod dnscrypt;
pub(crate) mod dnsserverrpc;
pub(crate) mod doirp;
pub(crate) mod dop;
pub(crate) mod doq;
pub(crate) mod dot;
pub(crate) mod dpnet;
pub(crate) mod drb;
pub(crate) mod drsuapi;
pub(crate) mod dsp;
pub(crate) mod dssetup;
pub(crate) mod dstar;
pub(crate) mod dtcpip;
pub(crate) mod dtps;
pub(crate) mod dtpt;
pub(crate) mod dubbo;
pub(crate) mod dvcs;
pub(crate) mod echonetlite;
pub(crate) mod echoproto;
pub(crate) mod edhoc;
pub(crate) mod efsrpc;
pub(crate) mod ehs;
pub(crate) mod emsmdb;
pub(crate) mod epicsca;
pub(crate) mod epm;
pub(crate) mod epm4;
pub(crate) mod erldp;
pub(crate) mod erspanmarker;
pub(crate) mod escpos;
pub(crate) mod est;
pub(crate) mod etch;
pub(crate) mod ethdiscv4;
pub(crate) mod ethdiscv5;
pub(crate) mod eventlog;
pub(crate) mod eventlog6;
pub(crate) mod fc00;
pub(crate) mod fcgi;
pub(crate) mod fhir;
pub(crate) mod findnd;
pub(crate) mod finger;
pub(crate) mod fivecolegacy;
pub(crate) mod fixsbe;
pub(crate) mod fluentd;
pub(crate) mod fmp;
pub(crate) mod forces;
pub(crate) mod fortinetsso;
pub(crate) mod fpmux;
pub(crate) mod frsapi;
pub(crate) mod frsrpc;
pub(crate) mod frstrans;
pub(crate) mod fsrvp;
pub(crate) mod ftam;
pub(crate) mod gdb;
pub(crate) mod ged125;
pub(crate) mod gemini;
pub(crate) mod gift;
pub(crate) mod giop;
pub(crate) mod glustercbk;
pub(crate) mod glusterdump;
pub(crate) mod glusterfs;
pub(crate) mod glusterhnd;
pub(crate) mod glustermgmt;
pub(crate) mod glusterpmap;
pub(crate) mod gmr1bcch;
pub(crate) mod gnmi;
pub(crate) mod gopher;
pub(crate) mod gopherplus;
pub(crate) mod gprsllc;
pub(crate) mod gprssndcp;
pub(crate) mod gquic;
pub(crate) mod graphite;
pub(crate) mod graphql;
pub(crate) mod gsmrlp;
pub(crate) mod gsmsim;
pub(crate) mod gsmtaplapd;
pub(crate) mod gsmtaplog;
pub(crate) mod gsup;
pub(crate) mod gvsp;
pub(crate) mod h223;
pub(crate) mod h245;
pub(crate) mod h501;
pub(crate) mod haystack;
pub(crate) mod hcrt;
pub(crate) mod hdfs;
pub(crate) mod hdfsdata;
pub(crate) mod hessian;
pub(crate) mod hkp;
pub(crate) mod hpfeeds;
pub(crate) mod hpjpl;
pub(crate) mod hsfz;
pub(crate) mod hsms;
pub(crate) mod hzlcst;
pub(crate) mod icep;
pub(crate) mod icpr;
pub(crate) mod idispatch;
pub(crate) mod idn;
pub(crate) mod iec101;
pub(crate) mod iec103;
pub(crate) mod iec61162450;
pub(crate) mod ieee20305;
pub(crate) mod ieee802154;
pub(crate) mod iexdeep;
pub(crate) mod ifcp;
pub(crate) mod ignite;
pub(crate) mod influxline;
pub(crate) mod initshutdown;
pub(crate) mod interlink;
pub(crate) mod iperf2;
pub(crate) mod iprovclass;
pub(crate) mod iremotewinspool;
pub(crate) mod iremunknown;
pub(crate) mod iremunknown2;
pub(crate) mod iso15118;
pub(crate) mod iso8583;
pub(crate) mod isystemactivator;
pub(crate) mod itypeinfo;
pub(crate) mod iwarpmpa;
pub(crate) mod iwbem;
pub(crate) mod iwbemcid;
pub(crate) mod iwbemcidx;
pub(crate) mod iwbemservices;
pub(crate) mod jgroups;
pub(crate) mod jmap;
pub(crate) mod jsonrpc;
pub(crate) mod jxta;
pub(crate) mod kdsp;
pub(crate) mod kermit;
pub(crate) mod klm;
pub(crate) mod lapd;
pub(crate) mod lapdm;
pub(crate) mod laplink;
pub(crate) mod lbmr;
pub(crate) mod lbmsrs;
pub(crate) mod lbtrm;
pub(crate) mod lbtru;
pub(crate) mod lct;
pub(crate) mod lg8979;
pub(crate) mod li5g;
pub(crate) mod libp2p;
pub(crate) mod lifx;
pub(crate) mod linxtcp;
pub(crate) mod lmtp;
pub(crate) mod loki;
pub(crate) mod lorapktfwd;
pub(crate) mod lsarpc;
pub(crate) mod lsc;
pub(crate) mod lsd;
pub(crate) mod ltenas;
pub(crate) mod lterrc;
pub(crate) mod lterrcudp;
pub(crate) mod m17;
pub(crate) mod manolito;
pub(crate) mod mapi;
pub(crate) mod masque;
pub(crate) mod mausb;
pub(crate) mod mavlink;
pub(crate) mod mbmssync;
pub(crate) mod mbrtu;
pub(crate) mod mbus;
pub(crate) mod mdssvc;
pub(crate) mod messenger;
pub(crate) mod mgmt;
pub(crate) mod miop;
pub(crate) mod mle;
pub(crate) mod moldudp;
pub(crate) mod moldudp64;
pub(crate) mod monero;
pub(crate) mod mq;
pub(crate) mod mqttsn;
pub(crate) mod msp;
pub(crate) mod msproxy;
pub(crate) mod mtconnect;
pub(crate) mod nameserver;
pub(crate) mod nasdaqsoup;
pub(crate) mod nats;
pub(crate) mod nbrtpmux;
pub(crate) mod nebula;
pub(crate) mod netdfs;
pub(crate) mod netdump;
pub(crate) mod netlogon;
pub(crate) mod netstat;
pub(crate) mod netsync;
pub(crate) mod nex;
pub(crate) mod nfsacl;
pub(crate) mod nfsauth;
pub(crate) mod nfsmount;
pub(crate) mod nisplus;
pub(crate) mod nispluscb;
pub(crate) mod nlm;
pub(crate) mod nmea0183;
pub(crate) mod nng;
pub(crate) mod nostr;
pub(crate) mod nsm;
pub(crate) mod nspi;
pub(crate) mod ntalk;
pub(crate) mod ntrip;
pub(crate) mod ntske;
pub(crate) mod nxp802154sniffer;
pub(crate) mod obex;
pub(crate) mod ocfs2;
pub(crate) mod ocpi;
pub(crate) mod ocpp;
pub(crate) mod odmr;
pub(crate) mod odoh;
pub(crate) mod ohttp;
pub(crate) mod oicq;
pub(crate) mod openadr;
pub(crate) mod opentsdb;
pub(crate) mod openwire;
pub(crate) mod opsi;
pub(crate) mod optommp;
pub(crate) mod osc;
pub(crate) mod oscore;
pub(crate) mod osdp;
pub(crate) mod osipres;
pub(crate) mod osises;
pub(crate) mod osmux;
pub(crate) mod otlp;
pub(crate) mod ouch;
pub(crate) mod ovsdb;
pub(crate) mod p772;
pub(crate) mod pathport;
pub(crate) mod pcli;
pub(crate) mod pcnfsd;
pub(crate) mod pdc;
pub(crate) mod pdutransport;
pub(crate) mod peekremote;
pub(crate) mod pktccc;
pub(crate) mod pmul;
pub(crate) mod pnp;
pub(crate) mod poppassd;
pub(crate) mod prometheus;
pub(crate) mod proxy;
pub(crate) mod pulsar;
pub(crate) mod qotd;
pub(crate) mod radsec;
pub(crate) mod rdaclif;
pub(crate) mod rdmap;
pub(crate) mod redbackli;
pub(crate) mod remact;
pub(crate) mod restconf;
pub(crate) mod rethinkdb;
pub(crate) mod rexd;
pub(crate) mod rexec;
pub(crate) mod rfc1413;
pub(crate) mod rfr;
pub(crate) mod rftap;
pub(crate) mod riemann;
pub(crate) mod rje;
pub(crate) mod ros;
pub(crate) mod rpcap;
pub(crate) mod rpcecho;
pub(crate) mod rquota;
pub(crate) mod rras;
pub(crate) mod rsacct;
pub(crate) mod rsmisc;
pub(crate) mod rsp;
pub(crate) mod rspgo;
pub(crate) mod rsplcy;
pub(crate) mod rstat;
pub(crate) mod rsv;
pub(crate) mod rtls;
pub(crate) mod rtse;
pub(crate) mod rudp;
pub(crate) mod rusers;
pub(crate) mod rwall;
pub(crate) mod rwhois;
pub(crate) mod sadmind;
pub(crate) mod samr;
pub(crate) mod scep;
pub(crate) mod scim;
pub(crate) mod scop;
pub(crate) mod scvp;
pub(crate) mod scylla;
pub(crate) mod seedlink;
pub(crate) mod selfm;
pub(crate) mod serf;
pub(crate) mod sgimount;
pub(crate) mod sgp22;
pub(crate) mod sgp32;
pub(crate) mod sieve;
pub(crate) mod simple;
pub(crate) mod simulcrypt;
pub(crate) mod sixlowpan;
pub(crate) mod skype;
pub(crate) mod slurm;
pub(crate) mod sml;
pub(crate) mod snpp;
pub(crate) mod soap;
pub(crate) mod socketcand;
pub(crate) mod solr;
pub(crate) mod someipsd;
pub(crate) mod soupbintcp;
pub(crate) mod spartan;
pub(crate) mod spice;
pub(crate) mod spoolss;
pub(crate) mod spray;
pub(crate) mod sprt;
pub(crate) mod srtcp;
pub(crate) mod srvsvc;
pub(crate) mod sscop;
pub(crate) mod statnotify;
pub(crate) mod statsd;
pub(crate) mod stomp;
pub(crate) mod stratumv1;
pub(crate) mod svcctl;
pub(crate) mod syncthing;
pub(crate) mod syslogtls;
pub(crate) mod systat;
pub(crate) mod t124;
pub(crate) mod t125;
pub(crate) mod tacacsudp;
pub(crate) mod tali;
pub(crate) mod talk;
pub(crate) mod tapi;
pub(crate) mod tarantool;
pub(crate) mod tcpcl;
pub(crate) mod tcpros;
pub(crate) mod timeproto;
pub(crate) mod tor;
pub(crate) mod tpkt;
pub(crate) mod trel;
pub(crate) mod trksvr;
pub(crate) mod tsch;
pub(crate) mod tsdisco;
pub(crate) mod tsdns;
pub(crate) mod tsp;
pub(crate) mod turnchannel;
pub(crate) mod tuxedo;
pub(crate) mod uaudp;
pub(crate) mod ubdp;
pub(crate) mod uds;
pub(crate) mod udt;
pub(crate) mod uhd;
pub(crate) mod umtsrrc;
pub(crate) mod unistim;
pub(crate) mod usbip;
pub(crate) mod userlog;
pub(crate) mod uucp;
pub(crate) mod vban;
pub(crate) mod vicp;
pub(crate) mod vmwarehb;
pub(crate) mod vrt;
pub(crate) mod vsip;
pub(crate) mod vsomeip;
pub(crate) mod vxi11async;
pub(crate) mod vxi11core;
pub(crate) mod vxi11intr;
pub(crate) mod w1ap;
pub(crate) mod wassp;
pub(crate) mod webdav;
pub(crate) mod wimaxmacphy;
pub(crate) mod winreg;
pub(crate) mod witness;
pub(crate) mod wkssvc;
pub(crate) mod wlan;
pub(crate) mod wow;
pub(crate) mod wtls;
pub(crate) mod x400p1;
pub(crate) mod x400p22;
pub(crate) mod x400p3;
pub(crate) mod x400p7;
pub(crate) mod xcp;
pub(crate) mod xmlrpc;
pub(crate) mod xyplex;
pub(crate) mod yami;
pub(crate) mod ypbind;
pub(crate) mod yppasswd;
pub(crate) mod ypserv;
pub(crate) mod ypxfr;
pub(crate) mod zbeeaps;
pub(crate) mod zbeebeacon;
pub(crate) mod zbeegp;
pub(crate) mod zbeenwk;
pub(crate) mod zbeezcl;
pub(crate) mod zbeezdp;
pub(crate) mod zbipbeacon;
pub(crate) mod zenoh;
pub(crate) mod ziop;
pub(crate) mod zipkin;
pub(crate) mod zmtp;
pub(crate) mod zookeeper;
pub(crate) mod zpl;
pub(crate) mod zrtp;
pub(crate) mod zvt;

pub(crate) mod dispatch;
