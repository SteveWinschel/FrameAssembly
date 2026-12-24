//! Layer 7 (Application, Infrastructure, Industrial OT, Telecom, and Management) wire builders.
//!
//! This module aggregates the wire packet synthesis functions for all 128 Layer 7 protocols
//! supported by FrameAssembly (125 standalone modules plus [`snmp`] covering `snmp1`/`snmp2`/`snmp3`).
//! Each submodule translates a protocol-specific zero-copy AST specification from [`crate::ast::l7`]
//! and a [`crate::builders::WireContext`] into a deterministic, standards-compliant Layer 7 byte
//! vector ready for encapsulation inside TCP, UDP, SCTP, DCCP, or UDP-Lite transport segments by the
//! top-level frame compiler.

pub mod agentx;
pub mod amqp;
pub mod ams;
pub mod asterix;
pub mod bacnet;
pub mod bittorrent;
pub mod bsap;
pub mod c1222;
pub mod coap;
pub mod collectd;
pub mod cql;
pub mod dcerpc;
pub mod dhcp;
pub mod diameter;
pub mod dlms;
pub mod dnp3;
pub mod dns;
pub mod doh;
pub mod doip;
pub mod drda;
pub mod dtls;
pub mod e1ap;
pub mod ethernetip;
pub mod f1ap;
pub mod fins;
pub mod ftp;
pub mod gesrtp;
pub mod grpc;
pub mod gtpc;
pub mod h323;
pub mod hartip;
pub mod http;
pub mod http2;
pub mod icap;
pub mod iec104;
pub mod imap;
pub mod ipfix;
pub mod ipmi;
pub mod irc;
pub mod iscsi;
pub mod isns;
pub mod kafka;
pub mod kerberos;
pub mod knxnetip;
pub mod kpasswd;
pub mod ldap;
pub mod llmnr;
pub mod lon;
pub mod m3ua;
pub mod matter;
pub mod mdns;
pub mod melsec;
pub mod memcached;
pub mod mgcp;
pub mod mms;
pub mod modbus;
pub mod mongodb;
pub mod mqtt;
pub mod mssql;
pub mod mysql;
pub mod nbdgm;
pub mod nbns;
pub mod nbss;
pub mod netconf;
pub mod netflow;
pub mod nfs;
pub mod ngap;
pub mod ntlm;
pub mod ntp;
pub mod nvmetcp;
pub mod ocsp;
pub mod opcua;
pub mod p9;
pub mod pcom;
pub mod pfcp;
pub mod pop3;
pub mod portmap;
pub mod postgres;
pub mod proxyproto;
pub mod ptp;
pub mod quic;
pub mod radius;
pub mod rdp;
pub mod redis;
pub mod rgoose;
pub mod rocev2;
pub mod rocplus;
pub mod rtcp;
pub mod rtp;
pub mod rtps;
pub mod rtsp;
pub mod s1ap;
pub mod s7comm;
pub mod s7commplus;
pub mod sccp;
pub mod sflow;
pub mod sip;
pub mod slp;
pub mod smb;
pub mod smb1;
pub mod smpp;
pub mod smtp;
pub mod snmp;
pub mod socks;
pub mod someip;
pub mod srt;
pub mod ssdp;
pub mod ssh;
pub mod stun;
pub mod synchrophasor;
pub mod syslog;
pub mod tacacs;
pub mod telnet;
pub mod tftp;
pub mod tls;
pub mod tns;
pub mod turn;
pub mod twamp;
pub mod vnc;
pub mod websocket;
pub mod whois;
pub mod wsdiscovery;
pub mod x2ap;
pub mod xnap;
pub mod zabbix;
pub mod zep;

#[doc(inline)]
pub use agentx::*;
#[doc(inline)]
pub use amqp::*;
#[doc(inline)]
pub use ams::*;
#[doc(inline)]
pub use asterix::*;
#[doc(inline)]
pub use bacnet::*;
#[doc(inline)]
pub use bittorrent::*;
#[doc(inline)]
pub use bsap::*;
#[doc(inline)]
pub use c1222::*;
#[doc(inline)]
pub use coap::*;
#[doc(inline)]
pub use collectd::*;
#[doc(inline)]
pub use cql::*;
#[doc(inline)]
pub use dcerpc::*;
#[doc(inline)]
pub use dhcp::*;
#[doc(inline)]
pub use diameter::*;
#[doc(inline)]
pub use dlms::*;
#[doc(inline)]
pub use dnp3::*;
#[doc(inline)]
pub use dns::*;
#[doc(inline)]
pub use doh::*;
#[doc(inline)]
pub use doip::*;
#[doc(inline)]
pub use drda::*;
#[doc(inline)]
pub use dtls::*;
#[doc(inline)]
pub use e1ap::*;
#[doc(inline)]
pub use ethernetip::*;
#[doc(inline)]
pub use f1ap::*;
#[doc(inline)]
pub use fins::*;
#[doc(inline)]
pub use ftp::*;
#[doc(inline)]
pub use gesrtp::*;
#[doc(inline)]
pub use grpc::*;
#[doc(inline)]
pub use gtpc::*;
#[doc(inline)]
pub use h323::*;
#[doc(inline)]
pub use hartip::*;
#[doc(inline)]
pub use http::*;
#[doc(inline)]
pub use http2::*;
#[doc(inline)]
pub use icap::*;
#[doc(inline)]
pub use iec104::*;
#[doc(inline)]
pub use imap::*;
#[doc(inline)]
pub use ipfix::*;
#[doc(inline)]
pub use ipmi::*;
#[doc(inline)]
pub use irc::*;
#[doc(inline)]
pub use iscsi::*;
#[doc(inline)]
pub use isns::*;
#[doc(inline)]
pub use kafka::*;
#[doc(inline)]
pub use kerberos::*;
#[doc(inline)]
pub use knxnetip::*;
#[doc(inline)]
pub use kpasswd::*;
#[doc(inline)]
pub use ldap::*;
#[doc(inline)]
pub use llmnr::*;
#[doc(inline)]
pub use lon::*;
#[doc(inline)]
pub use m3ua::*;
#[doc(inline)]
pub use matter::*;
#[doc(inline)]
pub use mdns::*;
#[doc(inline)]
pub use melsec::*;
#[doc(inline)]
pub use memcached::*;
#[doc(inline)]
pub use mgcp::*;
#[doc(inline)]
pub use mms::*;
#[doc(inline)]
pub use modbus::*;
#[doc(inline)]
pub use mongodb::*;
#[doc(inline)]
pub use mqtt::*;
#[doc(inline)]
pub use mssql::*;
#[doc(inline)]
pub use mysql::*;
#[doc(inline)]
pub use nbdgm::*;
#[doc(inline)]
pub use nbns::*;
#[doc(inline)]
pub use nbss::*;
#[doc(inline)]
pub use netconf::*;
#[doc(inline)]
pub use netflow::*;
#[doc(inline)]
pub use nfs::*;
#[doc(inline)]
pub use ngap::*;
#[doc(inline)]
pub use ntlm::*;
#[doc(inline)]
pub use ntp::*;
#[doc(inline)]
pub use nvmetcp::*;
#[doc(inline)]
pub use ocsp::*;
#[doc(inline)]
pub use opcua::*;
#[doc(inline)]
pub use p9::*;
#[doc(inline)]
pub use pcom::*;
#[doc(inline)]
pub use pfcp::*;
#[doc(inline)]
pub use pop3::*;
#[doc(inline)]
pub use portmap::*;
#[doc(inline)]
pub use postgres::*;
#[doc(inline)]
pub use proxyproto::*;
#[doc(inline)]
pub use ptp::*;
#[doc(inline)]
pub use quic::*;
#[doc(inline)]
pub use radius::*;
#[doc(inline)]
pub use rdp::*;
#[doc(inline)]
pub use redis::*;
#[doc(inline)]
pub use rgoose::*;
#[doc(inline)]
pub use rocev2::*;
#[doc(inline)]
pub use rocplus::*;
#[doc(inline)]
pub use rtcp::*;
#[doc(inline)]
pub use rtp::*;
#[doc(inline)]
pub use rtps::*;
#[doc(inline)]
pub use rtsp::*;
#[doc(inline)]
pub use s1ap::*;
#[doc(inline)]
pub use s7comm::*;
#[doc(inline)]
pub use s7commplus::*;
#[doc(inline)]
pub use sccp::*;
#[doc(inline)]
pub use sflow::*;
#[doc(inline)]
pub use sip::*;
#[doc(inline)]
pub use slp::*;
#[doc(inline)]
pub use smb::*;
#[doc(inline)]
pub use smb1::*;
#[doc(inline)]
pub use smpp::*;
#[doc(inline)]
pub use smtp::*;
#[doc(inline)]
pub use snmp::*;
#[doc(inline)]
pub use socks::*;
#[doc(inline)]
pub use someip::*;
#[doc(inline)]
pub use srt::*;
#[doc(inline)]
pub use ssdp::*;
#[doc(inline)]
pub use ssh::*;
#[doc(inline)]
pub use stun::*;
#[doc(inline)]
pub use synchrophasor::*;
#[doc(inline)]
pub use syslog::*;
#[doc(inline)]
pub use tacacs::*;
#[doc(inline)]
pub use telnet::*;
#[doc(inline)]
pub use tftp::*;
#[doc(inline)]
pub use tls::*;
#[doc(inline)]
pub use tns::*;
#[doc(inline)]
pub use turn::*;
#[doc(inline)]
pub use twamp::*;
#[doc(inline)]
pub use vnc::*;
#[doc(inline)]
pub use websocket::*;
#[doc(inline)]
pub use whois::*;
#[doc(inline)]
pub use wsdiscovery::*;
#[doc(inline)]
pub use x2ap::*;
#[doc(inline)]
pub use xnap::*;
#[doc(inline)]
pub use zabbix::*;
#[doc(inline)]
pub use zep::*;

// Extended v3.8.0 L7 builders
pub mod a11;
pub mod a21;
pub mod acap;
pub mod acdr;
pub mod afp;
pub mod afs;
pub mod applemidi;
pub mod ardp;
pub mod artemis;
pub mod artnet;
pub mod ath;
pub mod atmtcp;
pub mod beep;
pub mod bicc;
pub mod bjnp;
pub mod bpv6;
pub mod bpv7;
pub mod bzr;
pub mod cbsp;
pub mod cimd;
pub mod cldap;
pub mod cmp;
pub mod cmpp;
pub mod cops;
pub mod couchbase;
pub mod cups;
pub mod cvspserver;
pub mod dblsp;
pub mod dcc;
pub mod dectmitelrfp;
pub mod dicom;
pub mod dis;
pub mod distcc;
pub mod djiuav;
pub mod dlm3;
pub mod dlsw;
pub mod dmp;
pub mod dof;
pub mod dpp;
pub mod dsi;
pub mod dsmcc;
pub mod dua;
pub mod dvbipdc;
pub mod e2ap;
pub mod ecmp;
pub mod edonkey;
pub mod egd;
pub mod elasticsearch;
pub mod elcom;
pub mod enrp;
pub mod enttec;
pub mod epmd;
pub mod esio;
pub mod ff;
pub mod fix;
pub mod fmtp;
pub mod gadugadu;
pub mod gdsdb;
pub mod gearman;
pub mod git;
pub mod gnutella;
pub mod gprsns;
pub mod gryphon;
pub mod gsmipa;
pub mod gsmtap;
pub mod gtpprime;
pub mod gvcp;
pub mod h1;
pub mod h248;
pub mod hiqnet;
pub mod hislip;
pub mod hl7;
pub mod hnbap;
pub mod iapp;
pub mod iax2;
pub mod icp;
pub mod icq;
pub mod idmp;
pub mod ilp;
pub mod ipdc;
pub mod ipdr;
pub mod iperf3;
pub mod ipp;
pub mod ipvs;
pub mod iua;
pub mod jdwp;
pub mod kdp;
pub mod kink;
pub mod kismet;
pub mod knet;
pub mod krb4;
pub mod kt;
pub mod lcsap;
pub mod llrp;
pub mod lls;
pub mod lmp;
pub mod lpd;
pub mod lsdp;
pub mod ltp;
pub mod lwapp;
pub mod lwres;
pub mod m2ap;
pub mod m2pa;
pub mod m2ua;
pub mod m3ap;
pub mod megaco;
pub mod mikey;
pub mod mint;
pub mod mp2t;
pub mod mrcpv2;
pub mod msmms;
pub mod msnms;
pub mod msrp;
pub mod nano;
pub mod nbap;
pub mod nbd;
pub mod ncp;
pub mod ndmp;
pub mod ndps;
pub mod njack;
pub mod nmf;
pub mod nntp;
pub mod ocp1;
pub mod omapi;
pub mod opafe;
pub mod opensafetyudp;
pub mod packetbb;
pub mod pana;
pub mod pkixtsp;
pub mod pktc;
pub mod pktcmtafqdn;
pub mod pmcd;
pub mod pmproxy;
pub mod pptp;
pub mod ptpip;
pub mod q931;
pub mod quake;
pub mod quake2;
pub mod quake3;
pub mod quakeworld;
pub mod raknet;
pub mod rdpudp;
pub mod rdt;
pub mod realmrsip;
pub mod reloadframing;
pub mod rlogin;
pub mod rmi;
pub mod roughtime;
pub mod rsh;
pub mod rsync;
pub mod rtcdc;
pub mod rtmp;
pub mod rtpproxy;
pub mod rua;
pub mod rx;
pub mod s101;
pub mod s5066sis;
pub mod sabp;
pub mod sametime;
pub mod sane;
pub mod sap;
pub mod sapdiag;
pub mod saphdb;
pub mod sapigs;
pub mod sapni;
pub mod saprfc;
pub mod sbcap;
pub mod sbus;
pub mod sebek;
pub mod sgsap;
pub mod sickcolaa;
pub mod sickcolab;
pub mod sigcomp;
pub mod slimp3;
pub mod slsk;
pub mod smux;
pub mod spdy;
pub mod steamihsdiscovery;
pub mod sua;
pub mod synergy;
pub mod tapa;
pub mod tetra;
pub mod tfp;
pub mod thrift;
pub mod tibia;
pub mod tipc;
pub mod tivoconnect;
pub mod tpcp;
pub mod tplinksmarthome;
pub mod tpm;
pub mod trdp;
pub mod ts2;
pub mod tzsp;
pub mod ucp;
pub mod uftp4;
pub mod uftp5;
pub mod ulp;
pub mod uma;
pub mod v5ua;
pub mod who;
pub mod wimaxasncp;
pub mod winsrepl;
pub mod wsp;
pub mod wtp;
pub mod x11;
pub mod xdmcp;
pub mod xmcp;
pub mod xmpp;
pub mod xot;
pub mod xti;
pub mod ymsg;
pub mod z21;
pub mod z3950;
pub mod zebra;

// Extended 1,175-protocol builder modules
pub mod a2s;
pub mod acme;
pub mod acn;
pub mod acse;
pub mod adb;
pub mod adbcs;
pub mod adwin;
pub mod aeron;
pub mod aerospike;
pub mod aim;
pub mod ajns;
pub mod ajp13;
pub mod alc;
pub mod amp;
pub mod ardrone;
pub mod armagetronad;
pub mod arubaerm;
pub mod atnbp;
pub mod atsvc;
pub mod autosarnm;
pub mod ax4000;
pub mod banana;
pub mod beanstalkd;
pub mod beegfs;
pub mod bfcp;
pub mod bhttp;
pub mod bitcoin;
pub mod bolt;
pub mod bootparams;
pub mod brp;
pub mod btdht;
pub mod bttracker;
pub mod btutp;
pub mod busmirroring;
pub mod caldav;
pub mod caneth;
pub mod cannelloni;
pub mod capnp;
pub mod carddav;
pub mod cast;
pub mod cattp;
pub mod cboeboe;
pub mod ccsds;
pub mod cdsclerk;
pub mod cdssolicit;
pub mod ceph;
pub mod cfdp;
pub mod chargen;
pub mod cia3093;
pub mod cigi;
pub mod clickhouse;
pub mod clusapi;
pub mod cmip;
pub mod compstatus;
pub mod comsat;
pub mod conv;
pub mod corosync;
pub mod cose;
pub mod cotp;
pub mod cp2179;
pub mod crl;
pub mod csta;
pub mod ctdb;
pub mod cwids;
pub mod dap;
pub mod daytime;
pub mod dblspdisc;
pub mod dbus;
pub mod dcomoxid;
pub mod ddtp;
pub mod dectnr;
pub mod derp;
pub mod devp2p;
pub mod dhcpv6bulk;
pub mod dictp;
pub mod discard;
pub mod disp;
pub mod dlt;
pub mod dlt645;
pub mod dmrd;
pub mod dnp3sa;
pub mod dnscrypt;
pub mod dnsserverrpc;
pub mod doirp;
pub mod dop;
pub mod doq;
pub mod dot;
pub mod dpnet;
pub mod drb;
pub mod drsuapi;
pub mod dsp;
pub mod dssetup;
pub mod dstar;
pub mod dtcpip;
pub mod dtps;
pub mod dtpt;
pub mod dubbo;
pub mod dvcs;
pub mod echonetlite;
pub mod echoproto;
pub mod edhoc;
pub mod efsrpc;
pub mod ehs;
pub mod emsmdb;
pub mod epicsca;
pub mod epm;
pub mod epm4;
pub mod erldp;
pub mod erspanmarker;
pub mod escpos;
pub mod est;
pub mod etch;
pub mod ethdiscv4;
pub mod ethdiscv5;
pub mod eventlog;
pub mod eventlog6;
pub mod fc00;
pub mod fcgi;
pub mod fhir;
pub mod findnd;
pub mod finger;
pub mod fivecolegacy;
pub mod fixsbe;
pub mod fluentd;
pub mod fmp;
pub mod forces;
pub mod fortinetsso;
pub mod fpmux;
pub mod frsapi;
pub mod frsrpc;
pub mod frstrans;
pub mod fsrvp;
pub mod ftam;
pub mod gdb;
pub mod ged125;
pub mod gemini;
pub mod gift;
pub mod giop;
pub mod glustercbk;
pub mod glusterdump;
pub mod glusterfs;
pub mod glusterhnd;
pub mod glustermgmt;
pub mod glusterpmap;
pub mod gmr1bcch;
pub mod gnmi;
pub mod gopher;
pub mod gopherplus;
pub mod gprsllc;
pub mod gprssndcp;
pub mod gquic;
pub mod graphite;
pub mod graphql;
pub mod gsmrlp;
pub mod gsmsim;
pub mod gsmtaplapd;
pub mod gsmtaplog;
pub mod gsup;
pub mod gvsp;
pub mod h223;
pub mod h245;
pub mod h501;
pub mod haystack;
pub mod hcrt;
pub mod hdfs;
pub mod hdfsdata;
pub mod hessian;
pub mod hkp;
pub mod hpfeeds;
pub mod hpjpl;
pub mod hsfz;
pub mod hsms;
pub mod hzlcst;
pub mod icep;
pub mod icpr;
pub mod idispatch;
pub mod idn;
pub mod iec101;
pub mod iec103;
pub mod iec61162450;
pub mod ieee20305;
pub mod ieee802154;
pub mod iexdeep;
pub mod ifcp;
pub mod ignite;
pub mod influxline;
pub mod initshutdown;
pub mod interlink;
pub mod iperf2;
pub mod iprovclass;
pub mod iremotewinspool;
pub mod iremunknown;
pub mod iremunknown2;
pub mod iso15118;
pub mod iso8583;
pub mod isystemactivator;
pub mod itypeinfo;
pub mod iwarpmpa;
pub mod iwbem;
pub mod iwbemcid;
pub mod iwbemcidx;
pub mod iwbemservices;
pub mod jgroups;
pub mod jmap;
pub mod jsonrpc;
pub mod jxta;
pub mod kdsp;
pub mod kermit;
pub mod klm;
pub mod lapd;
pub mod lapdm;
pub mod laplink;
pub mod lbmr;
pub mod lbmsrs;
pub mod lbtrm;
pub mod lbtru;
pub mod lct;
pub mod lg8979;
pub mod li5g;
pub mod libp2p;
pub mod lifx;
pub mod linxtcp;
pub mod lmtp;
pub mod loki;
pub mod lorapktfwd;
pub mod lsarpc;
pub mod lsc;
pub mod lsd;
pub mod ltenas;
pub mod lterrc;
pub mod lterrcudp;
pub mod m17;
pub mod manolito;
pub mod mapi;
pub mod masque;
pub mod mausb;
pub mod mavlink;
pub mod mbmssync;
pub mod mbrtu;
pub mod mbus;
pub mod mdssvc;
pub mod messenger;
pub mod mgmt;
pub mod miop;
pub mod mle;
pub mod moldudp;
pub mod moldudp64;
pub mod monero;
pub mod mq;
pub mod mqttsn;
pub mod msp;
pub mod msproxy;
pub mod mtconnect;
pub mod nameserver;
pub mod nasdaqsoup;
pub mod nats;
pub mod nbrtpmux;
pub mod nebula;
pub mod netdfs;
pub mod netdump;
pub mod netlogon;
pub mod netstat;
pub mod netsync;
pub mod nex;
pub mod nfsacl;
pub mod nfsauth;
pub mod nfsmount;
pub mod nisplus;
pub mod nispluscb;
pub mod nlm;
pub mod nmea0183;
pub mod nng;
pub mod nostr;
pub mod nsm;
pub mod nspi;
pub mod ntalk;
pub mod ntrip;
pub mod ntske;
pub mod nxp802154sniffer;
pub mod obex;
pub mod ocfs2;
pub mod ocpi;
pub mod ocpp;
pub mod odmr;
pub mod odoh;
pub mod ohttp;
pub mod oicq;
pub mod openadr;
pub mod opentsdb;
pub mod openwire;
pub mod opsi;
pub mod optommp;
pub mod osc;
pub mod oscore;
pub mod osdp;
pub mod osipres;
pub mod osises;
pub mod osmux;
pub mod otlp;
pub mod ouch;
pub mod ovsdb;
pub mod p772;
pub mod pathport;
pub mod pcli;
pub mod pcnfsd;
pub mod pdc;
pub mod pdutransport;
pub mod peekremote;
pub mod pktccc;
pub mod pmul;
pub mod pnp;
pub mod poppassd;
pub mod prometheus;
pub mod proxy;
pub mod pulsar;
pub mod qotd;
pub mod radsec;
pub mod rdaclif;
pub mod rdmap;
pub mod redbackli;
pub mod remact;
pub mod restconf;
pub mod rethinkdb;
pub mod rexd;
pub mod rexec;
pub mod rfc1413;
pub mod rfr;
pub mod rftap;
pub mod riemann;
pub mod rje;
pub mod ros;
pub mod rpcap;
pub mod rpcecho;
pub mod rquota;
pub mod rras;
pub mod rsacct;
pub mod rsmisc;
pub mod rsp;
pub mod rspgo;
pub mod rsplcy;
pub mod rstat;
pub mod rsv;
pub mod rtls;
pub mod rtse;
pub mod rudp;
pub mod rusers;
pub mod rwall;
pub mod rwhois;
pub mod sadmind;
pub mod samr;
pub mod scep;
pub mod scim;
pub mod scop;
pub mod scvp;
pub mod scylla;
pub mod seedlink;
pub mod selfm;
pub mod serf;
pub mod sgimount;
pub mod sgp22;
pub mod sgp32;
pub mod sieve;
pub mod simple;
pub mod simulcrypt;
pub mod sixlowpan;
pub mod skype;
pub mod slurm;
pub mod sml;
pub mod snpp;
pub mod soap;
pub mod socketcand;
pub mod solr;
pub mod someipsd;
pub mod soupbintcp;
pub mod spartan;
pub mod spice;
pub mod spoolss;
pub mod spray;
pub mod sprt;
pub mod srtcp;
pub mod srvsvc;
pub mod sscop;
pub mod statnotify;
pub mod statsd;
pub mod stomp;
pub mod stratumv1;
pub mod svcctl;
pub mod syncthing;
pub mod syslogtls;
pub mod systat;
pub mod t124;
pub mod t125;
pub mod tacacsudp;
pub mod tali;
pub mod talk;
pub mod tapi;
pub mod tarantool;
pub mod tcpcl;
pub mod tcpros;
pub mod timeproto;
pub mod tor;
pub mod tpkt;
pub mod trel;
pub mod trksvr;
pub mod tsch;
pub mod tsdisco;
pub mod tsdns;
pub mod tsp;
pub mod turnchannel;
pub mod tuxedo;
pub mod uaudp;
pub mod ubdp;
pub mod uds;
pub mod udt;
pub mod uhd;
pub mod umtsrrc;
pub mod unistim;
pub mod usbip;
pub mod userlog;
pub mod uucp;
pub mod vban;
pub mod vicp;
pub mod vmwarehb;
pub mod vrt;
pub mod vsip;
pub mod vsomeip;
pub mod vxi11async;
pub mod vxi11core;
pub mod vxi11intr;
pub mod w1ap;
pub mod wassp;
pub mod webdav;
pub mod wimaxmacphy;
pub mod winreg;
pub mod witness;
pub mod wkssvc;
pub mod wlan;
pub mod wow;
pub mod wtls;
pub mod x400p1;
pub mod x400p22;
pub mod x400p3;
pub mod x400p7;
pub mod xcp;
pub mod xmlrpc;
pub mod xyplex;
pub mod yami;
pub mod ypbind;
pub mod yppasswd;
pub mod ypserv;
pub mod ypxfr;
pub mod zbeeaps;
pub mod zbeebeacon;
pub mod zbeegp;
pub mod zbeenwk;
pub mod zbeezcl;
pub mod zbeezdp;
pub mod zbipbeacon;
pub mod zenoh;
pub mod ziop;
pub mod zipkin;
pub mod zmtp;
pub mod zookeeper;
pub mod zpl;
pub mod zrtp;
pub mod zvt;

mod dispatch_a_e;
mod dispatch_f_l;
mod dispatch_m_r;
mod dispatch_s_z;

/// Builds payload bytes for any extended Layer 7 protocol across alphabetical dispatch shards.
pub(crate) fn build_ext_l7(
    stmt: &crate::ast::FrameStatement<'_>,
    ctx: &crate::builders::WireContext<'_>,
    payload_bytes: &[u8],
) -> Option<alloc::vec::Vec<u8>> {
    dispatch_a_e::build_l7_a_e(stmt, ctx, payload_bytes)
        .or_else(|| dispatch_f_l::build_l7_f_l(stmt, ctx, payload_bytes))
        .or_else(|| dispatch_m_r::build_l7_m_r(stmt, ctx, payload_bytes))
        .or_else(|| dispatch_s_z::build_l7_s_z(stmt, ctx, payload_bytes))
}
