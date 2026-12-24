//! Protocol-scoped confidentiality classification tables across all 1,175 FrameAssembly protocols.
//!
//! Intentionally excluded non-secret modifiers matching broad audit keywords:
//! - `query` flags/intervals on `igmp`, `mld`, `eigrp`, `dns`, `mdns`, `llmnr`, `nbns`, `doh`,
//!   `whois`, `mysql`, `postgres`, `mssql`, `mongodb`, `lltd`, `ieee1905`, `amt`, `rtpproxy`, `icp`.
//! - Numeric domain IDs (`ptp`/`gptp`/`opensafetyudp`/`dis domain`), magic/correlation tokens
//!   (`coap`/`applemidi`/`lorapktfwd`/`mausb`/`reloadframing`/`rethinkdb`/`slsk token`,
//!   `pptp`/`raknet cookie`), non-secret numeric keys (`rocev2 pkey`, `gre key`, `xtp key`,
//!   `ocfs2 key`, `vnc key`, `gvcp key`, `synergy keyid`, `rsv keyid`, `corosync cryptokey`,
//!   `bttracker peerkey`, `ts2 pubkey`, `t124 key`), `smux identity` OID, `ndmp message` RPC code,
//!   `scep message` query param, numeric `deviceid`s (`asamcmp`/`tecmp`/`slimp3`/`avsp`),
//!   and `msgtype`/`msgid`/length/enum flags.
//! - `ayiya identity` and `batman hnaip` are unquoted `IpAddr` tokens handled globally by Category 1.

use crate::ast::Protocol;

/// Maximum length for non-LLDP Layer 2 discovery strings.
const MAX_L2_DISCOVERY_BYTES: usize = 253;

/// Returns `true` when an HTTP or SIP header name carries credentials, cookies, tokens, API keys, or session IDs.
pub(super) fn is_sensitive_header_name(header_name: &str) -> bool {
    let lowered = header_name.trim().to_ascii_lowercase();
    matches!(
        lowered.as_str(),
        "authorization"
            | "proxy-authorization"
            | "www-authenticate"
            | "proxy-authenticate"
            | "cookie"
            | "set-cookie"
            | "x-auth-token"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-access-token"
            | "x-csrf-token"
            | "x-session-id"
            | "session"
            | "session-id"
            | "token"
            | "auth-token"
    ) || lowered.contains("auth")
        || lowered.contains("cookie")
        || lowered.contains("token")
        || lowered.contains("api-key")
        || lowered.contains("apikey")
        || lowered.contains("session")
        || lowered.contains("secret")
        || lowered.contains("password")
        || lowered.contains("credential")
        || lowered == "key"
        || lowered.ends_with("-key")
}

/// Returns the L2 discovery TLV byte cap for `(protocol, keyword)`, or `None` if not an L2 discovery field.
pub(super) fn l2_discovery_limit(protocol: Protocol, keyword: &str) -> Option<usize> {
    match (protocol, keyword) {
        (Protocol::Lldp, "chassisid" | "portid") => Some(510),
        (Protocol::Lldp, "sysname" | "sysdesc") => Some(511),
        (Protocol::Cdp, "deviceid" | "portid" | "swversion" | "platform")
        | (Protocol::Udld, "deviceid" | "portid")
        | (Protocol::Vtp, "domain")
        | (Protocol::Dtp, "domain" | "neighbor")
        | (Protocol::Eapol, "identity")
        | (Protocol::Isis, "sysid" | "hostname")
        | (Protocol::Pppoe, "servicename" | "acname" | "hostuniq" | "accookie")
        | (Protocol::Cfm, "maid")
        | (Protocol::Goose | Protocol::Rgoose, "gocbref" | "datset" | "goid")
        | (Protocol::Sv, "svid" | "datset")
        | (Protocol::Edp, "display" | "info" | "vlanname")
        | (Protocol::Fdp, "deviceid" | "portid" | "software" | "platform")
        | (Protocol::Elmi, "uniname")
        | (Protocol::Decdna, "nodeid")
        | (Protocol::Clnp, "dstnsap" | "srcnsap")
        | (Protocol::Esis, "nsap")
        | (Protocol::Lacpmarker, "reqsys")
        | (Protocol::Enttec, "nodemac")
        | (Protocol::Chap, "peername")
        | (Protocol::Fgcphb, "groupname")
        | (Protocol::Netbiosllc, "destname")
        | (Protocol::Netbiosllc, "srcname")
        | (Protocol::Pap, "peerid") => Some(MAX_L2_DISCOVERY_BYTES),
        _ => None,
    }
}

/// Returns `true` when `(protocol, keyword)` is a Category 4 field whose value is redacted to a constant or HMAC hex.
pub(super) fn credential_replacement_mode(
    protocol: Protocol,
    keyword: &str,
) -> Option<CredentialMode> {
    match (protocol, keyword) {
        (Protocol::Snmp1 | Protocol::Snmp2, "community")
        | (Protocol::Snmp3, "user" | "contextname")
        | (Protocol::Radius, "user")
        | (Protocol::Tacacs, "user" | "data")
        | (Protocol::Diameter, "user")
        | (Protocol::Kerberos, "realm" | "cname" | "sname")
        | (Protocol::Ntlm, "domain" | "user" | "workstation")
        | (Protocol::Socks, "user" | "password")
        | (Protocol::Ftp, "arg" | "reply")
        | (Protocol::Smtp, "param" | "reply")
        | (Protocol::Imap | Protocol::Pop3, "arg" | "response")
        | (Protocol::Irc, "nick" | "param")
        | (Protocol::Mysql | Protocol::Postgres | Protocol::Mssql, "user" | "db")
        | (Protocol::Mongodb, "db" | "collection" | "filter")
        | (Protocol::Redis, "key" | "args" | "value")
        | (Protocol::Memcached, "key" | "value")
        | (Protocol::P9, "uname")
        | (Protocol::Rdp, "cookie")
        | (Protocol::Hsrp | Protocol::Glbp, "auth") => Some(CredentialMode::Literal("REDACTED")),
        (Protocol::Smtp, "ehlo" | "helo") => Some(CredentialMode::QuotedOnlyLiteral("REDACTED")),
        (Protocol::Smtp, "mailfrom" | "rcptto") => {
            Some(CredentialMode::QuotedOnlyLiteral("redacted@example.com"))
        }
        (Protocol::Ldap, "basedn") => Some(CredentialMode::Literal("dc=redacted")),
        (Protocol::Ldap, "filter") => Some(CredentialMode::Literal("(objectClass=*)")),
        (Protocol::Snmp3, "engineid") => Some(CredentialMode::HexOrFallback("8000000001")),
        (Protocol::Rtps, "guidprefix") => Some(CredentialMode::FixedHex(12)),
        (Protocol::Ntlm, "nonce") => Some(CredentialMode::HexOrFallback("0000000000000000")),
        (Protocol::Mka, "ckn")
        | (Protocol::Dtls, "cookie")
        | (Protocol::Wol, "password")
        | (Protocol::Portcontrol, "nonce")
        | (Protocol::Gadugadu, "loginhash")
        | (Protocol::Sickcolaa | Protocol::Sickcolab, "passwordhash")
        | (Protocol::Rdpudp, "cookiehash")
        | (Protocol::Cmp, "txid" | "sendernonce" | "recipnonce")
        | (Protocol::Roughtime, "nonce" | "srvhash" | "roothex" | "sighex" | "certhex")
        | (Protocol::Xdmcp, "authdata" | "mdata")
        | (Protocol::M3ap, "tmgi")
        | (Protocol::Trdp, "sessionid")
        | (Protocol::Git, "oid")
        | (Protocol::Edonkey, "userhash" | "filehash") => Some(CredentialMode::SameLengthHex),
        (Protocol::Ssh, "cookie") | (Protocol::Quic, "token") => {
            Some(CredentialMode::HexIfHexElseLiteral("REDACTED"))
        }
        (Protocol::Cvspserver, "username" | "password")
        | (Protocol::Artemis, "username" | "password")
        | (Protocol::Gdsdb, "username")
        | (Protocol::Ucp, "username" | "password")
        | (Protocol::Cimd, "user" | "pass")
        | (Protocol::Pktcmtafqdn, "realm")
        | (Protocol::Krb4, "name" | "instance" | "realm" | "sname" | "sinstance")
        | (Protocol::Pmproxy, "authuser")
        | (Protocol::Rsync, "user" | "challenge" | "digest")
        | (Protocol::Ipp, "username")
        | (Protocol::Lpd, "ctrluser")
        | (Protocol::Sane, "user")
        | (Protocol::Smux, "passwd")
        | (Protocol::Xmcp, "realm" | "username" | "nonce")
        | (Protocol::Nntp, "authuser" | "authpass")
        | (Protocol::Icq, "password")
        | (Protocol::Sametime, "userid" | "password")
        | (Protocol::Ymsg, "sender" | "recipient" | "challenge")
        | (Protocol::Xdmcp, "authname")
        | (Protocol::Xmpp, "saslblob")
        | (Protocol::Rlogin | Protocol::Rsh, "clientuser" | "serveruser")
        | (Protocol::Who, "username")
        | (Protocol::Z3950, "idauth")
        | (Protocol::Ts2, "loginname" | "password")
        | (Protocol::Slsk, "username" | "password")
        | (Protocol::Rtpproxy | Protocol::Iperf3, "cookie")
        | (Protocol::Bitcoin, "useragent")
        | (Protocol::Bolt, "useragent")
        | (Protocol::Btdht, "token")
        | (Protocol::Clickhouse, "password")
        | (Protocol::Clickhouse, "user")
        | (Protocol::Comsat, "user")
        | (Protocol::Fortinetsso, "userstr")
        | (Protocol::Hkp, "keytext")
        | (Protocol::Iec61162450, "token")
        | (Protocol::Ignite, "passwd")
        | (Protocol::Ignite, "user")
        | (Protocol::Lsd, "cookie")
        | (Protocol::Msp, "cookie")
        | (Protocol::Nasdaqsoup, "password")
        | (Protocol::Nasdaqsoup, "username")
        | (Protocol::Netsync, "keyname")
        | (Protocol::Ntalk, "luser")
        | (Protocol::Ntalk, "ruser")
        | (Protocol::Ntrip, "useragent")
        | (Protocol::Ocpi, "token")
        | (Protocol::Odmr, "authdata")
        | (Protocol::Opsi, "username")
        | (Protocol::Ouch, "ordertoken")
        | (Protocol::Pap, "password")
        | (Protocol::Rethinkdb, "user")
        | (Protocol::Rexec, "password")
        | (Protocol::Rexec, "username")
        | (Protocol::Rfc1413, "userid")
        | (Protocol::Rwhois, "autharea")
        | (Protocol::Sieve, "authdata")
        | (Protocol::Soupbintcp, "password")
        | (Protocol::Soupbintcp, "username")
        | (Protocol::Stratumv1, "useragent")
        | (Protocol::Systat, "user")
        | (Protocol::Tacacsudp, "username")
        | (Protocol::Talk, "luser")
        | (Protocol::Talk, "ruser")
        | (Protocol::Uucp, "login")
        | (Protocol::Uucp, "password")
        | (Protocol::Webdav, "locktoken")
        | (Protocol::Zenoh, "keyexpr")
        | (Protocol::Zrtp, "cookie") => Some(CredentialMode::Literal("REDACTED")),
        (Protocol::Cldap, "basedn") => Some(CredentialMode::Literal("dc=redacted")),
        (Protocol::Cldap, "filter") => Some(CredentialMode::Literal("(objectClass=*)")),
        (Protocol::Rrcp | Protocol::Rldp, "authkey") => Some(CredentialMode::HmacU16),
        (Protocol::Rdmap, "stag") => Some(CredentialMode::HmacU32),
        (Protocol::Ohttp, "enc")
        | (Protocol::Edhoc, "gx")
        | (Protocol::Oscore, "kid")
        | (Protocol::Cose, "sig")
        | (Protocol::Derp, "serverkey") => Some(CredentialMode::SameLengthHex),
        (Protocol::Sgp22 | Protocol::Sgp32, "challenge") => {
            Some(CredentialMode::Literal("REDACTED"))
        }
        (Protocol::Ts2, "privkey") | (Protocol::Foe, "password") => Some(CredentialMode::HmacU32),
        (Protocol::Hpfeeds, "secret")
        | (Protocol::Vmwarehb, "hostkey")
        | (Protocol::Odoh, "keyid")
        | (Protocol::Tsdisco, "senderkey")
        | (Protocol::Fc00, "pubkey" | "authchal")
        | (Protocol::Nostr, "pubkey")
        | (Protocol::Devp2p | Protocol::Ethdiscv5, "authdata")
        | (Protocol::Ethdiscv4, "sig")
        | (Protocol::Gquic, "authhash")
        | (Protocol::Rtls, "signature")
        | (Protocol::Srtcp, "authtag")
        | (Protocol::Swipe, "auth")
        | (Protocol::Giop, "objkey") => Some(CredentialMode::SameLengthHex),
        (Protocol::Kafka | Protocol::Kt, "key") | (Protocol::Lsdp, "txtkey") => {
            Some(CredentialMode::Literal("REDACTED"))
        }
        _ => None,
    }
}

/// Replacement strategy for Category 4 credential and cryptographic token modifiers.
#[derive(Debug, Clone, Copy)]
pub(super) enum CredentialMode {
    /// Always replace a string or identifier value with the provided static string.
    Literal(&'static str),
    /// Replace only when the following token is a quoted `Token::StringLit` (protects bare flags).
    QuotedOnlyLiteral(&'static str),
    /// Replace even-length hex with matching-length lowercase HMAC hex, or fall back to a valid hex literal.
    HexOrFallback(&'static str),
    /// Replace with an exact fixed byte-length lowercase HMAC hex string.
    FixedHex(usize),
    /// Replace even-length hex with matching-length lowercase HMAC hex.
    SameLengthHex,
    /// Preserve exact byte-length hex if the input is even-length hex, otherwise emit the static string.
    HexIfHexElseLiteral(&'static str),
    /// Replace a numeric `u16` auth key with a deterministic HMAC-derived `0xXXXX` literal.
    HmacU16,
    /// Replace a numeric `u32` key/password word with a deterministic HMAC-derived `u32` literal.
    HmacU32,
}

/// Returns `true` when `(protocol, keyword)` is a Category 5 free-text body/message/SQL/error modifier.
pub(super) fn is_cut_body_keyword(protocol: Protocol, keyword: &str) -> bool {
    matches!(
        (protocol, keyword),
        (
            Protocol::Http | Protocol::Sip | Protocol::Smtp | Protocol::Netconf | Protocol::Mgcp,
            "body"
        ) | (Protocol::Syslog | Protocol::Irc, "msg")
            | (Protocol::Smpp, "message")
            | (Protocol::Telnet, "data")
            | (
                Protocol::Mysql | Protocol::Postgres | Protocol::Mssql | Protocol::Tns,
                "sql"
            )
            | (Protocol::Cql, "query")
            | (
                Protocol::Tftp | Protocol::Rpkirtr | Protocol::Mongodb,
                "errmsg"
            )
            | (Protocol::Acap, "text")
            | (
                Protocol::Beep | Protocol::Msrp | Protocol::Mrcpv2 | Protocol::Msnms,
                "body"
            )
            | (Protocol::Cmpp, "content")
            | (Protocol::Gdsdb, "sqltext")
            | (
                Protocol::Gadugadu | Protocol::Icq | Protocol::Ymsg,
                "msgtext"
            )
            | (Protocol::Gnutella, "search")
            | (Protocol::Ucp, "msg")
            | (Protocol::Cimd, "text")
            | (Protocol::H248 | Protocol::Rsync | Protocol::Rsh, "errtext")
            | (Protocol::Kdp | Protocol::Lls, "xmlbody")
            | (Protocol::Sap, "sdp")
            | (Protocol::Msnms | Protocol::Pmproxy, "raw")
            | (Protocol::Rsync, "motd")
            | (Protocol::Distcc, "doti" | "serr" | "sout")
            | (Protocol::Xmpp, "bodytext" | "subject" | "statustext")
            | (Protocol::Nntp, "statustext" | "multiline")
            | (
                Protocol::Sebek
                    | Protocol::Sapigs
                    | Protocol::Hislip
                    | Protocol::Fmtp
                    | Protocol::Bpv6
                    | Protocol::Bpv7
                    | Protocol::Ltp,
                "data"
            )
            | (Protocol::Tplinksmarthome, "rawjson")
            | (Protocol::Slimp3, "displaytext")
            | (Protocol::Xdmcp, "statusmsg")
            | (Protocol::Rlogin, "rawdata")
            | (Protocol::Rsh, "command" | "streamdata")
            | (Protocol::Z3950, "querystr")
            | (
                Protocol::Quake2 | Protocol::Quake3 | Protocol::Quakeworld,
                "cmdtext"
            )
            | (Protocol::Synergy, "clipdata")
            | (Protocol::Edonkey | Protocol::Slsk, "query")
            | (Protocol::Slsk, "chattext")
            | (Protocol::Ax25, "info")
            | (Protocol::Cmp, "freetext")
            | (Protocol::Pkixtsp, "statusstr")
            | (Protocol::Ndmp, "textreason")
            | (Protocol::Gearman, "errcode")
            | (Protocol::Xmcp, "reason")
            | (Protocol::Kt, "value")
            | (Protocol::Cvspserver, "argument")
            | (Protocol::Hl7, "segments")
            | (Protocol::A2s, "payloadstr")
            | (Protocol::Acme, "jwsbody")
            | (Protocol::Adb, "cmd")
            | (Protocol::Adbcs, "failreason")
            | (Protocol::Ardrone, "command")
            | (Protocol::Beanstalkd, "body")
            | (Protocol::Beanstalkd, "command")
            | (Protocol::Bitcoin, "cmd")
            | (Protocol::Btdht, "errmsg")
            | (Protocol::Btdht, "query")
            | (Protocol::Caldav, "body")
            | (Protocol::Carddav, "body")
            | (Protocol::Cia3093, "command")
            | (Protocol::Clickhouse, "sql")
            | (Protocol::Csta, "xmlbody")
            | (Protocol::Dblspdisc, "rawjson")
            | (Protocol::Dictp, "command")
            | (Protocol::Discard, "text")
            | (Protocol::Echoproto, "text")
            | (Protocol::Escpos, "text")
            | (Protocol::Est, "body")
            | (Protocol::Est, "contenttype")
            | (Protocol::Fhir, "body")
            | (Protocol::Finger, "query")
            | (Protocol::Gdb, "command")
            | (Protocol::Gift, "command")
            | (Protocol::Gopherplus, "body")
            | (Protocol::Graphql, "body")
            | (Protocol::Oscore, "ciphertext")
            | (Protocol::Cose, "payloadbytes")
            | (Protocol::Uds | Protocol::Xcp, "data")
            | (Protocol::Graphql, "query")
            | (Protocol::Haystack, "zincbody")
            | (Protocol::Hpfeeds, "errmsg")
            | (Protocol::Hpjpl, "command")
            | (Protocol::Ieee20305, "body")
            | (Protocol::Jmap, "body")
            | (Protocol::Lmtp, "command")
            | (Protocol::Loki, "body")
            | (Protocol::Lorapktfwd, "jsondata")
            | (Protocol::Manolito, "text")
            | (Protocol::Mtconnect, "body")
            | (Protocol::Nasdaqsoup, "text")
            | (Protocol::Nats, "command")
            | (Protocol::Nats, "infojson")
            | (Protocol::Nats, "msgdata")
            | (Protocol::Netsync, "errmsg")
            | (Protocol::Nex, "body")
            | (Protocol::Nostr, "content")
            | (Protocol::Ocpi, "body")
            | (Protocol::Ocpp, "errdesc")
            | (Protocol::Ocpp, "jsonbody")
            | (Protocol::Odmr, "command")
            | (Protocol::Openadr, "body")
            | (Protocol::Opentsdb, "command")
            | (Protocol::Otlp, "body")
            | (Protocol::Otlp, "contenttype")
            | (Protocol::Poppassd, "command")
            | (Protocol::Prometheus, "body")
            | (Protocol::Restconf, "body")
            | (Protocol::Rethinkdb, "queryjson")
            | (Protocol::Rexec, "command")
            | (Protocol::Rje, "argument")
            | (Protocol::Rje, "command")
            | (Protocol::Rje, "text")
            | (Protocol::Rwhois, "query")
            | (Protocol::Scep, "contenttype")
            | (Protocol::Scim, "body")
            | (Protocol::Scvp, "contenttype")
            | (Protocol::Seedlink, "command")
            | (Protocol::Sieve, "command")
            | (Protocol::Sieve, "script")
            | (Protocol::Sieve, "scriptname")
            | (Protocol::Snpp, "command")
            | (Protocol::Soap, "bodyelem")
            | (Protocol::Socketcand, "args")
            | (Protocol::Socketcand, "cmd")
            | (Protocol::Solr, "query")
            | (Protocol::Spartan, "body")
            | (Protocol::Stomp, "body")
            | (Protocol::Stomp, "command")
            | (Protocol::Stomp, "contenttype")
            | (Protocol::Uucp, "command")
            | (Protocol::Webdav, "body")
            | (Protocol::Zipkin, "body")
            | (Protocol::Zpl, "text")
            | (
                Protocol::Chap
                    | Protocol::Pap
                    | Protocol::Kdsp
                    | Protocol::Lmtp
                    | Protocol::Msp
                    | Protocol::Odmr
                    | Protocol::Poppassd
                    | Protocol::Snpp,
                "message"
            )
            | (
                Protocol::Dictp | Protocol::Sieve | Protocol::Syslogtls,
                "msg"
            )
            | (Protocol::Sapni, "msgtext")
            | (Protocol::Sapdiag, "usercmd")
            | (Protocol::Sigcomp, "compmsg")
            | (Protocol::Acdr, "tracebody")
            | (Protocol::Bzr, "bodydata")
            | (Protocol::Ncs, "rawbody")
            | (Protocol::Amp, "cborbody")
            | (Protocol::Tor, "cellbody")
            | (Protocol::Autosarnm | Protocol::Mbus, "userdata")
            | (
                Protocol::Ethdiscv5
                    | Protocol::Lifx
                    | Protocol::Moldudp
                    | Protocol::Moldudp64
                    | Protocol::Nng,
                "msgdata"
            )
            | (
                Protocol::Ieee802a
                    | Protocol::Papi
                    | Protocol::Bjnp
                    | Protocol::Atmtcp
                    | Protocol::Gryphon
                    | Protocol::Dlm3
                    | Protocol::Gdsdb
                    | Protocol::Elasticsearch
                    | Protocol::Dectmitelrfp
                    | Protocol::Wsp
                    | Protocol::Ipdr
                    | Protocol::Pktc
                    | Protocol::Hiqnet
                    | Protocol::Kdp
                    | Protocol::Knet
                    | Protocol::Fgcphb
                    | Protocol::Acn
                    | Protocol::Aeron
                    | Protocol::Aerospike
                    | Protocol::Aim
                    | Protocol::Alc
                    | Protocol::Beegfs
                    | Protocol::Bitcoin
                    | Protocol::Brp
                    | Protocol::Btutp
                    | Protocol::Capnp
                    | Protocol::Cast
                    | Protocol::Cattp
                    | Protocol::Cboeboe
                    | Protocol::Ccsds
                    | Protocol::Corosync
                    | Protocol::Ctdb
                    | Protocol::Dbus
                    | Protocol::Dlt
                    | Protocol::Doirp
                    | Protocol::Dtcpip
                    | Protocol::Dubbo
                    | Protocol::Ehs
                    | Protocol::Epicsca
                    | Protocol::Etch
                    | Protocol::Fc00
                    | Protocol::Fcgi
                    | Protocol::Fixsbe
                    | Protocol::Forces
                    | Protocol::Fpmux
                    | Protocol::Gnmi
                    | Protocol::Iexdeep
                    | Protocol::Ignite
                    | Protocol::Jgroups
                    | Protocol::Monero
                    | Protocol::Nebula
                    | Protocol::Ntrip
                    | Protocol::Pulsar
                    | Protocol::Scep
                    | Protocol::Slurm
                    | Protocol::Syncthing
                    | Protocol::Tarantool
                    | Protocol::Tsdisco,
                "body"
            )
    )
}

/// Returns `true` when `(protocol, keyword)` represents a domain name or FQDN modifier.
pub(super) fn is_domain_modifier(protocol: Protocol, keyword: &str) -> bool {
    matches!(
        (protocol, keyword),
        (
            Protocol::Dns | Protocol::Mdns | Protocol::Llmnr | Protocol::Nbns | Protocol::Doh,
            "qname"
        ) | (Protocol::Nbns, "scope")
            | (
                Protocol::Tls | Protocol::Dtls | Protocol::Quic | Protocol::Ntske,
                "sni"
            )
            | (Protocol::Bhttp, "authority")
            | (Protocol::Masque, "hosthdr")
            | (Protocol::Sgp22 | Protocol::Sgp32, "smdp")
            | (Protocol::Whois, "domain")
            | (Protocol::Lwres, "queryname")
            | (
                Protocol::Dhcp
                    | Protocol::Syslog
                    | Protocol::Radius
                    | Protocol::Zabbix
                    | Protocol::Collectd,
                "hostname"
            )
            | (
                Protocol::Diameter,
                "originhost" | "realm" | "dsthost" | "dstrealm"
            )
            | (Protocol::Gtpc, "apn")
            | (Protocol::Rtcp, "cname")
            | (Protocol::Arubaadp, "domain")
            | (Protocol::Pktcmtafqdn, "fqdn" | "realm")
            | (Protocol::Xmcp, "domainname")
            | (Protocol::Ath, "domainstr")
            | (Protocol::Msnms, "email")
            | (Protocol::Xmpp, "jidto" | "jidfrom")
            | (
                Protocol::Ptpip
                    | Protocol::Pptp
                    | Protocol::Sapigs
                    | Protocol::Xdmcp
                    | Protocol::Who
                    | Protocol::Steamihsdiscovery,
                "hostname"
            )
            | (Protocol::Lpd, "ctrlhost")
            | (Protocol::Winsrepl, "nbname")
            | (Protocol::A2s, "hostname")
            | (Protocol::Acme, "hosthdr")
            | (Protocol::Caldav, "hosthdr")
            | (Protocol::Carddav, "hosthdr")
            | (Protocol::Crl, "hosthdr")
            | (Protocol::Doq, "qname")
            | (Protocol::Doq, "sni")
            | (Protocol::Dot, "qname")
            | (Protocol::Dot, "sni")
            | (Protocol::Dvcs, "hosthdr")
            | (Protocol::Est, "hosthdr")
            | (Protocol::Fhir, "hosthdr")
            | (Protocol::Gemini, "sni")
            | (Protocol::Gopherplus, "hosthdr")
            | (Protocol::Graphql, "hosthdr")
            | (Protocol::Haystack, "hosthdr")
            | (Protocol::Hdfs, "hostname")
            | (Protocol::Hessian, "hosthdr")
            | (Protocol::Hkp, "hosthdr")
            | (Protocol::Hpfeeds, "server")
            | (Protocol::Ieee20305, "hosthdr")
            | (Protocol::Influxline, "hosthdr")
            | (Protocol::Jmap, "hosthdr")
            | (Protocol::Jsonrpc, "hosthdr")
            | (Protocol::Kdsp, "hostname")
            | (Protocol::Laplink, "hostname")
            | (Protocol::Lmtp, "domain")
            | (Protocol::Lmtp, "mailfrom")
            | (Protocol::Lmtp, "rcptto")
            | (Protocol::Loki, "hosthdr")
            | (Protocol::Lsd, "hosthdr")
            | (Protocol::Mtconnect, "hosthdr")
            | (Protocol::Nameserver, "hostname")
            | (Protocol::Ntrip, "hosthdr")
            | (Protocol::Ocpi, "hosthdr")
            | (Protocol::Odmr, "domain")
            | (Protocol::Odoh, "hosthdr")
            | (Protocol::Openadr, "hosthdr")
            | (Protocol::Otlp, "hosthdr")
            | (Protocol::Prometheus, "hosthdr")
            | (Protocol::Radsec, "sni")
            | (Protocol::Restconf, "hosthdr")
            | (Protocol::Riemann, "evhost")
            | (Protocol::Scep, "hosthdr")
            | (Protocol::Scim, "hosthdr")
            | (Protocol::Scvp, "hosthdr")
            | (Protocol::Soap, "hosthdr")
            | (Protocol::Solr, "hosthdr")
            | (Protocol::Spartan, "hosthdr")
            | (Protocol::Stomp, "hosthdr")
            | (Protocol::Syslogtls, "sni")
            | (Protocol::Tsdns, "domain")
            | (Protocol::Tsp, "hostname")
            | (Protocol::Webdav, "hosthdr")
            | (Protocol::Xmlrpc, "hosthdr")
            | (Protocol::Zipkin, "hosthdr")
    )
}

/// Returns `(hmac_domain, prefix)` for Category 3 generic L7 identifier, path, topic, and RAN modifiers.
pub(super) fn generic_identity_modifier(
    protocol: Protocol,
    keyword: &str,
) -> Option<(&'static [u8], &'static str)> {
    match (protocol, keyword) {
        (Protocol::Nbss, "calledname" | "callingname")
        | (Protocol::Nbdgm, "srcname" | "dstname") => Some((b"frasm-nb-v1", "nb")),
        (Protocol::Grpc, "service" | "method") => Some((b"frasm-grpc-v1", "grpc")),
        (Protocol::Icap, "service") => Some((b"frasm-icap-v1", "svc")),
        (Protocol::Rtsp, "session") => Some((b"frasm-rtsp-v1", "sess")),
        (Protocol::Opcua, "nodeid") => Some((b"frasm-opcua-v1", "node")),
        (Protocol::Wsdiscovery, "scopes") | (Protocol::Slp, "scopelist") => {
            Some((b"frasm-scope-v1", "scope"))
        }
        (Protocol::Ssdp, "usn") => Some((b"frasm-ssdp-v1", "usn")),
        (Protocol::Radius, "callingid" | "calledid") => Some((b"frasm-radius-id-v1", "cid")),
        (Protocol::Diameter, "sessionid") => Some((b"frasm-diam-sess-v1", "sess")),
        (Protocol::Bmp, "sysname" | "sysdesc") => Some((b"frasm-bmp-v1", "bmp")),
        (Protocol::Capwap, "wtpname") => Some((b"frasm-capwap-v1", "wtp")),
        (Protocol::Sccp, "devicename" | "line") => Some((b"frasm-sccp-v1", "sccp")),
        (Protocol::Mgcp, "endpoint" | "callid") => Some((b"frasm-mgcp-v1", "mgcp")),
        (Protocol::Iscsi, "initiator" | "target") | (Protocol::Isns, "iscsiname") => {
            Some((b"frasm-iscsi-v1", "iqn"))
        }
        (Protocol::Drda, "srvnam" | "rdbnam") | (Protocol::Tns, "service" | "sid") => {
            Some((b"frasm-db-id-v1", "db"))
        }
        (Protocol::Smb, "share" | "filename") | (Protocol::Tftp, "filename") => {
            Some((b"frasm-file-v1", "res"))
        }
        (Protocol::Nfs, "path") => Some((b"frasm-nfs-v1", "path")),
        (Protocol::Vnc, "desktop") => Some((b"frasm-vnc-v1", "desk")),
        (Protocol::H323, "callingparty" | "calledparty") => Some((b"frasm-h323-v1", "party")),
        (Protocol::Smpp, "systemid" | "srcaddr" | "dstaddr") => Some((b"frasm-smpp-v1", "smpp")),
        (Protocol::C1222, "callingap" | "calledap" | "callingid" | "calledid") => {
            Some((b"frasm-c1222-v1", "ap"))
        }
        (Protocol::Ngap, "ranname" | "plmn" | "naspdu")
        | (Protocol::S1ap, "enbname" | "plmn" | "naspdu")
        | (Protocol::F1ap, "gnbduname")
        | (Protocol::E1ap, "gnbcuupname") => Some((b"frasm-ran-v1", "ran")),
        (Protocol::Mqtt | Protocol::Kafka, "clientid" | "topic") => {
            Some((b"frasm-pubsub-v1", "id"))
        }
        (Protocol::Hnbap, "hnbid" | "plmn")
        | (Protocol::Sgsap, "mmename" | "vlrname")
        | (Protocol::Gsmipa, "unitname" | "serialnum")
        | (Protocol::Cmpp, "srcaddr" | "serviceid")
        | (Protocol::Ucp, "adc" | "oadc")
        | (Protocol::Cimd, "destaddr" | "origaddr")
        | (Protocol::Megaco | Protocol::H248, "termid")
        | (Protocol::Rtpproxy, "callid" | "fromtag" | "totag")
        | (Protocol::Kdp, "channelid" | "nodeid")
        | (Protocol::Mrcpv2, "channelid") => Some((b"frasm-telco-v1", "id")),
        (Protocol::Dlep, "peer")
        | (Protocol::Asap, "poolhandle")
        | (Protocol::Mndp, "identity" | "versionstr" | "platform" | "softid" | "board" | "iface")
        | (Protocol::Ax25, "dstcall" | "srccall" | "digicall")
        | (Protocol::Elcom, "oid")
        | (Protocol::Elasticsearch, "clustername" | "nodename" | "nodeid")
        | (Protocol::Epmd, "nodename")
        | (Protocol::Artemis, "sessionname" | "queue" | "clientid")
        | (Protocol::Cvspserver, "root" | "directory" | "entry")
        | (Protocol::Gdsdb, "path")
        | (Protocol::Git, "service" | "repo")
        | (Protocol::Distcc, "cdir")
        | (Protocol::Bzr, "branch")
        | (Protocol::Nbd, "exportname")
        | (Protocol::Rsync, "module")
        | (Protocol::Dicom, "calledae" | "callingae")
        | (Protocol::Hl7, "sendingapp" | "sendingfac" | "recvapp" | "recvfac" | "controlid")
        | (Protocol::Ipp, "jobname" | "path")
        | (Protocol::Pkixtsp, "uripath")
        | (Protocol::Cups, "location" | "info")
        | (Protocol::Lpd, "queue" | "filename" | "ctrltitle")
        | (Protocol::Sane, "device" | "resource")
        | (Protocol::Tivoconnect, "machine" | "identity")
        | (Protocol::Gearman, "workerid" | "funcname" | "jobhandle" | "uniqueid")
        | (Protocol::Couchbase, "keyname")
        | (Protocol::Rmi, "endpoint")
        | (Protocol::Xmcp, "clientname")
        | (Protocol::Zebra, "ifname")
        | (Protocol::Cmp, "senderdn" | "recipientdn")
        | (Protocol::Idmp, "callingae" | "calledae")
        | (Protocol::Tplinksmarthome, "alias" | "deviceid")
        | (Protocol::Nntp, "newsgroup" | "articleid")
        | (Protocol::Quake2 | Protocol::Quake3 | Protocol::Quakeworld, "userinfo")
        | (Protocol::Raknet, "serverid")
        | (Protocol::Tibia, "account" | "charname")
        | (Protocol::Ts2, "nickname")
        | (Protocol::Synergy, "clientname")
        | (Protocol::Edonkey, "nick" | "filename")
        | (Protocol::Slsk, "roomname")
        | (Protocol::Rtcdc, "label")
        | (Protocol::Sap, "sessionname")
        | (Protocol::Applemidi, "name")
        | (Protocol::Artnet, "shortname" | "longname")
        | (Protocol::Fix, "sendercomp" | "targetcomp" | "clordid")
        | (Protocol::Fmtp, "callsign" | "origin" | "dest")
        | (Protocol::Z3950, "refid" | "database")
        | (Protocol::Who, "ttyline")
        | (Protocol::Lsdp, "nodeid")
        | (Protocol::Njack, "devname")
        | (Protocol::Omapi, "objname")
        | (Protocol::Sapigs, "listener" | "igsid")
        | (Protocol::Saprfc, "lu" | "tp" | "convid")
        | (Protocol::A2s, "mapname")
        | (Protocol::Acn, "acnpid")
        | (Protocol::Adbcs, "service")
        | (Protocol::Aerospike, "namespace")
        | (Protocol::Ajns, "busname")
        | (Protocol::Ajp13, "servername")
        | (Protocol::Ajp13, "uri")
        | (Protocol::Atnbp, "zone")
        | (Protocol::Atsvc, "actid")
        | (Protocol::Atsvc, "ifuuid")
        | (Protocol::Atsvc, "objid")
        | (Protocol::Bpq, "dstcall")
        | (Protocol::Bpq, "srccall")
        | (Protocol::Btdht, "nodeid")
        | (Protocol::Btdht, "txid")
        | (Protocol::Caldav, "uri")
        | (Protocol::Bhttp, "path")
        | (Protocol::Masque, "target")
        | (Protocol::Carddav, "uri")
        | (Protocol::Cdsclerk, "ifuuid")
        | (Protocol::Cdssolicit, "actid")
        | (Protocol::Cdssolicit, "ifuuid")
        | (Protocol::Cdssolicit, "objid")
        | (Protocol::Clickhouse, "clientname")
        | (Protocol::Clickhouse, "database")
        | (Protocol::Clusapi, "actid")
        | (Protocol::Clusapi, "ifuuid")
        | (Protocol::Clusapi, "objid")
        | (Protocol::Conv, "actid")
        | (Protocol::Conv, "ifuuid")
        | (Protocol::Conv, "objid")
        | (Protocol::Crl, "uri")
        | (Protocol::Csta, "invokeid")
        | (Protocol::Dblspdisc, "displayname")
        | (Protocol::Dblspdisc, "namespaces")
        | (Protocol::Dcomoxid, "actid")
        | (Protocol::Dcomoxid, "ifuuid")
        | (Protocol::Dcomoxid, "objid")
        | (Protocol::Devp2p, "clientid")
        | (Protocol::Dictp, "client")
        | (Protocol::Dictp, "database")
        | (Protocol::Dlt, "appid")
        | (Protocol::Dlt, "ctxid")
        | (Protocol::Dlt, "ecuid")
        | (Protocol::Dnsserverrpc, "actid")
        | (Protocol::Dnsserverrpc, "ifuuid")
        | (Protocol::Dnsserverrpc, "objid")
        | (Protocol::Drsuapi, "actid")
        | (Protocol::Drsuapi, "ifuuid")
        | (Protocol::Drsuapi, "objid")
        | (Protocol::Dssetup, "actid")
        | (Protocol::Dssetup, "ifuuid")
        | (Protocol::Dssetup, "objid")
        | (Protocol::Dstar, "mycall")
        | (Protocol::Dstar, "yourcall")
        | (Protocol::Dvcs, "uri")
        | (Protocol::Efsrpc, "actid")
        | (Protocol::Efsrpc, "ifuuid")
        | (Protocol::Efsrpc, "objid")
        | (Protocol::Emsmdb, "actid")
        | (Protocol::Emsmdb, "ifuuid")
        | (Protocol::Emsmdb, "objid")
        | (Protocol::Epm, "actid")
        | (Protocol::Epm, "ifuuid")
        | (Protocol::Epm, "objid")
        | (Protocol::Epm4, "actid")
        | (Protocol::Epm4, "ifuuid")
        | (Protocol::Epm4, "objid")
        | (Protocol::Erldp, "nodename")
        | (Protocol::Ethdiscv5, "protocolid")
        | (Protocol::Eventlog, "actid")
        | (Protocol::Eventlog, "ifuuid")
        | (Protocol::Eventlog, "objid")
        | (Protocol::Eventlog6, "actid")
        | (Protocol::Eventlog6, "ifuuid")
        | (Protocol::Eventlog6, "objid")
        | (Protocol::Fhir, "resourceid")
        | (Protocol::Findnd, "literalname")
        | (Protocol::Frsapi, "actid")
        | (Protocol::Frsapi, "ifuuid")
        | (Protocol::Frsapi, "objid")
        | (Protocol::Frsrpc, "actid")
        | (Protocol::Frsrpc, "ifuuid")
        | (Protocol::Frsrpc, "objid")
        | (Protocol::Frstrans, "actid")
        | (Protocol::Frstrans, "ifuuid")
        | (Protocol::Frstrans, "objid")
        | (Protocol::Fsrvp, "actid")
        | (Protocol::Fsrvp, "ifuuid")
        | (Protocol::Fsrvp, "objid")
        | (Protocol::Gemini, "uri")
        | (Protocol::Gift, "client")
        | (Protocol::Gnmi, "path")
        | (Protocol::Graphql, "opname")
        | (Protocol::Graphql, "uri")
        | (Protocol::Gsup, "destname")
        | (Protocol::Gsup, "imsi")
        | (Protocol::Gsup, "sourcename")
        | (Protocol::Haystack, "uri")
        | (Protocol::Hdfs, "filename")
        | (Protocol::Hdfs, "group")
        | (Protocol::Hdfs, "owner")
        | (Protocol::Hdfsdata, "clientid")
        | (Protocol::Hessian, "uri")
        | (Protocol::Hpfeeds, "channel")
        | (Protocol::Hpfeeds, "ident")
        | (Protocol::Hsfz, "idstr")
        | (Protocol::Hzlcst, "mapname")
        | (Protocol::Icep, "idname")
        | (Protocol::Icpr, "actid")
        | (Protocol::Icpr, "ifuuid")
        | (Protocol::Icpr, "objid")
        | (Protocol::Idispatch, "actid")
        | (Protocol::Idispatch, "ifuuid")
        | (Protocol::Idispatch, "objid")
        | (Protocol::Idn, "unitname")
        | (Protocol::Ieee20305, "uri")
        | (Protocol::Influxline, "bucket")
        | (Protocol::Influxline, "org")
        | (Protocol::Initshutdown, "actid")
        | (Protocol::Initshutdown, "ifuuid")
        | (Protocol::Initshutdown, "objid")
        | (Protocol::Iprovclass, "actid")
        | (Protocol::Iprovclass, "ifuuid")
        | (Protocol::Iprovclass, "objid")
        | (Protocol::Iremotewinspool, "ifuuid")
        | (Protocol::Iremunknown, "actid")
        | (Protocol::Iremunknown, "ifuuid")
        | (Protocol::Iremunknown, "objid")
        | (Protocol::Iremunknown2, "actid")
        | (Protocol::Iremunknown2, "ifuuid")
        | (Protocol::Iremunknown2, "objid")
        | (Protocol::Isystemactivator, "ifuuid")
        | (Protocol::Itypeinfo, "actid")
        | (Protocol::Itypeinfo, "ifuuid")
        | (Protocol::Itypeinfo, "objid")
        | (Protocol::Iwbem, "actid")
        | (Protocol::Iwbem, "ifuuid")
        | (Protocol::Iwbem, "objid")
        | (Protocol::Iwbemcid, "actid")
        | (Protocol::Iwbemcid, "ifuuid")
        | (Protocol::Iwbemcid, "objid")
        | (Protocol::Iwbemcidx, "actid")
        | (Protocol::Iwbemcidx, "ifuuid")
        | (Protocol::Iwbemcidx, "objid")
        | (Protocol::Iwbemservices, "actid")
        | (Protocol::Iwbemservices, "ifuuid")
        | (Protocol::Iwbemservices, "objid")
        | (Protocol::Jmap, "callid")
        | (Protocol::Jmap, "callname")
        | (Protocol::Jmap, "uri")
        | (Protocol::Jsonrpc, "uri")
        | (Protocol::Jxta, "peerid")
        | (Protocol::Lbmr, "topic")
        | (Protocol::Libp2p, "protoid")
        | (Protocol::Linxtcp, "rlnhname")
        | (Protocol::Lisptcp, "eid")
        | (Protocol::Loki, "tenantid")
        | (Protocol::Loki, "uri")
        | (Protocol::Lsarpc, "actid")
        | (Protocol::Lsarpc, "ifuuid")
        | (Protocol::Lsarpc, "objid")
        | (Protocol::Mapi, "ifuuid")
        | (Protocol::Mdssvc, "actid")
        | (Protocol::Mdssvc, "ifuuid")
        | (Protocol::Mdssvc, "objid")
        | (Protocol::Messenger, "actid")
        | (Protocol::Messenger, "ifuuid")
        | (Protocol::Messenger, "objid")
        | (Protocol::Mgmt, "actid")
        | (Protocol::Mgmt, "ifuuid")
        | (Protocol::Mgmt, "objid")
        | (Protocol::Miop, "uniqueid")
        | (Protocol::Mq, "structid")
        | (Protocol::Mqttsn, "clientid")
        | (Protocol::Mqttsn, "topic")
        | (Protocol::Mtconnect, "path")
        | (Protocol::Nats, "queue")
        | (Protocol::Nats, "sid")
        | (Protocol::Nats, "subject")
        | (Protocol::Netdfs, "actid")
        | (Protocol::Netdfs, "ifuuid")
        | (Protocol::Netdfs, "objid")
        | (Protocol::Netlogon, "actid")
        | (Protocol::Netlogon, "ifuuid")
        | (Protocol::Netlogon, "objid")
        | (Protocol::Norm, "sourceid")
        | (Protocol::Nostr, "eventid")
        | (Protocol::Nostr, "subid")
        | (Protocol::Nspi, "actid")
        | (Protocol::Nspi, "ifuuid")
        | (Protocol::Nspi, "objid")
        | (Protocol::Nwp, "hid")
        | (Protocol::Nxp802154sniffer, "snifferid")
        | (Protocol::Ocpi, "partyid")
        | (Protocol::Ocpi, "reqid")
        | (Protocol::Ocpp, "idtag")
        | (Protocol::Ocpp, "msguniqid")
        | (Protocol::Odoh, "uri")
        | (Protocol::Openadr, "eventid")
        | (Protocol::Openadr, "reqid")
        | (Protocol::Openadr, "uri")
        | (Protocol::Openadr, "venid")
        | (Protocol::Openadr, "vtnid")
        | (Protocol::Osc, "path")
        | (Protocol::Otlp, "spanid")
        | (Protocol::Otlp, "spanname")
        | (Protocol::Otlp, "traceid")
        | (Protocol::Otlp, "uri")
        | (Protocol::Ovsdb, "dbname")
        | (Protocol::Pnp, "actid")
        | (Protocol::Pnp, "ifuuid")
        | (Protocol::Pnp, "objid")
        | (Protocol::Prometheus, "uri")
        | (Protocol::Pulsar, "clientver")
        | (Protocol::Pulsar, "topic")
        | (Protocol::Rdaclif, "actid")
        | (Protocol::Rdaclif, "ifuuid")
        | (Protocol::Rdaclif, "objid")
        | (Protocol::Remact, "actid")
        | (Protocol::Remact, "ifuuid")
        | (Protocol::Remact, "objid")
        | (Protocol::Rfr, "actid")
        | (Protocol::Rfr, "ifuuid")
        | (Protocol::Rfr, "objid")
        | (Protocol::Riemann, "service")
        | (Protocol::Rpcecho, "actid")
        | (Protocol::Rpcecho, "ifuuid")
        | (Protocol::Rpcecho, "objid")
        | (Protocol::Rras, "actid")
        | (Protocol::Rras, "ifuuid")
        | (Protocol::Rras, "objid")
        | (Protocol::Rsacct, "actid")
        | (Protocol::Rsacct, "ifuuid")
        | (Protocol::Rsacct, "objid")
        | (Protocol::Rsmisc, "actid")
        | (Protocol::Rsmisc, "ifuuid")
        | (Protocol::Rsmisc, "objid")
        | (Protocol::Rspgo, "actid")
        | (Protocol::Rspgo, "ifuuid")
        | (Protocol::Rspgo, "objid")
        | (Protocol::Rsplcy, "actid")
        | (Protocol::Rsplcy, "ifuuid")
        | (Protocol::Rsplcy, "objid")
        | (Protocol::Rsv, "svid")
        | (Protocol::Rwhois, "directive")
        | (Protocol::Samr, "actid")
        | (Protocol::Samr, "ifuuid")
        | (Protocol::Samr, "objid")
        | (Protocol::Scim, "scimid")
        | (Protocol::Scvp, "uri")
        | (Protocol::Sml, "txid")
        | (Protocol::Snpp, "pagerid")
        | (Protocol::Soap, "uri")
        | (Protocol::Spartan, "path")
        | (Protocol::Spoolss, "actid")
        | (Protocol::Spoolss, "ifuuid")
        | (Protocol::Spoolss, "objid")
        | (Protocol::Srvsvc, "actid")
        | (Protocol::Srvsvc, "ifuuid")
        | (Protocol::Srvsvc, "objid")
        | (Protocol::Stomp, "msgid")
        | (Protocol::Stomp, "subid")
        | (Protocol::Stratumv1, "jobid")
        | (Protocol::Svcctl, "actid")
        | (Protocol::Svcctl, "ifuuid")
        | (Protocol::Svcctl, "objid")
        | (Protocol::Syncthing, "clientname")
        | (Protocol::Syncthing, "clientver")
        | (Protocol::Syncthing, "devicename")
        | (Protocol::Tapi, "actid")
        | (Protocol::Tapi, "ifuuid")
        | (Protocol::Tapi, "objid")
        | (Protocol::Tcpcl, "eid")
        | (Protocol::Trksvr, "actid")
        | (Protocol::Trksvr, "ifuuid")
        | (Protocol::Trksvr, "objid")
        | (Protocol::Tsch, "actid")
        | (Protocol::Tsch, "ifuuid")
        | (Protocol::Tsch, "objid")
        | (Protocol::Usbip, "busid")
        | (Protocol::Vban, "streamname")
        | (Protocol::Webdav, "uri")
        | (Protocol::Winreg, "actid")
        | (Protocol::Winreg, "ifuuid")
        | (Protocol::Winreg, "objid")
        | (Protocol::Witness, "actid")
        | (Protocol::Witness, "ifuuid")
        | (Protocol::Witness, "objid")
        | (Protocol::Wkssvc, "actid")
        | (Protocol::Wkssvc, "ifuuid")
        | (Protocol::Wkssvc, "objid")
        | (Protocol::Wlan, "ssid")
        | (Protocol::Xmlrpc, "rpcname")
        | (Protocol::Xmlrpc, "uri")
        | (Protocol::Zipkin, "parentid")
        | (Protocol::Zipkin, "service")
        | (Protocol::Zipkin, "spanid")
        | (Protocol::Zipkin, "spanname")
        | (Protocol::Zipkin, "traceid")
        | (Protocol::Zipkin, "uri")
        | (Protocol::Mms, "domain")
        | (Protocol::Comsat, "mailbox")
        | (Protocol::Zookeeper, "path") => Some((b"frasm-ext-id-v1", "id")),
        _ => None,
    }
}
