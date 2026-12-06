//! Datagram Transport Layer Security (`dtls`, RFC 6347 / RFC 9147) Layer 7 AST definitions.
//!
//! This module defines [`DtlsSpec`], the abstract syntax tree (AST) representation for synthesizing
//! Datagram Transport Layer Security (DTLS 1.2 / DTLS 1.3 legacy-framed) records and handshake
//! messages over UDP port `4433` (and alternate secure datagram ports such as CoAPS `5684`, TURN
//! over DTLS `5349`, DNS over DTLS `853`, and Syslog over DTLS `6514`). Supported record and
//! handshake modes include `clienthello`, `helloverifyrequest`, `serverhello`, `certificate`,
//! `finished`, `appdata`, and `alert`, along with `epoch`, 48-bit `seqnum`, `cookie`, `sni`,
//! `ciphersuite`, and `alpn` negotiation attributes.
//!
//! Canonical `.frasm` syntax:
//! `a -> b dtls [clienthello|helloverifyrequest|serverhello|certificate|finished|appdata|alert] [epoch <u16>] [seqnum <u64>] [cookie <hex>] [sni <str>] [ciphersuite <u16>] [alpn <str>]`

use alloc::vec::Vec;

/// RFC 6347 / RFC 9147 Datagram Transport Layer Security (`dtls`) specification.
///
/// Syntax mapping: `dtls [clienthello|helloverifyrequest|serverhello|certificate|finished|appdata|alert] [epoch <u16>] [seqnum <u64>] [cookie <hex>] [sni <str>] [ciphersuite <u16>] [alpn <str>]`
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[doc(alias = "dtls")]
#[doc(alias = "RFC 6347")]
#[doc(alias = "RFC6347")]
#[doc(alias = "RFC 9147")]
#[doc(alias = "4433")]
#[doc(alias = "clienthello")]
#[doc(alias = "helloverifyrequest")]
#[doc(alias = "serverhello")]
#[doc(alias = "certificate")]
#[doc(alias = "finished")]
#[doc(alias = "appdata")]
#[doc(alias = "alert")]
#[doc(alias = "epoch")]
#[doc(alias = "seqnum")]
#[doc(alias = "cookie")]
#[doc(alias = "sni")]
#[doc(alias = "ciphersuite")]
#[doc(alias = "alpn")]
pub struct DtlsSpec<'a> {
    /// DTLS record or handshake message type (`"clienthello"`, `"helloverifyrequest"`, `"serverhello"`, `"certificate"`, `"finished"`, `"appdata"`, or `"alert"`).
    pub msg_type: Option<&'a str>,
    /// 16-bit DTLS record epoch number (`epoch <u16>`).
    pub epoch: Option<u16>,
    /// 48-bit DTLS per-epoch sequence number (`seqnum <u64>`, range `0..=0xFFFF_FFFF_FFFF`).
    pub seq_num: Option<u64>,
    /// Cookie bytes (`cookie <hex>`) carried in ClientHello or HelloVerifyRequest messages.
    pub cookie: Option<Vec<u8>>,
    /// Server Name Indication hostname (`sni <str>`) encoded as extension `0x0000`.
    pub sni: Option<&'a str>,
    /// 16-bit TLS/DTLS cipher suite identifier (`ciphersuite <u16>`, default `0xc02f`).
    pub ciphersuite: Option<u16>,
    /// Application-Layer Protocol Negotiation identifier (`alpn <str>`) encoded as extension `0x0010`.
    pub alpn: Option<&'a str>,
}
