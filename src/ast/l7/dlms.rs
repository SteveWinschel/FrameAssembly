//! DLMS/COSEM (`dlms`, IEC 62056) Layer 7 AST definitions.
//!
//! This module defines [`DlmsSpec`], the zero-copy abstract syntax tree (AST) representation for
//! synthesizing smart metering DLMS/COSEM frames encapsulated in the 8-byte TCP/UDP Wrapper
//! Protocol Data Unit (WPDU) over port `4059`. Every field in [`DlmsSpec`] is optional so bare
//! `dlms` emits a valid `GetRequest-Normal` frame reading Active Energy Import (`1.0.1.8.0.255`),
//! while `aarq`, `aare`, `getrequest`, `getresponse`, `setrequest`, `actionrequest`,
//! `clientwport`, `serverwport`, `invokeid`, and `obis` customize every header and APDU field.
//!
//! Canonical `.frasm` syntax:
//! `a -> b dlms [aarq|aare|getrequest|getresponse|setrequest|actionrequest] [clientwport <u16>] [serverwport <u16>] [invokeid <u8>] [obis <str>]`

/// DLMS/COSEM (`dlms`, TCP/UDP `4059`) smart meter protocol specification.
///
/// Syntax mapping: `dlms [aarq|aare|getrequest|getresponse|setrequest|actionrequest] [clientwport <u16>] [serverwport <u16>] [invokeid <u8>] [obis <str>]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(alias = "dlms")]
#[doc(alias = "cosem")]
#[doc(alias = "iec62056")]
#[doc(alias = "4059")]
#[doc(alias = "aarq")]
#[doc(alias = "aare")]
#[doc(alias = "getrequest")]
#[doc(alias = "getresponse")]
#[doc(alias = "setrequest")]
#[doc(alias = "actionrequest")]
#[doc(alias = "clientwport")]
#[doc(alias = "serverwport")]
#[doc(alias = "invokeid")]
#[doc(alias = "obis")]
pub struct DlmsSpec<'a> {
    /// APDU message selector (`"aarq"`, `"aare"`, `"getrequest"`, `"getresponse"`, `"setrequest"`, or `"actionrequest"`).
    pub msg_type: Option<&'a str>,
    /// Client logical Wrapper Port (`clientwport <u16>`, default `1`).
    pub client_wport: Option<u16>,
    /// Server logical Wrapper Port (`serverwport <u16>`, default `1`).
    pub server_wport: Option<u16>,
    /// COSEM invoke-id-and-priority octet (`invokeid <u8>`, default `0xC1`).
    pub invoke_id: Option<u8>,
    /// 6-part dotted OBIS object identifier (`obis <str>`, default `"1.0.1.8.0.255"`).
    pub obis: Option<&'a str>,
}
