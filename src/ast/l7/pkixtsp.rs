//! PKIX Time-Stamp Protocol (TSP) (`pkixtsp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3161 (HTTP binding application/timestamp-query). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PKIX Time-Stamp Protocol (TSP) (`pkixtsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PkixtspSpec<'a> {
    /// HTTP Host header value (`hosthdr`, range/enum: `utf8`).
    pub hosthdr: Option<&'a str>,
    /// HTTP request URI path (`uripath`, range/enum: `utf8`).
    pub uripath: Option<&'a str>,
    /// MessageImprint hashAlgorithm OID (`hashalg`, range/enum: `sha1|sha256|sha384|sha512`).
    pub hashalg: Option<&'a str>,
    /// MessageImprint hashedMessage digest bytes (`imprinthex`, range/enum: `bytes`).
    pub imprinthex: Option<Vec<u8>>,
    /// TimeStampReq version integer (`tspver`, range/enum: `1..2`).
    pub tspver: Option<u8>,
    /// Optional reqPolicy OID dotted string (`reqpolicy`, range/enum: `oid`).
    pub reqpolicy: Option<&'a str>,
    /// Optional anti-replay nonce integer (`tspnonce`, range/enum: `0..18446744073709551615`).
    pub tspnonce: Option<u64>,
    /// Include certReq BOOLEAN TRUE (`certreq`, range/enum: `bool`).
    pub certreq: bool,
    /// Emit HTTP 200 application/timestamp-reply TimeStampResp (`isreply`, range/enum: `bool`).
    pub isreply: bool,
    /// TimeStampResp PKIStatus integer (0=granted) (`pkistatus`, range/enum: `0..5`).
    pub pkistatus: Option<u8>,
    /// Optional PKIFreeText status string (`statusstr`, range/enum: `utf8`).
    pub statusstr: Option<&'a str>,
    /// PKIFailureInfo bitmask (`failinfo`, range/enum: `0..4294967295`).
    pub failinfo: Option<u32>,
}

impl<'a> PkixtspSpec<'a> {
    /// Applies a single parsed `pkixtsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("uripath", FieldVal::Str(v)) => self.uripath = Some(*v),
            ("hashalg", FieldVal::Str(v)) => self.hashalg = Some(*v),
            ("imprinthex", FieldVal::Bytes(v)) => self.imprinthex = Some(v.clone()),
            ("tspver", FieldVal::U64(v)) => {
                self.tspver = Some(u8::try_from(*v).map_err(|_| "tspver out of range")?)
            }
            ("reqpolicy", FieldVal::Str(v)) => self.reqpolicy = Some(*v),
            ("tspnonce", FieldVal::U64(v)) => self.tspnonce = Some(*v),
            ("certreq", FieldVal::Flag) => self.certreq = true,
            ("isreply", FieldVal::Flag) => self.isreply = true,
            ("pkistatus", FieldVal::U64(v)) => {
                self.pkistatus = Some(u8::try_from(*v).map_err(|_| "pkistatus out of range")?)
            }
            ("statusstr", FieldVal::Str(v)) => self.statusstr = Some(*v),
            ("failinfo", FieldVal::U64(v)) => {
                self.failinfo = Some(u32::try_from(*v).map_err(|_| "failinfo out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
