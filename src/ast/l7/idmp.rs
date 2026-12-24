//! X.519 Internet Directly Mapped Protocol (IDMP) (`idmp`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T X.519 (IANA TCP 1102). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// X.519 Internet Directly Mapped Protocol (IDMP) (`idmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdmpSpec<'a> {
    /// IDMP version byte (`idmpver`, range/enum: `1|2`).
    pub idmpver: Option<u8>,
    /// Final segment indicator flag (1=final) (`final`, range/enum: `0|1`).
    pub r#final: Option<u8>,
    /// Payload segment length (`idmplen`, range/enum: `0..65535`).
    pub idmplen: Option<u32>,
    /// IDM-PDU tag (0=bind, 1=bindResult, 2=bindError, 3=request, 4=result, 5=error, 6=reject, 7=unbind, 8=abort, 9=startTLS) (`pdutype`, range/enum: `0..10`).
    pub pdutype: Option<u8>,
    /// ROS invokeID integer (`invokeid`, range/enum: `0..4294967295`).
    pub invokeid: Option<u32>,
    /// X.500/DAP/DSP/DISP operation code (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u32>,
    /// IDM protocolID OID (`protooid`, range/enum: `oid`).
    pub protooid: Option<&'a str>,
    /// Calling AE-Title DN (`callingae`, range/enum: `utf8`).
    pub callingae: Option<&'a str>,
    /// Called AE-Title DN (`calledae`, range/enum: `utf8`).
    pub calledae: Option<&'a str>,
    /// ASN.1 DER operation argument/result bytes (`argder`, range/enum: `bytes`).
    pub argder: Option<Vec<u8>>,
}

impl<'a> IdmpSpec<'a> {
    /// Applies a single parsed `idmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("idmpver", FieldVal::U64(v)) => {
                self.idmpver = Some(u8::try_from(*v).map_err(|_| "idmpver out of range")?)
            }
            ("final", FieldVal::U64(v)) => {
                self.r#final = Some(u8::try_from(*v).map_err(|_| "final out of range")?)
            }
            ("idmplen", FieldVal::U64(v)) => {
                self.idmplen = Some(u32::try_from(*v).map_err(|_| "idmplen out of range")?)
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("invokeid", FieldVal::U64(v)) => {
                self.invokeid = Some(u32::try_from(*v).map_err(|_| "invokeid out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("protooid", FieldVal::Str(v)) => self.protooid = Some(*v),
            ("callingae", FieldVal::Str(v)) => self.callingae = Some(*v),
            ("calledae", FieldVal::Str(v)) => self.calledae = Some(*v),
            ("argder", FieldVal::Bytes(v)) => self.argder = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
