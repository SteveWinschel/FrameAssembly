//! ANSI/NISO Z39.50 Information Retrieval Protocol (`z3950`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO 23950 / ANSI/NISO Z39.50-2003 (IANA TCP 210). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ANSI/NISO Z39.50 Information Retrieval Protocol (`z3950`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Z3950Spec<'a> {
    /// Z39.50 APDU tag (0=initRequest, 1=initResponse, 2=searchRequest, 3=searchResponse, 4=presentRequest, 5=presentResponse, 6=deleteResultSet, 15=scanRequest, 28=close) (`apdu`, range/enum: `0..29`).
    pub apdu: Option<u8>,
    /// Optional referenceId correlation string (`refid`, range/enum: `utf8`).
    pub refid: Option<&'a str>,
    /// protocolVersion BIT STRING (v1/v2/v3) (`protoversion`, range/enum: `bytes`).
    pub protoversion: Option<Vec<u8>>,
    /// options BIT STRING (`options`, range/enum: `bytes`).
    pub options: Option<Vec<u8>>,
    /// preferredMessageSize integer (`prefmsgsize`, range/enum: `0..4294967295`).
    pub prefmsgsize: Option<u32>,
    /// exceptionalRecordSize integer (`excrecsize`, range/enum: `0..4294967295`).
    pub excrecsize: Option<u32>,
    /// implementationId string (`implid`, range/enum: `utf8`).
    pub implid: Option<&'a str>,
    /// implementationName string (`implname`, range/enum: `utf8`).
    pub implname: Option<&'a str>,
    /// implementationVersion string (`implver`, range/enum: `utf8`).
    pub implver: Option<&'a str>,
    /// Optional idAuthentication open string (`idauth`, range/enum: `utf8`).
    pub idauth: Option<&'a str>,
    /// Target database name (searchRequest) (`database`, range/enum: `utf8`).
    pub database: Option<&'a str>,
    /// Search query term (`querystr`, range/enum: `utf8`).
    pub querystr: Option<&'a str>,
    /// CloseReason integer (close APDU) (`closereason`, range/enum: `0..9`).
    pub closereason: Option<u8>,
}

impl<'a> Z3950Spec<'a> {
    /// Applies a single parsed `z3950` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("apdu", FieldVal::U64(v)) => {
                self.apdu = Some(u8::try_from(*v).map_err(|_| "apdu out of range")?)
            }
            ("refid", FieldVal::Str(v)) => self.refid = Some(*v),
            ("protoversion", FieldVal::Bytes(v)) => self.protoversion = Some(v.clone()),
            ("options", FieldVal::Bytes(v)) => self.options = Some(v.clone()),
            ("prefmsgsize", FieldVal::U64(v)) => {
                self.prefmsgsize = Some(u32::try_from(*v).map_err(|_| "prefmsgsize out of range")?)
            }
            ("excrecsize", FieldVal::U64(v)) => {
                self.excrecsize = Some(u32::try_from(*v).map_err(|_| "excrecsize out of range")?)
            }
            ("implid", FieldVal::Str(v)) => self.implid = Some(*v),
            ("implname", FieldVal::Str(v)) => self.implname = Some(*v),
            ("implver", FieldVal::Str(v)) => self.implver = Some(*v),
            ("idauth", FieldVal::Str(v)) => self.idauth = Some(*v),
            ("database", FieldVal::Str(v)) => self.database = Some(*v),
            ("querystr", FieldVal::Str(v)) => self.querystr = Some(*v),
            ("closereason", FieldVal::U64(v)) => {
                self.closereason = Some(u8::try_from(*v).map_err(|_| "closereason out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
