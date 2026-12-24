//! CORBA GIOP (`giop`) Abstract Syntax Tree definitions.
//!
//! Standard: OMG CORBA 3.x General Inter-ORB Protocol (IIOP TCP 2809). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// CORBA GIOP (`giop`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GiopSpec<'a> {
    /// GIOP major version (`majorver`, range/enum: `1..1`).
    pub majorver: Option<u8>,
    /// GIOP minor version (0..3) (`minorver`, range/enum: `0..3`).
    pub minorver: Option<u8>,
    /// Flags bit 0: little-endian byte order (`littleendian`, range/enum: `flag`).
    pub littleendian: Option<bool>,
    /// Flags bit 1: more fragments follow (`fragment`, range/enum: `flag`).
    pub fragment: Option<bool>,
    /// Flags bit 2: ZIOP enabled (`ziop`, range/enum: `flag`).
    pub ziop: Option<bool>,
    /// Message type (0=Request, 1=Reply, 3=LocateRequest, 5=CloseConnection, 7=MessageError) (`msgtype`, range/enum: `0..7`).
    pub msgtype: Option<u8>,
    /// Request ID for Request/Reply/LocateRequest (`reqid`, range/enum: `0..4294967295`).
    pub reqid: Option<u32>,
    /// CORBA operation name (`operation`, range/enum: `0..128 bytes`).
    pub operation: Option<&'a str>,
    /// Target object key bytes (`objkey`, range/enum: `0..128 bytes`).
    pub objkey: Option<Vec<u8>>,
    /// Reply status (0=NO_EXCEPTION) (`replystatus`, range/enum: `0..6`).
    pub replystatus: Option<u32>,
}

impl<'a> GiopSpec<'a> {
    /// Applies a single parsed `giop` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u8::try_from(*v).map_err(|_| "majorver out of range")?);
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u8::try_from(*v).map_err(|_| "minorver out of range")?);
            }
            ("littleendian", FieldVal::Bool(v)) => self.littleendian = Some(*v),
            ("littleendian", FieldVal::Flag) => self.littleendian = Some(true),
            ("fragment", FieldVal::Bool(v)) => self.fragment = Some(*v),
            ("fragment", FieldVal::Flag) => self.fragment = Some(true),
            ("ziop", FieldVal::Bool(v)) => self.ziop = Some(*v),
            ("ziop", FieldVal::Flag) => self.ziop = Some(true),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u32::try_from(*v).map_err(|_| "reqid out of range")?);
            }
            ("operation", FieldVal::Str(v)) => self.operation = Some(*v),
            ("objkey", FieldVal::Bytes(v)) => self.objkey = Some(v.clone()),
            ("replystatus", FieldVal::U64(v)) => {
                self.replystatus = Some(u32::try_from(*v).map_err(|_| "replystatus out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
