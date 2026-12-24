//! CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`) Abstract Syntax Tree definitions.
//!
//! Standard: OMG CORBA ZIOP 1.0 Specification (formal/2011-11-04). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// CORBA Zipped Inter-ORB Protocol (ZIOP) (`ziop`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZiopSpec<'a> {
    /// ZIOP magic header (`magic`, range/enum: `4 ASCII bytes`).
    pub magic: Option<&'a str>,
    /// GIOP major version (`giopmaj`, range/enum: `1`).
    pub giopmaj: Option<u8>,
    /// GIOP minor version (`giopmin`, range/enum: `0..3`).
    pub giopmin: Option<u8>,
    /// Byte order and flags (`flags`, range/enum: `0..3`).
    pub flags: Option<u8>,
    /// Compressed GIOP message type (`msgtype`, range/enum: `0..7`).
    pub msgtype: Option<u8>,
    /// Compressed message size (`msgsize`, range/enum: `0..65535`).
    pub msgsize: Option<u32>,
    /// Compressor ID (0=NONE, 1=GZIP, 2=PKZIP, ...) (`compid`, range/enum: `0..65535`).
    pub compid: Option<u16>,
    /// Uncompressed length (`origlen`, range/enum: `0..65535`).
    pub origlen: Option<u32>,
    /// Compressed GIOP body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ZiopSpec<'a> {
    /// Applies a single parsed `ziop` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("giopmaj", FieldVal::U64(v)) => {
                self.giopmaj = Some(u8::try_from(*v).map_err(|_| "giopmaj out of range")?);
            }
            ("giopmin", FieldVal::U64(v)) => {
                self.giopmin = Some(u8::try_from(*v).map_err(|_| "giopmin out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msgsize", FieldVal::U64(v)) => {
                self.msgsize = Some(u32::try_from(*v).map_err(|_| "msgsize out of range")?);
            }
            ("compid", FieldVal::U64(v)) => {
                self.compid = Some(u16::try_from(*v).map_err(|_| "compid out of range")?);
            }
            ("origlen", FieldVal::U64(v)) => {
                self.origlen = Some(u32::try_from(*v).map_err(|_| "origlen out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
