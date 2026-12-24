//! MS-RSP InitShutdown Interface (`initshutdown`) Abstract Syntax Tree definitions.
//!
//! Standard: (MS-RSP) §3.1.4.2. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MS-RSP InitShutdown Interface (`initshutdown`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InitshutdownSpec<'a> {
    /// 16-byte DCE/RPC interface UUID (MS mixed-endian on wire) (`ifuuid`, range/enum: `UUID`).
    pub ifuuid: Option<&'a str>,
    /// Interface major.minor version (`ifver`, range/enum: `major.minor`).
    pub ifver: Option<&'a str>,
    /// Interface procedure operation number (`opnum`, range/enum: `0..65535`).
    pub opnum: Option<u16>,
    /// CL v4 PDU type (0=Request, 2=Response, 3=Fault) (`ptype`, range/enum: `0..10`).
    pub ptype: Option<u8>,
    /// CL v4 packet flags1 (0x20=PFC_IDEMPOTENT) (`flags1`, range/enum: `0..255`).
    pub flags1: Option<u8>,
    /// CL v4 packet flags2 (`flags2`, range/enum: `0..255`).
    pub flags2: Option<u8>,
    /// Client activity UUID (`actid`, range/enum: `UUID`).
    pub actid: Option<&'a str>,
    /// Optional object UUID (`objid`, range/enum: `UUID`).
    pub objid: Option<&'a str>,
    /// Activity sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// NDR-encoded stub arguments (`stubhex`, range/enum: `0..1380B`).
    pub stubhex: Option<Vec<u8>>,
}

impl<'a> InitshutdownSpec<'a> {
    /// Applies a single parsed `initshutdown` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ifuuid", FieldVal::Str(v)) => self.ifuuid = Some(*v),
            ("ifver", FieldVal::Str(v)) => self.ifver = Some(*v),
            ("opnum", FieldVal::U64(v)) => {
                self.opnum = Some(u16::try_from(*v).map_err(|_| "opnum out of range")?);
            }
            ("ptype", FieldVal::U64(v)) => {
                self.ptype = Some(u8::try_from(*v).map_err(|_| "ptype out of range")?);
            }
            ("flags1", FieldVal::U64(v)) => {
                self.flags1 = Some(u8::try_from(*v).map_err(|_| "flags1 out of range")?);
            }
            ("flags2", FieldVal::U64(v)) => {
                self.flags2 = Some(u8::try_from(*v).map_err(|_| "flags2 out of range")?);
            }
            ("actid", FieldVal::Str(v)) => self.actid = Some(*v),
            ("objid", FieldVal::Str(v)) => self.objid = Some(*v),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("stubhex", FieldVal::Bytes(v)) => self.stubhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
