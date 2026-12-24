//! OpenDOF Protocol Stack (`dof`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenDOF / Panasonic DOF Network Protocol (UDP 3567/5567). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// OpenDOF Protocol Stack (`dof`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DofSpec {
    /// DNP flag byte present bit ('dof.2008_1.dnp_1.flag'). (`flagpresent`, range/enum: `bool`).
    pub flagpresent: Option<bool>,
    /// DNP version ('0'=v0, '1'=v1, 'dof.2008_1.dnp_1.version'). (`dnpversion`, range/enum: `0..=127`).
    pub dnpversion: Option<u8>,
    /// DNP v1 flags byte ('dof.dnp.v1.flags'). (`dnpflags`, range/enum: `0..=255`).
    pub dnpflags: Option<u8>,
    /// DNP sequence number. (`dnpseq`, range/enum: `0..=0xffffffff`).
    pub dnpseq: Option<u32>,
    /// Logical DNP source port ('dof.dnp.v1.srcport'). (`srcdnpport`, range/enum: `0..=0xffffffff`).
    pub srcdnpport: Option<u32>,
    /// Logical DNP destination port. (`dstdnpport`, range/enum: `0..=0xffffffff`).
    pub dstdnpport: Option<u32>,
    /// DPP presentation layer version ('dof.dpp'). (`dppversion`, range/enum: `0..=2`).
    pub dppversion: Option<u8>,
    /// DOF application protocol ID ('dof.app'). (`appid`, range/enum: `0..=65535`).
    pub appid: Option<u16>,
    /// OAP/ESP/SGMP/TRP/TEP opcode. (`opcode`, range/enum: `0..=255`).
    pub opcode: Option<u8>,
    /// DNP v0 padding bytes ('dof.dnp.v0.padding'). (`padding`, range/enum: `bytes`).
    pub padding: Option<Vec<u8>>,
}

impl<'a> DofSpec {
    /// Applies a single parsed `dof` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flagpresent", FieldVal::Bool(v)) => self.flagpresent = Some(*v),
            ("flagpresent", FieldVal::Flag) => self.flagpresent = Some(true),
            ("dnpversion", FieldVal::U64(v)) => {
                self.dnpversion = Some(u8::try_from(*v).map_err(|_| "dnpversion out of range")?)
            }
            ("dnpflags", FieldVal::U64(v)) => {
                self.dnpflags = Some(u8::try_from(*v).map_err(|_| "dnpflags out of range")?)
            }
            ("dnpseq", FieldVal::U64(v)) => {
                self.dnpseq = Some(u32::try_from(*v).map_err(|_| "dnpseq out of range")?)
            }
            ("srcdnpport", FieldVal::U64(v)) => {
                self.srcdnpport = Some(u32::try_from(*v).map_err(|_| "srcdnpport out of range")?)
            }
            ("dstdnpport", FieldVal::U64(v)) => {
                self.dstdnpport = Some(u32::try_from(*v).map_err(|_| "dstdnpport out of range")?)
            }
            ("dppversion", FieldVal::U64(v)) => {
                self.dppversion = Some(u8::try_from(*v).map_err(|_| "dppversion out of range")?)
            }
            ("appid", FieldVal::U64(v)) => {
                self.appid = Some(u16::try_from(*v).map_err(|_| "appid out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("padding", FieldVal::Bytes(v)) => self.padding = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
