//! DMTF DSP0240 Platform Level Data Model (PLDM) over MCTP (`msgtype = 0x01`) (`pldm`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// DMTF DSP0240 Platform Level Data Model (PLDM) over MCTP (`msgtype = 0x01`) (`pldm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PldmSpec {
    /// Destination Endpoint ID (`0..=255`, default `10`).
    pub dsteid: Option<u8>,
    /// Source Endpoint ID (`0..=255`, default `11`).
    pub srceid: Option<u8>,
    /// Request bit (default `true`).
    pub rq: Option<bool>,
    /// Datagram bit (default `false`).
    pub dgram: Option<bool>,
    /// Instance ID (`0..=31`, default `0`).
    pub instid: Option<u8>,
    /// PLDM Type (`0..=63`, default `0` Messaging Control).
    pub pldmtype: Option<u8>,
    /// PLDM command code (default `0x02` GetTID).
    pub cmd: Option<u8>,
    /// Optional response completion code.
    pub compcode: Option<u8>,
}

impl<'a> PldmSpec {
    /// Applies a single parsed `pldm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dsteid", FieldVal::U64(v)) => {
                self.dsteid = Some(u8::try_from(*v).map_err(|_| "dsteid out of range")?)
            }
            ("srceid", FieldVal::U64(v)) => {
                self.srceid = Some(u8::try_from(*v).map_err(|_| "srceid out of range")?)
            }
            ("rq", FieldVal::Bool(v)) => self.rq = Some(*v),
            ("rq", FieldVal::Flag) => self.rq = Some(true),
            ("dgram", FieldVal::Bool(v)) => self.dgram = Some(*v),
            ("dgram", FieldVal::Flag) => self.dgram = Some(true),
            ("instid", FieldVal::U64(v)) => {
                self.instid = Some(u8::try_from(*v).map_err(|_| "instid out of range")?)
            }
            ("pldmtype", FieldVal::U64(v)) => {
                self.pldmtype = Some(u8::try_from(*v).map_err(|_| "pldmtype out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("compcode", FieldVal::U64(v)) => {
                self.compcode = Some(u8::try_from(*v).map_err(|_| "compcode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
