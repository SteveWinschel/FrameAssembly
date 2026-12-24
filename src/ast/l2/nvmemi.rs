//! NVM Express Management Interface (NVMe-MI 1.2/2.0) over MCTP (`msgtype = 0x04`) (`nvmemi`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// NVM Express Management Interface (NVMe-MI 1.2/2.0) over MCTP (`msgtype = 0x04`) (`nvmemi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NvmemiSpec {
    /// Destination Endpoint ID (`0..=255`, default `10`).
    pub dsteid: Option<u8>,
    /// Source Endpoint ID (`0..=255`, default `11`).
    pub srceid: Option<u8>,
    /// Request (`false`) / Response (`true`) bit.
    pub ror: Option<bool>,
    /// NVMe-MI Message Type (`1` MI Cmd, `2` Admin).
    pub nmimt: Option<u8>,
    /// Command Slot Identifier (`0..=1`).
    pub csi: Option<u8>,
    /// MI opcode (default `0x00`).
    pub opcode: Option<u8>,
    /// Command DWORD 0 (little-endian).
    pub dword0: Option<u32>,
    /// Command DWORD 1 (little-endian).
    pub dword1: Option<u32>,
}

impl<'a> NvmemiSpec {
    /// Applies a single parsed `nvmemi` modifier onto this specification.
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
            ("ror", FieldVal::Bool(v)) => self.ror = Some(*v),
            ("ror", FieldVal::Flag) => self.ror = Some(true),
            ("nmimt", FieldVal::U64(v)) => {
                self.nmimt = Some(u8::try_from(*v).map_err(|_| "nmimt out of range")?)
            }
            ("csi", FieldVal::U64(v)) => {
                self.csi = Some(u8::try_from(*v).map_err(|_| "csi out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("dword0", FieldVal::U64(v)) => {
                self.dword0 = Some(u32::try_from(*v).map_err(|_| "dword0 out of range")?)
            }
            ("dword1", FieldVal::U64(v)) => {
                self.dword1 = Some(u32::try_from(*v).map_err(|_| "dword1 out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
