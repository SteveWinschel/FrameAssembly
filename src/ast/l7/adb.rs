//! Android Debug Bridge Transport Protocol (`adb`) Abstract Syntax Tree definitions.
//!
//! Standard: Android ADB Wire Protocol (TCP 5555). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Android Debug Bridge Transport Protocol (`adb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdbSpec<'a> {
    /// 4-byte ASCII ADB command (`cmd`, range/enum: `SYNC|CNXN|OPEN|OKAY|CLSE|WRTE|AUTH|STLS`).
    pub cmd: Option<&'a str>,
    /// First command argument (version/local-id) (`arg0`, range/enum: `0..4294967295`).
    pub arg0: Option<u32>,
    /// Second argument (maxdata/remote-id) (`arg1`, range/enum: `0..4294967295`).
    pub arg1: Option<u32>,
    /// Payload byte length (`datalen`, range/enum: `0..1048576`).
    pub datalen: Option<u32>,
    /// Sum-of-bytes payload checksum (`datacrc`, range/enum: `0..4294967295`).
    pub datacrc: Option<u32>,
    /// cmd ^ 0xFFFFFFFF (`magic`, range/enum: `0..4294967295`).
    pub magic: Option<u32>,
    /// Command payload / device banner (`data`, range/enum: `0..1400B`).
    pub data: Option<&'a str>,
}

impl<'a> AdbSpec<'a> {
    /// Applies a single parsed `adb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("arg0", FieldVal::U64(v)) => {
                self.arg0 = Some(u32::try_from(*v).map_err(|_| "arg0 out of range")?);
            }
            ("arg1", FieldVal::U64(v)) => {
                self.arg1 = Some(u32::try_from(*v).map_err(|_| "arg1 out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u32::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("datacrc", FieldVal::U64(v)) => {
                self.datacrc = Some(u32::try_from(*v).map_err(|_| "datacrc out of range")?);
            }
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
