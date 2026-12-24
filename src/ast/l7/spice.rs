//! SPICE Remote Desktop Protocol (`spice`) Abstract Syntax Tree definitions.
//!
//! Standard: SPICE Protocol Specification (spice-space.org). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SPICE Remote Desktop Protocol (`spice`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpiceSpec<'a> {
    /// SPICE magic header (`magic`, range/enum: `4 ASCII bytes`).
    pub magic: Option<&'a str>,
    /// SPICE major version (`majorver`, range/enum: `1..2`).
    pub majorver: Option<u32>,
    /// SPICE minor version (`minorver`, range/enum: `0..255`).
    pub minorver: Option<u32>,
    /// Link message body size (`msgsize`, range/enum: `0..65535`).
    pub msgsize: Option<u32>,
    /// SPICE connection ID (`connid`, range/enum: `0..4294967295`).
    pub connid: Option<u32>,
    /// SPICE channel type (`channeltype`, range/enum: `1..11`).
    pub channeltype: Option<u8>,
    /// Channel instance ID (`channelid`, range/enum: `0..255`).
    pub channelid: Option<u8>,
    /// Link message body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> SpiceSpec<'a> {
    /// Applies a single parsed `spice` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u32::try_from(*v).map_err(|_| "majorver out of range")?);
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u32::try_from(*v).map_err(|_| "minorver out of range")?);
            }
            ("msgsize", FieldVal::U64(v)) => {
                self.msgsize = Some(u32::try_from(*v).map_err(|_| "msgsize out of range")?);
            }
            ("connid", FieldVal::U64(v)) => {
                self.connid = Some(u32::try_from(*v).map_err(|_| "connid out of range")?);
            }
            ("channeltype", FieldVal::U64(v)) => {
                self.channeltype = Some(u8::try_from(*v).map_err(|_| "channeltype out of range")?);
            }
            ("channelid", FieldVal::U64(v)) => {
                self.channelid = Some(u8::try_from(*v).map_err(|_| "channelid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
