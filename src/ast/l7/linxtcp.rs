//! ENEA LINX over TCP (`linxtcp`) Abstract Syntax Tree definitions.
//!
//! Standard: ENEA LINX Open-Source IPC Protocol over TCP (BSD/GPL). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ENEA LINX over TCP (`linxtcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinxtcpSpec<'a> {
    /// Out-of-band flag (`oob`, range/enum: `0..1`).
    pub oob: Option<u32>,
    /// LINX-TCP version (`version`, range/enum: `1..4`).
    pub version: Option<u32>,
    /// Message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u32>,
    /// Source LINX address (`srcaddr`, range/enum: `0..4294967295`).
    pub srcaddr: Option<u32>,
    /// Destination LINX address (`dstaddr`, range/enum: `0..4294967295`).
    pub dstaddr: Option<u32>,
    /// Optional RLNH endpoint name (`rlnhname`, range/enum: `0..64 bytes`).
    pub rlnhname: Option<&'a str>,
}

impl<'a> LinxtcpSpec<'a> {
    /// Applies a single parsed `linxtcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("oob", FieldVal::U64(v)) => {
                self.oob = Some(u32::try_from(*v).map_err(|_| "oob out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("srcaddr", FieldVal::U64(v)) => {
                self.srcaddr = Some(u32::try_from(*v).map_err(|_| "srcaddr out of range")?);
            }
            ("dstaddr", FieldVal::U64(v)) => {
                self.dstaddr = Some(u32::try_from(*v).map_err(|_| "dstaddr out of range")?);
            }
            ("rlnhname", FieldVal::Str(v)) => self.rlnhname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
