//! Hotline Command-Response Transaction (`hcrt`) Abstract Syntax Tree definitions.
//!
//! Standard: Wireshark HCrt Dissector Spec (UDP 47000 / EtherType 0xF052). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Hotline Command-Response Transaction (`hcrt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HcrtSpec {
    /// Transaction correlation tag byte (`tag`, range/enum: `0..255`).
    pub tag: Option<u8>,
    /// HCrt command/response type nibble (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// Addressing mode (0=32-bit, 1=64-bit) (`addrmode`, range/enum: `0..3`).
    pub addrmode: Option<u8>,
    /// Discovery Operation bit (`discop`, range/enum: `flag`).
    pub discop: Option<bool>,
    /// 1st DWORD byte enable mask (`firsten`, range/enum: `0..15`).
    pub firsten: Option<u8>,
    /// Last DWORD byte enable mask (`lasten`, range/enum: `0..15`).
    pub lasten: Option<u8>,
    /// Response status code (`respcode`, range/enum: `0..15`).
    pub respcode: Option<u8>,
    /// Additional data length (DWORDs) (`adl`, range/enum: `0..255`).
    pub adl: Option<u8>,
    /// Last message flag in transaction (`lastmsg`, range/enum: `flag`).
    pub lastmsg: Option<bool>,
    /// Target 32/64-bit register address (`addr`, range/enum: `0..18446744073709551615`).
    pub addr: Option<u64>,
    /// Register data word (`data`, range/enum: `0..18446744073709551615`).
    pub data: Option<u64>,
}

impl<'a> HcrtSpec {
    /// Applies a single parsed `hcrt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u8::try_from(*v).map_err(|_| "tag out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("addrmode", FieldVal::U64(v)) => {
                self.addrmode = Some(u8::try_from(*v).map_err(|_| "addrmode out of range")?);
            }
            ("discop", FieldVal::Bool(v)) => self.discop = Some(*v),
            ("discop", FieldVal::Flag) => self.discop = Some(true),
            ("firsten", FieldVal::U64(v)) => {
                self.firsten = Some(u8::try_from(*v).map_err(|_| "firsten out of range")?);
            }
            ("lasten", FieldVal::U64(v)) => {
                self.lasten = Some(u8::try_from(*v).map_err(|_| "lasten out of range")?);
            }
            ("respcode", FieldVal::U64(v)) => {
                self.respcode = Some(u8::try_from(*v).map_err(|_| "respcode out of range")?);
            }
            ("adl", FieldVal::U64(v)) => {
                self.adl = Some(u8::try_from(*v).map_err(|_| "adl out of range")?);
            }
            ("lastmsg", FieldVal::Bool(v)) => self.lastmsg = Some(*v),
            ("lastmsg", FieldVal::Flag) => self.lastmsg = Some(true),
            ("addr", FieldVal::U64(v)) => self.addr = Some(*v),
            ("data", FieldVal::U64(v)) => self.data = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
