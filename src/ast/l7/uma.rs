//! Unlicensed Mobile Access (GAN) (`uma`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 44.318. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Unlicensed Mobile Access (GAN) (`uma`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UmaSpec {
    /// URR GA-RC Register Request (0x10) (`regrequest`, range/enum: `bool`).
    pub regrequest: bool,
    /// URR GA-RC Register Accept (0x11) (`regaccept`, range/enum: `bool`).
    pub regaccept: bool,
    /// URR GA-RC Register Reject (0x12) (`regreject`, range/enum: `bool`).
    pub regreject: bool,
    /// URR GA-RC Deregister (0x14) (`deregister`, range/enum: `bool`).
    pub deregister: bool,
    /// URR GA-RC Keep Alive (0x74) (`keepalive`, range/enum: `bool`).
    pub keepalive: bool,
    /// URR GA-RC Discovery Request (0x01) (`discovreq`, range/enum: `bool`).
    pub discovreq: bool,
    /// URR GA-RC Discovery Accept (0x02) (`discovacc`, range/enum: `bool`).
    pub discovacc: bool,
    /// 4-bit Protocol Discriminator (1=URR, 0=UPLINK/GANC) (`pd`, range/enum: `0..15`).
    pub pd: Option<u8>,
    /// 4-bit Skip Indicator (`skip`, range/enum: `0..15`).
    pub skip: Option<u8>,
    /// GAN/UMA message type octet (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Optional trailing TLV Information Elements (`ies`, range/enum: `hex bytes`).
    pub ies: Option<Vec<u8>>,
}

impl<'a> UmaSpec {
    /// Applies a single parsed `uma` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("regrequest", FieldVal::Flag) => self.regrequest = true,
            ("regaccept", FieldVal::Flag) => self.regaccept = true,
            ("regreject", FieldVal::Flag) => self.regreject = true,
            ("deregister", FieldVal::Flag) => self.deregister = true,
            ("keepalive", FieldVal::Flag) => self.keepalive = true,
            ("discovreq", FieldVal::Flag) => self.discovreq = true,
            ("discovacc", FieldVal::Flag) => self.discovacc = true,
            ("pd", FieldVal::U64(v)) => {
                self.pd = Some(u8::try_from(*v).map_err(|_| "pd out of range")?)
            }
            ("skip", FieldVal::U64(v)) => {
                self.skip = Some(u8::try_from(*v).map_err(|_| "skip out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("ies", FieldVal::Bytes(v)) => self.ies = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
