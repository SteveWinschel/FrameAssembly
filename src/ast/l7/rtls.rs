//! Aruba Real-Time Location System (RTLS) (`rtls`) Abstract Syntax Tree definitions.
//!
//! Standard: Aruba/HPE RTLS Server Protocol Specification (v2/v3). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Aruba Real-Time Location System (RTLS) (`rtls`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtlsSpec {
    /// RTLS message type (0x0014=compound, 0x0010=AP_REPORT) (`msgtype`, range/enum: `0..0x0015`).
    pub msgtype: Option<u16>,
    /// Message sequence ID (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// RTLS major version (`vermaj`, range/enum: `2..3`).
    pub vermaj: Option<u8>,
    /// RTLS minor version (`vermin`, range/enum: `0..255`).
    pub vermin: Option<u8>,
    /// Message payload length (`datalen`, range/enum: `0..65535`).
    pub datalen: Option<u16>,
    /// Reporting AP MAC address (`apmac`, range/enum: `6-byte MAC`).
    pub apmac: Option<[u8; 6]>,
    /// HMAC-SHA1 message signature (`signature`, range/enum: `20 bytes`).
    pub signature: Option<Vec<u8>>,
    /// Sub-message reports (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RtlsSpec {
    /// Applies a single parsed `rtls` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("vermaj", FieldVal::U64(v)) => {
                self.vermaj = Some(u8::try_from(*v).map_err(|_| "vermaj out of range")?);
            }
            ("vermin", FieldVal::U64(v)) => {
                self.vermin = Some(u8::try_from(*v).map_err(|_| "vermin out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("apmac", FieldVal::Mac(v)) => self.apmac = Some(*v),
            ("signature", FieldVal::Bytes(v)) => self.signature = Some(v.clone()),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
