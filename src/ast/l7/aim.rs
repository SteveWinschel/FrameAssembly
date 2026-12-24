//! AOL Instant Messenger (OSCAR/FLAP) (`aim`) Abstract Syntax Tree definitions.
//!
//! Standard: OSCAR / FLAP Protocol (TCP 5190). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AOL Instant Messenger (OSCAR/FLAP) (`aim`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AimSpec {
    /// FLAP start byte '*' (0x2A) (`cmdstart`, range/enum: `0x2A..0x2A`).
    pub cmdstart: Option<u8>,
    /// 1=NEW_CONN, 2=SNAC, 3=ERROR, 4=CLOSE, 5=KEEPALIVE (`channel`, range/enum: `1..5`).
    pub channel: Option<u8>,
    /// FLAP sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// FLAP payload length (`datalen`, range/enum: `0..1450`).
    pub datalen: Option<u16>,
    /// Signon FLAP version (1) (`version`, range/enum: `0..4294967295`).
    pub version: Option<u32>,
    /// SNAC/TLV body (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> AimSpec {
    /// Applies a single parsed `aim` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmdstart", FieldVal::U64(v)) => {
                self.cmdstart = Some(u8::try_from(*v).map_err(|_| "cmdstart out of range")?);
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
