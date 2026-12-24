//! PPP Link Control Protocol (`lcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1661. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Link Control Protocol (`lcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// LCP Code (Conf-Req=1, Ack=2, Nak=3, Rej=4, Echo-Req=9) (`code`, range/enum: `1..11`).
    pub code: Option<u8>,
    /// LCP Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Maximum Receive Unit option (`mru`, range/enum: `64..9216`).
    pub mru: Option<u16>,
    /// Magic-Number option for loop detection (`magicnum`, range/enum: `0..4294967295`).
    pub magicnum: Option<u32>,
    /// Authentication-Protocol option (0xC023 PAP, 0xC223 CHAP) (`authproto`, range/enum: `0..65535`).
    pub authproto: Option<u16>,
    /// Additional raw LCP option TLVs (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> LcpSpec {
    /// Applies a single parsed `lcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u8::try_from(*v).map_err(|_| "ident out of range")?);
            }
            ("mru", FieldVal::U64(v)) => {
                self.mru = Some(u16::try_from(*v).map_err(|_| "mru out of range")?);
            }
            ("magicnum", FieldVal::U64(v)) => {
                self.magicnum = Some(u32::try_from(*v).map_err(|_| "magicnum out of range")?);
            }
            ("authproto", FieldVal::U64(v)) => {
                self.authproto = Some(u16::try_from(*v).map_err(|_| "authproto out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
