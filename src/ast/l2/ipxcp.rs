//! PPP Novell IPX Control Protocol (`ipxcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1552. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Novell IPX Control Protocol (`ipxcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpxcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// IPXCP Code (`code`, range/enum: `1..7`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// IPX-Network-Number option (`ipxnet`, range/enum: `0..4294967295`).
    pub ipxnet: Option<u32>,
    /// Additional IPXCP options (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> IpxcpSpec {
    /// Applies a single parsed `ipxcp` modifier onto this specification.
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
            ("ipxnet", FieldVal::U64(v)) => {
                self.ipxnet = Some(u32::try_from(*v).map_err(|_| "ipxnet out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
