//! PPP Van Jacobson Compressed TCP/IP (`vjc`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1144. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Van Jacobson Compressed TCP/IP (`vjc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VjcSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Change mask byte (`change`, range/enum: `0..255`).
    pub change: Option<u8>,
    /// Connection slot number (`conn`, range/enum: `0..255`).
    pub conn: Option<u8>,
    /// Original TCP checksum (`tcpcsum`, range/enum: `0..65535`).
    pub tcpcsum: Option<u16>,
    /// Encoded header deltas (`deltas`, range/enum: `0..1470B`).
    pub deltas: Option<Vec<u8>>,
}

impl<'a> VjcSpec {
    /// Applies a single parsed `vjc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("change", FieldVal::U64(v)) => {
                self.change = Some(u8::try_from(*v).map_err(|_| "change out of range")?);
            }
            ("conn", FieldVal::U64(v)) => {
                self.conn = Some(u8::try_from(*v).map_err(|_| "conn out of range")?);
            }
            ("tcpcsum", FieldVal::U64(v)) => {
                self.tcpcsum = Some(u16::try_from(*v).map_err(|_| "tcpcsum out of range")?);
            }
            ("deltas", FieldVal::Bytes(v)) => self.deltas = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
