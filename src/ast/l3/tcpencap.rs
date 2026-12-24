//! TCP Encapsulation of IPsec Packets (`tcpencap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8229 (TCP port 4500). Layer: `L3` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// TCP Encapsulation of IPsec Packets (`tcpencap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcpencapSpec {
    /// IPsec ESP SPI (`spi`, range/enum: `1..4294967295`).
    pub spi: Option<u32>,
    /// ESP sequence number (`seq`, range/enum: `0..4294967295`).
    pub seq: Option<u32>,
}

impl<'a> TcpencapSpec {
    /// Applies a single parsed `tcpencap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("spi", FieldVal::U64(v)) => {
                self.spi = Some(u32::try_from(*v).map_err(|_| "spi out of range")?);
            }
            ("seq", FieldVal::U64(v)) => {
                self.seq = Some(u32::try_from(*v).map_err(|_| "seq out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
