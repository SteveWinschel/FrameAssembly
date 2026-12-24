//! UDP Encapsulation of IPsec Packets (NAT-T) (`udpencap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3948 (UDP port 4500, non-zero SPI). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;

/// UDP Encapsulation of IPsec Packets (NAT-T) (`udpencap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdpencapSpec {
    /// IPsec ESP Security Parameters Index (`spi`, range/enum: `1..4294967295`).
    pub spi: Option<u32>,
    /// ESP sequence number (`seq`, range/enum: `0..4294967295`).
    pub seq: Option<u32>,
}

impl<'a> UdpencapSpec {
    /// Applies a single parsed `udpencap` modifier onto this specification.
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
