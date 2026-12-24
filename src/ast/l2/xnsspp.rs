//! Xerox XNS Sequenced Packet Protocol (SPP) (`xnsspp`) Abstract Syntax Tree definitions.
//!
//! Standard: Xerox Network Systems SPP (EtherType 0x0600, IDP Packet Type 5). Layer: `L4` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Xerox XNS Sequenced Packet Protocol (SPP) (`xnsspp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XnssppSpec {
    /// SPP connection control (`connctrl`, range/enum: `0..255`).
    pub connctrl: Option<u8>,
    /// Source connection ID (`srcconn`, range/enum: `0..65535`).
    pub srcconn: Option<u16>,
    /// Destination connection ID (`dstconn`, range/enum: `0..65535`).
    pub dstconn: Option<u16>,
}

impl<'a> XnssppSpec {
    /// Applies a single parsed `xnsspp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("connctrl", FieldVal::U64(v)) => {
                self.connctrl = Some(u8::try_from(*v).map_err(|_| "connctrl out of range")?);
            }
            ("srcconn", FieldVal::U64(v)) => {
                self.srcconn = Some(u16::try_from(*v).map_err(|_| "srcconn out of range")?);
            }
            ("dstconn", FieldVal::U64(v)) => {
                self.dstconn = Some(u16::try_from(*v).map_err(|_| "dstconn out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
