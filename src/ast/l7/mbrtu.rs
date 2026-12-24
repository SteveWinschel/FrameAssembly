//! Modbus RTU over TCP/UDP (`mbrtu`) Abstract Syntax Tree definitions.
//!
//! Standard: Modbus Serial Line Protocol v1.02 (RTU CRC-16 over TCP/UDP). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Modbus RTU over TCP/UDP (`mbrtu`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MbrtuSpec {
    /// Modbus slave/unit address (`unitid`, range/enum: `0..247`).
    pub unitid: Option<u8>,
    /// Modbus function code (e.g., 3=ReadHoldingRegisters, 6=WriteSingleRegister) (`func`, range/enum: `1..127`).
    pub func: Option<u8>,
    /// Starting register/coil address (`addr`, range/enum: `0..65535`).
    pub addr: Option<u16>,
    /// Register/coil count or single write value (`count`, range/enum: `1..125`).
    pub count: Option<u16>,
    /// Format as RTU response PDU (`isresponse`, range/enum: `flag`).
    pub isresponse: Option<bool>,
    /// Exception code (sets 0x80 bit on func when non-zero) (`errcode`, range/enum: `0..255`).
    pub errcode: Option<u8>,
    /// Override trailing LE CRC-16/Modbus (0 = auto-compute) (`crc16`, range/enum: `0..65535`).
    pub crc16: Option<u16>,
}

impl<'a> MbrtuSpec {
    /// Applies a single parsed `mbrtu` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("unitid", FieldVal::U64(v)) => {
                self.unitid = Some(u8::try_from(*v).map_err(|_| "unitid out of range")?);
            }
            ("func", FieldVal::U64(v)) => {
                self.func = Some(u8::try_from(*v).map_err(|_| "func out of range")?);
            }
            ("addr", FieldVal::U64(v)) => {
                self.addr = Some(u16::try_from(*v).map_err(|_| "addr out of range")?);
            }
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u16::try_from(*v).map_err(|_| "count out of range")?);
            }
            ("isresponse", FieldVal::Bool(v)) => self.isresponse = Some(*v),
            ("isresponse", FieldVal::Flag) => self.isresponse = Some(true),
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u8::try_from(*v).map_err(|_| "errcode out of range")?);
            }
            ("crc16", FieldVal::U64(v)) => {
                self.crc16 = Some(u16::try_from(*v).map_err(|_| "crc16 out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
