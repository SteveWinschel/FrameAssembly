//! Realtek Loop Detection Protocol (RLDP) (`rldp`) Abstract Syntax Tree definitions.
//!
//! Standard: Realtek Layer 2 Protocol (0x8899 proto 0x03). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Realtek Loop Detection Protocol (RLDP) (`rldp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RldpSpec {
    /// Realtek protocol selector (0x03 = RLDP) (`proto`, range/enum: `3..3`).
    pub proto: Option<u8>,
    /// RLDP operation byte (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u8>,
    /// 16-bit switch key (`authkey`, range/enum: `0..65535`).
    pub authkey: Option<u16>,
    /// Loop check identifier (`loopid`, range/enum: `0..65535`).
    pub loopid: Option<u16>,
    /// Originating switch port (`srcportnum`, range/enum: `0..255`).
    pub srcportnum: Option<u8>,
    /// Receiving switch port (`dstportnum`, range/enum: `0..255`).
    pub dstportnum: Option<u8>,
    /// Originating switch MAC (`devmac`, range/enum: `MAC`).
    pub devmac: Option<[u8; 6]>,
    /// VLAN ID tag if carried (`vlanid`, range/enum: `0..4095`).
    pub vlanid: Option<u16>,
    /// Probe interval metadata (`interval`, range/enum: `0..65535`).
    pub interval: Option<u16>,
    /// Trailing pad bytes (`padlen`, range/enum: `0..255`).
    pub padlen: Option<u8>,
}

impl<'a> RldpSpec {
    /// Applies a single parsed `rldp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("authkey", FieldVal::U64(v)) => {
                self.authkey = Some(u16::try_from(*v).map_err(|_| "authkey out of range")?)
            }
            ("loopid", FieldVal::U64(v)) => {
                self.loopid = Some(u16::try_from(*v).map_err(|_| "loopid out of range")?)
            }
            ("srcportnum", FieldVal::U64(v)) => {
                self.srcportnum = Some(u8::try_from(*v).map_err(|_| "srcportnum out of range")?)
            }
            ("dstportnum", FieldVal::U64(v)) => {
                self.dstportnum = Some(u8::try_from(*v).map_err(|_| "dstportnum out of range")?)
            }
            ("devmac", FieldVal::Mac(v)) => self.devmac = Some(*v),
            ("vlanid", FieldVal::U64(v)) => {
                self.vlanid = Some(u16::try_from(*v).map_err(|_| "vlanid out of range")?)
            }
            ("interval", FieldVal::U64(v)) => {
                self.interval = Some(u16::try_from(*v).map_err(|_| "interval out of range")?)
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
