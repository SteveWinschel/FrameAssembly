//! Bachmann bluecom Real-Time Ethernet (`bluecom`) Abstract Syntax Tree definitions.
//!
//! Standard: Bachmann bluecom Real-Time Ethernet (EtherType 0x892D). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Bachmann bluecom Real-Time Ethernet (`bluecom`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BluecomSpec {
    /// Header version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Frame format code (`format`, range/enum: `0..255`).
    pub format: Option<u8>,
    /// Protocol flags (`protflags`, range/enum: `0..255`).
    pub protflags: Option<u8>,
    /// Block sequence number (`blocknb`, range/enum: `0..65535`).
    pub blocknb: Option<u16>,
    /// Segmentation code (`segcode`, range/enum: `0..255`).
    pub segcode: Option<u8>,
    /// Authentication flag (`auth`, range/enum: `0..255`).
    pub auth: Option<u8>,
    /// Source device ID (`sourceid`, range/enum: `0..65535`).
    pub sourceid: Option<u16>,
    /// Destination device ID (`destid`, range/enum: `0..65535`).
    pub destid: Option<u16>,
    /// Process data payload (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> BluecomSpec {
    /// Applies a single parsed `bluecom` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("format", FieldVal::U64(v)) => {
                self.format = Some(u8::try_from(*v).map_err(|_| "format out of range")?);
            }
            ("protflags", FieldVal::U64(v)) => {
                self.protflags = Some(u8::try_from(*v).map_err(|_| "protflags out of range")?);
            }
            ("blocknb", FieldVal::U64(v)) => {
                self.blocknb = Some(u16::try_from(*v).map_err(|_| "blocknb out of range")?);
            }
            ("segcode", FieldVal::U64(v)) => {
                self.segcode = Some(u8::try_from(*v).map_err(|_| "segcode out of range")?);
            }
            ("auth", FieldVal::U64(v)) => {
                self.auth = Some(u8::try_from(*v).map_err(|_| "auth out of range")?);
            }
            ("sourceid", FieldVal::U64(v)) => {
                self.sourceid = Some(u16::try_from(*v).map_err(|_| "sourceid out of range")?);
            }
            ("destid", FieldVal::U64(v)) => {
                self.destid = Some(u16::try_from(*v).map_err(|_| "destid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
