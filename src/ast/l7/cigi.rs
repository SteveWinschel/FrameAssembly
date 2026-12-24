//! Common Image Generator Interface v3 (`cigi`) Abstract Syntax Tree definitions.
//!
//! Standard: SISO-STD-009 / CIGI v3.3 Simulation Interface (UDP 8004). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Common Image Generator Interface v3 (`cigi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CigiSpec {
    /// 1=IG Control, 2=Entity Control, 101=SOF (`packetid`, range/enum: `1..116`).
    pub packetid: Option<u8>,
    /// Packet size in bytes (`packetsize`, range/enum: `16..255`).
    pub packetsize: Option<u8>,
    /// CIGI major version (`version`, range/enum: `2..4`).
    pub version: Option<u8>,
    /// Terrain database number (`dbnum`, range/enum: `0..255`).
    pub dbnum: Option<u8>,
    /// IG mode (reset/standby/operate/debug) (`igmode`, range/enum: `0..3`).
    pub igmode: Option<u8>,
    /// Endianness magic swap indicator (`byteorder`, range/enum: `0x8000`).
    pub byteorder: Option<u16>,
    /// Host frame counter (`framecnt`, range/enum: `0..4294967295`).
    pub framecnt: Option<u32>,
    /// Simulation timestamp (10us ticks) (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Last received IG frame counter (`lastigframe`, range/enum: `0..4294967295`).
    pub lastigframe: Option<u32>,
}

impl<'a> CigiSpec {
    /// Applies a single parsed `cigi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("packetid", FieldVal::U64(v)) => {
                self.packetid = Some(u8::try_from(*v).map_err(|_| "packetid out of range")?);
            }
            ("packetsize", FieldVal::U64(v)) => {
                self.packetsize = Some(u8::try_from(*v).map_err(|_| "packetsize out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("dbnum", FieldVal::U64(v)) => {
                self.dbnum = Some(u8::try_from(*v).map_err(|_| "dbnum out of range")?);
            }
            ("igmode", FieldVal::U64(v)) => {
                self.igmode = Some(u8::try_from(*v).map_err(|_| "igmode out of range")?);
            }
            ("byteorder", FieldVal::U64(v)) => {
                self.byteorder = Some(u16::try_from(*v).map_err(|_| "byteorder out of range")?);
            }
            ("framecnt", FieldVal::U64(v)) => {
                self.framecnt = Some(u32::try_from(*v).map_err(|_| "framecnt out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("lastigframe", FieldVal::U64(v)) => {
                self.lastigframe = Some(u32::try_from(*v).map_err(|_| "lastigframe out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
