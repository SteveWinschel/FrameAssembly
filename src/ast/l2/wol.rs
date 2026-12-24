//! Wake-on-LAN Magic Packet (WoL) (`wol`) Abstract Syntax Tree definitions.
//!
//! Standard: AMD Magic Packet Technology White Paper (0x0842). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Wake-on-LAN Magic Packet (WoL) (`wol`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WolSpec {
    /// Target NIC MAC repeated 16 times (`targetmac`, range/enum: `MAC`).
    pub targetmac: Option<[u8; 6]>,
    /// Leading 0xFF sync bytes count (`syncbytes`, range/enum: `6..16`).
    pub syncbytes: Option<u8>,
    /// Target MAC repetitions (standard 16) (`repetitions`, range/enum: `16..16`).
    pub repetitions: Option<u8>,
    /// Append optional 4- or 6-byte SecureON password (`secureon`, range/enum: `bool`).
    pub secureon: Option<bool>,
    /// Optional SecureON password hex (`password`, range/enum: `4 or 6 bytes`).
    pub password: Option<Vec<u8>>,
    /// Send to ff:ff:ff:ff:ff:ff (`broadcast`, range/enum: `bool`).
    pub broadcast: Option<bool>,
    /// Send directly to targetmac (`unicast`, range/enum: `bool`).
    pub unicast: Option<bool>,
    /// Optional metadata port when referenced (`porttag`, range/enum: `0..65535`).
    pub porttag: Option<u16>,
    /// Optional trailing pad bytes (`padlen`, range/enum: `0..64`).
    pub padlen: Option<u8>,
    /// Logical wake burst annotation (`repeatcount`, range/enum: `1..16`).
    pub repeatcount: Option<u8>,
}

impl<'a> WolSpec {
    /// Applies a single parsed `wol` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("targetmac", FieldVal::Mac(v)) => self.targetmac = Some(*v),
            ("syncbytes", FieldVal::U64(v)) => {
                self.syncbytes = Some(u8::try_from(*v).map_err(|_| "syncbytes out of range")?)
            }
            ("repetitions", FieldVal::U64(v)) => {
                self.repetitions = Some(u8::try_from(*v).map_err(|_| "repetitions out of range")?)
            }
            ("secureon", FieldVal::Bool(v)) => self.secureon = Some(*v),
            ("secureon", FieldVal::Flag) => self.secureon = Some(true),
            ("password", FieldVal::Bytes(v)) => self.password = Some(v.clone()),
            ("broadcast", FieldVal::Bool(v)) => self.broadcast = Some(*v),
            ("broadcast", FieldVal::Flag) => self.broadcast = Some(true),
            ("unicast", FieldVal::Bool(v)) => self.unicast = Some(*v),
            ("unicast", FieldVal::Flag) => self.unicast = Some(true),
            ("porttag", FieldVal::U64(v)) => {
                self.porttag = Some(u16::try_from(*v).map_err(|_| "porttag out of range")?)
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            ("repeatcount", FieldVal::U64(v)) => {
                self.repeatcount = Some(u8::try_from(*v).map_err(|_| "repeatcount out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
