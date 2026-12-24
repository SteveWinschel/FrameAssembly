//! Cisco LLC-over-UDP Encapsulation (UDP 12000-12004) (`llcudp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco Any/STUN/DLSw LLC-over-UDP (Wireshark llc.udp.port=12000-12004). Layer: `L2` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Cisco LLC-over-UDP Encapsulation (UDP 12000-12004) (`llcudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LlcudpSpec {
    /// Destination Service Access Point (`dsap`, range/enum: `0..255`).
    pub dsap: Option<u8>,
    /// Source Service Access Point (`ssap`, range/enum: `0..255`).
    pub ssap: Option<u8>,
    /// LLC Control byte (`ctrl`, range/enum: `0..255`).
    pub ctrl: Option<u8>,
    /// Encapsulated LLC bytes (`llcdata`, range/enum: `bytes`).
    pub llcdata: Option<Vec<u8>>,
}

impl<'a> LlcudpSpec {
    /// Applies a single parsed `llcudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dsap", FieldVal::U64(v)) => {
                self.dsap = Some(u8::try_from(*v).map_err(|_| "dsap out of range")?);
            }
            ("ssap", FieldVal::U64(v)) => {
                self.ssap = Some(u8::try_from(*v).map_err(|_| "ssap out of range")?);
            }
            ("ctrl", FieldVal::U64(v)) => {
                self.ctrl = Some(u8::try_from(*v).map_err(|_| "ctrl out of range")?);
            }
            ("llcdata", FieldVal::Bytes(v)) => self.llcdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
