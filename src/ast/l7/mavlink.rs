//! MAVLink v2 Wire Protocol (`0xFD`, UDP 14550) (`mavlink`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// MAVLink v2 Wire Protocol (`0xFD`, UDP 14550) (`mavlink`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MavlinkSpec {
    /// Packet sequence byte (default `0`).
    pub seq: Option<u8>,
    /// Sender system ID (default `1`).
    pub sysid: Option<u8>,
    /// Sender component ID (default `1`).
    pub compid: Option<u8>,
    /// 24-bit LE message ID (default `0` HEARTBEAT).
    pub msgid: Option<u32>,
    /// Incompatibility flags (default `0`).
    pub incompat: Option<u8>,
    /// Compatibility flags (default `0`).
    pub compat: Option<u8>,
    /// HEARTBEAT vehicle type (default `2` QUADROTOR).
    pub mavtype: Option<u8>,
    /// HEARTBEAT autopilot type (default `3` ARDUPILOTMEGA).
    pub autopilot: Option<u8>,
}

impl<'a> MavlinkSpec {
    /// Applies a single parsed `mavlink` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("seq", FieldVal::U64(v)) => {
                self.seq = Some(u8::try_from(*v).map_err(|_| "seq out of range")?)
            }
            ("sysid", FieldVal::U64(v)) => {
                self.sysid = Some(u8::try_from(*v).map_err(|_| "sysid out of range")?)
            }
            ("compid", FieldVal::U64(v)) => {
                self.compid = Some(u8::try_from(*v).map_err(|_| "compid out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("incompat", FieldVal::U64(v)) => {
                self.incompat = Some(u8::try_from(*v).map_err(|_| "incompat out of range")?)
            }
            ("compat", FieldVal::U64(v)) => {
                self.compat = Some(u8::try_from(*v).map_err(|_| "compat out of range")?)
            }
            ("mavtype", FieldVal::U64(v)) => {
                self.mavtype = Some(u8::try_from(*v).map_err(|_| "mavtype out of range")?)
            }
            ("autopilot", FieldVal::U64(v)) => {
                self.autopilot = Some(u8::try_from(*v).map_err(|_| "autopilot out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
