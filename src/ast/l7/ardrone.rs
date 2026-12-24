//! Parrot AR.Drone AT Control Protocol (`ardrone`) Abstract Syntax Tree definitions.
//!
//! Standard: Parrot AR.Drone SDK AT Command Protocol (UDP 5556). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Parrot AR.Drone AT Control Protocol (`ardrone`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArdroneSpec<'a> {
    /// AT command verb (`command`, range/enum: `REF|PCMD|CONFIG|LED|FTRIM|CTRL|COMWDG`).
    pub command: Option<&'a str>,
    /// AT command sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Comma-separated command arguments (`arg`, range/enum: `0..255B`).
    pub arg: Option<&'a str>,
    /// PCMD roll tilt parameter (`roll`, range/enum: `-100..100`).
    pub roll: Option<i32>,
    /// PCMD pitch tilt parameter (`pitch`, range/enum: `-100..100`).
    pub pitch: Option<i32>,
    /// PCMD vertical speed parameter (`gaz`, range/enum: `-100..100`).
    pub gaz: Option<i32>,
    /// PCMD angular yaw parameter (`yaw`, range/enum: `-100..100`).
    pub yaw: Option<i32>,
}

impl<'a> ArdroneSpec<'a> {
    /// Applies a single parsed `ardrone` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("command", FieldVal::Str(v)) => self.command = Some(*v),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("arg", FieldVal::Str(v)) => self.arg = Some(*v),
            ("roll", FieldVal::I64(v)) => {
                self.roll = Some(i32::try_from(*v).map_err(|_| "roll out of range")?);
            }
            ("pitch", FieldVal::I64(v)) => {
                self.pitch = Some(i32::try_from(*v).map_err(|_| "pitch out of range")?);
            }
            ("gaz", FieldVal::I64(v)) => {
                self.gaz = Some(i32::try_from(*v).map_err(|_| "gaz out of range")?);
            }
            ("yaw", FieldVal::I64(v)) => {
                self.yaw = Some(i32::try_from(*v).map_err(|_| "yaw out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
