//! Synergy / Barrier KVM Sharing Protocol (`synergy`) Abstract Syntax Tree definitions.
//!
//! Standard: Synergy / Barrier / Input Leap TCP Protocol (TCP 24800). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Synergy / Barrier KVM Sharing Protocol (`synergy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SynergySpec<'a> {
    /// Synergy 4-char packet command (`cmd`, range/enum: `hello|noop|calv|cbye|cinn|cout|dkdn|dkup|dmmv|dmdn|dmup|cclp|dclp|qinf|dinf`).
    pub cmd: Option<&'a str>,
    /// Protocol major version (`majorver`, range/enum: `1..2`).
    pub majorver: Option<u16>,
    /// Protocol minor version (`minorver`, range/enum: `0..10`).
    pub minorver: Option<u16>,
    /// HelloBack client screen name (`clientname`, range/enum: `utf8`).
    pub clientname: Option<&'a str>,
    /// Mouse/cursor X position (`xpos`, range/enum: `-32768..32767`).
    pub xpos: Option<i16>,
    /// Mouse/cursor Y position (`ypos`, range/enum: `-32768..32767`).
    pub ypos: Option<i16>,
    /// Screen width (DINF) (`width`, range/enum: `1..16384`).
    pub width: Option<u16>,
    /// Screen height (DINF) (`height`, range/enum: `1..16384`).
    pub height: Option<u16>,
    /// Keyboard key ID (DKDN/DKUP) (`keyid`, range/enum: `0..65535`).
    pub keyid: Option<u16>,
    /// Keyboard modifier mask (`keymask`, range/enum: `0..65535`).
    pub keymask: Option<u16>,
    /// Mouse button ID (DMDN/DMUP) (`button`, range/enum: `1..5`).
    pub button: Option<u8>,
    /// Clipboard text data (DCLP) (`clipdata`, range/enum: `utf8`).
    pub clipdata: Option<&'a str>,
}

impl<'a> SynergySpec<'a> {
    /// Applies a single parsed `synergy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u16::try_from(*v).map_err(|_| "majorver out of range")?)
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u16::try_from(*v).map_err(|_| "minorver out of range")?)
            }
            ("clientname", FieldVal::Str(v)) => self.clientname = Some(*v),
            ("xpos", FieldVal::I64(v)) => {
                self.xpos = Some(i16::try_from(*v).map_err(|_| "xpos out of range")?)
            }
            ("ypos", FieldVal::I64(v)) => {
                self.ypos = Some(i16::try_from(*v).map_err(|_| "ypos out of range")?)
            }
            ("width", FieldVal::U64(v)) => {
                self.width = Some(u16::try_from(*v).map_err(|_| "width out of range")?)
            }
            ("height", FieldVal::U64(v)) => {
                self.height = Some(u16::try_from(*v).map_err(|_| "height out of range")?)
            }
            ("keyid", FieldVal::U64(v)) => {
                self.keyid = Some(u16::try_from(*v).map_err(|_| "keyid out of range")?)
            }
            ("keymask", FieldVal::U64(v)) => {
                self.keymask = Some(u16::try_from(*v).map_err(|_| "keymask out of range")?)
            }
            ("button", FieldVal::U64(v)) => {
                self.button = Some(u8::try_from(*v).map_err(|_| "button out of range")?)
            }
            ("clipdata", FieldVal::Str(v)) => self.clipdata = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
