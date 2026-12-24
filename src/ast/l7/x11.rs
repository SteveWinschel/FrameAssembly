//! X Window System Protocol v11 (X11) (`x11`) Abstract Syntax Tree definitions.
//!
//! Standard: X.Org X11 Core Protocol Specification (IANA TCP 6000-6063). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// X Window System Protocol v11 (X11) (`x11`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct X11Spec<'a> {
    /// X11 core request opcode (1=CreateWindow, 3=GetWindowAttributes, 16=InternAtom, 43=GetInputFocus, 55=CreateGC, 62=CopyArea, 74=PolyText8, 104=Bell, 127=NoOperation) (`opcode`, range/enum: `1..127`).
    pub opcode: Option<u8>,
    /// Opcode-specific second header byte (`datafield`, range/enum: `0..255`).
    pub datafield: Option<u8>,
    /// Request length in 4-byte units (LE) (`reqwords`, range/enum: `1..65535`).
    pub reqwords: Option<u16>,
    /// Target window XID (`winid`, range/enum: `0..4294967295`).
    pub winid: Option<u32>,
    /// Parent window XID (`parent`, range/enum: `0..4294967295`).
    pub parent: Option<u32>,
    /// Target drawable XID (`drawable`, range/enum: `0..4294967295`).
    pub drawable: Option<u32>,
    /// Graphics context XID (`gcid`, range/enum: `0..4294967295`).
    pub gcid: Option<u32>,
    /// Window/draw X coordinate (`xpos`, range/enum: `-32768..32767`).
    pub xpos: Option<i16>,
    /// Window/draw Y coordinate (`ypos`, range/enum: `-32768..32767`).
    pub ypos: Option<i16>,
    /// Window/area width (`width`, range/enum: `0..65535`).
    pub width: Option<u16>,
    /// Window/area height (`height`, range/enum: `0..65535`).
    pub height: Option<u16>,
    /// Atom name string (InternAtom) (`atomname`, range/enum: `utf8`).
    pub atomname: Option<&'a str>,
    /// Encode 16/32-bit fields big-endian (`bigendian`, range/enum: `bool`).
    pub bigendian: bool,
    /// Additional opcode-specific body bytes (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> X11Spec<'a> {
    /// Applies a single parsed `x11` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("datafield", FieldVal::U64(v)) => {
                self.datafield = Some(u8::try_from(*v).map_err(|_| "datafield out of range")?)
            }
            ("reqwords", FieldVal::U64(v)) => {
                self.reqwords = Some(u16::try_from(*v).map_err(|_| "reqwords out of range")?)
            }
            ("winid", FieldVal::U64(v)) => {
                self.winid = Some(u32::try_from(*v).map_err(|_| "winid out of range")?)
            }
            ("parent", FieldVal::U64(v)) => {
                self.parent = Some(u32::try_from(*v).map_err(|_| "parent out of range")?)
            }
            ("drawable", FieldVal::U64(v)) => {
                self.drawable = Some(u32::try_from(*v).map_err(|_| "drawable out of range")?)
            }
            ("gcid", FieldVal::U64(v)) => {
                self.gcid = Some(u32::try_from(*v).map_err(|_| "gcid out of range")?)
            }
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
            ("atomname", FieldVal::Str(v)) => self.atomname = Some(*v),
            ("bigendian", FieldVal::Flag) => self.bigendian = true,
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
