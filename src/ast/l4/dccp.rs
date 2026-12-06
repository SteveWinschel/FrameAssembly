//! Layer 4 AST definitions for Datagram Congestion Control Protocol (DCCP, RFC 4340).
//!
//! Defines [`DccpType`] packet discriminants and [`DccpSpec`] header overrides covering extended
//! 48-bit sequence and acknowledgement numbers (`seq`, `acknum`), service codes (`servicecode`),
//! Congestion Control Value (`ccval`), Checksum Coverage (`cscov`), and reset codes (`resetcode`).
//! Standalone `dccp` statements emit RFC 4340 packets over IP protocol number `33`, while L7
//! statements specifying `transport dccp` encapsulate payloads inside stateless `DCCP-Data`
//! (`Type=2`, `X=1`, `DataOffset=4`, `CCVal=0`, `CsCov=0`) frames.

/// DCCP packet types defined by RFC 4340 Section 5.1 (`0..=9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DccpType {
    /// `DCCP-Request` (`0`), connection initiation carrying a 32-bit Service Code.
    #[default]
    Request = 0,
    /// `DCCP-Response` (`1`), connection acceptance carrying Acknowledgement Number and Service Code.
    Response = 1,
    /// `DCCP-Data` (`2`), application payload carrier with no extra subheader beyond Generic Header.
    Data = 2,
    /// `DCCP-Ack` (`3`), standalone 48-bit acknowledgement packet.
    Ack = 3,
    /// `DCCP-DataAck` (`4`), combined 48-bit acknowledgement and application payload packet.
    DataAck = 4,
    /// `DCCP-CloseReq` (`5`), server-initiated half-close request carrying Acknowledgement Number.
    CloseReq = 5,
    /// `DCCP-Close` (`6`), teardown signal carrying Acknowledgement Number.
    Close = 6,
    /// `DCCP-Reset` (`7`), abrupt connection reset carrying Acknowledgement Number, Reset Code, and Data1..3.
    Reset = 7,
    /// `DCCP-Sync` (`8`), sequence number resynchronization carrying Acknowledgement Number.
    Sync = 8,
    /// `DCCP-SyncAck` (`9`), sequence resynchronization response carrying Acknowledgement Number.
    SyncAck = 9,
}

impl DccpType {
    /// Returns the 4-bit wire code (`0..=9`) for this DCCP packet type.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Parses a 4-bit wire code (`0..=9`) into a [`DccpType`], returning `None` for reserved values.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Request),
            1 => Some(Self::Response),
            2 => Some(Self::Data),
            3 => Some(Self::Ack),
            4 => Some(Self::DataAck),
            5 => Some(Self::CloseReq),
            6 => Some(Self::Close),
            7 => Some(Self::Reset),
            8 => Some(Self::Sync),
            9 => Some(Self::SyncAck),
            _ => None,
        }
    }

    /// Returns the canonical lowercase FrameAssembly keyword for this DCCP packet type.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::Data => "data",
            Self::Ack => "ack",
            Self::DataAck => "dataack",
            Self::CloseReq => "closereq",
            Self::Close => "close",
            Self::Reset => "reset",
            Self::Sync => "sync",
            Self::SyncAck => "syncack",
        }
    }
}

/// DCCP protocol specification for standalone `dccp` statements (`IP protocol 33`).
///
/// Syntax mapping: `dccp [request|response|data|ack|dataack|closereq|close|reset|sync|syncack] [servicecode <u32>] [seq <u64>] [acknum <u64>] [ccval <0..=15>] [cscov <0..=15>] [resetcode <u8>]`
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[doc(alias = "dccp")]
pub struct DccpSpec {
    /// Optional DCCP packet type (`request` by default unless inferred from `resetcode` or `acknum`).
    pub pkt_type: Option<DccpType>,
    /// 32-bit Service Code (`servicecode <u32>`) emitted in `Request` and `Response` headers.
    pub service_code: Option<u32>,
    /// 48-bit sequence number override (`seq <u64>`, defaults to `1000` on wire).
    pub seq: Option<u64>,
    /// 48-bit acknowledgement number override (`acknum <u64>`, defaults to `0` when Ack subheader present).
    pub ack_num: Option<u64>,
    /// 4-bit Congestion Control Value (`ccval <0..=15>`).
    pub ccval: Option<u8>,
    /// 4-bit Checksum Coverage (`cscov <0..=15>`; `0` covers the full packet).
    pub cscov: Option<u8>,
    /// 8-bit Reset Code (`resetcode <u8>`) emitted in `Reset` packets.
    pub reset_code: Option<u8>,
}
