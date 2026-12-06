//! Layer 4 AST definitions for Lightweight User Datagram Protocol (UDP-Lite, RFC 3828).
//!
//! Defines [`UdpliteSpec`] carrying the optional 16-bit Checksum Coverage header field (`coverage`).
//! Under RFC 3828 Section 3.1, `coverage 0` covers the entire UDP-Lite datagram while `coverage >= 8`
//! covers the specified leading byte count; values `1..=7` are rejected at parse validation time.
//! Standalone `udplite` statements and `transport udplite` L7 carriers both use IP protocol `136`.

/// UDP-Lite protocol specification for standalone `udplite` statements (`IP protocol 136`).
///
/// Syntax mapping: `udplite [coverage <u16>]`
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[doc(alias = "udplite")]
pub struct UdpliteSpec {
    /// Optional checksum coverage in bytes (`0` covers the entire packet; `>= 8` covers leading bytes).
    pub coverage: Option<u16>,
}
