//! collectd Binary Network Protocol (`collectd`, UDP port `25826`) Layer 7 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for collectd binary network monitoring
//! protocol (`collectd`) packets carried over UDP port `25826`. Serializes binary TLV parts for
//! Host (`0x0000`, mapped strictly from `hostname <str>`), Time (`0x0001`), Plugin (`0x0002`),
//! Type (`0x0004`), Values (`0x0006` supporting 64-bit IEEE-754 little-endian `gauge` `1` and
//! 64-bit big-endian `counter` `0` entries), and Interval (`0x0007`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b collectd [hostname "<str>"] [plugin "<str>"] [type "<str>"] [gauge | counter] [value <str>] [interval <u64>]`

/// collectd Binary Network Protocol (`collectd`, UDP port `25826`) specification.
///
/// Syntax mapping: `collectd [hostname "<str>"] [plugin "<str>"] [type "<str>"] [gauge | counter] [value <str>] [interval <u64>]`
#[doc(alias = "collectd")]
#[doc(alias = "25826")]
#[doc(alias = "hostname")]
#[doc(alias = "plugin")]
#[doc(alias = "type")]
#[doc(alias = "gauge")]
#[doc(alias = "counter")]
#[doc(alias = "value")]
#[doc(alias = "interval")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CollectdSpec<'a> {
    /// Monitored host name string emitted in TLV Type `0x0000` (`hostname "<str>"`, default `"localhost"`).
    pub hostname: Option<&'a str>,
    /// Metric plugin name string emitted in TLV Type `0x0002` (`plugin "<str>"`, default `"cpu"`).
    pub plugin: Option<&'a str>,
    /// Metric data-set type name emitted in TLV Type `0x0004` (`type "<str>"`, default `"gauge"`).
    pub data_type: Option<&'a str>,
    /// Value encoding selector emitted in Values TLV `0x0006` (`gauge` `1` or `counter` `0`, default `gauge`).
    pub val_kind: Option<&'a str>,
    /// Metric numeric sample string (`value <str>`, parsed as `f64` for `gauge` or `u64` for `counter`, default `"1"`).
    pub value: Option<&'a str>,
    /// Collection interval in seconds emitted in TLV Type `0x0007` (`interval <u64>`, default `10`).
    pub interval: Option<u64>,
}
