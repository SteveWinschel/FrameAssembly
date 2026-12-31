//! Binary PCAP and PCAPNG container reader, linktype normalizer, and Ethernet padding/FCS stripper.
//!
//! This module implements Stage 1 of the FrameAssembly reverse decompiler (`frameassembly reverse`).
//! It inspects the leading 4-byte container magic number of any `std::io::Read` stream to dispatch
//! between Next-Generation Packet Capture (`PCAPNG`, Section Header Block `0x0A0D0D0A`) and legacy
//! `PCAP` (both microsecond `0xa1b2c3d4`/`0xd4c3b2a1` and nanosecond `0xa1b23c4d`/`0x4d3cb2a1`
//! magic variants). PCAPNG `InterfaceDescriptionBlock` `IfTsResol` (decimal $10^{-x}$ and binary
//! $2^{-x}$) and `IfTsOffset` options are scaled to nanosecond precision. Non-Ethernet link-layer
//! encapsulations (`RAW`, `IPV4`, `IPV6`, `LINUX_SLL`, `LINUX_SLL2`, `NULL`, and `LOOP`) are
//! normalized into canonical 14-byte Ethernet II frames, and 60/64-byte Ethernet zero padding and
//! 4-byte Frame Check Sequence (FCS) trailers are stripped using exact Layer 2 and Layer 3 header
//! length fields (`IPv4`, `IPv6`, `ARP`, `EAPOL`, `LLDP`, and IEEE 802.3 LLC length).

use alloc::borrow::Cow;
use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use pcap_file::DataLink;
use pcap_file::pcap::PcapParser;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketOption;
use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionOption;
use pcap_file::pcapng::blocks::opt_common::CommonOption;
use pcap_file::pcapng::blocks::packet::PacketOption;
use pcap_file::pcapng::{Block, PcapNgParser};
use std::io::{BufReader, Read as _, Seek, SeekFrom};

/// Maximum capture byte size accepted from any capture file or stream (`256 MiB`).
pub(crate) const MAX_CAPTURE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum snapshot or packet capture length accepted per record (`256 KiB`).
pub(crate) const MAX_SNAPLEN: u32 = 262_144;

/// Maximum number of normalized packet frames processed per capture (`100_000`).
pub(crate) const MAX_REVERSE_FRAMES: usize = 100_000;

/// Per-interface metadata recorded from a PCAPNG `InterfaceDescriptionBlock`.
#[derive(Debug, Clone, Copy)]
struct InterfaceMeta {
    /// Link-layer encapsulation type for the interface.
    linktype: DataLink,
    /// Interface snapshot length (`snaplen`, `0` means unlimited).
    snaplen: u32,
    /// Interface FCS length in octets derived from `if_fcslen` (spec units: bits).
    fcs_bytes: Option<usize>,
}

impl Default for InterfaceMeta {
    /// Returns the default Ethernet II interface metadata.
    fn default() -> Self {
        Self {
            linktype: DataLink::ETHERNET,
            snaplen: MAX_SNAPLEN,
            fcs_bytes: None,
        }
    }
}

/// A single capture frame normalized to Ethernet II (or preserved as `LINUX_SLL2` for `ARPHRD_MCTP`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedFrame {
    /// Capture timestamp in nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Normalized Ethernet II frame bytes (or raw 20B `LINUX_SLL2` + MCTP payload when `linktype == 276`).
    pub eth_bytes: Vec<u8>,
    /// Original/normalized linktype (`LINKTYPE_ETHERNET = 1` or `LINKTYPE_LINUX_SLL2 = 276` for MCTP).
    pub linktype: u32,
    /// Whether the original capture linktype lacked Ethernet MAC headers (`RAW`/`IPV4`/`IPV6`/`NULL`/`LOOP`).
    pub is_l3_only: bool,
    /// Whether the original capture linktype carried a real destination MAC (`true` only on `ETHERNET`).
    pub has_dst_mac: bool,
    /// Whether the frame carried a valid trailing 4-byte IEEE 802.3 CRC-32 FCS (`fcs`).
    pub fcs: bool,
    /// Whether the frame carried an inverted trailing 4-byte IEEE 802.3 CRC-32 FCS (`badfcs`).
    pub bad_fcs: bool,
    /// Whether the capture record was truncated by snaplen (`captured_len < orig_len`).
    pub is_truncated: bool,
    /// Optional per-packet comment extracted from PCAPNG block options.
    pub comment: Option<String>,
}

/// Normalized container capture result pairing extracted frames with non-fatal container warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CaptureReadResult {
    /// Normalized Ethernet II frames extracted from the capture.
    pub frames: Vec<NormalizedFrame>,
    /// Non-fatal container warnings (e.g., skipped non-Ethernet interfaces or salvaged truncated EOF).
    pub warnings: Vec<String>,
}

/// Returns `true` when `linktype` is one of the 21 link-layer encapsulation families normalized by FrameAssembly.
fn is_supported_linktype(linktype: DataLink) -> bool {
    matches!(
        linktype,
        DataLink::ETHERNET
            | DataLink::RAW
            | DataLink::IPV4
            | DataLink::IPV6
            | DataLink::LINUX_SLL
            | DataLink::LINUX_SLL2
            | DataLink::NULL
            | DataLink::LOOP
            | DataLink::PKTAP
            | DataLink::USER2
            | DataLink::Unknown(149)
            | DataLink::NFLOG
            | DataLink::PFLOG
            | DataLink::ENC
            | DataLink::IPNET
            | DataLink::PPP
            | DataLink::PPP_HDLC
            | DataLink::PPP_ETHER
            | DataLink::C_HDLC
            | DataLink::IEEE802_11
            | DataLink::IEEE802_11_RADIOTAP
            | DataLink::IEEE802_11_PRISM
            | DataLink::IEEE802_11_AVS
            | DataLink::PPI
    )
}

/// Reads at most `max_bytes` from `reader`, failing cleanly if the stream exceeds `max_bytes`.
pub(crate) fn read_bounded_capture<R: std::io::Read>(
    reader: R,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let limit = max_bytes.saturating_add(1);
    let mut buffer = Vec::new();
    reader
        .take(limit)
        .read_to_end(&mut buffer)
        .map_err(|error| alloc::format!("Failed to read capture stream: {}", error))?;
    if (buffer.len() as u64) > max_bytes {
        return Err(alloc::format!(
            "Capture stream exceeds maximum supported size of {} bytes",
            max_bytes
        ));
    }
    Ok(buffer)
}

/// Concatenates non-empty PCAPNG comment option values into a single optional string.
fn join_non_empty_comments<'a>(comments: impl Iterator<Item = &'a str>) -> Option<String> {
    let mut joined = String::new();
    for comment in comments {
        if comment.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push('\n');
        }
        joined.push_str(comment);
    }
    (!joined.is_empty()).then_some(joined)
}

/// Parses an in-memory `.pcap` or `.pcapng` byte slice zero-copy into normalized Ethernet II frames.
///
/// # Errors
/// Returns a descriptive error string if `buf` exceeds [`MAX_CAPTURE_BYTES`], exceeds [`MAX_SNAPLEN`] or
/// [`MAX_REVERSE_FRAMES`], is shorter than 4 bytes, or does not start with a recognized magic number.
pub(crate) fn read_capture_slice_with_warnings(buf: &[u8]) -> Result<CaptureReadResult, String> {
    if (buf.len() as u64) > MAX_CAPTURE_BYTES {
        return Err(alloc::format!(
            "Capture stream exceeds maximum supported size of {} bytes",
            MAX_CAPTURE_BYTES
        ));
    }
    if buf.len() < 4 {
        return Err(
            "Capture input is too short (< 4 bytes) to contain a PCAP or PCAPNG header".to_string(),
        );
    }

    let magic = [buf[0], buf[1], buf[2], buf[3]];
    match magic {
        [0x0A, 0x0D, 0x0D, 0x0A] => read_pcapng_bytes(buf),
        [0xa1, 0xb2, 0xc3, 0xd4]
        | [0xd4, 0xc3, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0x3c, 0x4d]
        | [0x4d, 0x3c, 0xb2, 0xa1] => read_legacy_pcap_bytes(buf),
        _ => Err(alloc::format!(
            "Unrecognized capture magic bytes {:02x}{:02x}{:02x}{:02x} (expected PCAPNG 0a0d0d0a or legacy PCAP a1b2c3d4/a1b23c4d)",
            magic[0],
            magic[1],
            magic[2],
            magic[3]
        )),
    }
}

/// Maximum PCAPNG non-packet metadata block size accepted by the streaming reader (`16 MiB`).
const MAX_PCAPNG_META_BLOCK_BYTES: usize = 16 * 1024 * 1024;

/// Maximum single PCAPNG packet block size accepted by the streaming reader (`MAX_SNAPLEN + 64 KiB`).
const MAX_PCAPNG_PACKET_BLOCK_BYTES: usize = (MAX_SNAPLEN as usize) + 65_536;

/// Active container format for [`CaptureStreamReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamFormat {
    /// Classic libpcap container (`microsecond` or `nanosecond`, LE or BE).
    LegacyPcap {
        /// Whether header and packet timestamps are big-endian.
        is_be: bool,
        /// Multiplier converting `ts_subsec` into nanoseconds (`1_000` for µs, `1` for ns).
        subsec_to_ns: u64,
        /// Global link-layer header type.
        linktype: DataLink,
    },
    /// Next-Generation Packet Capture (`PCAPNG`) container.
    PcapNg,
}

/// Rolling-chunk seekable `.pcap` / `.pcapng` reader with zero total frame or file-size caps.
///
/// Retains per-packet [`MAX_SNAPLEN`] allocation bounds, patches PCAPNG IDB `opt_code == 10`
/// in-place inside a single reusable block buffer (never copying the whole file), and supports
/// [`Self::rewind`] for 2-pass streaming `reverse` and `reverse -c`.
pub(crate) struct CaptureStreamReader<R: std::io::Read + Seek> {
    /// Buffered seekable underlying capture stream.
    reader: BufReader<R>,
    /// Detected container format and header parameters.
    format: StreamFormat,
    /// Active PCAPNG section parser (present after reading an `SHB`).
    ng_parser: Option<PcapNgParser>,
    /// Active PCAPNG byte order for the current section.
    ng_is_be: bool,
    /// Reusable single-block read buffer (keeps memory bounded to one packet/metadata block).
    block_buf: Vec<u8>,
    /// Active PCAPNG interface metadata table (cleared on each new `SHB`).
    interfaces: Vec<InterfaceMeta>,
    /// Per-interface count of skipped packets on unsupported linktypes.
    skipped_per_iface: Vec<usize>,
    /// Whether at least one supported interface was seen in the PCAPNG stream.
    any_supported_iface: bool,
    /// Last timestamp seen in nanoseconds (used for `SimplePacketBlock`).
    last_timestamp_ns: u64,
    /// Previous emitted frame timestamp for out-of-order detection.
    prev_ts_ns: Option<u64>,
    /// Count of out-of-order frames (`ts < prev_ts`).
    out_of_order_count: usize,
    /// Count of snaplen-truncated frames (`caplen < orig_len`).
    truncated_count: usize,
    /// Count of PCAPNG packet blocks referencing out-of-range interface IDs.
    bad_iface_count: usize,
    /// Whether at least one normalized frame has been returned so far.
    emitted_any: bool,
    /// Pending expanded frames produced from the most recent record (e.g., multi-packet encapsulations).
    pending: VecDeque<NormalizedFrame>,
    /// Accumulated non-fatal container warnings.
    warnings: Vec<String>,
    /// Whether EOF or a fatal trailing truncation has ended the stream.
    done: bool,
    /// Whether summary warnings have already been finalized into [`Self::warnings`].
    warnings_finalized: bool,
}

impl<R: std::io::Read + Seek> CaptureStreamReader<R> {
    /// Opens a seekable capture stream, inspecting its 4-byte magic and container header.
    ///
    /// # Errors
    /// Returns an error string if the stream is unreadable, too short, uses an unknown magic, or
    /// specifies an unsupported linktype / oversized `snaplen`.
    pub(crate) fn new(inner: R) -> Result<Self, String> {
        let mut reader = BufReader::with_capacity(64 * 1024, inner);
        let mut magic = [0u8; 4];
        reader
            .read_exact(&mut magic)
            .map_err(|error| alloc::format!("Capture input is too short or unreadable: {error}"))?;
        let format = match magic {
            [0x0A, 0x0D, 0x0D, 0x0A] => {
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| alloc::format!("Failed to rewind PCAPNG stream: {error}"))?;
                StreamFormat::PcapNg
            }
            [0xa1, 0xb2, 0xc3, 0xd4]
            | [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d]
            | [0x4d, 0x3c, 0xb2, 0xa1] => Self::parse_legacy_header(&mut reader, magic)?,
            _ => {
                return Err(alloc::format!(
                    "Unrecognized capture magic bytes {:02x}{:02x}{:02x}{:02x} (expected PCAPNG 0a0d0d0a or legacy PCAP a1b2c3d4/a1b23c4d)",
                    magic[0],
                    magic[1],
                    magic[2],
                    magic[3]
                ));
            }
        };
        Ok(Self {
            reader,
            format,
            ng_parser: None,
            ng_is_be: false,
            block_buf: Vec::with_capacity(4096),
            interfaces: Vec::new(),
            skipped_per_iface: Vec::new(),
            any_supported_iface: false,
            last_timestamp_ns: 1_700_000_000_000_000_000,
            prev_ts_ns: None,
            out_of_order_count: 0,
            truncated_count: 0,
            bad_iface_count: 0,
            emitted_any: false,
            pending: VecDeque::new(),
            warnings: Vec::new(),
            done: false,
            warnings_finalized: false,
        })
    }

    /// Parses the remaining 20 bytes of a 24-byte classic `.pcap` global header.
    fn parse_legacy_header(
        reader: &mut BufReader<R>,
        magic: [u8; 4],
    ) -> Result<StreamFormat, String> {
        let mut rest = [0u8; 20];
        reader
            .read_exact(&mut rest)
            .map_err(|error| alloc::format!("Truncated legacy PCAP global header: {error}"))?;
        let (is_be, subsec_to_ns) = match magic {
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, 1_000u64),
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, 1_000u64),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, 1u64),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, 1u64),
            _ => unreachable!(),
        };
        let read_u32 = |slice: &[u8]| -> u32 {
            let quad = [slice[0], slice[1], slice[2], slice[3]];
            if is_be {
                u32::from_be_bytes(quad)
            } else {
                u32::from_le_bytes(quad)
            }
        };
        let snaplen = read_u32(&rest[12..16]);
        if snaplen > MAX_SNAPLEN {
            return Err(alloc::format!(
                "PCAP header snaplen {} exceeds maximum allowed {} bytes",
                snaplen,
                MAX_SNAPLEN
            ));
        }
        let linktype = DataLink::from(read_u32(&rest[16..20]));
        if !is_supported_linktype(linktype) {
            return Err(alloc::format!(
                "Unsupported capture linktype {:?} (supported: ETHERNET, RAW, IPV4, IPV6, LINUX_SLL, LINUX_SLL2, NULL, LOOP, PKTAP, NFLOG, PFLOG, ENC, IPNET, PPP, PPP_HDLC, PPP_ETHER, C_HDLC, IEEE802_11, RADIOTAP, PRISM, AVS, PPI)",
                linktype
            ));
        }
        Ok(StreamFormat::LegacyPcap {
            is_be,
            subsec_to_ns,
            linktype,
        })
    }

    /// Rewinds the capture stream back to packet 1 for Pass 2.
    ///
    /// # Errors
    /// Returns an error string if seeking fails or the header cannot be re-read.
    pub(crate) fn rewind(&mut self) -> Result<(), String> {
        let start_offset = match self.format {
            StreamFormat::LegacyPcap { .. } => 24u64,
            StreamFormat::PcapNg => 0u64,
        };
        self.reader
            .seek(SeekFrom::Start(start_offset))
            .map_err(|error| alloc::format!("Failed to rewind capture stream: {error}"))?;
        self.ng_parser = None;
        self.ng_is_be = false;
        self.interfaces.clear();
        self.skipped_per_iface.clear();
        self.any_supported_iface = false;
        self.last_timestamp_ns = 1_700_000_000_000_000_000;
        self.prev_ts_ns = None;
        self.out_of_order_count = 0;
        self.truncated_count = 0;
        self.bad_iface_count = 0;
        self.emitted_any = false;
        self.pending.clear();
        self.warnings.clear();
        self.done = false;
        self.warnings_finalized = false;
        Ok(())
    }

    /// Finalizes and returns non-fatal container warnings accumulated while reading the stream.
    pub(crate) fn finalize_warnings(&mut self) -> Vec<String> {
        if !self.warnings_finalized {
            self.warnings_finalized = true;
            if self.bad_iface_count > 0 {
                self.warnings.push(alloc::format!(
                    "Skipped {} packet(s) referencing out-of-range PCAPNG interface IDs",
                    self.bad_iface_count
                ));
            }
            if self.truncated_count > 0 {
                self.warnings.push(alloc::format!(
                    "Detected {} snaplen-truncated frame(s) (caplen < orig_len); suppressed false checksum errors",
                    self.truncated_count
                ));
            }
            if self.out_of_order_count > 0 {
                self.warnings.push(alloc::format!(
                    "Detected {} out-of-order timestamp(s) (ts < prev_ts); inter-packet wait deltas clamped to 0ms",
                    self.out_of_order_count
                ));
            }
            for (idx, &count) in self.skipped_per_iface.iter().enumerate() {
                if count > 0
                    && let Some(meta) = self.interfaces.get(idx)
                {
                    self.warnings.push(alloc::format!(
                        "Skipped {} packet(s) on unsupported PCAPNG interface #{} ({:?})",
                        count,
                        idx,
                        meta.linktype
                    ));
                }
            }
        }
        self.warnings.clone()
    }

    /// Reads the next normalized frame from the stream, returning `Ok(None)` cleanly at EOF.
    ///
    /// # Errors
    /// Returns an error string on corrupt headers, oversized records (`> MAX_SNAPLEN`), or I/O errors.
    pub(crate) fn next_frame(&mut self) -> Result<Option<NormalizedFrame>, String> {
        if let Some(frame) = self.pending.pop_front() {
            return Ok(Some(frame));
        }
        if self.done {
            return Ok(None);
        }
        match self.format {
            StreamFormat::LegacyPcap {
                is_be,
                subsec_to_ns,
                linktype,
            } => self.next_legacy_frame(is_be, subsec_to_ns, linktype),
            StreamFormat::PcapNg => self.next_pcapng_frame(),
        }
    }

    /// Reads exact `len` bytes from `reader`, returning `Ok(false)` on clean EOF before byte 0.
    fn read_exact_or_eof(reader: &mut BufReader<R>, buf: &mut [u8]) -> Result<bool, String> {
        let mut filled = 0usize;
        while filled < buf.len() {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => {
                    if filled == 0 {
                        return Ok(false);
                    }
                    return Err(alloc::format!(
                        "Unexpected EOF after {} of {} bytes",
                        filled,
                        buf.len()
                    ));
                }
                Ok(n) => filled += n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(alloc::format!("Failed to read capture stream: {error}"));
                }
            }
        }
        Ok(true)
    }

    /// Reads the next classic `.pcap` packet record into `block_buf` and normalizes it.
    fn next_legacy_frame(
        &mut self,
        is_be: bool,
        subsec_to_ns: u64,
        linktype: DataLink,
    ) -> Result<Option<NormalizedFrame>, String> {
        loop {
            let mut hdr = [0u8; 16];
            match Self::read_exact_or_eof(&mut self.reader, &mut hdr) {
                Ok(true) => {}
                Ok(false) => {
                    self.done = true;
                    return Ok(None);
                }
                Err(err) => {
                    self.done = true;
                    if self.emitted_any {
                        self.warnings.push(alloc::format!(
                            "Capture ended with a truncated trailing PCAP record ({err})"
                        ));
                        return Ok(None);
                    }
                    return Err(alloc::format!("Failed to parse PCAP packet: {err}"));
                }
            }
            let read_u32 = |slice: &[u8]| -> u32 {
                let quad = [slice[0], slice[1], slice[2], slice[3]];
                if is_be {
                    u32::from_be_bytes(quad)
                } else {
                    u32::from_le_bytes(quad)
                }
            };
            let ts_sec = u64::from(read_u32(&hdr[0..4]));
            let ts_subsec = u64::from(read_u32(&hdr[4..8]));
            let incl_len = read_u32(&hdr[8..12]);
            let orig_len = read_u32(&hdr[12..16]);
            if incl_len > MAX_SNAPLEN {
                return Err(alloc::format!(
                    "PCAP packet captured length {} exceeds maximum allowed {} bytes",
                    incl_len,
                    MAX_SNAPLEN
                ));
            }
            let incl_usize = incl_len as usize;
            self.block_buf.clear();
            self.block_buf.resize(incl_usize, 0);
            if let Err(err) = self.reader.read_exact(&mut self.block_buf) {
                self.done = true;
                if self.emitted_any {
                    self.warnings.push(alloc::format!(
                        "Capture ended with a truncated trailing PCAP record ({err})"
                    ));
                    return Ok(None);
                }
                return Err(alloc::format!("Failed to parse PCAP packet: {err}"));
            }
            let timestamp_ns = ts_sec
                .saturating_mul(1_000_000_000)
                .saturating_add(ts_subsec.saturating_mul(subsec_to_ns));
            let is_truncated = incl_len < orig_len;
            if is_truncated {
                self.truncated_count += 1;
            }
            if self.prev_ts_ns.is_some_and(|p| timestamp_ns < p) {
                self.out_of_order_count += 1;
            }
            self.prev_ts_ns = Some(timestamp_ns);
            if let Some(frame) =
                normalize_frame(&self.block_buf, linktype, timestamp_ns, is_truncated, None)?
            {
                for expanded in super::linktypes::expand_normalized_frame(frame) {
                    self.pending.push_back(expanded);
                }
                if let Some(first) = self.pending.pop_front() {
                    self.emitted_any = true;
                    return Ok(Some(first));
                }
            }
        }
    }

    /// Reads the next PCAPNG block into `block_buf`, patching IDB `opt_code 10` in-place,
    /// and yields the next normalized frame.
    fn next_pcapng_frame(&mut self) -> Result<Option<NormalizedFrame>, String> {
        loop {
            let mut prefix = [0u8; 12];
            match Self::read_exact_or_eof(&mut self.reader, &mut prefix) {
                Ok(true) => {}
                Ok(false) => {
                    self.done = true;
                    if !self.emitted_any
                        && !self.any_supported_iface
                        && let Some(first_iface) = self.interfaces.first()
                    {
                        return Err(alloc::format!(
                            "Unsupported capture linktype {:?} (supported: ETHERNET, RAW, IPV4, IPV6, LINUX_SLL, LINUX_SLL2, NULL, LOOP, PKTAP, NFLOG, PFLOG, ENC, IPNET, PPP, PPP_HDLC, PPP_ETHER, C_HDLC, IEEE802_11, RADIOTAP, PRISM, AVS, PPI)",
                            first_iface.linktype
                        ));
                    }
                    return Ok(None);
                }
                Err(err) => {
                    self.done = true;
                    if self.emitted_any {
                        self.warnings.push(alloc::format!(
                            "Capture ended with a truncated trailing PCAPNG block ({err})"
                        ));
                        return Ok(None);
                    }
                    return Err(alloc::format!("Failed to parse PCAPNG block: {err}"));
                }
            }

            let is_shb = prefix[0..4] == [0x0A, 0x0D, 0x0D, 0x0A];
            if is_shb {
                let bom = [prefix[8], prefix[9], prefix[10], prefix[11]];
                if bom == [0x1A, 0x2B, 0x3C, 0x4D] {
                    self.ng_is_be = true;
                } else if bom == [0x4D, 0x3C, 0x2B, 0x1A] {
                    self.ng_is_be = false;
                }
            }
            let read_u32 = |bytes: &[u8], offset: usize, big_endian: bool| -> u32 {
                let quad = [
                    bytes[offset],
                    bytes[offset + 1],
                    bytes[offset + 2],
                    bytes[offset + 3],
                ];
                if big_endian {
                    u32::from_be_bytes(quad)
                } else {
                    u32::from_le_bytes(quad)
                }
            };
            let block_type = read_u32(&prefix, 0, self.ng_is_be);
            let total_len = read_u32(&prefix, 4, self.ng_is_be) as usize;
            let max_block = if matches!(block_type, 1 | 2 | 3 | 6) {
                MAX_PCAPNG_PACKET_BLOCK_BYTES
            } else {
                MAX_PCAPNG_META_BLOCK_BYTES
            };
            if total_len < 12 || total_len > max_block {
                self.done = true;
                if self.emitted_any {
                    self.warnings.push(alloc::format!(
                        "Capture ended with invalid trailing PCAPNG block length ({total_len})"
                    ));
                    return Ok(None);
                }
                return Err(alloc::format!(
                    "PCAPNG block length {total_len} outside supported bounds (12..={max_block})"
                ));
            }
            self.block_buf.clear();
            self.block_buf.resize(total_len, 0);
            self.block_buf[0..12].copy_from_slice(&prefix);
            if total_len > 12
                && let Err(err) = self.reader.read_exact(&mut self.block_buf[12..total_len])
            {
                self.done = true;
                if self.emitted_any {
                    self.warnings.push(alloc::format!(
                        "Capture ended with a truncated trailing PCAPNG block ({err})"
                    ));
                    return Ok(None);
                }
                return Err(alloc::format!("Failed to parse PCAPNG block: {err}"));
            }

            // Guard IDB snaplen & packet captured lengths and patch `opt_code 10 -> 0x7FFF` in-place.
            if block_type == 1 && total_len >= 20 {
                let snaplen = read_u32(&self.block_buf, 12, self.ng_is_be);
                if snaplen > MAX_SNAPLEN {
                    return Err(alloc::format!(
                        "PCAPNG interface snaplen {} exceeds maximum allowed {} bytes",
                        snaplen,
                        MAX_SNAPLEN
                    ));
                }
                let mut opt_pos = 16usize;
                let opts_end = total_len - 4;
                while opt_pos.saturating_add(4) <= opts_end {
                    let pair_code = [self.block_buf[opt_pos], self.block_buf[opt_pos + 1]];
                    let pair_len = [self.block_buf[opt_pos + 2], self.block_buf[opt_pos + 3]];
                    let opt_code = if self.ng_is_be {
                        u16::from_be_bytes(pair_code)
                    } else {
                        u16::from_le_bytes(pair_code)
                    };
                    let opt_len = if self.ng_is_be {
                        u16::from_be_bytes(pair_len)
                    } else {
                        u16::from_le_bytes(pair_len)
                    } as usize;
                    if opt_code == 0 && opt_len == 0 {
                        break;
                    }
                    if opt_code == 10 && opt_len != 1 {
                        let repl = if self.ng_is_be {
                            0x7FFFu16.to_be_bytes()
                        } else {
                            0x7FFFu16.to_le_bytes()
                        };
                        self.block_buf[opt_pos..opt_pos + 2].copy_from_slice(&repl);
                    }
                    let padded = (opt_len + 3) & !3;
                    let Some(next_opt) = opt_pos.checked_add(4).and_then(|v| v.checked_add(padded))
                    else {
                        break;
                    };
                    if next_opt > opts_end {
                        break;
                    }
                    opt_pos = next_opt;
                }
            } else if matches!(block_type, 2 | 6) && total_len >= 24 {
                let captured_len = read_u32(&self.block_buf, 20, self.ng_is_be);
                if captured_len > MAX_SNAPLEN {
                    return Err(alloc::format!(
                        "PCAPNG packet captured length {} exceeds maximum allowed {} bytes",
                        captured_len,
                        MAX_SNAPLEN
                    ));
                }
            } else if block_type == 3 && total_len >= 16 && (total_len - 16) > MAX_SNAPLEN as usize
            {
                return Err(alloc::format!(
                    "PCAPNG simple packet length {} exceeds maximum allowed {} bytes",
                    total_len - 16,
                    MAX_SNAPLEN
                ));
            }

            if is_shb {
                for (idx, &count) in self.skipped_per_iface.iter().enumerate() {
                    if count > 0
                        && let Some(meta) = self.interfaces.get(idx)
                    {
                        self.warnings.push(alloc::format!(
                            "Skipped {} packet(s) on unsupported PCAPNG interface #{} ({:?})",
                            count,
                            idx,
                            meta.linktype
                        ));
                    }
                }
                self.interfaces.clear();
                self.skipped_per_iface.clear();
                let (_, parser) = PcapNgParser::new(&self.block_buf)
                    .map_err(|e| alloc::format!("Failed to initialize PCAPNG parser: {e}"))?;
                self.ng_parser = Some(parser);
                continue;
            }

            let Some(parser) = self.ng_parser.as_mut() else {
                return Err("PCAPNG capture missing initial Section Header Block".to_string());
            };
            let (_, block) = match parser.next_block(&self.block_buf) {
                Ok(pair) => pair,
                Err(err) => {
                    self.done = true;
                    if self.emitted_any {
                        self.warnings.push(alloc::format!(
                            "Capture ended with a truncated trailing PCAPNG block ({err})"
                        ));
                        return Ok(None);
                    }
                    return Err(alloc::format!("Failed to parse PCAPNG block: {err}"));
                }
            };

            match block {
                Block::InterfaceDescription(idb) => {
                    if is_supported_linktype(idb.linktype) {
                        self.any_supported_iface = true;
                    }
                    let fcs_bytes = idb.options.iter().find_map(|opt| match opt {
                        InterfaceDescriptionOption::IfFcsLen(bits)
                            if *bits > 0 && bits.is_multiple_of(8) =>
                        {
                            Some(usize::from(*bits / 8))
                        }
                        _ => None,
                    });
                    self.interfaces.push(InterfaceMeta {
                        linktype: idb.linktype,
                        snaplen: idb.snaplen,
                        fcs_bytes,
                    });
                    self.skipped_per_iface.push(0);
                }
                Block::EnhancedPacket(epb) => {
                    let iface_idx = epb.interface_id as usize;
                    let meta = match self.interfaces.get(iface_idx).copied() {
                        Some(found) => found,
                        None if !self.interfaces.is_empty() => {
                            self.bad_iface_count += 1;
                            continue;
                        }
                        None => InterfaceMeta::default(),
                    };
                    let ts_ns = epb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                    self.last_timestamp_ns = ts_ns;
                    if !is_supported_linktype(meta.linktype) {
                        if let Some(slot) = self.skipped_per_iface.get_mut(iface_idx) {
                            *slot += 1;
                        }
                        continue;
                    }
                    let epb_fcs_bytes = epb.options.iter().find_map(|opt| match opt {
                        EnhancedPacketOption::Flags(flags) => {
                            let octets = ((flags >> 5) & 0x0F) as usize;
                            (octets > 0).then_some(octets)
                        }
                        _ => None,
                    });
                    let declared_fcs_bytes = epb_fcs_bytes.or(meta.fcs_bytes);
                    let comment =
                        join_non_empty_comments(epb.options.iter().filter_map(|opt| match opt {
                            EnhancedPacketOption::Common(CommonOption::Comment(c)) => {
                                Some(c.as_ref())
                            }
                            _ => None,
                        }));
                    let is_truncated = epb.data.len() < (epb.original_len as usize);
                    if is_truncated {
                        self.truncated_count += 1;
                    }
                    if self.prev_ts_ns.is_some_and(|p| ts_ns < p) {
                        self.out_of_order_count += 1;
                    }
                    self.prev_ts_ns = Some(ts_ns);
                    if let Some(mut frame) = normalize_frame(
                        &epb.data,
                        meta.linktype,
                        ts_ns,
                        is_truncated,
                        declared_fcs_bytes,
                    )? {
                        frame.comment = comment;
                        for expanded in super::linktypes::expand_normalized_frame(frame) {
                            self.pending.push_back(expanded);
                        }
                        if let Some(first) = self.pending.pop_front() {
                            self.emitted_any = true;
                            return Ok(Some(first));
                        }
                    }
                }
                Block::SimplePacket(spb) => {
                    let meta = self.interfaces.first().copied().unwrap_or_default();
                    let ts_ns = self.last_timestamp_ns;
                    if !is_supported_linktype(meta.linktype) {
                        if let Some(slot) = self.skipped_per_iface.first_mut() {
                            *slot += 1;
                        }
                        continue;
                    }
                    let eff_snaplen = if meta.snaplen == 0 {
                        u32::MAX
                    } else {
                        meta.snaplen
                    };
                    let actual_len =
                        (spb.original_len.min(eff_snaplen) as usize).min(spb.data.len());
                    let is_truncated = actual_len < (spb.original_len as usize);
                    if is_truncated {
                        self.truncated_count += 1;
                    }
                    if let Some(frame) = normalize_frame(
                        &spb.data[..actual_len],
                        meta.linktype,
                        ts_ns,
                        is_truncated,
                        meta.fcs_bytes,
                    )? {
                        for expanded in super::linktypes::expand_normalized_frame(frame) {
                            self.pending.push_back(expanded);
                        }
                        if let Some(first) = self.pending.pop_front() {
                            self.emitted_any = true;
                            return Ok(Some(first));
                        }
                    }
                }
                Block::Packet(pb) => {
                    let iface_idx = pb.interface_id as usize;
                    let meta = match self.interfaces.get(iface_idx).copied() {
                        Some(found) => found,
                        None if !self.interfaces.is_empty() => {
                            self.bad_iface_count += 1;
                            continue;
                        }
                        None => InterfaceMeta::default(),
                    };
                    let ts_ns = pb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                    self.last_timestamp_ns = ts_ns;
                    if !is_supported_linktype(meta.linktype) {
                        if let Some(slot) = self.skipped_per_iface.get_mut(iface_idx) {
                            *slot += 1;
                        }
                        continue;
                    }
                    let comment =
                        join_non_empty_comments(pb.options.iter().filter_map(|opt| match opt {
                            PacketOption::Common(CommonOption::Comment(c)) => Some(c.as_ref()),
                            _ => None,
                        }));
                    let is_truncated = pb.data.len() < (pb.original_len as usize);
                    if is_truncated {
                        self.truncated_count += 1;
                    }
                    if self.prev_ts_ns.is_some_and(|p| ts_ns < p) {
                        self.out_of_order_count += 1;
                    }
                    self.prev_ts_ns = Some(ts_ns);
                    if let Some(mut frame) = normalize_frame(
                        &pb.data,
                        meta.linktype,
                        ts_ns,
                        is_truncated,
                        meta.fcs_bytes,
                    )? {
                        frame.comment = comment;
                        for expanded in super::linktypes::expand_normalized_frame(frame) {
                            self.pending.push_back(expanded);
                        }
                        if let Some(first) = self.pending.pop_front() {
                            self.emitted_any = true;
                            return Ok(Some(first));
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// Reads all frames and non-fatal warnings from a `.pcap` or `.pcapng` capture stream and normalizes them to Ethernet II.
///
/// # Errors
/// Returns a descriptive error string if the stream exceeds [`MAX_CAPTURE_BYTES`], exceeds [`MAX_SNAPLEN`] or
/// [`MAX_REVERSE_FRAMES`], is shorter than 4 bytes, does not start with a recognized PCAP or PCAPNG magic
/// number, or contains no supported/valid frames.
pub(crate) fn read_capture_frames_with_warnings<R: std::io::Read>(
    reader: R,
) -> Result<CaptureReadResult, String> {
    let buf = read_bounded_capture(reader, MAX_CAPTURE_BYTES)?;
    read_capture_slice_with_warnings(&buf)
}

/// Reads all frames from a `.pcap` or `.pcapng` capture stream and normalizes them to Ethernet II.
///
/// # Errors
/// Returns a descriptive error string if the stream exceeds [`MAX_CAPTURE_BYTES`], exceeds [`MAX_SNAPLEN`] or
/// [`MAX_REVERSE_FRAMES`], is shorter than 4 bytes, does not start with a recognized PCAP or PCAPNG magic
/// number, or contains corrupt container blocks.
#[expect(
    dead_code,
    reason = "retained convenience wrapper for container readers omitting warnings"
)]
pub(crate) fn read_capture_frames<R: std::io::Read>(
    reader: R,
) -> Result<Vec<NormalizedFrame>, String> {
    read_capture_frames_with_warnings(reader).map(|capture_result| capture_result.frames)
}

/// Pre-validates PCAPNG block snapshot/captured lengths against [`MAX_SNAPLEN`] and sanitizes
/// `InterfaceDescriptionBlock` options so `pcap-file`'s `PcapNgReader` does not reject standard
/// 4-byte `if_tzone` (`opt_code == 10`) options or panic on oversized `captured_len` arithmetic.
fn sanitize_pcapng_idb_options(buf: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    let mut pos = 0usize;
    let mut is_be = false;
    let mut owned: Option<Vec<u8>> = None;

    while let Some(hdr) = buf.get(pos..pos.saturating_add(12)) {
        if hdr.len() < 12 {
            break;
        }
        let shb_candidate = [hdr[0], hdr[1], hdr[2], hdr[3]] == [0x0A, 0x0D, 0x0D, 0x0A];
        if shb_candidate {
            let bom = [hdr[8], hdr[9], hdr[10], hdr[11]];
            if bom == [0x1A, 0x2B, 0x3C, 0x4D] {
                is_be = true;
            } else if bom == [0x4D, 0x3C, 0x2B, 0x1A] {
                is_be = false;
            }
        }
        let read_u32 = |bytes: &[u8], offset: usize, big_endian: bool| -> u32 {
            let quad = [
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ];
            if big_endian {
                u32::from_be_bytes(quad)
            } else {
                u32::from_le_bytes(quad)
            }
        };
        let read_u16 = |bytes: &[u8], offset: usize, big_endian: bool| -> u16 {
            let pair = [bytes[offset], bytes[offset + 1]];
            if big_endian {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        };

        let block_type = read_u32(buf, pos, is_be);
        let total_len = read_u32(buf, pos + 4, is_be) as usize;
        if total_len < 12 {
            break;
        }

        // Guard IDB snaplen and packet block captured lengths before `pcap-file` parses or wraps `captured_len + pad`.
        if block_type == 1 && pos.saturating_add(16) <= buf.len() {
            let snaplen = read_u32(buf, pos + 12, is_be);
            if snaplen > MAX_SNAPLEN {
                return Err(alloc::format!(
                    "PCAPNG interface snaplen {} exceeds maximum allowed {} bytes",
                    snaplen,
                    MAX_SNAPLEN
                ));
            }
        } else if matches!(block_type, 2 | 6) && pos.saturating_add(24) <= buf.len() {
            let captured_len = read_u32(buf, pos + 20, is_be);
            if captured_len > MAX_SNAPLEN {
                return Err(alloc::format!(
                    "PCAPNG packet captured length {} exceeds maximum allowed {} bytes",
                    captured_len,
                    MAX_SNAPLEN
                ));
            }
        } else if block_type == 3 && total_len >= 16 && (total_len - 16) > MAX_SNAPLEN as usize {
            return Err(alloc::format!(
                "PCAPNG simple packet length {} exceeds maximum allowed {} bytes",
                total_len - 16,
                MAX_SNAPLEN
            ));
        }

        let Some(block_end) = pos.checked_add(total_len) else {
            break;
        };
        if block_end > buf.len() {
            break;
        }

        // Interface Description Block (`0x00000001`): 8B header + 8B fixed body + options + 4B trailer
        if block_type == 1 && total_len >= 20 {
            let mut opt_pos = pos + 16;
            let opts_end = block_end - 4;
            while opt_pos.saturating_add(4) <= opts_end {
                let opt_code = read_u16(buf, opt_pos, is_be);
                let opt_len = read_u16(buf, opt_pos + 2, is_be) as usize;
                if opt_code == 0 && opt_len == 0 {
                    break;
                }
                if opt_code == 10 && opt_len != 1 {
                    let vec = owned.get_or_insert_with(|| buf.to_vec());
                    let repl = if is_be {
                        0x7FFFu16.to_be_bytes()
                    } else {
                        0x7FFFu16.to_le_bytes()
                    };
                    vec[opt_pos..opt_pos + 2].copy_from_slice(&repl);
                }
                let padded = (opt_len + 3) & !3;
                let Some(next_opt) = opt_pos.checked_add(4).and_then(|v| v.checked_add(padded))
                else {
                    break;
                };
                if next_opt > opts_end {
                    break;
                }
                opt_pos = next_opt;
            }
        }

        pos = block_end;
    }

    Ok(match owned {
        Some(copied_buffer) => Cow::Owned(copied_buffer),
        None => Cow::Borrowed(buf),
    })
}

/// Parses a PCAPNG byte buffer zero-copy across one or more Section Header Blocks and interfaces.
fn read_pcapng_bytes(buf: &[u8]) -> Result<CaptureReadResult, String> {
    let clean_buf = sanitize_pcapng_idb_options(buf)?;
    let (mut rem, mut ng_parser) = PcapNgParser::new(clean_buf.as_ref())
        .map_err(|e| alloc::format!("Failed to initialize PCAPNG parser: {}", e))?;

    let mut interfaces: Vec<InterfaceMeta> = Vec::new();
    let mut skipped_per_iface: Vec<usize> = Vec::new();
    let mut any_supported_iface = false;
    let mut frames: Vec<NormalizedFrame> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut last_timestamp_ns: u64 = 1_700_000_000_000_000_000;
    let mut prev_ts_ns: Option<u64> = None;
    let mut out_of_order_count = 0usize;
    let mut truncated_count = 0usize;
    let mut bad_iface_count = 0usize;

    while !rem.is_empty() {
        let (next_rem, block) = match ng_parser.next_block(rem) {
            Ok(pair) => pair,
            Err(e) => {
                if !frames.is_empty() {
                    warnings.push(alloc::format!(
                        "Capture ended with a truncated trailing PCAPNG block ({}); salvaged {} preceding packet(s)",
                        e,
                        frames.len()
                    ));
                    break;
                }
                return Err(alloc::format!("Failed to parse PCAPNG block: {}", e));
            }
        };
        rem = next_rem;
        match block {
            Block::SectionHeader(_) => {
                for (idx, &count) in skipped_per_iface.iter().enumerate() {
                    if count > 0
                        && let Some(meta) = interfaces.get(idx)
                    {
                        warnings.push(alloc::format!(
                            "Skipped {} packet(s) on unsupported PCAPNG interface #{} ({:?})",
                            count,
                            idx,
                            meta.linktype
                        ));
                    }
                }
                interfaces.clear();
                skipped_per_iface.clear();
            }
            Block::InterfaceDescription(idb) => {
                if idb.snaplen > MAX_SNAPLEN {
                    return Err(alloc::format!(
                        "PCAPNG interface snaplen {} exceeds maximum allowed {} bytes",
                        idb.snaplen,
                        MAX_SNAPLEN
                    ));
                }
                if is_supported_linktype(idb.linktype) {
                    any_supported_iface = true;
                }
                // IETF PCAPNG `if_fcslen` is an 8-bit unsigned integer measured in bits.
                let fcs_bytes = idb.options.iter().find_map(|opt| match opt {
                    InterfaceDescriptionOption::IfFcsLen(bits)
                        if *bits > 0 && bits.is_multiple_of(8) =>
                    {
                        Some(usize::from(*bits / 8))
                    }
                    _ => None,
                });
                interfaces.push(InterfaceMeta {
                    linktype: idb.linktype,
                    snaplen: idb.snaplen,
                    fcs_bytes,
                });
                skipped_per_iface.push(0);
            }
            Block::EnhancedPacket(epb) => {
                if epb.data.len() > MAX_SNAPLEN as usize {
                    return Err(alloc::format!(
                        "PCAPNG packet length {} exceeds maximum allowed {} bytes",
                        epb.data.len(),
                        MAX_SNAPLEN
                    ));
                }
                let iface_idx = epb.interface_id as usize;
                let meta = match interfaces.get(iface_idx).copied() {
                    Some(found) => found,
                    None if !interfaces.is_empty() => {
                        bad_iface_count += 1;
                        continue;
                    }
                    None => InterfaceMeta::default(),
                };
                let ts_ns = epb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                last_timestamp_ns = ts_ns;
                if !is_supported_linktype(meta.linktype) {
                    if let Some(slot) = skipped_per_iface.get_mut(iface_idx) {
                        *slot += 1;
                    }
                    continue;
                }
                // Per IETF PCAPNG spec, `epb_flags` bits 5..=8 override `if_fcslen` in octets.
                let epb_fcs_bytes = epb.options.iter().find_map(|opt| match opt {
                    EnhancedPacketOption::Flags(flags) => {
                        let octets = ((flags >> 5) & 0x0F) as usize;
                        (octets > 0).then_some(octets)
                    }
                    _ => None,
                });
                let declared_fcs_bytes = epb_fcs_bytes.or(meta.fcs_bytes);
                let comment =
                    join_non_empty_comments(epb.options.iter().filter_map(|opt| match opt {
                        EnhancedPacketOption::Common(CommonOption::Comment(c)) => Some(c.as_ref()),
                        _ => None,
                    }));
                let is_truncated = epb.data.len() < (epb.original_len as usize);
                if is_truncated {
                    truncated_count += 1;
                }
                if prev_ts_ns.is_some_and(|p| ts_ns < p) {
                    out_of_order_count += 1;
                }
                prev_ts_ns = Some(ts_ns);
                if let Some(mut frame) = normalize_frame(
                    &epb.data,
                    meta.linktype,
                    ts_ns,
                    is_truncated,
                    declared_fcs_bytes,
                )? {
                    frame.comment = comment;
                    for expanded in super::linktypes::expand_normalized_frame(frame) {
                        if frames.len() >= MAX_REVERSE_FRAMES {
                            return Err(alloc::format!(
                                "Capture exceeds maximum supported limit of {} frames",
                                MAX_REVERSE_FRAMES
                            ));
                        }
                        frames.push(expanded);
                    }
                }
            }
            Block::SimplePacket(spb) => {
                if spb.data.len() > MAX_SNAPLEN as usize {
                    return Err(alloc::format!(
                        "PCAPNG simple packet length {} exceeds maximum allowed {} bytes",
                        spb.data.len(),
                        MAX_SNAPLEN
                    ));
                }
                let meta = interfaces.first().copied().unwrap_or_default();
                let ts_ns = last_timestamp_ns;
                if !is_supported_linktype(meta.linktype) {
                    if let Some(slot) = skipped_per_iface.first_mut() {
                        *slot += 1;
                    }
                    continue;
                }
                let eff_snaplen = if meta.snaplen == 0 {
                    u32::MAX
                } else {
                    meta.snaplen
                };
                let actual_len = (spb.original_len.min(eff_snaplen) as usize).min(spb.data.len());
                let is_truncated = actual_len < (spb.original_len as usize);
                if is_truncated {
                    truncated_count += 1;
                }
                if let Some(frame) = normalize_frame(
                    &spb.data[..actual_len],
                    meta.linktype,
                    ts_ns,
                    is_truncated,
                    meta.fcs_bytes,
                )? {
                    for expanded in super::linktypes::expand_normalized_frame(frame) {
                        if frames.len() >= MAX_REVERSE_FRAMES {
                            return Err(alloc::format!(
                                "Capture exceeds maximum supported limit of {} frames",
                                MAX_REVERSE_FRAMES
                            ));
                        }
                        frames.push(expanded);
                    }
                }
            }
            Block::Packet(pb) => {
                if pb.data.len() > MAX_SNAPLEN as usize {
                    return Err(alloc::format!(
                        "PCAPNG packet length {} exceeds maximum allowed {} bytes",
                        pb.data.len(),
                        MAX_SNAPLEN
                    ));
                }
                let iface_idx = pb.interface_id as usize;
                let meta = match interfaces.get(iface_idx).copied() {
                    Some(found) => found,
                    None if !interfaces.is_empty() => {
                        bad_iface_count += 1;
                        continue;
                    }
                    None => InterfaceMeta::default(),
                };
                let ts_ns = pb.timestamp.as_nanos().min(u128::from(u64::MAX)) as u64;
                last_timestamp_ns = ts_ns;
                if !is_supported_linktype(meta.linktype) {
                    if let Some(slot) = skipped_per_iface.get_mut(iface_idx) {
                        *slot += 1;
                    }
                    continue;
                }
                let comment =
                    join_non_empty_comments(pb.options.iter().filter_map(|opt| match opt {
                        PacketOption::Common(CommonOption::Comment(c)) => Some(c.as_ref()),
                        _ => None,
                    }));
                let is_truncated = pb.data.len() < (pb.original_len as usize);
                if is_truncated {
                    truncated_count += 1;
                }
                if prev_ts_ns.is_some_and(|p| ts_ns < p) {
                    out_of_order_count += 1;
                }
                prev_ts_ns = Some(ts_ns);
                if let Some(mut frame) =
                    normalize_frame(&pb.data, meta.linktype, ts_ns, is_truncated, meta.fcs_bytes)?
                {
                    frame.comment = comment;
                    for expanded in super::linktypes::expand_normalized_frame(frame) {
                        if frames.len() >= MAX_REVERSE_FRAMES {
                            return Err(alloc::format!(
                                "Capture exceeds maximum supported limit of {} frames",
                                MAX_REVERSE_FRAMES
                            ));
                        }
                        frames.push(expanded);
                    }
                }
            }
            _ => {}
        }
    }

    if frames.is_empty()
        && !any_supported_iface
        && let Some(first_iface) = interfaces.first()
    {
        return Err(alloc::format!(
            "Unsupported capture linktype {:?} (supported: ETHERNET, RAW, IPV4, IPV6, LINUX_SLL, LINUX_SLL2, NULL, LOOP, PKTAP, NFLOG, PFLOG, ENC, IPNET, PPP, PPP_HDLC, PPP_ETHER, C_HDLC, IEEE802_11, RADIOTAP, PRISM, AVS, PPI)",
            first_iface.linktype
        ));
    }

    if bad_iface_count > 0 {
        warnings.push(alloc::format!(
            "Skipped {} packet(s) referencing out-of-range PCAPNG interface IDs",
            bad_iface_count
        ));
    }

    if truncated_count > 0 {
        warnings.push(alloc::format!(
            "Detected {} snaplen-truncated frame(s) (caplen < orig_len); suppressed false checksum errors",
            truncated_count
        ));
    }
    if out_of_order_count > 0 {
        warnings.push(alloc::format!(
            "Detected {} out-of-order timestamp(s) (ts < prev_ts); inter-packet wait deltas clamped to 0ms",
            out_of_order_count
        ));
    }

    for (idx, &count) in skipped_per_iface.iter().enumerate() {
        if count > 0
            && let Some(meta) = interfaces.get(idx)
        {
            warnings.push(alloc::format!(
                "Skipped {} packet(s) on unsupported PCAPNG interface #{} ({:?})",
                count,
                idx,
                meta.linktype
            ));
        }
    }

    Ok(CaptureReadResult { frames, warnings })
}

/// Validates classic `.pcap` `snaplen`/`incl_len` bounds against [`MAX_SNAPLEN`] and widens a
/// classic `.pcap` global header `snaplen` (`bytes 16..20`) when bounded records carry `orig_len > snaplen`
/// (such as `tcpdump -s 96` captures rejected by `pcap-file`'s header check).
fn widen_legacy_pcap_snaplen(buf: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    if buf.len() < 24 {
        return Ok(Cow::Borrowed(buf));
    }
    let is_be = matches!(buf[0], 0xa1);
    let read_u32 = |offset: usize| -> u32 {
        let quad = [
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ];
        if is_be {
            u32::from_be_bytes(quad)
        } else {
            u32::from_le_bytes(quad)
        }
    };
    let hdr_snaplen = read_u32(16);
    if hdr_snaplen > MAX_SNAPLEN {
        return Err(alloc::format!(
            "PCAP header snaplen {} exceeds maximum allowed {} bytes",
            hdr_snaplen,
            MAX_SNAPLEN
        ));
    }
    let mut max_needed = hdr_snaplen;
    let mut pos = 24usize;
    while pos.saturating_add(16) <= buf.len() {
        let incl_len = read_u32(pos + 8);
        if incl_len > MAX_SNAPLEN {
            return Err(alloc::format!(
                "PCAP packet captured length {} exceeds maximum allowed {} bytes",
                incl_len,
                MAX_SNAPLEN
            ));
        }
        let orig_len = read_u32(pos + 12);
        max_needed = max_needed.max(incl_len).max(orig_len.min(MAX_SNAPLEN));
        let Some(next_pos) = pos
            .checked_add(16)
            .and_then(|v| v.checked_add(incl_len as usize))
        else {
            break;
        };
        if next_pos > buf.len() {
            break;
        }
        pos = next_pos;
    }
    if max_needed > hdr_snaplen {
        let mut copy = buf.to_vec();
        let bytes = if is_be {
            max_needed.to_be_bytes()
        } else {
            max_needed.to_le_bytes()
        };
        copy[16..20].copy_from_slice(&bytes);
        Ok(Cow::Owned(copy))
    } else {
        Ok(Cow::Borrowed(buf))
    }
}

/// Parses a legacy PCAP byte buffer zero-copy (microsecond or nanosecond precision).
fn read_legacy_pcap_bytes(buf: &[u8]) -> Result<CaptureReadResult, String> {
    let clean_buf = widen_legacy_pcap_snaplen(buf)?;
    let (mut rem, pcap_parser) = PcapParser::new(clean_buf.as_ref())
        .map_err(|e| alloc::format!("Failed to initialize legacy PCAP parser: {}", e))?;
    let linktype = pcap_parser.header().datalink;
    if !is_supported_linktype(linktype) {
        return Err(alloc::format!(
            "Unsupported capture linktype {:?} (supported: ETHERNET, RAW, IPV4, IPV6, LINUX_SLL, LINUX_SLL2, NULL, LOOP, PKTAP, NFLOG, PFLOG, ENC, IPNET, PPP, PPP_HDLC, PPP_ETHER, C_HDLC, IEEE802_11, RADIOTAP, PRISM, AVS, PPI)",
            linktype
        ));
    }
    let mut frames = Vec::new();
    let mut warnings = Vec::new();
    let mut prev_ts_ns: Option<u64> = None;
    let mut out_of_order_count = 0usize;
    let mut truncated_count = 0usize;

    while !rem.is_empty() {
        let (next_rem, packet) = match pcap_parser.next_packet(rem) {
            Ok(pair) => pair,
            Err(error) => {
                if !frames.is_empty() {
                    warnings.push(alloc::format!(
                        "Capture ended with a truncated trailing PCAP record ({}); salvaged {} preceding packet(s)",
                        error,
                        frames.len()
                    ));
                    break;
                }
                return Err(alloc::format!("Failed to parse PCAP packet: {}", error));
            }
        };
        rem = next_rem;
        if packet.data().len() > MAX_SNAPLEN as usize {
            return Err(alloc::format!(
                "PCAP packet length {} exceeds maximum allowed {} bytes",
                packet.data().len(),
                MAX_SNAPLEN
            ));
        }
        let timestamp_ns = packet.timestamp().as_nanos().min(u128::from(u64::MAX)) as u64;
        let is_truncated = packet.data().len() < (packet.orig_len() as usize);
        if is_truncated {
            truncated_count += 1;
        }
        if prev_ts_ns.is_some_and(|p| timestamp_ns < p) {
            out_of_order_count += 1;
        }
        prev_ts_ns = Some(timestamp_ns);
        if let Some(frame) =
            normalize_frame(packet.data(), linktype, timestamp_ns, is_truncated, None)?
        {
            for expanded in super::linktypes::expand_normalized_frame(frame) {
                if frames.len() >= MAX_REVERSE_FRAMES {
                    return Err(alloc::format!(
                        "Capture exceeds maximum supported limit of {} frames",
                        MAX_REVERSE_FRAMES
                    ));
                }
                frames.push(expanded);
            }
        }
    }

    if truncated_count > 0 {
        warnings.push(alloc::format!(
            "Detected {} snaplen-truncated frame(s) (caplen < orig_len); suppressed false checksum errors",
            truncated_count
        ));
    }
    if out_of_order_count > 0 {
        warnings.push(alloc::format!(
            "Detected {} out-of-order timestamp(s) (ts < prev_ts); inter-packet wait deltas clamped to 0ms",
            out_of_order_count
        ));
    }

    Ok(CaptureReadResult { frames, warnings })
}

/// Normalizes a single raw frame from `linktype` into a 14-byte Ethernet II frame and strips padding.
fn normalize_frame(
    raw: &[u8],
    linktype: DataLink,
    timestamp_ns: u64,
    is_truncated: bool,
    declared_fcs_bytes: Option<usize>,
) -> Result<Option<NormalizedFrame>, String> {
    if raw.is_empty() {
        return Ok(None);
    }

    let (eth_raw, is_l3_only, has_dst_mac) = match linktype {
        DataLink::ETHERNET => {
            if raw.len() < 14 {
                return Err(alloc::format!(
                    "Truncated Ethernet frame of {} bytes (< 14 bytes)",
                    raw.len()
                ));
            }
            (raw.to_vec(), false, true)
        }
        DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => {
            let ethertype: u16 = match linktype {
                DataLink::IPV4 => 0x0800,
                DataLink::IPV6 => 0x86DD,
                _ => match raw[0] >> 4 {
                    6 => 0x86DD,
                    _ => 0x0800,
                },
            };
            let mut eth = Vec::with_capacity(14 + raw.len());
            eth.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x02]);
            eth.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
            eth.extend_from_slice(&ethertype.to_be_bytes());
            eth.extend_from_slice(raw);
            (eth, true, false)
        }
        DataLink::LINUX_SLL => {
            if raw.len() < 16 {
                return Err(alloc::format!(
                    "Truncated LINUX_SLL frame of {} bytes (< 16 bytes)",
                    raw.len()
                ));
            }
            let pkt_type = u16::from_be_bytes([raw[0], raw[1]]);
            let arphrd = u16::from_be_bytes([raw[2], raw[3]]);
            let proto = u16::from_be_bytes([raw[14], raw[15]]);
            if arphrd == 290 && proto == 0x00FA {
                // Canonicalize Linux SLL1 MCTP (`ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) to 20B SLL2.
                let mut sll2 = Vec::with_capacity(20 + (raw.len() - 16));
                sll2.extend_from_slice(&[0x00, 0xFA, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
                sll2.extend_from_slice(&290u16.to_be_bytes());
                sll2.push(pkt_type as u8);
                let halen = u16::from_be_bytes([raw[4], raw[5]]).min(8) as u8;
                sll2.push(halen);
                sll2.extend_from_slice(&raw[6..14]);
                sll2.extend_from_slice(&raw[16..]);
                return Ok(Some(NormalizedFrame {
                    timestamp_ns,
                    eth_bytes: sll2,
                    linktype: crate::pcap::LINKTYPE_LINUX_SLL2,
                    is_l3_only: false,
                    has_dst_mac: false,
                    fcs: false,
                    bad_fcs: false,
                    is_truncated,
                    comment: None,
                }));
            }
            let halen = u16::from_be_bytes([raw[4], raw[5]]) as usize;
            let src_mac = if halen == 6 {
                [raw[6], raw[7], raw[8], raw[9], raw[10], raw[11]]
            } else {
                [0x00, 0x00, 0x00, 0x00, 0x00, 0x01]
            };
            let dst_mac = if pkt_type == 1 {
                [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
            } else {
                [0x00, 0x00, 0x00, 0x00, 0x00, 0x02]
            };
            let payload_len = raw.len() - 16;
            let et_bytes = if matches!(proto, 0x0001 | 0x0004) && (1..=1500).contains(&payload_len)
            {
                (payload_len as u16).to_be_bytes()
            } else {
                [raw[14], raw[15]]
            };
            let mut eth = Vec::with_capacity(14 + payload_len);
            eth.extend_from_slice(&dst_mac);
            eth.extend_from_slice(&src_mac);
            eth.extend_from_slice(&et_bytes);
            eth.extend_from_slice(&raw[16..]);
            (eth, halen != 6, false)
        }
        DataLink::LINUX_SLL2 => {
            if raw.len() < 20 {
                return Err(alloc::format!(
                    "Truncated LINUX_SLL2 frame of {} bytes (< 20 bytes)",
                    raw.len()
                ));
            }
            let proto = u16::from_be_bytes([raw[0], raw[1]]);
            let arphrd = u16::from_be_bytes([raw[8], raw[9]]);
            if arphrd == 290 && proto == 0x00FA {
                // Preserve native Linux SLL2 MCTP (`ARPHRD_MCTP = 290`, `ETH_P_MCTP = 0x00FA`) without Ethernet FCS/padding stripping.
                return Ok(Some(NormalizedFrame {
                    timestamp_ns,
                    eth_bytes: raw.to_vec(),
                    linktype: crate::pcap::LINKTYPE_LINUX_SLL2,
                    is_l3_only: false,
                    has_dst_mac: false,
                    fcs: false,
                    bad_fcs: false,
                    is_truncated,
                    comment: None,
                }));
            }
            let halen = usize::from(raw[11]);
            let src_mac = if halen == 6 {
                [raw[12], raw[13], raw[14], raw[15], raw[16], raw[17]]
            } else {
                [0x00, 0x00, 0x00, 0x00, 0x00, 0x01]
            };
            let dst_mac = if raw[10] == 1 {
                [0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
            } else {
                [0x00, 0x00, 0x00, 0x00, 0x00, 0x02]
            };
            let payload_len = raw.len() - 20;
            let et_bytes = if matches!(proto, 0x0001 | 0x0004) && (1..=1500).contains(&payload_len)
            {
                (payload_len as u16).to_be_bytes()
            } else {
                [raw[0], raw[1]]
            };
            let mut eth = Vec::with_capacity(14 + payload_len);
            eth.extend_from_slice(&dst_mac);
            eth.extend_from_slice(&src_mac);
            eth.extend_from_slice(&et_bytes);
            eth.extend_from_slice(&raw[20..]);
            (eth, halen != 6, false)
        }
        DataLink::NULL | DataLink::LOOP => {
            if raw.len() < 4 {
                return Err(alloc::format!(
                    "Truncated BSD NULL/LOOP frame of {} bytes (< 4 bytes)",
                    raw.len()
                ));
            }
            let fam_le = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let fam_be = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let fam = if linktype == DataLink::LOOP {
                if fam_be <= 0xFFFF { fam_be } else { fam_le }
            } else if fam_le <= 0xFFFF {
                fam_le
            } else {
                fam_be
            };
            let ethertype: u16 = match fam {
                2 => 0x0800,
                10 | 24 | 28 | 30 => 0x86DD,
                _ => match raw.get(4).map(|b| b >> 4) {
                    Some(6) => 0x86DD,
                    _ => 0x0800,
                },
            };
            let mut eth = Vec::with_capacity(14 + raw.len() - 4);
            eth.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x02]);
            eth.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01]);
            eth.extend_from_slice(&ethertype.to_be_bytes());
            eth.extend_from_slice(&raw[4..]);
            (eth, true, false)
        }
        other => {
            if let Some(ext) = super::linktypes::normalize_extended_linktype(raw, other, 0)? {
                ext
            } else {
                return Err(alloc::format!(
                    "Unsupported capture linktype {:?} (supported: ETHERNET, RAW, IPV4, IPV6, LINUX_SLL, LINUX_SLL2, NULL, LOOP, PKTAP, NFLOG, PFLOG, ENC, IPNET, PPP, PPP_HDLC, PPP_ETHER, C_HDLC, IEEE802_11, RADIOTAP, PRISM, AVS, PPI)",
                    other
                ));
            }
        }
    };

    let (eth_bytes, fcs, bad_fcs) = if is_truncated {
        (eth_raw, false, false)
    } else {
        strip_padding_and_fcs_with_fcs(eth_raw, !is_l3_only, declared_fcs_bytes)
    };
    Ok(Some(NormalizedFrame {
        timestamp_ns,
        eth_bytes,
        linktype: crate::pcap::LINKTYPE_ETHERNET,
        is_l3_only,
        has_dst_mac,
        fcs,
        bad_fcs,
        is_truncated,
        comment: None,
    }))
}

/// Checks whether `trailing` consists of Ethernet zero-padding or zero-padding plus a 4-byte FCS
/// trailer on a minimum-size (60 or 64 byte) Ethernet frame.
fn is_zero_padding_or_fcs(trailing: &[u8], total_frame_len: usize) -> bool {
    let all_zero = trailing.iter().all(|&byte_val| byte_val == 0);
    let zero_plus_fcs = (total_frame_len == 60 || total_frame_len == 64)
        && trailing.len() >= 4
        && trailing[..trailing.len() - 4]
            .iter()
            .all(|&byte_val| byte_val == 0);
    all_zero || zero_plus_fcs
}

/// Classifies a 4-byte trailing slice as a valid IEEE 802.3 CRC-32 (`fcs`) or bitwise-inverted (`badfcs`).
fn classify_4b_fcs(body: &[u8], trailer: &[u8]) -> (bool, bool) {
    if trailer.len() != 4 {
        return (false, false);
    }
    let wire = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let crc = crate::packet::ieee8023_crc32(body);
    if wire == crc {
        (true, false)
    } else if wire == (crc ^ 0xFFFF_FFFF) {
        (false, true)
    } else {
        (false, false)
    }
}

/// Returns `true` when `eth_bytes[end..]` is an exact 4-byte valid or bitwise-inverted IEEE 802.3 FCS.
fn is_exact_4b_fcs(eth_bytes: &[u8], end: usize) -> bool {
    eth_bytes.len() == end.saturating_add(4)
        && !matches!(
            classify_4b_fcs(&eth_bytes[..end], &eth_bytes[end..]),
            (false, false)
        )
}

/// Strips 60/64-byte Ethernet zero-padding and 4-byte FCS trailers using inner protocol length fields.
#[expect(
    dead_code,
    reason = "retained container padding-strip helper without FCS detection"
)]
pub(crate) fn strip_padding_and_fcs(eth_bytes: Vec<u8>) -> Vec<u8> {
    strip_padding_and_fcs_with_fcs(eth_bytes, false, None).0
}

/// Strips Ethernet zero-padding and 4-byte FCS trailers while optionally classifying IEEE 802.3 CRC-32 status.
fn strip_padding_and_fcs_with_fcs(
    mut eth_bytes: Vec<u8>,
    detect_fcs: bool,
    declared_fcs_bytes: Option<usize>,
) -> (Vec<u8>, bool, bool) {
    if eth_bytes.len() < 14 {
        return (eth_bytes, false, false);
    }

    let mut offset = 12usize;
    let mut et = u16::from_be_bytes([eth_bytes[offset], eth_bytes[offset + 1]]);
    offset += 2;

    // Advance past up to 16 stacked IEEE 802.1Q / 802.1ad VLAN tags (matching `l2/vlan.rs`).
    let mut vlan_tags = 0usize;
    while matches!(et, 0x8100 | 0x88A8 | 0x9100) && vlan_tags < 16 && offset + 4 <= eth_bytes.len()
    {
        et = u16::from_be_bytes([eth_bytes[offset + 2], eth_bytes[offset + 3]]);
        offset += 4;
        vlan_tags += 1;
    }

    // Advance past any MPLS shim stack (0x8847 unicast or 0x8848 multicast)
    if matches!(et, 0x8847 | 0x8848) {
        while offset + 4 <= eth_bytes.len() {
            let bos = (eth_bytes[offset + 2] & 0x01) != 0;
            offset += 4;
            if bos {
                break;
            }
        }
        if let Some(&first_byte) = eth_bytes.get(offset) {
            match first_byte >> 4 {
                4 => et = 0x0800,
                6 => et = 0x86DD,
                _ => {
                    // Check for RFC 4448 EoMPLS 4-byte zero control word + 14-byte Ethernet header.
                    if let Some(cw_end) = offset.checked_add(18)
                        && cw_end <= eth_bytes.len()
                        && eth_bytes[offset..offset + 4] == [0x00, 0x00, 0x00, 0x00]
                    {
                        let inner_et =
                            u16::from_be_bytes([eth_bytes[offset + 16], eth_bytes[offset + 17]]);
                        if matches!(
                            inner_et,
                            0x0800 | 0x86DD | 0x0806 | 0x888E | 0x88CC | 0x8809 | 1..=1500
                        ) {
                            et = inner_et;
                            offset = cw_end;
                        }
                    }
                }
            }
        }
    }

    let l3_offset = offset;
    let mut protocol_len_known = false;
    let mut target_len: Option<usize> = None;

    match et {
        0x0800 => {
            if let Some(hdr_end) = l3_offset.checked_add(20)
                && hdr_end <= eth_bytes.len()
            {
                let ver = eth_bytes[l3_offset] >> 4;
                let ihl = ((eth_bytes[l3_offset] & 0x0f) as usize) * 4;
                let total_len =
                    u16::from_be_bytes([eth_bytes[l3_offset + 2], eth_bytes[l3_offset + 3]])
                        as usize;
                // Ignore TSO `total_len == 0`
                if ver == 4
                    && ihl >= 20
                    && total_len >= ihl
                    && let Some(end) = l3_offset.checked_add(total_len)
                    && end <= eth_bytes.len()
                {
                    protocol_len_known = true;
                    if end < eth_bytes.len() {
                        target_len = Some(end);
                    }
                }
            }
        }
        0x86DD => {
            if let Some(hdr_end) = l3_offset.checked_add(40)
                && hdr_end <= eth_bytes.len()
                && (eth_bytes[l3_offset] >> 4) == 6
            {
                let payload_len =
                    u16::from_be_bytes([eth_bytes[l3_offset + 4], eth_bytes[l3_offset + 5]])
                        as usize;
                let next_hdr = eth_bytes[l3_offset + 6];
                if (payload_len > 0 || next_hdr != 0)
                    && let Some(end) = hdr_end.checked_add(payload_len)
                    && end <= eth_bytes.len()
                {
                    protocol_len_known = true;
                    if end < eth_bytes.len() {
                        target_len = Some(end);
                    }
                }
            }
        }
        0x0806 => {
            if let Some(end) = l3_offset.checked_add(28)
                && end <= eth_bytes.len()
            {
                let htype = u16::from_be_bytes([eth_bytes[l3_offset], eth_bytes[l3_offset + 1]]);
                let ptype =
                    u16::from_be_bytes([eth_bytes[l3_offset + 2], eth_bytes[l3_offset + 3]]);
                let hlen = eth_bytes[l3_offset + 4];
                let plen = eth_bytes[l3_offset + 5];
                if htype == 1 && ptype == 0x0800 && hlen == 6 && plen == 4 {
                    protocol_len_known = true;
                    if end < eth_bytes.len()
                        && (is_zero_padding_or_fcs(&eth_bytes[end..], eth_bytes.len())
                            || (detect_fcs && is_exact_4b_fcs(&eth_bytes, end)))
                    {
                        target_len = Some(end);
                    }
                }
            }
        }
        0x888E => {
            if let Some(hdr_end) = l3_offset.checked_add(4)
                && hdr_end <= eth_bytes.len()
            {
                let body_len =
                    u16::from_be_bytes([eth_bytes[l3_offset + 2], eth_bytes[l3_offset + 3]])
                        as usize;
                if let Some(end) = hdr_end.checked_add(body_len)
                    && end <= eth_bytes.len()
                {
                    protocol_len_known = true;
                    if end < eth_bytes.len()
                        && (is_zero_padding_or_fcs(&eth_bytes[end..], eth_bytes.len())
                            || (detect_fcs && is_exact_4b_fcs(&eth_bytes, end)))
                    {
                        target_len = Some(end);
                    }
                }
            }
        }
        0x8809 => {
            if let Some(end) = l3_offset.checked_add(110)
                && end <= eth_bytes.len()
                && eth_bytes[l3_offset..].starts_with(&[0x01, 0x01])
            {
                protocol_len_known = true;
                if end < eth_bytes.len()
                    && (is_zero_padding_or_fcs(&eth_bytes[end..], eth_bytes.len())
                        || (detect_fcs && is_exact_4b_fcs(&eth_bytes, end)))
                {
                    target_len = Some(end);
                }
            }
        }
        0x88CC => {
            let mut pos = l3_offset;
            while let Some(next_hdr) = pos.checked_add(2)
                && next_hdr <= eth_bytes.len()
            {
                let tlv_hdr = u16::from_be_bytes([eth_bytes[pos], eth_bytes[pos + 1]]);
                let tlv_type = tlv_hdr >> 9;
                let tlv_len = (tlv_hdr & 0x01FF) as usize;
                pos = next_hdr;
                if tlv_type == 0 && tlv_len == 0 {
                    protocol_len_known = true;
                    if pos < eth_bytes.len()
                        && (is_zero_padding_or_fcs(&eth_bytes[pos..], eth_bytes.len())
                            || (detect_fcs && is_exact_4b_fcs(&eth_bytes, pos)))
                    {
                        target_len = Some(pos);
                    }
                    break;
                }
                let Some(next_pos) = pos.checked_add(tlv_len) else {
                    break;
                };
                if next_pos > eth_bytes.len() {
                    break;
                }
                pos = next_pos;
            }
        }
        len if (1..=1500).contains(&len) => {
            if let Some(end) = l3_offset.checked_add(len as usize)
                && end <= eth_bytes.len()
            {
                protocol_len_known = true;
                if end < eth_bytes.len()
                    && (is_zero_padding_or_fcs(&eth_bytes[end..], eth_bytes.len())
                        || (detect_fcs && is_exact_4b_fcs(&eth_bytes, end)))
                {
                    target_len = Some(end);
                }
            }
        }
        _ => {}
    }

    let mut fcs = false;
    let mut bad_fcs = false;
    let orig_len = eth_bytes.len();
    if let Some(end) = target_len {
        if detect_fcs {
            if orig_len == end.saturating_add(4) {
                (fcs, bad_fcs) = classify_4b_fcs(&eth_bytes[..end], &eth_bytes[end..]);
            } else if orig_len == 64 && end < 60 && eth_bytes[end..60].iter().all(|&b| b == 0) {
                (fcs, bad_fcs) = classify_4b_fcs(&eth_bytes[..60], &eth_bytes[60..64]);
            }
        }
        eth_bytes.truncate(end);
    } else if detect_fcs && !protocol_len_known && orig_len >= 18 {
        let body_end = orig_len - 4;
        let (is_good, is_bad) = classify_4b_fcs(&eth_bytes[..body_end], &eth_bytes[body_end..]);
        if is_good || is_bad {
            fcs = is_good;
            bad_fcs = is_bad;
            eth_bytes.truncate(body_end);
        } else if declared_fcs_bytes == Some(4) {
            bad_fcs = true;
            eth_bytes.truncate(body_end);
        } else if let Some(n) = declared_fcs_bytes
            && n > 0
            && orig_len > 14usize.saturating_add(n)
        {
            eth_bytes.truncate(orig_len - n);
        }
    } else if !protocol_len_known
        && let Some(n) = declared_fcs_bytes
        && n > 0
        && orig_len > 14usize.saturating_add(n)
    {
        if detect_fcs && n == 4 {
            let body_end = orig_len - 4;
            let (is_good, is_bad) = classify_4b_fcs(&eth_bytes[..body_end], &eth_bytes[body_end..]);
            fcs = is_good;
            bad_fcs = is_bad || !is_good;
        }
        eth_bytes.truncate(orig_len - n);
    }

    (eth_bytes, fcs, bad_fcs)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;
    use pcap_file::pcapng::PcapNgWriter;
    use pcap_file::pcapng::blocks::Block as NgBlock;
    use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
    use pcap_file::pcapng::blocks::interface_description::{
        InterfaceDescriptionBlock, InterfaceTsResolution,
    };
    use pcap_file::pcapng::blocks::section_header::SectionHeaderBlock;
    use std::time::Duration;

    /// Builds a minimal Ethernet II frame with an unknown EtherType (`0x88B5`) and payload.
    fn custom_eth_frame(payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x88, 0xB5];
        frame.extend_from_slice(payload);
        frame
    }

    /// Verifies multi-section PCAPNG `SHB` resets interface tables and preserves earlier valid frames
    /// even when a later section defines an unsupported linktype interface.
    #[test]
    fn test_pcapng_multisection_shb_resets_interfaces() {
        let mut buf = Vec::new();
        let mut writer = PcapNgWriter::new(&mut buf).expect("create writer");
        let idb_eth = InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 65535,
            options: alloc::vec![InterfaceDescriptionOption::IfTsResol(
                InterfaceTsResolution::NANO
            )],
        };
        writer
            .write_block(&NgBlock::InterfaceDescription(idb_eth))
            .expect("write eth idb");
        let frame1 = custom_eth_frame(&[1, 2, 3, 4]);
        writer
            .write_block(&NgBlock::EnhancedPacket(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_nanos(1_700_000_000_000_000_000),
                original_len: frame1.len() as u32,
                data: Cow::Borrowed(&frame1),
                options: Vec::new(),
            }))
            .expect("write epb 1");

        // Second section resets interface 0 to an unsupported linktype.
        writer
            .write_block(&NgBlock::SectionHeader(SectionHeaderBlock::default()))
            .expect("write shb 2");
        let idb_bad = InterfaceDescriptionBlock {
            linktype: DataLink::Unknown(65000),
            snaplen: 65535,
            options: Vec::new(),
        };
        writer
            .write_block(&NgBlock::InterfaceDescription(idb_bad))
            .expect("write bad idb");
        writer
            .write_block(&NgBlock::EnhancedPacket(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_nanos(1_700_000_000_000_000_100),
                original_len: frame1.len() as u32,
                data: Cow::Borrowed(&frame1),
                options: Vec::new(),
            }))
            .expect("write skipped epb");

        let res = read_capture_slice_with_warnings(&buf).expect("parse multi-section");
        assert_eq!(res.frames.len(), 1);
        assert!(
            res.warnings.iter().any(|w| w.contains("Skipped 1 packet")),
            "expected skipped interface warning, got {:?}",
            res.warnings
        );
    }

    /// Verifies `SimplePacketBlock` clamps `data` to `original_len` and `snaplen` (using raw SPB blocks
    /// to bypass `PcapNgWriter`'s writer-side validation and simulate padded/truncated captures).
    #[test]
    fn test_pcapng_spb_clamps_original_len_and_snaplen() {
        let mut buf = Vec::new();
        let mut writer = PcapNgWriter::new(&mut buf).expect("create writer");
        writer
            .write_block(&NgBlock::InterfaceDescription(InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 20,
                options: Vec::new(),
            }))
            .expect("write idb");
        drop(writer);
        let padded = custom_eth_frame(&[0xAA; 16]); // 30 bytes on wire
        let append_raw_spb = |out: &mut Vec<u8>, orig_len: u32, data: &[u8]| {
            let pad = (4 - (data.len() % 4)) % 4;
            let total = (16 + data.len() + pad) as u32;
            out.extend_from_slice(&0x0000_0003u32.to_le_bytes());
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(&orig_len.to_le_bytes());
            out.extend_from_slice(data);
            out.resize(out.len() + pad, 0);
            out.extend_from_slice(&total.to_le_bytes());
        };
        // SPB 1: padded (`original_len = 18 < data.len() = 30`).
        append_raw_spb(&mut buf, 18, &padded);
        // SPB 2: truncated (`original_len = 40 > snaplen = 20`).
        append_raw_spb(&mut buf, 40, &padded[..20]);

        let res = read_capture_slice_with_warnings(&buf).expect("parse spb");
        assert_eq!(res.frames.len(), 2);
        assert_eq!(res.frames[0].eth_bytes.len(), 18);
        assert!(!res.frames[0].is_truncated);
        assert_eq!(res.frames[1].eth_bytes.len(), 20);
        assert!(res.frames[1].is_truncated);
    }

    /// Verifies `if_fcslen` (bits) and `epb_flags` (bits 5..=8 octets) strip 4-byte Ethernet FCS trailers.
    #[test]
    fn test_pcapng_if_fcslen_and_epb_flags_fcs_stripping() {
        let mut buf = Vec::new();
        let mut writer = PcapNgWriter::new(&mut buf).expect("create writer");
        writer
            .write_block(&NgBlock::InterfaceDescription(InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 65535,
                options: alloc::vec![
                    InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
                    InterfaceDescriptionOption::IfFcsLen(32),
                ],
            }))
            .expect("write idb with if_fcslen=32");
        let base = custom_eth_frame(&[0x11, 0x22, 0x33, 0x44]);
        let mut with_corrupt_fcs = base.clone();
        with_corrupt_fcs.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        writer
            .write_block(&NgBlock::EnhancedPacket(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_nanos(1_700_000_000_000_000_000),
                original_len: with_corrupt_fcs.len() as u32,
                data: Cow::Borrowed(&with_corrupt_fcs),
                options: Vec::new(),
            }))
            .expect("write epb using if_fcslen");

        // Second interface omits `if_fcslen`, overriding via `epb_flags` bits 5..=8 = 4 bytes.
        writer
            .write_block(&NgBlock::InterfaceDescription(InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 65535,
                options: alloc::vec![InterfaceDescriptionOption::IfTsResol(
                    InterfaceTsResolution::NANO
                )],
            }))
            .expect("write idb 2");
        let mut with_good_fcs = base.clone();
        let crc = crate::packet::ieee8023_crc32(&base);
        with_good_fcs.extend_from_slice(&crc.to_le_bytes());
        writer
            .write_block(&NgBlock::EnhancedPacket(EnhancedPacketBlock {
                interface_id: 1,
                timestamp: Duration::from_nanos(1_700_000_000_000_000_010),
                original_len: with_good_fcs.len() as u32,
                data: Cow::Borrowed(&with_good_fcs),
                options: alloc::vec![EnhancedPacketOption::Flags(4u32 << 5)],
            }))
            .expect("write epb with epb_flags fcs=4");

        let res = read_capture_slice_with_warnings(&buf).expect("parse fcs");
        assert_eq!(res.frames.len(), 2);
        assert_eq!(res.frames[0].eth_bytes.len(), base.len());
        assert!(res.frames[0].bad_fcs);
        assert_eq!(res.frames[1].eth_bytes.len(), base.len());
        assert!(res.frames[1].fcs);
    }

    /// Verifies negative `if_tsoffset` shifts positive timestamps cleanly and out-of-range interface IDs warn and skip.
    #[test]
    fn test_pcapng_negative_tsoffset_and_bad_interface_id() {
        let mut buf = Vec::new();
        let mut writer = PcapNgWriter::new(&mut buf).expect("create writer");
        writer
            .write_block(&NgBlock::InterfaceDescription(InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 65535,
                options: alloc::vec![
                    InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
                    InterfaceDescriptionOption::IfTsOffset(-100),
                ],
            }))
            .expect("write idb with negative offset");
        let frame = custom_eth_frame(&[1, 2, 3, 4]);
        writer
            .write_block(&NgBlock::EnhancedPacket(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::from_nanos(1_700_000_000_000_000_000),
                original_len: frame.len() as u32,
                data: Cow::Borrowed(&frame),
                options: Vec::new(),
            }))
            .expect("write epb");
        drop(writer);

        // Append a raw EPB referencing out-of-range `interface_id = 99`.
        let pad = (4 - (frame.len() % 4)) % 4;
        let total = (32 + frame.len() + pad) as u32;
        buf.extend_from_slice(&0x0000_0006u32.to_le_bytes());
        buf.extend_from_slice(&total.to_le_bytes());
        buf.extend_from_slice(&99u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // ts_high
        buf.extend_from_slice(&1u32.to_le_bytes()); // ts_low
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        buf.extend_from_slice(&frame);
        buf.resize(buf.len() + pad, 0);
        buf.extend_from_slice(&total.to_le_bytes());

        let res = read_capture_slice_with_warnings(&buf).expect("parse negative tsoffset");
        assert_eq!(res.frames.len(), 1);
        assert_eq!(res.frames[0].timestamp_ns, 1_700_000_000_000_000_000);
        // `pcap-file 3.0.0` rejects out-of-range `interface_id = 99` during block decoding;
        // verify the container reader salvages the preceding frame and records a warning.
        assert!(
            res.warnings
                .iter()
                .any(|w| w.contains("salvaged 1 preceding packet")),
            "expected salvage warning for out-of-range interface_id, got {:?}",
            res.warnings
        );
    }
}
