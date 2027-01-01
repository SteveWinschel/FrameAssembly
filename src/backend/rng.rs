//! Deterministic pure-Rust pseudorandom number generation (`SplitMix64` + `xoshiro256**`).
//!
//! Provides a lightweight, cloneable, zero-dependency PRNG ([`RngState`]) used by the backend
//! compiler to materialize `random` host addresses, MAC addresses, header fields, `wait`
//! intervals, and `payload` bytes. Seeding uses [`SplitMix64`] to expand any 64-bit seed into
//! four non-zero state words, while bounded integer and CIDR sampling uses unbiased rejection
//! sampling (zero modulo bias).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::CidrBlock;

/// `SplitMix64` generator used solely to expand a 64-bit seed into [`RngState`]'s 256-bit state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 {
    /// Internal 64-bit counter state.
    state: u64,
}

impl SplitMix64 {
    /// Creates a new `SplitMix64` seeding generator from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances the generator and returns the next 64-bit mixed word.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Cloneable `xoshiro256**` PRNG state supporting O(1) snapshots for large `copies` re-streaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RngState {
    /// 256-bit internal generator state (`s[0..4]`, never all zero).
    s: [u64; 4],
}

impl RngState {
    /// Initializes a deterministic `xoshiro256**` generator from `seed` via [`SplitMix64`].
    #[must_use]
    pub fn from_seed(seed: u64) -> Self {
        let mut sm = SplitMix64::new(seed);
        let mut s = [sm.next_u64(), sm.next_u64(), sm.next_u64(), sm.next_u64()];
        if s == [0; 4] {
            s[0] = 0x9E37_79B9_7F4A_7C15;
        }
        Self { s }
    }

    /// Returns the next uniformly distributed 64-bit pseudorandom word.
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;

        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];

        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }

    /// Returns the next uniformly distributed 128-bit pseudorandom word.
    pub fn next_u128(&mut self) -> u128 {
        let hi = u128::from(self.next_u64());
        let lo = u128::from(self.next_u64());
        (hi << 64) | lo
    }

    /// Draws an unbiased uniform integer in the inclusive range `[lo, hi]`.
    ///
    /// # Panics
    /// Does not panic if `lo > hi`; swaps bounds safely so callers remain panic-free.
    pub fn next_range_u64(&mut self, lo: u64, hi: u64) -> u64 {
        let (min, max) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        let span = max - min;
        if span == u64::MAX {
            return self.next_u64();
        }
        let count = span + 1;
        let threshold = count.wrapping_neg() % count;
        loop {
            let r = self.next_u64();
            if r >= threshold {
                return min + (r % count);
            }
        }
    }

    /// Draws an unbiased uniform 128-bit integer in the inclusive range `[lo, hi]`.
    pub fn next_range_u128(&mut self, lo: u128, hi: u128) -> u128 {
        let (min, max) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        let span = max - min;
        if span == u128::MAX {
            return self.next_u128();
        }
        let count = span + 1;
        let threshold = count.wrapping_neg() % count;
        loop {
            let r = self.next_u128();
            if r >= threshold {
                return min + (r % count);
            }
        }
    }

    /// Draws an unbiased uniform 32-bit integer in the inclusive range `[lo, hi]`.
    pub fn next_range_u32(&mut self, lo: u32, hi: u32) -> u32 {
        self.next_range_u64(u64::from(lo), u64::from(hi)) as u32
    }

    /// Draws an unbiased uniform 16-bit integer in the inclusive range `[lo, hi]`.
    pub fn next_range_u16(&mut self, lo: u16, hi: u16) -> u16 {
        self.next_range_u64(u64::from(lo), u64::from(hi)) as u16
    }

    /// Draws an unbiased uniform 8-bit integer in the inclusive range `[lo, hi]`.
    pub fn next_range_u8(&mut self, lo: u8, hi: u8) -> u8 {
        self.next_range_u64(u64::from(lo), u64::from(hi)) as u8
    }

    /// Draws an unbiased uniform signed 128-bit integer in the inclusive range `[lo, hi]`.
    pub fn next_range_i128(&mut self, lo: i128, hi: i128) -> i128 {
        let (min, max) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        let span = (max as u128).wrapping_sub(min as u128);
        let offset = self.next_range_u128(0, span);
        (min as u128).wrapping_add(offset) as i128
    }

    /// Draws a locally administered unicast Ethernet MAC address (`02:xx:xx:xx:xx:xx`).
    pub fn next_mac_local_unicast(&mut self) -> [u8; 6] {
        let bytes = self.next_u64().to_le_bytes();
        [0x02, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4]]
    }

    /// Draws a usable IPv4 host address from `cidr`.
    ///
    /// Skips the network (`.0`) and directed broadcast (`.255`) addresses on `/0..=/30`,
    /// allows both addresses on RFC 3021 `/31` point-to-point prefixes, and returns the single
    /// address on `/32`.
    ///
    /// # Errors
    /// Returns a `String` error if `cidr` is not IPv4 or has `prefix_len > 32`.
    pub fn next_usable_ipv4(&mut self, cidr: &CidrBlock) -> Result<Ipv4Addr, String> {
        let (first, last) = usable_ipv4_bounds(cidr)?;
        Ok(Ipv4Addr::from(self.next_range_u32(first, last)))
    }

    /// Draws a usable IPv6 host address from `cidr`.
    ///
    /// Skips the all-zero subnet-router anycast address on `/0..=/126`, allows both addresses on
    /// RFC 6164 `/127` prefixes, and returns the single address on `/128`.
    ///
    /// # Errors
    /// Returns a `String` error if `cidr` is not IPv6 or has `prefix_len > 128`.
    pub fn next_usable_ipv6(&mut self, cidr: &CidrBlock) -> Result<Ipv6Addr, String> {
        let (first, last) = usable_ipv6_bounds(cidr)?;
        Ok(Ipv6Addr::from(self.next_range_u128(first, last)))
    }

    /// Draws a usable IPv4 address uniformly from the default LAN pool `10.0.0.0/24`
    /// (`10.0.0.1..=10.0.0.254`).
    pub fn next_default_ipv4(&mut self) -> Ipv4Addr {
        let first = u32::from(Ipv4Addr::new(10, 0, 0, 1));
        let last = u32::from(Ipv4Addr::new(10, 0, 0, 254));
        Ipv4Addr::from(self.next_range_u32(first, last))
    }

    /// Draws a usable IPv6 Unique Local Address uniformly from the default LAN pool `fd00::/64`
    /// (`fd00::1..=fd00::ffff:ffff:ffff:ffff`).
    pub fn next_default_ipv6(&mut self) -> Ipv6Addr {
        let base = u128::from(Ipv6Addr::new(0xFD00, 0, 0, 0, 0, 0, 0, 0));
        let offset = u128::from(self.next_range_u64(1, u64::MAX));
        Ipv6Addr::from(base | offset)
    }

    /// Draws an inclusive random wait duration in nanoseconds from `(min_ns, max_ns)`.
    pub fn next_wait_ns(&mut self, range: (u64, u64)) -> u64 {
        self.next_range_u64(range.0, range.1)
    }

    /// Draws a random payload buffer whose byte length is sampled inclusively from `(min_len, max_len)`.
    pub fn next_payload_bytes(&mut self, range: (usize, usize)) -> Vec<u8> {
        let len = self.next_range_u64(range.0 as u64, range.1 as u64) as usize;
        self.next_bytes(len)
    }

    /// Returns a buffer of `len` pseudorandom bytes filled from little-endian 64-bit draws.
    pub fn next_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&word[..n]);
        }
        out
    }
}

/// Returns the coherent default IPv4 LAN pool (`10.0.0.0/24`).
#[must_use]
pub const fn default_ipv4_cidr() -> CidrBlock {
    CidrBlock {
        addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        prefix_len: 24,
    }
}

/// Returns the coherent default IPv6 LAN pool (`fd00::/64`).
#[must_use]
pub const fn default_ipv6_cidr() -> CidrBlock {
    CidrBlock {
        addr: IpAddr::V6(Ipv6Addr::new(0xFD00, 0, 0, 0, 0, 0, 0, 0)),
        prefix_len: 64,
    }
}

/// Returns inclusive `(first_usable, last_usable)` host addresses for an IPv4 [`CidrBlock`].
///
/// # Errors
/// Returns a `String` error if `cidr` is not IPv4 or has `prefix_len > 32`.
pub fn usable_ipv4_bounds(cidr: &CidrBlock) -> Result<(u32, u32), String> {
    let IpAddr::V4(v4) = cidr.addr else {
        return Err(alloc::format!(
            "Expected IPv4 CIDR block, got '{}'",
            cidr.addr
        ));
    };
    if cidr.prefix_len > 32 {
        return Err(alloc::format!(
            "IPv4 CIDR prefix length /{} exceeds 32",
            cidr.prefix_len
        ));
    }
    let mask = if cidr.prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - cidr.prefix_len)
    };
    let network = u32::from(v4) & mask;
    let broadcast = network | !mask;
    if cidr.prefix_len == 32 {
        Ok((network, network))
    } else if cidr.prefix_len == 31 {
        Ok((network, broadcast))
    } else {
        Ok((network.saturating_add(1), broadcast.saturating_sub(1)))
    }
}

/// Returns the number of usable host addresses in an IPv4 [`CidrBlock`].
///
/// # Errors
/// Returns a `String` error if `cidr` is not IPv4 or has `prefix_len > 32`.
pub fn usable_ipv4_pool_size(cidr: &CidrBlock) -> Result<u64, String> {
    let (first, last) = usable_ipv4_bounds(cidr)?;
    Ok(u64::from(last) - u64::from(first) + 1)
}

/// Returns inclusive `(first_usable, last_usable)` host addresses for an IPv6 [`CidrBlock`].
///
/// # Errors
/// Returns a `String` error if `cidr` is not IPv6 or has `prefix_len > 128`.
pub fn usable_ipv6_bounds(cidr: &CidrBlock) -> Result<(u128, u128), String> {
    let IpAddr::V6(v6) = cidr.addr else {
        return Err(alloc::format!(
            "Expected IPv6 CIDR block, got '{}'",
            cidr.addr
        ));
    };
    if cidr.prefix_len > 128 {
        return Err(alloc::format!(
            "IPv6 CIDR prefix length /{} exceeds 128",
            cidr.prefix_len
        ));
    }
    let mask = if cidr.prefix_len == 0 {
        0u128
    } else {
        !0u128 << (128 - cidr.prefix_len)
    };
    let network = u128::from(v6) & mask;
    let last = network | !mask;
    if cidr.prefix_len == 128 || cidr.prefix_len == 127 {
        Ok((network, last))
    } else {
        Ok((network.saturating_add(1), last))
    }
}

/// Returns the number of usable host addresses in an IPv6 [`CidrBlock`], saturating at `u128::MAX`.
///
/// # Errors
/// Returns a `String` error if `cidr` is not IPv6 or has `prefix_len > 128`.
pub fn usable_ipv6_pool_size(cidr: &CidrBlock) -> Result<u128, String> {
    let (first, last) = usable_ipv6_bounds(cidr)?;
    Ok((last - first).saturating_add(1))
}

/// Returns a fresh OS-entropy 64-bit seed on native targets, or `0` on `wasm32`.
///
/// Uses `/dev/urandom` on Unix and `BCryptGenRandom` on Windows without external crates, falling
/// back to mixed wall-clock time if the OS entropy source is unavailable.
#[must_use]
pub fn default_os_seed() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    {
        use std::io::Read;
        if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 8];
            if file.read_exact(&mut buf).is_ok() {
                return u64::from_le_bytes(buf);
            }
        }
        time_fallback_seed()
    }
    #[cfg(all(windows, not(target_arch = "wasm32")))]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        let mut buf = [0u8; 8];
        // SAFETY: `buf` is a valid writable 8-byte stack buffer matching `cb_buffer = 8`,
        // and `h_algorithm` is null as required when `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is set.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                8,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status == 0 {
            return u64::from_le_bytes(buf);
        }
        time_fallback_seed()
    }
    #[cfg(all(not(unix), not(windows), not(target_arch = "wasm32")))]
    {
        time_fallback_seed()
    }
}

/// Fallback seed derived from wall-clock nanoseconds and process ID when OS CSPRNG reads fail.
#[cfg(not(target_arch = "wasm32"))]
fn time_fallback_seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u64, |dur| dur.as_nanos() as u64);
    let pid = u64::from(std::process::id());
    SplitMix64::new(nanos ^ pid.rotate_left(32)).next_u64()
}

/// Unit tests for `SplitMix64`, `xoshiro256**`, unbiased ranges, MACs, and usable CIDR pools.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;

    /// Verifies deterministic repeatability and snapshot equivalence for `RngState`.
    #[test]
    fn test_rng_determinism_and_snapshot() {
        let mut a = RngState::from_seed(42);
        let mut b = RngState::from_seed(42);
        assert_eq!(a, b);
        let snap = a.clone();
        let seq1: Vec<u64> = (0..8).map(|_| a.next_u64()).collect();
        let seq2: Vec<u64> = (0..8).map(|_| b.next_u64()).collect();
        assert_eq!(seq1, seq2);
        let mut restored = snap;
        let seq3: Vec<u64> = (0..8).map(|_| restored.next_u64()).collect();
        assert_eq!(seq1, seq3);
    }

    /// Verifies locally administered unicast MAC bit patterns and usable CIDR bounds.
    #[test]
    fn test_mac_and_usable_cidr_bounds() {
        let mut rng = RngState::from_seed(99);
        for _ in 0..32 {
            let mac = rng.next_mac_local_unicast();
            assert_eq!(mac[0], 0x02);
        }
        let v4_24 = CidrBlock {
            addr: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)),
            prefix_len: 24,
        };
        assert_eq!(usable_ipv4_pool_size(&v4_24).unwrap(), 254);
        for _ in 0..64 {
            let ip = rng.next_usable_ipv4(&v4_24).unwrap();
            assert!((1..=254).contains(&ip.octets()[3]));
        }
        let v4_31 = CidrBlock {
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            prefix_len: 31,
        };
        assert_eq!(usable_ipv4_pool_size(&v4_31).unwrap(), 2);
        let v4_32 = CidrBlock {
            addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
            prefix_len: 32,
        };
        assert_eq!(usable_ipv4_pool_size(&v4_32).unwrap(), 1);
        assert_eq!(
            rng.next_usable_ipv4(&v4_32).unwrap(),
            Ipv4Addr::new(192, 0, 2, 9)
        );
        let v6_126 = CidrBlock {
            addr: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 0)),
            prefix_len: 126,
        };
        assert_eq!(usable_ipv6_pool_size(&v6_126).unwrap(), 3);

        // Default LAN pools stay within `10.0.0.1..=254` and `fd00::1..=fd00::ffff:ffff:ffff:ffff`.
        for _ in 0..64 {
            let v4 = rng.next_default_ipv4();
            assert_eq!(&v4.octets()[0..3], &[10, 0, 0]);
            assert!((1..=254).contains(&v4.octets()[3]));
            let v6 = rng.next_default_ipv6();
            let hi = (u128::from(v6) >> 64) as u64;
            let lo = u128::from(v6) as u64;
            assert_eq!(hi, 0xFD00_0000_0000_0000);
            assert!(lo >= 1);
            let w = rng.next_wait_ns((20_000_000, 80_000_000));
            assert!((20_000_000..=80_000_000).contains(&w));
            let p = rng.next_payload_bytes((32, 64));
            assert!((32..=64).contains(&p.len()));
        }
        assert_eq!(usable_ipv4_pool_size(&default_ipv4_cidr()).unwrap(), 254);
        assert_eq!(
            usable_ipv6_pool_size(&default_ipv6_cidr()).unwrap(),
            u128::from(u64::MAX)
        );
    }
}
