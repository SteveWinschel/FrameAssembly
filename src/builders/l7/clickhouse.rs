//! ClickHouse Native TCP Protocol (`clickhouse`) Layer 7 wire payload builder.
//!
//! Standard: ClickHouse Native Protocol Docs (<https://clickhouse.com/docs/en/native-protocol/basics>).

use alloc::vec::Vec;

use crate::ast::ClickhouseSpec;
use crate::builders::WireContext;

/// Default ClickHouse TCP revision (`0x8C 0xDA 0x03` LEB128).
pub(crate) const DEFAULT_REVISION: u32 = 60_684;

/// Appends an unsigned LEB128 varuint onto `out`.
fn push_varuint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Appends a varuint-length-prefixed UTF-8 string onto `out`.
fn push_ch_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    push_varuint(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Builds a `clickhouse` wire payload from `spec` and `payload_bytes`.
pub fn build_clickhouse_payload(
    _ctx: &WireContext<'_>,
    spec: &ClickhouseSpec<'_>,
    payload_bytes: &[u8],
) -> Vec<u8> {
    let pktcode = spec.pktcode.unwrap_or(0);
    let mut out = Vec::with_capacity(48 + payload_bytes.len());
    push_varuint(&mut out, u64::from(pktcode));
    match pktcode {
        1 => {
            // Query: empty query_id keeps byte[1] == 0x00 (disjoint from fcgi on TCP 9000).
            push_ch_str(&mut out, "");
            out.push(0x00); // client_info = 0
            push_ch_str(&mut out, ""); // settings
            push_varuint(&mut out, 2); // QueryProcessingStage::Complete
            push_varuint(&mut out, 0); // compression = disabled
            push_ch_str(&mut out, spec.sql.unwrap_or(""));
        }
        4 => {}
        _ => {
            push_ch_str(&mut out, spec.clientname.unwrap_or("clickhouse"));
            push_varuint(&mut out, u64::from(spec.vermajor.unwrap_or(23)));
            push_varuint(&mut out, u64::from(spec.verminor.unwrap_or(8)));
            push_varuint(
                &mut out,
                u64::from(spec.revision.unwrap_or(DEFAULT_REVISION)),
            );
            push_ch_str(&mut out, spec.database.unwrap_or("default"));
            push_ch_str(&mut out, spec.user.unwrap_or("default"));
            push_ch_str(&mut out, spec.password.unwrap_or(""));
        }
    }
    if !payload_bytes.is_empty() {
        out.extend_from_slice(payload_bytes);
    }
    out
}
