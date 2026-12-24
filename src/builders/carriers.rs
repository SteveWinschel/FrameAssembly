//! Shared pure-Rust checksum, CRC, stored-gzip, and carrier framing helpers for wire builders.
//!
//! Centralizes RFC 1071 Internet checksum, CRC-16/CRC-32 variants, RFC 1952 stored gzip blocks,
//! DER TLV framing, PPPoE Session, ONC-RPC v2, DCE/RPC v4, ZEP v2, TPKT/COTP, GSMTAP v2, and
//! AVTP NTSCF helpers so protocol builders avoid duplicating framing logic or adding external crates.

use alloc::vec::Vec;

/// Computes an RFC 1071 16-bit one's-complement Internet checksum.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for pair in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([pair[0], pair[1]])));
    }
    if let Some(&last) = rem.first() {
        sum = sum.wrapping_add(u32::from(last) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes CRC-16/X-25 (ISO 3309 / HDLC / BPv7 / S101, poly `0x1021` reflected `0x8408`).
#[must_use]
pub fn crc16_x25(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Computes CRC-16/CCITT-FALSE (poly `0x1021`, init `0xFFFF`, no reflect/xorout).
#[must_use]
pub fn crc16_ccitt_false(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if (crc & 0x8000) != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Computes CRC-16/Modbus (poly `0xA001` reflected, init `0xFFFF`).
#[must_use]
pub fn crc16_modbus(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Computes standard IEEE 802.3 / RFC 1952 gzip CRC-32 (poly `0xEDB88320`).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Computes Castagnoli CRC-32C (poly `0x82F63B78`).
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Wraps `plain` in a valid RFC 1952 gzip member using uncompressed DEFLATE stored blocks (method `0`).
#[must_use]
pub fn gzip_store_rfc1952(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len() + 24);
    out.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF]);
    if plain.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        let chunks = plain.chunks(65_535);
        let total = chunks.len();
        for (idx, chunk) in chunks.enumerate() {
            let is_final = u8::from(idx + 1 == total);
            let len = chunk.len() as u16;
            out.push(is_final);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&crc32_ieee(plain).to_le_bytes());
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    out
}

/// Encodes an ASN.1 DER length into `out`.
pub fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let start = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let count = be.len() - start;
        out.push(0x80 | (count as u8));
        out.extend_from_slice(&be[start..]);
    }
}

/// Wraps `value` in an ASN.1 DER TLV with `tag`.
#[must_use]
pub fn wrap_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    out.push(tag);
    push_der_len(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Wraps a PPP protocol number and body in an RFC 2516 PPPoE Session (`0x8864`) payload.
#[must_use]
pub fn wrap_pppoe_session_body(session_id: u16, ppp_proto: u16, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(2usize.saturating_add(body.len())).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(8 + body.len());
    out.push(0x11);
    out.push(0x00);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&ppp_proto.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Encodes an ONC-RPC v2 Call header (RFC 5531), optionally prefixed with a 4-byte TCP record mark.
#[must_use]
pub fn build_onc_rpc_v2_call(
    xid: u32,
    prog: u32,
    vers: u32,
    proc_num: u32,
    body: &[u8],
    tcp_rm: bool,
) -> Vec<u8> {
    let rpc_len = 40usize.saturating_add(body.len());
    let mut out = Vec::with_capacity(rpc_len + if tcp_rm { 4 } else { 0 });
    if tcp_rm {
        let rm = 0x8000_0000u32 | (u32::try_from(rpc_len).unwrap_or(0) & 0x7FFF_FFFF);
        out.extend_from_slice(&rm.to_be_bytes());
    }
    out.extend_from_slice(&xid.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // CALL
    out.extend_from_slice(&2u32.to_be_bytes()); // RPC version 2
    out.extend_from_slice(&prog.to_be_bytes());
    out.extend_from_slice(&vers.to_be_bytes());
    out.extend_from_slice(&proc_num.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]); // AUTH_NONE cred + verf
    out.extend_from_slice(body);
    out
}

/// Encodes an 80-byte DCE/RPC Connectionless v4 (`0x04`) header with interface UUID and version.
#[must_use]
pub fn build_dcerpc_cl_v4(
    ptype: u8,
    flags1: u8,
    if_uuid: [u8; 16],
    if_ver: u32,
    opnum: u16,
    seqnum: u32,
    body: &[u8],
) -> Vec<u8> {
    let blen = u16::try_from(body.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(80 + body.len());
    out.push(0x04); // rpc_vers = 4
    out.push(ptype);
    out.push(flags1);
    out.push(0x00); // flags2
    out.extend_from_slice(&[0x10, 0x00, 0x00]); // NDR LE ASCII IEEE
    out.push(0x00); // serial_hi
    out.extend_from_slice(&[0u8; 16]); // object uuid
    out.extend_from_slice(&if_uuid);
    out.extend_from_slice(&[0u8; 16]); // act_id
    out.extend_from_slice(&0u32.to_le_bytes()); // server_boot
    out.extend_from_slice(&if_ver.to_le_bytes());
    out.extend_from_slice(&seqnum.to_le_bytes());
    out.extend_from_slice(&opnum.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // ihint
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // ahint
    out.extend_from_slice(&blen.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // fragnum
    out.push(0x00); // auth_proto
    out.push(0x00); // serial_lo
    out.extend_from_slice(body);
    out
}

/// Computes IEEE 802.15.4 ITU-T CRC-16 FCS (poly `0x8408` reflected, init `0x0000`, no xorout).
#[must_use]
pub fn crc16_ieee802154(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Wraps an IEEE 802.15.4 payload inside a ZEP v2 Data header (`UDP 17754`).
#[must_use]
pub fn build_zep_v2_data(channel: u8, device_id: u16, seqno: u32, psdu: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + psdu.len());
    out.extend_from_slice(b"EX\x02\x01");
    out.push(channel);
    out.extend_from_slice(&device_id.to_be_bytes());
    out.push(1); // LQI mode
    out.push(0xFF); // LQI value
    out.extend_from_slice(&[0u8; 8]); // NTP timestamp
    out.extend_from_slice(&seqno.to_be_bytes());
    out.extend_from_slice(&[0u8; 10]); // reserved
    out.push(u8::try_from(psdu.len()).unwrap_or(127));
    out.extend_from_slice(psdu);
    out
}

/// Wraps a payload in an RFC 1006 TPKT v3 header + minimal ISO 8073 COTP DT header.
#[must_use]
pub fn build_tpkt_cotp_dt(body: &[u8]) -> Vec<u8> {
    let total = u16::try_from(7usize.saturating_add(body.len())).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(7 + body.len());
    out.extend_from_slice(&[3, 0]);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&[0x02, 0xF0, 0x80]); // COTP DT (EOT=1)
    out.extend_from_slice(body);
    out
}

/// Wraps a payload in a minimal GSMTAP v2 header (`UDP 4729`).
#[must_use]
pub fn build_gsmtap_v2(gsm_type: u8, sub_type: u8, arfcn: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&[0x02, 0x04, gsm_type, 0x00]); // ver=2, hdr_len=4 (16B)
    out.extend_from_slice(&arfcn.to_be_bytes());
    out.push(0x00); // signal_dbm
    out.push(0x00); // snr_db
    out.extend_from_slice(&0u32.to_be_bytes()); // frame_number
    out.push(sub_type);
    out.push(0x00); // antenna_nr
    out.push(0x00); // sub_slot
    out.push(0x00); // res
    out.extend_from_slice(body);
    out
}

/// Wraps an IEEE 1722 ACF message inside an AVTP Non-Time-Synchronous Control header (`0x22F0`).
#[must_use]
pub fn build_avtp_ntscf(stream_id: u64, msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let acf_words = (2usize.saturating_add(payload.len())).div_ceil(4);
    let acf_bytes = acf_words * 4;
    let ntscf_len = u16::try_from(acf_bytes).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(12 + acf_bytes);
    out.push(0x82); // subtype=0x82 (NTSCF)
    out.push(0x80 | ((ntscf_len >> 8) as u8 & 0x07)); // sv=1, len hi
    out.push(ntscf_len as u8);
    out.push(0x00); // sequence_num
    out.extend_from_slice(&stream_id.to_be_bytes());
    let msg_hdr =
        (u16::from(msg_type & 0x7F) << 9) | (u16::try_from(acf_words).unwrap_or(0) & 0x01FF);
    out.extend_from_slice(&msg_hdr.to_be_bytes());
    out.extend_from_slice(payload);
    out.resize(12 + acf_bytes, 0);
    out
}
