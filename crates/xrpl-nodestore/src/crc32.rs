//! Pure-Rust IEEE 802.3 CRC-32 (`0xEDB88320`) checksum for on-disk record verification.

const CRC32_POLY_REFLECTED: u32 = 0xEDB8_8320;

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Incrementally updates a running IEEE CRC-32 state with `bytes`.
#[must_use]
pub fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    crc = !crc;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Computes the IEEE CRC-32 checksum over a single byte slice.
#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    crc32_update(0, bytes)
}

/// Computes the IEEE CRC-32 checksum over a sequence of byte slices as if concatenated.
#[must_use]
pub fn crc32_chunks(chunks: &[&[u8]]) -> u32 {
    let mut crc = 0u32;
    for chunk in chunks {
        crc = crc32_update(crc, chunk);
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_standard_vectors() {
        assert_eq!(crc32(b""), 0x0000_0000);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_chunks(&[b"1234", b"56789"]), 0xCBF4_3926);
        assert_eq!(crc32_chunks(&[b"", b"123456789", b""]), 0xCBF4_3926);
    }
}
