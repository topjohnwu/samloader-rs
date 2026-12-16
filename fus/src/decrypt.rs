// Copyright 2026 John "topjohnwu" Wu
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Block-aligned AES-128-ECB streaming decryption and PKCS#7 unpadding.

use crate::data::resolve_range_bounds;
#[cfg(not(target_arch = "wasm32"))]
use aes::cipher::inout::InOutBuf;
#[cfg(not(target_arch = "wasm32"))]
use aes::cipher::{BlockModeDecrypt, KeyInit};
use futures::io::AsyncRead;
use std::io;
use std::ops::{Bound, RangeBounds};
use std::pin::Pin;
use std::task::{Context, Poll};

/// Fast 4-KiB T-table AES-128-ECB decryptor for targets without hardware AES
/// instructions (e.g. `wasm32`, where `aes`'s constant-time `fixslice32` fallback
/// limits throughput to ~60-70 MiB/s). FUS firmware keys are public build metadata,
/// so cache-timing resistance is unnecessary.
#[cfg(any(target_arch = "wasm32", test))]
mod table {
    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16,
    ];

    const RCON: [u32; 10] = [
        0x0100_0000,
        0x0200_0000,
        0x0400_0000,
        0x0800_0000,
        0x1000_0000,
        0x2000_0000,
        0x4000_0000,
        0x8000_0000,
        0x1b00_0000,
        0x3600_0000,
    ];

    const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        let mut i = 0;
        while i < 8 {
            if (b & 1) != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a <<= 1;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
            i += 1;
        }
        p
    }

    const fn build_inv_sbox() -> [u8; 256] {
        let mut inv = [0u8; 256];
        let mut i = 0;
        while i < 256 {
            inv[SBOX[i] as usize] = i as u8;
            i += 1;
        }
        inv
    }

    const INV_SBOX: [u8; 256] = build_inv_sbox();

    const fn build_td(rot: u32) -> [u32; 256] {
        let mut tbl = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let s = INV_SBOX[i];
            let w = u32::from_be_bytes([
                gf_mul(s, 0x0e),
                gf_mul(s, 0x09),
                gf_mul(s, 0x0d),
                gf_mul(s, 0x0b),
            ]);
            tbl[i] = w.rotate_right(rot);
            i += 1;
        }
        tbl
    }

    const TD0: [u32; 256] = build_td(0);
    const TD1: [u32; 256] = build_td(8);
    const TD2: [u32; 256] = build_td(16);
    const TD3: [u32; 256] = build_td(24);

    #[inline]
    fn sub_word(w: u32) -> u32 {
        let [b0, b1, b2, b3] = w.to_be_bytes();
        u32::from_be_bytes([
            SBOX[b0 as usize],
            SBOX[b1 as usize],
            SBOX[b2 as usize],
            SBOX[b3 as usize],
        ])
    }

    #[inline]
    fn inv_mix_column(w: u32) -> u32 {
        let [b0, b1, b2, b3] = w.to_be_bytes();
        TD0[SBOX[b0 as usize] as usize]
            ^ TD1[SBOX[b1 as usize] as usize]
            ^ TD2[SBOX[b2 as usize] as usize]
            ^ TD3[SBOX[b3 as usize] as usize]
    }

    pub(super) struct TableAes128Dec {
        rk: [[u32; 4]; 11],
    }

    impl TableAes128Dec {
        pub(super) fn new(key: &[u8; 16]) -> Self {
            let mut ek = [[0u32; 4]; 11];
            ek[0] = [
                u32::from_be_bytes([key[0], key[1], key[2], key[3]]),
                u32::from_be_bytes([key[4], key[5], key[6], key[7]]),
                u32::from_be_bytes([key[8], key[9], key[10], key[11]]),
                u32::from_be_bytes([key[12], key[13], key[14], key[15]]),
            ];
            for r in 1..=10 {
                let prev = ek[r - 1];
                let t = sub_word(prev[3].rotate_left(8)) ^ RCON[r - 1];
                let w0 = prev[0] ^ t;
                let w1 = prev[1] ^ w0;
                let w2 = prev[2] ^ w1;
                let w3 = prev[3] ^ w2;
                ek[r] = [w0, w1, w2, w3];
            }

            let mut rk = [[0u32; 4]; 11];
            rk[0] = ek[10];
            for r in 1..10 {
                let src = ek[10 - r];
                rk[r] = [
                    inv_mix_column(src[0]),
                    inv_mix_column(src[1]),
                    inv_mix_column(src[2]),
                    inv_mix_column(src[3]),
                ];
            }
            rk[10] = ek[0];
            Self { rk }
        }

        #[inline(always)]
        fn decrypt_block(&self, block: &mut [u8; 16]) {
            let rk = &self.rk;
            let mut s0 = u32::from_be_bytes([block[0], block[1], block[2], block[3]]) ^ rk[0][0];
            let mut s1 = u32::from_be_bytes([block[4], block[5], block[6], block[7]]) ^ rk[0][1];
            let mut s2 = u32::from_be_bytes([block[8], block[9], block[10], block[11]]) ^ rk[0][2];
            let mut s3 =
                u32::from_be_bytes([block[12], block[13], block[14], block[15]]) ^ rk[0][3];

            macro_rules! dec_round {
                ($in0:expr, $in1:expr, $in2:expr, $in3:expr, $k:expr) => {{
                    let t0 = TD0[($in0 >> 24) as u8 as usize]
                        ^ TD1[($in3 >> 16) as u8 as usize]
                        ^ TD2[($in2 >> 8) as u8 as usize]
                        ^ TD3[$in1 as u8 as usize]
                        ^ $k[0];
                    let t1 = TD0[($in1 >> 24) as u8 as usize]
                        ^ TD1[($in0 >> 16) as u8 as usize]
                        ^ TD2[($in3 >> 8) as u8 as usize]
                        ^ TD3[$in2 as u8 as usize]
                        ^ $k[1];
                    let t2 = TD0[($in2 >> 24) as u8 as usize]
                        ^ TD1[($in1 >> 16) as u8 as usize]
                        ^ TD2[($in0 >> 8) as u8 as usize]
                        ^ TD3[$in3 as u8 as usize]
                        ^ $k[2];
                    let t3 = TD0[($in3 >> 24) as u8 as usize]
                        ^ TD1[($in2 >> 16) as u8 as usize]
                        ^ TD2[($in1 >> 8) as u8 as usize]
                        ^ TD3[$in0 as u8 as usize]
                        ^ $k[3];
                    (t0, t1, t2, t3)
                }};
            }

            let (mut t0, mut t1, mut t2, mut t3);
            (t0, t1, t2, t3) = dec_round!(s0, s1, s2, s3, rk[1]);
            (s0, s1, s2, s3) = dec_round!(t0, t1, t2, t3, rk[2]);
            (t0, t1, t2, t3) = dec_round!(s0, s1, s2, s3, rk[3]);
            (s0, s1, s2, s3) = dec_round!(t0, t1, t2, t3, rk[4]);
            (t0, t1, t2, t3) = dec_round!(s0, s1, s2, s3, rk[5]);
            (s0, s1, s2, s3) = dec_round!(t0, t1, t2, t3, rk[6]);
            (t0, t1, t2, t3) = dec_round!(s0, s1, s2, s3, rk[7]);
            (s0, s1, s2, s3) = dec_round!(t0, t1, t2, t3, rk[8]);
            (t0, t1, t2, t3) = dec_round!(s0, s1, s2, s3, rk[9]);

            let o0 = u32::from_be_bytes([
                INV_SBOX[(t0 >> 24) as u8 as usize],
                INV_SBOX[(t3 >> 16) as u8 as usize],
                INV_SBOX[(t2 >> 8) as u8 as usize],
                INV_SBOX[t1 as u8 as usize],
            ]) ^ rk[10][0];
            let o1 = u32::from_be_bytes([
                INV_SBOX[(t1 >> 24) as u8 as usize],
                INV_SBOX[(t0 >> 16) as u8 as usize],
                INV_SBOX[(t3 >> 8) as u8 as usize],
                INV_SBOX[t2 as u8 as usize],
            ]) ^ rk[10][1];
            let o2 = u32::from_be_bytes([
                INV_SBOX[(t2 >> 24) as u8 as usize],
                INV_SBOX[(t1 >> 16) as u8 as usize],
                INV_SBOX[(t0 >> 8) as u8 as usize],
                INV_SBOX[t3 as u8 as usize],
            ]) ^ rk[10][2];
            let o3 = u32::from_be_bytes([
                INV_SBOX[(t3 >> 24) as u8 as usize],
                INV_SBOX[(t2 >> 16) as u8 as usize],
                INV_SBOX[(t1 >> 8) as u8 as usize],
                INV_SBOX[t0 as u8 as usize],
            ]) ^ rk[10][3];

            block[0..4].copy_from_slice(&o0.to_be_bytes());
            block[4..8].copy_from_slice(&o1.to_be_bytes());
            block[8..12].copy_from_slice(&o2.to_be_bytes());
            block[12..16].copy_from_slice(&o3.to_be_bytes());
        }

        pub(super) fn decrypt_in_place(&self, buf: &mut [u8]) {
            let (chunks, _) = buf.as_chunks_mut::<16>();
            for block in chunks {
                self.decrypt_block(block);
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct Aes128EcbDec(ecb::Decryptor<aes::Aes128>);

#[cfg(target_arch = "wasm32")]
pub(crate) struct Aes128EcbDec(table::TableAes128Dec);

impl Aes128EcbDec {
    pub(crate) fn decrypt_in_place(&mut self, buf: &mut [u8]) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (blocks, _) = InOutBuf::from(buf).into_chunks();
            self.0.decrypt_blocks_inout(blocks);
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.0.decrypt_in_place(buf);
        }
    }
}

pub(crate) fn decryptor(key: &[u8; 16]) -> Aes128EcbDec {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Aes128EcbDec(ecb::Decryptor::<aes::Aes128>::new(key.into()))
    }
    #[cfg(target_arch = "wasm32")]
    {
        Aes128EcbDec(table::TableAes128Dec::new(key))
    }
}

pub(crate) fn unpadded_block_len(block: &[u8; 16]) -> usize {
    let pad = block[15] as usize;
    if (1..=16).contains(&pad) && block[16 - pad..].iter().all(|&b| b == pad as u8) {
        16 - pad
    } else {
        16
    }
}

pub(crate) struct AlignedRange {
    pub(crate) http_start: Option<u64>,
    pub(crate) http_end: Option<u64>,
    pub(crate) skip_start: usize,
    pub(crate) dec_remaining: u64,
}

impl AlignedRange {
    pub(crate) fn new(range: impl RangeBounds<u64>, decrypted_size: u64, enc_size: u64) -> Self {
        let empty = Self {
            http_start: None,
            http_end: None,
            skip_start: 0,
            dec_remaining: 0,
        };
        let end_bounded = !matches!(
            range.end_bound(),
            Bound::Unbounded | Bound::Included(&u64::MAX)
        );
        let Some(clamped) = resolve_range_bounds(range, decrypted_size) else {
            return empty;
        };

        let max_enc_end = enc_size - 1;
        let req_start = clamped.start;
        let req_end = clamped.end - 1;
        let aligned_start = req_start & !15;
        let aligned_end = (req_end | 15).min(max_enc_end);

        Self {
            http_start: (aligned_start > 0).then_some(aligned_start),
            http_end: (end_bounded || aligned_end < max_enc_end).then_some(aligned_end),
            skip_start: (req_start - aligned_start) as usize,
            dec_remaining: clamped.end - req_start,
        }
    }
}

/// Async reader transparently decrypting an AES-128-ECB FUS byte range and trimming
/// unaligned boundaries.
pub(crate) struct DecryptReader<R>(Option<DecryptInner<R>>);

struct DecryptInner<R> {
    resp: R,
    dec: Aes128EcbDec,
    rem: [u8; 16],
    enc_len: usize,
    dec_pos: usize,
    dec_len: usize,
    skip_start: usize,
    dec_remaining: u64,
}

impl<R> DecryptReader<R> {
    pub(crate) const fn empty() -> Self {
        Self(None)
    }

    pub(crate) fn new(resp: R, dec: Aes128EcbDec, aligned: AlignedRange) -> Self {
        if aligned.dec_remaining == 0 {
            return Self(None);
        }
        Self(Some(DecryptInner {
            resp,
            dec,
            rem: [0; 16],
            enc_len: 0,
            dec_pos: 0,
            dec_len: 0,
            skip_start: aligned.skip_start,
            dec_remaining: aligned.dec_remaining,
        }))
    }
}

impl<R> DecryptInner<R> {
    fn drain_dec_rem(&mut self, buf: &mut [u8]) -> usize {
        let n = (self.dec_len - self.dec_pos).min(buf.len());
        buf[..n].copy_from_slice(&self.rem[self.dec_pos..self.dec_pos + n]);
        self.dec_pos += n;
        self.dec_remaining -= n as u64;
        n
    }
}

fn poll_read_at_least_16<R: AsyncRead + Unpin>(
    resp: &mut R,
    cx: &mut Context<'_>,
    dst: &mut [u8],
    total: &mut usize,
) -> Poll<io::Result<()>> {
    while *total < 16 {
        match Pin::new(&mut *resp).poll_read(cx, &mut dst[*total..]) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "premature EOF in encrypted stream",
                )));
            }
            Poll::Ready(Ok(n)) => *total += n,
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

impl<R: AsyncRead + Unpin> AsyncRead for DecryptReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(inner) = self.0.as_mut() else {
            return Poll::Ready(Ok(0));
        };

        if inner.dec_pos < inner.dec_len {
            let n = inner.drain_dec_rem(buf);
            if inner.dec_remaining == 0 {
                self.0 = None;
            }
            return Poll::Ready(Ok(n));
        }

        let fast_cap = buf
            .len()
            .min(inner.dec_remaining.min(usize::MAX as u64) as usize);
        let max_aligned = fast_cap & !15;

        // Zero-copy fast path: aligned start and >= 16 bytes requested and available.
        if inner.skip_start == 0 && max_aligned >= 16 {
            let mut total = inner.enc_len;
            buf[..total].copy_from_slice(&inner.rem[..total]);
            inner.enc_len = 0;

            match poll_read_at_least_16(&mut inner.resp, cx, &mut buf[..max_aligned], &mut total) {
                Poll::Ready(Ok(())) => {}
                other => {
                    inner.rem[..total].copy_from_slice(&buf[..total]);
                    inner.enc_len = total;
                    return match other {
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(())) => unreachable!(),
                    };
                }
            }

            let tail_len = total & 15;
            let aligned = total - tail_len;
            inner.rem[..tail_len].copy_from_slice(&buf[aligned..total]);
            inner.enc_len = tail_len;

            inner.dec.decrypt_in_place(&mut buf[..aligned]);

            inner.dec_remaining -= aligned as u64;
            if inner.dec_remaining == 0 {
                self.0 = None;
            }
            return Poll::Ready(Ok(aligned));
        }

        // Staging path for unaligned prefix, small caller buffers (< 16),
        // or unaligned range end (< 16 remaining).
        let mut total = inner.enc_len;
        inner.enc_len = 0;

        match poll_read_at_least_16(&mut inner.resp, cx, &mut inner.rem, &mut total) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                inner.enc_len = total;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => {
                inner.enc_len = total;
                return Poll::Pending;
            }
        }

        inner.dec.decrypt_in_place(&mut inner.rem[..]);

        let start_in_block = inner.skip_start;
        inner.skip_start = 0;
        let max_avail = inner.dec_remaining.min(16) as usize;
        let avail = (16 - start_in_block).min(max_avail);
        inner.dec_pos = start_in_block;
        inner.dec_len = start_in_block + avail;

        let n = inner.drain_dec_rem(buf);
        if inner.dec_remaining == 0 {
            self.0 = None;
        }
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::test_util::TrickleReader;
    use aes::cipher::BlockModeEncrypt;
    use futures::executor::block_on;
    use futures::io::{AsyncReadExt, Cursor};

    pub(crate) const TEST_KEY: [u8; 16] = [0x13; 16];

    pub(crate) fn encrypt_test_data(plaintext: &[u8]) -> Vec<u8> {
        let mut buf = plaintext.to_vec();
        let mut enc = ecb::Encryptor::<aes::Aes128>::new_from_slice(&TEST_KEY).unwrap();
        let (blocks, tail) = InOutBuf::from(buf.as_mut_slice()).into_chunks();
        assert!(tail.is_empty());
        enc.encrypt_blocks_inout(blocks);
        buf
    }

    pub(crate) fn encrypt_pkcs7(plaintext: &[u8]) -> Vec<u8> {
        let pad = 16 - (plaintext.len() % 16);
        let mut padded = plaintext.to_vec();
        padded.extend(std::iter::repeat_n(pad as u8, pad));
        encrypt_test_data(&padded)
    }

    fn read_range(
        ciphertext: &[u8],
        decrypted_size: u64,
        range: impl RangeBounds<u64>,
        step: usize,
        buf_len: usize,
    ) -> ((Option<u64>, Option<u64>), Vec<u8>) {
        let aligned = AlignedRange::new(range, decrypted_size, ciphertext.len() as u64);
        let http_range = (aligned.http_start, aligned.http_end);

        let slice = if aligned.dec_remaining == 0 {
            Vec::new()
        } else {
            let s = aligned.http_start.unwrap_or(0) as usize;
            match aligned.http_end {
                Some(e) => ciphertext[s..=e as usize].to_vec(),
                None => ciphertext[s..].to_vec(),
            }
        };

        let mut reader = DecryptReader::new(
            TrickleReader::new(slice, step),
            decryptor(&TEST_KEY),
            aligned,
        );

        block_on(async {
            let mut out = Vec::new();
            let mut buf = vec![0u8; buf_len];
            loop {
                let n = reader.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
            (http_range, out)
        })
    }

    #[test]
    fn test_decrypt_reader_ranges() {
        fn check(
            ciphertext: &[u8],
            range: impl RangeBounds<u64> + std::fmt::Debug + Clone,
            exp_range: (Option<u64>, Option<u64>),
            step: usize,
            buf_len: usize,
            expected: &[u8],
        ) {
            let (http_range, out) = read_range(
                ciphertext,
                ciphertext.len() as u64,
                range.clone(),
                step,
                buf_len,
            );
            assert_eq!(http_range, exp_range, "range={range:?}");
            assert_eq!(out, expected, "range={range:?}");
        }

        let plaintext: Vec<u8> = (0..128_u8).collect();
        let ciphertext = encrypt_test_data(&plaintext);

        check(&ciphertext, .., (None, None), 5, 64, &plaintext);
        check(
            &ciphertext,
            ..=20,
            (None, Some(31)),
            64,
            64,
            &plaintext[..=20],
        );
        check(
            &ciphertext,
            5..=73,
            (None, Some(79)),
            3,
            7,
            &plaintext[5..=73],
        );
        check(&ciphertext, 5.., (None, None), 7, 32, &plaintext[5..]);
        check(
            &ciphertext,
            19..,
            (Some(16), None),
            11,
            256,
            &plaintext[19..],
        );
        #[allow(clippy::reversed_empty_ranges)]
        check(&ciphertext, 20..10, (None, None), 16, 64, &[]);
        check(&ciphertext, 128.., (None, None), 16, 64, &[]);
    }

    #[test]
    fn test_decrypt_reader_pkcs7_unpadding() {
        // Test 1-byte padding, partial-block (5-byte) padding, and full-block (16-byte) padding.
        for plain_len in [15_usize, 43, 48] {
            let plaintext: Vec<u8> = (0..plain_len).map(|i| (i as u8).wrapping_mul(3)).collect();
            let ciphertext = encrypt_pkcs7(&plaintext);
            let dec_size = plain_len as u64;

            for (step, buf_len) in [(5, 7), (64, 64)] {
                let (_, full) = read_range(&ciphertext, dec_size, .., step, buf_len);
                assert_eq!(full, plaintext, "plain_len={plain_len}");

                let (_, tail) = read_range(&ciphertext, dec_size, 10.., step, buf_len);
                assert_eq!(tail, &plaintext[10..], "plain_len={plain_len}");
            }
        }

        // Straddling plaintext/padding boundary (40..=46 -> only 40..43 are real plaintext)
        let plaintext: Vec<u8> = (0..43_u8).map(|i| i + 50).collect();
        let ciphertext = encrypt_pkcs7(&plaintext);
        let (_, straddle) = read_range(&ciphertext, 43, 40..=46, 7, 32);
        assert_eq!(straddle, &plaintext[40..43]);
    }

    #[test]
    fn test_decrypt_reader_truncated_block_errors() {
        let plaintext = vec![0xAA; 32];
        let ciphertext = encrypt_test_data(&plaintext);

        // Truncated mid-block (25 of 32 bytes) and on a block boundary (16 of 32 bytes)
        for trunc_len in [25_usize, 16] {
            let aligned = AlignedRange::new(.., 32, 32);
            let mut reader = DecryptReader::new(
                Cursor::new(ciphertext[..trunc_len].to_vec()),
                decryptor(&TEST_KEY),
                aligned,
            );
            block_on(async {
                let mut out = [0u8; 64];
                assert_eq!(reader.read(&mut out).await.unwrap(), 16);
                let err = reader.read(&mut out[16..]).await.unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            });
        }
    }

    #[test]
    fn test_decrypt_reader_error_recovery_across_paths() {
        struct FlakyReader {
            data: Vec<u8>,
            pos: usize,
            reads: usize,
            fail_next: bool,
        }

        impl AsyncRead for FlakyReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if self.fail_next {
                    self.fail_next = false;
                    self.reads += 1;
                    if self.reads.is_multiple_of(2) {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WouldBlock)));
                }
                let n = (self.data.len() - self.pos).min(7).min(buf.len());
                if n > 0 {
                    self.fail_next = true;
                }
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Poll::Ready(Ok(n))
            }
        }

        let plaintext: Vec<u8> = (0..37_u8).map(|i| i ^ 0x5A).collect();
        let ciphertext = encrypt_pkcs7(&plaintext);
        let aligned = AlignedRange::new(.., plaintext.len() as u64, ciphertext.len() as u64);
        let mut reader = DecryptReader::new(
            FlakyReader {
                data: ciphertext,
                pos: 0,
                reads: 0,
                fail_next: false,
            },
            decryptor(&TEST_KEY),
            aligned,
        );

        // Alternate between 64-byte (fast path) and 3-byte (staging path) buffers across WouldBlock and Poll::Pending
        block_on(async {
            let mut out = Vec::new();
            let mut use_large = true;
            loop {
                let mut buf = vec![0u8; if use_large { 64 } else { 3 }];
                match reader.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        out.extend_from_slice(&buf[..n]);
                        use_large = !use_large;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        use_large = !use_large;
                    }
                    Err(e) => panic!("unexpected error: {e}"),
                }
            }
            assert_eq!(out, plaintext);
        });
    }

    #[test]
    fn table_aes128_matches_fips197_and_rustcrypto() {
        // FIPS-197 Appendix C.1 AES-128 test vector
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let expected = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let mut block = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        table::TableAes128Dec::new(&key).decrypt_in_place(&mut block);
        assert_eq!(block, expected);

        // Cross-check 64 KiB of pseudo-random blocks against RustCrypto aes::Aes128
        let plaintext: Vec<u8> = (0..65536usize)
            .map(|i| ((i.wrapping_mul(251) ^ (i >> 3)) & 0xff) as u8)
            .collect();
        let mut buf = encrypt_test_data(&plaintext);
        table::TableAes128Dec::new(&TEST_KEY).decrypt_in_place(&mut buf);
        assert_eq!(buf, plaintext);
    }
}
