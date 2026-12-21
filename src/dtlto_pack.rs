use std::cmp::Reverse;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;

use crate::cas::{CasStore, PinGuard};
use crate::dtlto_validate::{MAX_DTLTO_SINGLE_INPUT_BYTES, is_valid_blake3_hex};

pub const DTLTO_S3_PACK_MAGIC: &[u8; 8] = b"MRDP0001";
pub const DTLTO_S3_PACK_MAX_MEMBER_BYTES: u64 = 1024 * 1024; // 1 MiB
pub const DTLTO_S3_PACK_TARGET_RAW_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const DTLTO_S3_PACK_MAX_RAW_BYTES: u64 = 32 * 1024 * 1024; // 32 MiB
pub const DTLTO_S3_PACK_MAX_MEMBERS: usize = 4096;
pub const DTLTO_S3_INLINE_MAX_COMPRESSED_BYTES: usize = 32 * 1024; // 32 KiB
pub const DTLTO_S3_PACK_ZSTD_WINDOW_LOG_MAX: u32 = 25; // 32 MiB (safe for <=32 MiB packs)

const DTLTO_PACK_MANIFEST_DOMAIN: &[u8] = b"MRDP0001:manifest\0";
const DTLTO_PACK_DECOMPRESS_OVERHEAD_BYTES: u64 = 1024 * 1024; // 1 MiB for headers
const DTLTO_PACK_ZSTD_LEVEL: i32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDtltoS3Item {
    pub item_id: String, // "p0", "p1", ... for packs; "<digest>" for standalone
    pub is_pack: bool,
    pub member_digests: Vec<String>,
    pub total_raw_bytes: u64,
    pub pack_manifest_digest: String, // 64-hex BLAKE3 of ordered member_digests (empty if !is_pack)
}

fn decode_blake3_hex(digest: &str) -> anyhow::Result<[u8; 32]> {
    anyhow::ensure!(
        is_valid_blake3_hex(digest),
        "invalid BLAKE3 digest {digest:?}: expected 64 lowercase hex chars"
    );
    let mut out = [0u8; 32];
    let bytes = digest.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> anyhow::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => anyhow::bail!("invalid lowercase hex nibble byte {b}"),
    }
}

fn encode_blake3_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Computes canonical 64-hex BLAKE3 digest of ordered pack member digests:
/// domain `b"MRDP0001:manifest\0"`, `member_digests.len() as u32 LE`, then each 32-byte raw digest.
pub fn compute_pack_manifest_digest(member_digests: &[String]) -> anyhow::Result<String> {
    anyhow::ensure!(
        !member_digests.is_empty(),
        "pack manifest must contain at least one member"
    );
    anyhow::ensure!(
        member_digests.len() <= DTLTO_S3_PACK_MAX_MEMBERS,
        "pack manifest member count ({}) exceeds max ({DTLTO_S3_PACK_MAX_MEMBERS})",
        member_digests.len()
    );
    let mut hasher = blake3::Hasher::new();
    hasher.update(DTLTO_PACK_MANIFEST_DOMAIN);
    hasher.update(&(member_digests.len() as u32).to_le_bytes());
    for digest in member_digests {
        let raw = decode_blake3_hex(digest)?;
        hasher.update(&raw);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Deterministically groups `(digest, raw_size)` entries:
/// - `raw_size >= DTLTO_S3_PACK_MAX_MEMBER_BYTES` -> standalone (`is_pack = false`, `item_id = digest`).
/// - `raw_size < DTLTO_S3_PACK_MAX_MEMBER_BYTES` -> sorted by `(Reverse(raw_size), digest)` and
///   greedily packed into packs of `<= DTLTO_S3_PACK_TARGET_RAW_BYTES` and `<= DTLTO_S3_PACK_MAX_MEMBERS`.
pub fn plan_dtlto_s3_items(items: &[(String, u64)]) -> anyhow::Result<Vec<PlannedDtltoS3Item>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let mut seen = HashSet::with_capacity(items.len());
    let mut small: Vec<(String, u64)> = Vec::new();
    let mut large: Vec<(String, u64)> = Vec::new();

    for (digest, raw_size) in items {
        anyhow::ensure!(
            is_valid_blake3_hex(digest),
            "invalid BLAKE3 digest {digest:?} in DTLTO S3 plan input"
        );
        anyhow::ensure!(
            *raw_size <= MAX_DTLTO_SINGLE_INPUT_BYTES,
            "DTLTO S3 plan input {digest} raw_size ({raw_size}) exceeds max ({MAX_DTLTO_SINGLE_INPUT_BYTES})"
        );
        anyhow::ensure!(
            seen.insert(digest.as_str()),
            "duplicate digest {digest} in DTLTO S3 plan input"
        );
        if *raw_size >= DTLTO_S3_PACK_MAX_MEMBER_BYTES {
            large.push((digest.clone(), *raw_size));
        } else {
            small.push((digest.clone(), *raw_size));
        }
    }

    small.sort_by(|a, b| Reverse(a.1).cmp(&Reverse(b.1)).then_with(|| a.0.cmp(&b.0)));
    large.sort_by(|a, b| a.0.cmp(&b.0));

    let mut planned = Vec::new();
    let mut current_members: Vec<String> = Vec::new();
    let mut current_bytes: u64 = 0;
    let mut pack_idx: usize = 0;

    for (digest, raw_size) in small {
        let would_exceed_bytes = current_bytes.saturating_add(raw_size) > DTLTO_S3_PACK_TARGET_RAW_BYTES;
        let would_exceed_count = current_members.len() >= DTLTO_S3_PACK_MAX_MEMBERS;
        if !current_members.is_empty() && (would_exceed_bytes || would_exceed_count) {
            let manifest = compute_pack_manifest_digest(&current_members)?;
            planned.push(PlannedDtltoS3Item {
                item_id: format!("p{pack_idx}"),
                is_pack: true,
                member_digests: std::mem::take(&mut current_members),
                total_raw_bytes: current_bytes,
                pack_manifest_digest: manifest,
            });
            pack_idx += 1;
            current_bytes = 0;
        }
        current_members.push(digest);
        current_bytes = current_bytes.saturating_add(raw_size);
    }

    if !current_members.is_empty() {
        let manifest = compute_pack_manifest_digest(&current_members)?;
        planned.push(PlannedDtltoS3Item {
            item_id: format!("p{pack_idx}"),
            is_pack: true,
            member_digests: current_members,
            total_raw_bytes: current_bytes,
            pack_manifest_digest: manifest,
        });
    }

    for (digest, raw_size) in large {
        planned.push(PlannedDtltoS3Item {
            item_id: digest.clone(),
            is_pack: false,
            member_digests: vec![digest],
            total_raw_bytes: raw_size,
            pack_manifest_digest: String::new(),
        });
    }

    Ok(planned)
}

fn read_ignoring_interrupted<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Encodes `member_digests` into a Zstd-1 compressed `MRDP0001` pack.
/// Rejects empty `member_digests`, `len > DTLTO_S3_PACK_MAX_MEMBERS`, checked raw sum >
/// `DTLTO_S3_PACK_MAX_RAW_BYTES`, reader truncation/extra bytes past `raw_len`, or BLAKE3 mismatch.
pub fn encode_dtlto_pack_zstd_from_readers<F>(
    member_digests: &[String],
    mut open_member: F,
) -> anyhow::Result<Vec<u8>>
where
    F: FnMut(&str) -> anyhow::Result<(Box<dyn Read>, u64)>,
{
    anyhow::ensure!(
        !member_digests.is_empty(),
        "MRDP0001 pack must contain at least one member"
    );
    anyhow::ensure!(
        member_digests.len() <= DTLTO_S3_PACK_MAX_MEMBERS,
        "MRDP0001 pack member count ({}) exceeds max ({DTLTO_S3_PACK_MAX_MEMBERS})",
        member_digests.len()
    );

    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), DTLTO_PACK_ZSTD_LEVEL)
        .context("failed to initialize zstd encoder for MRDP0001 pack")?;
    encoder.write_all(DTLTO_S3_PACK_MAGIC)?;
    encoder.write_all(&(member_digests.len() as u32).to_le_bytes())?;

    let mut total_raw_bytes: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];

    for digest in member_digests {
        let digest_bytes = decode_blake3_hex(digest)?;
        let (mut reader, raw_len) = open_member(digest)?;
        total_raw_bytes = total_raw_bytes
            .checked_add(raw_len)
            .ok_or_else(|| anyhow::anyhow!("MRDP0001 pack total raw size overflow"))?;
        anyhow::ensure!(
            total_raw_bytes <= DTLTO_S3_PACK_MAX_RAW_BYTES,
            "MRDP0001 pack total raw size ({total_raw_bytes}) exceeds max ({DTLTO_S3_PACK_MAX_RAW_BYTES})"
        );

        encoder.write_all(&digest_bytes)?;
        encoder.write_all(&raw_len.to_le_bytes())?;

        let mut hasher = blake3::Hasher::new();
        let mut remaining = raw_len;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = read_ignoring_interrupted(&mut reader, &mut buf[..to_read])?;
            if n == 0 {
                anyhow::bail!(
                    "MRDP0001 pack member {digest} truncated: expected {raw_len} bytes, got {} bytes",
                    raw_len - remaining
                );
            }
            hasher.update(&buf[..n]);
            encoder.write_all(&buf[..n])?;
            remaining -= n as u64;
        }

        let mut extra = [0u8; 1];
        if read_ignoring_interrupted(&mut reader, &mut extra)? != 0 {
            anyhow::bail!(
                "MRDP0001 pack member {digest} has trailing bytes past declared raw_len {raw_len}"
            );
        }

        let actual_digest = hasher.finalize().to_hex().to_string();
        anyhow::ensure!(
            actual_digest == *digest,
            "MRDP0001 pack member digest mismatch: expected {digest}, got {actual_digest}"
        );
    }

    encoder
        .finish()
        .context("failed to finish zstd stream for MRDP0001 pack")
}

/// Streams a Zstd-compressed `MRDP0001` pack from `zstd_reader` directly into `cas`,
/// enforcing `window_log_max(DTLTO_S3_PACK_ZSTD_WINDOW_LOG_MAX)` and total decompressed cap
/// `DTLTO_S3_PACK_MAX_RAW_BYTES + 1 MiB`:
/// - Verifies magic `MRDP0001` and `1 <= member_count <= DTLTO_S3_PACK_MAX_MEMBERS`,
/// - Streams each member into `cas.begin_write()` verifying actual BLAKE3 == member header digest,
/// - Commits & pins each member with `grace` (`writer.commit_and_pin(grace)`),
/// - Verifies the ordered list of decoded member digests matches `expected_manifest_digest`
///   via `compute_pack_manifest_digest`,
/// - Rejects any trailing bytes after the last member.
pub fn decode_dtlto_pack_zstd_into_cas<R: Read>(
    zstd_reader: R,
    expected_manifest_digest: &str,
    cas: &Arc<CasStore>,
    grace: Duration,
) -> anyhow::Result<Vec<(String, PinGuard)>> {
    anyhow::ensure!(
        is_valid_blake3_hex(expected_manifest_digest),
        "invalid expected_manifest_digest {expected_manifest_digest:?}"
    );

    let mut decoder = zstd::stream::read::Decoder::new(zstd_reader)
        .context("failed to initialize zstd decoder for MRDP0001 pack")?;
    decoder
        .window_log_max(DTLTO_S3_PACK_ZSTD_WINDOW_LOG_MAX)
        .context("failed to set zstd window_log_max for MRDP0001 pack")?;

    let max_decompressed_bytes = DTLTO_S3_PACK_MAX_RAW_BYTES + DTLTO_PACK_DECOMPRESS_OVERHEAD_BYTES;
    let mut limited = decoder.take(max_decompressed_bytes + 1);

    let mut magic = [0u8; 8];
    limited
        .read_exact(&mut magic)
        .context("failed reading MRDP0001 pack magic")?;
    anyhow::ensure!(
        &magic == DTLTO_S3_PACK_MAGIC,
        "invalid MRDP0001 pack magic: expected {:?}, got {:?}",
        DTLTO_S3_PACK_MAGIC,
        magic
    );

    let mut count_buf = [0u8; 4];
    limited
        .read_exact(&mut count_buf)
        .context("failed reading MRDP0001 pack member_count")?;
    let member_count = u32::from_le_bytes(count_buf) as usize;
    anyhow::ensure!(
        (1..=DTLTO_S3_PACK_MAX_MEMBERS).contains(&member_count),
        "MRDP0001 pack member_count ({member_count}) out of range 1..={DTLTO_S3_PACK_MAX_MEMBERS}"
    );

    let mut total_member_raw_bytes: u64 = 0;
    let mut decoded_digests = Vec::with_capacity(member_count);
    let mut results = Vec::with_capacity(member_count);
    let mut buf = vec![0u8; 64 * 1024];

    for idx in 0..member_count {
        let mut digest_raw = [0u8; 32];
        limited
            .read_exact(&mut digest_raw)
            .with_context(|| format!("failed reading MRDP0001 digest for member {idx}"))?;
        let digest_hex = encode_blake3_hex(&digest_raw);

        let mut len_buf = [0u8; 8];
        limited
            .read_exact(&mut len_buf)
            .with_context(|| format!("failed reading MRDP0001 raw_len for member {idx}"))?;
        let raw_len = u64::from_le_bytes(len_buf);

        total_member_raw_bytes = total_member_raw_bytes
            .checked_add(raw_len)
            .ok_or_else(|| anyhow::anyhow!("MRDP0001 pack decoded raw size overflow"))?;
        anyhow::ensure!(
            total_member_raw_bytes <= DTLTO_S3_PACK_MAX_RAW_BYTES,
            "MRDP0001 pack decoded raw size ({total_member_raw_bytes}) exceeds max ({DTLTO_S3_PACK_MAX_RAW_BYTES})"
        );

        let mut writer = cas
            .begin_write(digest_hex.clone(), false)
            .with_context(|| format!("failed starting CAS write for pack member {digest_hex}"))?;
        let mut remaining = raw_len;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            limited
                .read_exact(&mut buf[..to_read])
                .with_context(|| format!("truncated MRDP0001 payload for member {digest_hex}"))?;
            writer
                .write_chunk(&buf[..to_read])
                .with_context(|| format!("failed writing CAS chunk for pack member {digest_hex}"))?;
            remaining -= to_read as u64;
        }
        let (_written, pin_guard) = writer
            .commit_and_pin(grace)
            .with_context(|| format!("failed committing pack member {digest_hex} to CAS"))?;
        decoded_digests.push(digest_hex.clone());
        results.push((digest_hex, pin_guard));
    }

    let mut trailing = [0u8; 1];
    if read_ignoring_interrupted(&mut limited, &mut trailing)
        .context("failed checking trailing bytes in MRDP0001 pack")?
        != 0
    {
        anyhow::bail!(
            "MRDP0001 pack has trailing decompressed bytes or exceeds max decompressed size"
        );
    }

    let actual_manifest = compute_pack_manifest_digest(&decoded_digests)?;
    anyhow::ensure!(
        actual_manifest == expected_manifest_digest,
        "MRDP0001 pack manifest digest mismatch: expected {expected_manifest_digest}, got {actual_manifest}"
    );

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::{CasBlobKey, CasKeyMode};
    use std::collections::HashMap;
    use std::io::Cursor;

    #[test]
    fn plan_dtlto_s3_items_packs_small_and_splits_large_deterministically() {
        let d_small_1 = blake3::hash(b"small-1").to_hex().to_string();
        let d_small_2 = blake3::hash(b"small-2").to_hex().to_string();
        let d_small_3 = blake3::hash(b"small-3").to_hex().to_string();
        let d_large_1 = blake3::hash(b"large-1").to_hex().to_string();
        let d_large_2 = blake3::hash(b"large-2").to_hex().to_string();

        // Sizes: 3 small items (9 MiB + 8 MiB + 2 MiB -> 9 MiB + 8 MiB > 16 MiB, so p0=[9M, 2M], p1=[8M]
        // or wait: greedy order is sorted by (Reverse(size), digest): 9M, 8M, 2M:
        // p0 takes 9M; 9M+8M=17M > 16M -> flush p0=[9M], p1 takes 8M, 8M+2M=10M <= 16M -> p1=[8M, 2M]!).
        let mut items_a = vec![
            (d_small_3.clone(), 2 * 1024 * 1024 - 1), // wait: must be < 1 MiB for small!
            (d_small_1.clone(), 900 * 1024),
            (d_large_2.clone(), DTLTO_S3_PACK_MAX_MEMBER_BYTES),
            (d_small_2.clone(), 700 * 1024),
            (d_large_1.clone(), DTLTO_S3_PACK_MAX_MEMBER_BYTES + 4096),
        ];
        // Fix d_small_3 to < 1 MiB and test multi-pack threshold with 17 items of ~1020 KiB each.
        items_a[0].1 = 500 * 1024;
        let mut items_b = items_a.clone();
        items_b.reverse();

        let plan_a = plan_dtlto_s3_items(&items_a).unwrap();
        let plan_b = plan_dtlto_s3_items(&items_b).unwrap();
        assert_eq!(plan_a, plan_b, "planning must be order-independent");

        // 1 pack p0 (900K + 700K + 500K) + 2 standalone large items
        assert_eq!(plan_a.len(), 3);
        assert!(plan_a[0].is_pack);
        assert_eq!(plan_a[0].item_id, "p0");
        assert_eq!(
            plan_a[0].member_digests,
            vec![d_small_1.clone(), d_small_2.clone(), d_small_3.clone()]
        );
        assert_eq!(
            plan_a[0].pack_manifest_digest,
            compute_pack_manifest_digest(&plan_a[0].member_digests).unwrap()
        );
        assert!(!plan_a[1].is_pack);
        assert!(!plan_a[2].is_pack);
        assert!(plan_a[1].pack_manifest_digest.is_empty());
        assert!(plan_a[2].pack_manifest_digest.is_empty());

        // Multi-pack split when exceeding 16 MiB target raw bytes.
        let mut many_small = Vec::new();
        for i in 0..20u32 {
            let d = blake3::hash(&i.to_le_bytes()).to_hex().to_string();
            many_small.push((d, 1024 * 1024 - 1));
        }
        let multi = plan_dtlto_s3_items(&many_small).unwrap();
        // 16 items * (1 MiB - 1) <= 16 MiB -> p0 has 16 items, p1 has 4 items.
        assert_eq!(multi.len(), 2);
        assert_eq!(multi[0].item_id, "p0");
        assert_eq!(multi[0].member_digests.len(), 16);
        assert_eq!(multi[1].item_id, "p1");
        assert_eq!(multi[1].member_digests.len(), 4);
        assert_ne!(
            multi[0].pack_manifest_digest,
            multi[1].pack_manifest_digest
        );
    }

    #[test]
    fn encode_decode_pack_roundtrip_and_rejects_corruption_manifest_mismatch_trailing_and_bombs() {
        let dir = tempfile::tempdir().unwrap();
        let cas = CasStore::open(
            dir.path().to_path_buf(),
            CasKeyMode::DigestOnly,
            64 * 1024 * 1024,
        )
        .unwrap();

        let p1 = b"first thinlto bitcode payload".to_vec();
        let p2 = vec![0x42u8; 4096];
        let p3 = Vec::new(); // 0-byte member edge case
        let d1 = blake3::hash(&p1).to_hex().to_string();
        let d2 = blake3::hash(&p2).to_hex().to_string();
        let d3 = blake3::hash(&p3).to_hex().to_string();

        let mut map: HashMap<String, Vec<u8>> = HashMap::new();
        map.insert(d1.clone(), p1.clone());
        map.insert(d2.clone(), p2.clone());
        map.insert(d3.clone(), p3.clone());

        let members = vec![d1.clone(), d2.clone(), d3.clone()];
        let manifest = compute_pack_manifest_digest(&members).unwrap();

        let zstd_pack = encode_dtlto_pack_zstd_from_readers(&members, |dig| {
            let bytes = map.get(dig).unwrap().clone();
            let len = bytes.len() as u64;
            Ok((Box::new(Cursor::new(bytes)), len))
        })
        .unwrap();

        let decoded = decode_dtlto_pack_zstd_into_cas(
            Cursor::new(&zstd_pack),
            &manifest,
            &cas,
            Duration::from_secs(30),
        )
        .unwrap();
        assert_eq!(decoded.len(), 3);
        assert_eq!(
            cas.read_bytes(&CasBlobKey::new(d1.clone(), false)).unwrap(),
            p1
        );
        assert_eq!(
            cas.read_bytes(&CasBlobKey::new(d2.clone(), false)).unwrap(),
            p2
        );
        assert_eq!(
            cas.read_bytes(&CasBlobKey::new(d3.clone(), false)).unwrap(),
            p3
        );
        drop(decoded);

        // 1. Corrupt payload byte -> BLAKE3 mismatch rejected.
        let mut raw_pack = zstd::stream::decode_all(Cursor::new(&zstd_pack)).unwrap();
        let corrupt_idx = raw_pack.len() - 10;
        raw_pack[corrupt_idx] ^= 0xff;
        let corrupt_zst = zstd::stream::encode_all(Cursor::new(&raw_pack), 1).unwrap();
        assert!(
            decode_dtlto_pack_zstd_into_cas(
                Cursor::new(&corrupt_zst),
                &manifest,
                &cas,
                Duration::from_secs(30),
            )
            .is_err()
        );

        // 2. Manifest mismatch (valid pack, wrong expected manifest) rejected.
        let wrong_manifest = compute_pack_manifest_digest(&[d2.clone(), d1.clone()]).unwrap();
        assert!(
            decode_dtlto_pack_zstd_into_cas(
                Cursor::new(&zstd_pack),
                &wrong_manifest,
                &cas,
                Duration::from_secs(30),
            )
            .is_err()
        );

        // 3. Trailing bytes after last member rejected.
        let mut raw_with_trailing = zstd::stream::decode_all(Cursor::new(&zstd_pack)).unwrap();
        raw_with_trailing.push(0x99);
        let trailing_zst = zstd::stream::encode_all(Cursor::new(&raw_with_trailing), 1).unwrap();
        assert!(
            decode_dtlto_pack_zstd_into_cas(
                Cursor::new(&trailing_zst),
                &manifest,
                &cas,
                Duration::from_secs(30),
            )
            .is_err()
        );

        // 4. Decompression bomb exceeding DTLTO_S3_PACK_MAX_RAW_BYTES + 1 MiB rejected.
        let mut bomb_raw = Vec::new();
        bomb_raw.extend_from_slice(DTLTO_S3_PACK_MAGIC);
        bomb_raw.extend_from_slice(&1u32.to_le_bytes());
        let bomb_payload_len = DTLTO_S3_PACK_MAX_RAW_BYTES + 2 * 1024 * 1024;
        bomb_raw.extend_from_slice(&decode_blake3_hex(&d1).unwrap());
        bomb_raw.extend_from_slice(&bomb_payload_len.to_le_bytes());
        let bomb_zst = zstd::stream::encode_all(Cursor::new(&bomb_raw), 1).unwrap();
        assert!(
            decode_dtlto_pack_zstd_into_cas(
                Cursor::new(&bomb_zst),
                &manifest,
                &cas,
                Duration::from_secs(30),
            )
            .is_err()
        );

        // 5. Encoder rejects truncation, extra bytes, and BLAKE3 mismatch.
        assert!(
            encode_dtlto_pack_zstd_from_readers(&[d1.clone()], |_| {
                Ok((Box::new(Cursor::new(vec![0u8; 4])), p1.len() as u64))
            })
            .is_err()
        );
        assert!(
            encode_dtlto_pack_zstd_from_readers(&[d1.clone()], |_| {
                let mut extra = p1.clone();
                extra.push(1);
                Ok((Box::new(Cursor::new(extra)), p1.len() as u64))
            })
            .is_err()
        );
        assert!(
            encode_dtlto_pack_zstd_from_readers(&[d1.clone()], |_| {
                let mut bad = p1.clone();
                bad[0] ^= 1;
                Ok((Box::new(Cursor::new(bad)), p1.len() as u64))
            })
            .is_err()
        );
    }
}
