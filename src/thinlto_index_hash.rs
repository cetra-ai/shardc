//! Pure-Rust, fail-safe canonical semantic hasher for LLVM distributed ThinLTO
//! combined index files (`*.thinlto.bc`).
//!
//! LLVM's `IndexBitcodeWriter` emits `GLOBALVAL_SUMMARY_BLOCK` records keyed by
//! non-deterministic local `ValueID`s (`op0`) whose numbering can swap when
//! unrelated module filenames change. This module parses an allowlisted subset
//! of LLVM 20–23 (`FS_VERSION` 11..=14) bitcode records, resolves every
//! `ValueID` to its 64-bit `GUID` and every `ModuleID` to `(path, hash)`, sorts
//! all semantic entries canonically, and emits a domain-separated BLAKE3 digest.
//!
//! Any unrecognized block ID, unsupported `FS_VERSION`, non-empty
//! `STRTAB_BLOCK`, unknown record code, or malformed framing fails open (`None`)
//! so callers fall back to the raw `.thinlto.bc` digest.

use std::collections::HashMap;

pub const CANONICAL_THINLTO_INDEX_HASH_DOMAIN: &[u8] =
    b"shardc.thinlto.index.canonical.v1\0";
pub const MAX_CANONICAL_INDEX_BC_BYTES: usize = 16 * 1024 * 1024;

const BITCODE_WRAPPER_MAGIC: [u8; 4] = [0xde, 0xc0, 0x17, 0x0b];
const LLVM_BC_MAGIC: [u8; 4] = *b"BC\xc0\xde";

const END_BLOCK: u64 = 0;
const ENTER_SUBBLOCK: u64 = 1;
const DEFINE_ABBREV: u64 = 2;
const UNABBREV_RECORD: u64 = 3;

const BLOCKINFO_BLOCK_ID: u64 = 0;
const MODULE_BLOCK_ID: u64 = 8;
const IDENTIFICATION_BLOCK_ID: u64 = 13;
const MODULE_STRTAB_BLOCK_ID: u64 = 19;
const GLOBALVAL_SUMMARY_BLOCK_ID: u64 = 20;
const STRTAB_BLOCK_ID: u64 = 23;

const BLOCKINFO_CODE_SETBID: u64 = 1;
const BLOCKINFO_CODE_BLOCKNAME: u64 = 2;
const BLOCKINFO_CODE_SETRECORDNAME: u64 = 3;

const STRTAB_BLOB: u64 = 1;

const MODULE_CODE_VERSION: u64 = 1;

const MST_CODE_ENTRY: u64 = 1;
const MST_CODE_HASH: u64 = 2;

const FS_COMBINED: u64 = 4;
const FS_COMBINED_PROFILE: u64 = 5;
const FS_COMBINED_GLOBALVAR_INIT_REFS: u64 = 6;
const FS_COMBINED_ALIAS: u64 = 8;
const FS_COMBINED_ORIGINAL_NAME: u64 = 9;
const FS_VERSION: u64 = 10;
const FS_VALUE_GUID: u64 = 16;
const FS_FLAGS: u64 = 20;
const FS_BLOCK_COUNT: u64 = 24;

const MAX_ABBREVS: usize = 4_096;
const MAX_ABBREV_OPS: usize = 256;
const MAX_RECORDS: usize = 524_288;
const MAX_NESTING: usize = 8;
const MAX_BLOCKS: usize = 64;

#[derive(Clone, Default)]
struct BlockInfoTable {
    by_bid: HashMap<u64, Vec<Vec<AbbrevOp>>>,
    total_abbrevs: usize,
}

type ModuleKey = (Vec<u8>, Option<[u32; 5]>);

#[derive(Clone, Debug, Eq, PartialEq)]
struct IdentificationRecord {
    code: u64,
    ops: Vec<u64>,
    blob: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum CanonicalSummary {
    Function {
        is_profile: bool,
        guid: u64,
        module_key: ModuleKey,
        raw_flags: u64,
        inst_count: u64,
        raw_fun_flags: u64,
        extra_field_5: u64,
        regular_refs: Vec<u64>,
        ro_refs: Vec<u64>,
        wo_refs: Vec<u64>,
        calls: Vec<(u64, u64)>,
        original_name: Option<u64>,
    },
    GlobalVar {
        guid: u64,
        module_key: ModuleKey,
        raw_flags: u64,
        raw_gvar_flags: u64,
        refs: Vec<u64>,
        original_name: Option<u64>,
    },
    Alias {
        guid: u64,
        module_key: ModuleKey,
        raw_flags: u64,
        aliasee_guid: Option<u64>,
        original_name: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AbbrevOp {
    Literal(u64),
    Fixed(u32),
    Vbr(u32),
    Array,
    Char6,
    Blob,
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
    total_bits: usize,
}

impl<'a> BitReader<'a> {
    fn new(stream: &'a [u8]) -> Option<Self> {
        let total_bits = stream.len().checked_mul(8)?;
        Some(Self {
            data: stream,
            bit_pos: 32,
            total_bits,
        })
    }

    fn remaining_bits(&self, limit_bit: usize) -> usize {
        limit_bit.min(self.total_bits).saturating_sub(self.bit_pos)
    }

    fn read_bits(&mut self, n: u32, limit_bit: usize) -> Option<u64> {
        if n == 0 {
            return Some(0);
        }
        if n > 64 || (n as usize) > self.remaining_bits(limit_bit) {
            return None;
        }
        let mut val = 0u64;
        let mut shift = 0u32;
        let mut rem = n;
        while rem > 0 {
            let byte_idx = self.bit_pos / 8;
            let bit_off = (self.bit_pos % 8) as u32;
            let avail = (8 - bit_off).min(rem);
            let mask = ((1u16 << avail) - 1) as u8;
            let b = *self.data.get(byte_idx)?;
            let bits = ((b >> bit_off) & mask) as u64;
            val |= bits << shift;
            self.bit_pos += avail as usize;
            shift += avail;
            rem -= avail;
        }
        Some(val)
    }

    fn read_vbr(&mut self, width: u32, limit_bit: usize) -> Option<u64> {
        if !(2..=32).contains(&width) {
            return None;
        }
        let cont_bit = 1u64 << (width - 1);
        let data_mask = cont_bit - 1;
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let piece = self.read_bits(width, limit_bit)?;
            let payload = piece & data_mask;
            if shift >= 64 || (shift > 0 && (payload >> (64 - shift)) != 0) {
                return None;
            }
            result |= payload << shift;
            if (piece & cont_bit) == 0 {
                return Some(result);
            }
            shift = shift.checked_add(width - 1)?;
        }
    }

    fn align32(&mut self, limit_bit: usize) -> Option<()> {
        let rem = self.bit_pos % 32;
        if rem != 0 {
            let pad = 32 - rem;
            if pad > self.remaining_bits(limit_bit) {
                return None;
            }
            self.bit_pos += pad;
        }
        Some(())
    }
}

fn decode_char6(v: u64) -> Option<u8> {
    match v {
        0..=25 => Some(b'a' + v as u8),
        26..=51 => Some(b'A' + (v - 26) as u8),
        52..=61 => Some(b'0' + (v - 52) as u8),
        62 => Some(b'.'),
        63 => Some(b'_'),
        _ => None,
    }
}

fn parse_abbrev(r: &mut BitReader<'_>, limit_bit: usize) -> Option<Vec<AbbrevOp>> {
    let num_ops = usize::try_from(r.read_vbr(5, limit_bit)?).ok()?;
    if num_ops == 0 || num_ops > MAX_ABBREV_OPS {
        return None;
    }
    let mut ops = Vec::with_capacity(num_ops);
    for i in 0..num_ops {
        let is_lit = r.read_bits(1, limit_bit)?;
        if is_lit == 1 {
            let lit = r.read_vbr(8, limit_bit)?;
            ops.push(AbbrevOp::Literal(lit));
        } else {
            let enc = r.read_bits(3, limit_bit)?;
            match enc {
                1 => {
                    let w = u32::try_from(r.read_vbr(5, limit_bit)?).ok()?;
                    if w > 64 {
                        return None;
                    }
                    ops.push(AbbrevOp::Fixed(w));
                }
                2 => {
                    let w = u32::try_from(r.read_vbr(5, limit_bit)?).ok()?;
                    if !(2..=32).contains(&w) {
                        return None;
                    }
                    ops.push(AbbrevOp::Vbr(w));
                }
                3 => {
                    if i == 0 || i + 2 != num_ops {
                        return None;
                    }
                    ops.push(AbbrevOp::Array);
                }
                4 => ops.push(AbbrevOp::Char6),
                5 => {
                    if i == 0 || i + 1 != num_ops {
                        return None;
                    }
                    ops.push(AbbrevOp::Blob);
                }
                _ => return None,
            }
        }
    }
    if num_ops >= 2 && ops[num_ops - 2] == AbbrevOp::Array {
        match ops[num_ops - 1] {
            AbbrevOp::Fixed(w) if w >= 1 => {}
            AbbrevOp::Vbr(_) | AbbrevOp::Char6 => {}
            _ => return None,
        }
    }
    Some(ops)
}

fn read_unabbrev_record(
    r: &mut BitReader<'_>,
    limit_bit: usize,
    record_count: &mut usize,
) -> Option<(u64, Vec<u64>)> {
    *record_count = record_count.checked_add(1)?;
    if *record_count > MAX_RECORDS {
        return None;
    }
    let code = r.read_vbr(6, limit_bit)?;
    let num_ops = usize::try_from(r.read_vbr(6, limit_bit)?).ok()?;
    let rem_bits = r.remaining_bits(limit_bit);
    if num_ops.checked_mul(6).is_none_or(|need| need > rem_bits) {
        return None;
    }
    let mut ops = Vec::with_capacity(num_ops);
    for _ in 0..num_ops {
        ops.push(r.read_vbr(6, limit_bit)?);
    }
    Some((code, ops))
}

fn read_abbrev_record(
    r: &mut BitReader<'_>,
    limit_bit: usize,
    abbrev_id: u64,
    abbrevs: &[Vec<AbbrevOp>],
    record_count: &mut usize,
) -> Option<(u64, Vec<u64>, Option<Vec<u8>>)> {
    *record_count = record_count.checked_add(1)?;
    if *record_count > MAX_RECORDS {
        return None;
    }
    let idx = usize::try_from(abbrev_id.checked_sub(4)?).ok()?;
    let spec = abbrevs.get(idx)?;
    let first = *spec.first()?;
    let code = match first {
        AbbrevOp::Literal(v) => v,
        AbbrevOp::Fixed(w) => r.read_bits(w, limit_bit)?,
        AbbrevOp::Vbr(w) => r.read_vbr(w, limit_bit)?,
        AbbrevOp::Char6 => u64::from(decode_char6(r.read_bits(6, limit_bit)?)?),
        AbbrevOp::Array | AbbrevOp::Blob => return None,
    };

    let mut ops = Vec::with_capacity(spec.len().saturating_sub(1));
    let mut blob = None;
    let mut i = 1usize;
    while i < spec.len() {
        match spec[i] {
            AbbrevOp::Literal(v) => {
                ops.push(v);
                i += 1;
            }
            AbbrevOp::Fixed(w) => {
                ops.push(r.read_bits(w, limit_bit)?);
                i += 1;
            }
            AbbrevOp::Vbr(w) => {
                ops.push(r.read_vbr(w, limit_bit)?);
                i += 1;
            }
            AbbrevOp::Char6 => {
                ops.push(u64::from(decode_char6(r.read_bits(6, limit_bit)?)?));
                i += 1;
            }
            AbbrevOp::Array => {
                let elem = *spec.get(i + 1)?;
                let min_elem_bits: usize = match elem {
                    AbbrevOp::Fixed(w) if w >= 1 => w as usize,
                    AbbrevOp::Vbr(w) if w >= 2 => w as usize,
                    AbbrevOp::Char6 => 6,
                    _ => return None,
                };
                let count = usize::try_from(r.read_vbr(6, limit_bit)?).ok()?;
                let rem_bits = r.remaining_bits(limit_bit);
                if count
                    .checked_mul(min_elem_bits)
                    .is_none_or(|need| need > rem_bits)
                {
                    return None;
                }
                ops.reserve(count);
                for _ in 0..count {
                    let val = match elem {
                        AbbrevOp::Fixed(w) => r.read_bits(w, limit_bit)?,
                        AbbrevOp::Vbr(w) => r.read_vbr(w, limit_bit)?,
                        AbbrevOp::Char6 => u64::from(decode_char6(r.read_bits(6, limit_bit)?)?),
                        _ => return None,
                    };
                    ops.push(val);
                }
                i += 2;
            }
            AbbrevOp::Blob => {
                let len = usize::try_from(r.read_vbr(6, limit_bit)?).ok()?;
                r.align32(limit_bit)?;
                let rem_bits = r.remaining_bits(limit_bit);
                if len.checked_mul(8).is_none_or(|need| need > rem_bits) {
                    return None;
                }
                let start = r.bit_pos / 8;
                let end = start.checked_add(len)?;
                let bytes = r.data.get(start..end)?.to_vec();
                r.bit_pos += len * 8;
                r.align32(limit_bit)?;
                blob = Some(bytes);
                i += 1;
            }
        }
    }
    Some((code, ops, blob))
}

fn enter_subblock(
    r: &mut BitReader<'_>,
    parent_end_bit: usize,
    depth: usize,
    block_count: &mut usize,
) -> Option<(u64, u32, usize)> {
    if depth >= MAX_NESTING {
        return None;
    }
    *block_count = block_count.checked_add(1)?;
    if *block_count > MAX_BLOCKS {
        return None;
    }
    let block_id = r.read_vbr(8, parent_end_bit)?;
    let new_abbrev_width = u32::try_from(r.read_vbr(4, parent_end_bit)?).ok()?;
    if !(2..=32).contains(&new_abbrev_width) {
        return None;
    }
    r.align32(parent_end_bit)?;
    let num_words = usize::try_from(r.read_bits(32, parent_end_bit)?).ok()?;
    let block_bits = num_words.checked_mul(32)?;
    let block_end_bit = r.bit_pos.checked_add(block_bits)?;
    if block_end_bit > parent_end_bit {
        return None;
    }
    Some((block_id, new_abbrev_width, block_end_bit))
}

fn finish_end_block(r: &mut BitReader<'_>, block_end_bit: usize) -> Option<()> {
    r.align32(block_end_bit)?;
    (r.bit_pos == block_end_bit).then_some(())
}

fn parse_blockinfo_block(
    r: &mut BitReader<'_>,
    abbrev_width: u32,
    block_end_bit: usize,
    blockinfo: &mut BlockInfoTable,
    record_count: &mut usize,
) -> Option<()> {
    let mut cur_bid: Option<u64> = None;
    while r.bit_pos < block_end_bit {
        let id = r.read_bits(abbrev_width, block_end_bit)?;
        match id {
            END_BLOCK => return finish_end_block(r, block_end_bit),
            DEFINE_ABBREV => {
                let bid = cur_bid?;
                if blockinfo.total_abbrevs >= MAX_ABBREVS {
                    return None;
                }
                let ops = parse_abbrev(r, block_end_bit)?;
                blockinfo.by_bid.entry(bid).or_default().push(ops);
                blockinfo.total_abbrevs += 1;
            }
            UNABBREV_RECORD => {
                let (code, ops) = read_unabbrev_record(r, block_end_bit, record_count)?;
                match code {
                    BLOCKINFO_CODE_SETBID => {
                        if ops.len() != 1 {
                            return None;
                        }
                        cur_bid = Some(ops[0]);
                    }
                    BLOCKINFO_CODE_BLOCKNAME | BLOCKINFO_CODE_SETRECORDNAME => {}
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    None
}

fn seeded_abbrevs_for(
    blockinfo: &BlockInfoTable,
    block_id: u64,
) -> Option<Vec<Vec<AbbrevOp>>> {
    let abbrevs = blockinfo.by_bid.get(&block_id).cloned().unwrap_or_default();
    if abbrevs.len() > MAX_ABBREVS {
        return None;
    }
    Some(abbrevs)
}

fn push_abbrev(
    r: &mut BitReader<'_>,
    block_end_bit: usize,
    abbrevs: &mut Vec<Vec<AbbrevOp>>,
) -> Option<()> {
    if abbrevs.len() >= MAX_ABBREVS {
        return None;
    }
    abbrevs.push(parse_abbrev(r, block_end_bit)?);
    Some(())
}

fn parse_identification_block(
    r: &mut BitReader<'_>,
    abbrev_width: u32,
    block_end_bit: usize,
    blockinfo: &BlockInfoTable,
    record_count: &mut usize,
) -> Option<Vec<IdentificationRecord>> {
    let mut abbrevs = seeded_abbrevs_for(blockinfo, IDENTIFICATION_BLOCK_ID)?;
    let mut records = Vec::new();
    while r.bit_pos < block_end_bit {
        let id = r.read_bits(abbrev_width, block_end_bit)?;
        match id {
            END_BLOCK => {
                finish_end_block(r, block_end_bit)?;
                return Some(records);
            }
            ENTER_SUBBLOCK => return None,
            DEFINE_ABBREV => push_abbrev(r, block_end_bit, &mut abbrevs)?,
            UNABBREV_RECORD => {
                let (code, ops) = read_unabbrev_record(r, block_end_bit, record_count)?;
                records.push(IdentificationRecord {
                    code,
                    ops,
                    blob: None,
                });
            }
            abbrev_id => {
                let (code, ops, blob) =
                    read_abbrev_record(r, block_end_bit, abbrev_id, &abbrevs, record_count)?;
                records.push(IdentificationRecord { code, ops, blob });
            }
        }
    }
    None
}

fn parse_strtab_block(
    r: &mut BitReader<'_>,
    abbrev_width: u32,
    block_end_bit: usize,
    blockinfo: &BlockInfoTable,
    record_count: &mut usize,
) -> Option<()> {
    let mut abbrevs = seeded_abbrevs_for(blockinfo, STRTAB_BLOCK_ID)?;
    while r.bit_pos < block_end_bit {
        let id = r.read_bits(abbrev_width, block_end_bit)?;
        match id {
            END_BLOCK => return finish_end_block(r, block_end_bit),
            ENTER_SUBBLOCK => return None,
            DEFINE_ABBREV => push_abbrev(r, block_end_bit, &mut abbrevs)?,
            UNABBREV_RECORD => {
                let (code, ops) = read_unabbrev_record(r, block_end_bit, record_count)?;
                if code != STRTAB_BLOB || !ops.is_empty() {
                    return None;
                }
            }
            abbrev_id => {
                let (code, ops, blob) =
                    read_abbrev_record(r, block_end_bit, abbrev_id, &abbrevs, record_count)?;
                if code != STRTAB_BLOB || !ops.is_empty() || !blob.as_deref().unwrap_or(&[]).is_empty() {
                    return None;
                }
            }
        }
    }
    None
}

fn parse_module_strtab_block(
    r: &mut BitReader<'_>,
    abbrev_width: u32,
    block_end_bit: usize,
    blockinfo: &BlockInfoTable,
    record_count: &mut usize,
    modules: &mut HashMap<u64, ModuleKey>,
) -> Option<()> {
    let mut abbrevs = seeded_abbrevs_for(blockinfo, MODULE_STRTAB_BLOCK_ID)?;
    let mut last_modid: Option<u64> = None;
    while r.bit_pos < block_end_bit {
        let id = r.read_bits(abbrev_width, block_end_bit)?;
        let (code, ops, blob) = match id {
            END_BLOCK => return finish_end_block(r, block_end_bit),
            ENTER_SUBBLOCK => return None,
            DEFINE_ABBREV => {
                push_abbrev(r, block_end_bit, &mut abbrevs)?;
                continue;
            }
            UNABBREV_RECORD => {
                let (code, ops) = read_unabbrev_record(r, block_end_bit, record_count)?;
                (code, ops, None)
            }
            abbrev_id => read_abbrev_record(r, block_end_bit, abbrev_id, &abbrevs, record_count)?,
        };

        match code {
            MST_CODE_ENTRY => {
                if ops.is_empty() {
                    return None;
                }
                let modid = ops[0];
                let path_bytes = match blob {
                    Some(b) => {
                        if ops.len() != 1 {
                            return None;
                        }
                        b
                    }
                    None => ops[1..]
                        .iter()
                        .map(|&v| u8::try_from(v).ok())
                        .collect::<Option<Vec<u8>>>()?,
                };
                if modules.contains_key(&modid) {
                    return None;
                }
                modules.insert(modid, (path_bytes, None));
                last_modid = Some(modid);
            }
            MST_CODE_HASH => {
                if blob.is_some() || ops.len() != 5 {
                    return None;
                }
                let mid = last_modid.take()?;
                let entry = modules.get_mut(&mid)?;
                if entry.1.is_some() {
                    return None;
                }
                let hash = [
                    u32::try_from(ops[0]).ok()?,
                    u32::try_from(ops[1]).ok()?,
                    u32::try_from(ops[2]).ok()?,
                    u32::try_from(ops[3]).ok()?,
                    u32::try_from(ops[4]).ok()?,
                ];
                entry.1 = Some(hash);
            }
            _ => return None,
        }
    }
    None
}

struct ParsedSummaryBlock {
    fs_version: u64,
    fs_flags: Option<u64>,
    total_block_count: u64,
    value_id_to_guid: HashMap<u64, u64>,
    summaries: Vec<CanonicalSummary>,
}

fn parse_globalval_summary_block(
    r: &mut BitReader<'_>,
    abbrev_width: u32,
    block_end_bit: usize,
    blockinfo: &BlockInfoTable,
    record_count: &mut usize,
    modules: &HashMap<u64, ModuleKey>,
) -> Option<ParsedSummaryBlock> {
    let mut abbrevs = seeded_abbrevs_for(blockinfo, GLOBALVAL_SUMMARY_BLOCK_ID)?;
    let mut fs_version: Option<u64> = None;
    let mut fs_flags: Option<u64> = None;
    let mut total_block_count: u64 = 0;
    let mut value_id_to_guid: HashMap<u64, u64> = HashMap::new();
    let mut summaries: Vec<CanonicalSummary> = Vec::new();
    let mut last_summary_idx: Option<usize> = None;

    while r.bit_pos < block_end_bit {
        let id = r.read_bits(abbrev_width, block_end_bit)?;
        let (code, ops, blob) = match id {
            END_BLOCK => {
                finish_end_block(r, block_end_bit)?;
                let version = fs_version?;
                return Some(ParsedSummaryBlock {
                    fs_version: version,
                    fs_flags,
                    total_block_count,
                    value_id_to_guid,
                    summaries,
                });
            }
            ENTER_SUBBLOCK => return None,
            DEFINE_ABBREV => {
                push_abbrev(r, block_end_bit, &mut abbrevs)?;
                continue;
            }
            UNABBREV_RECORD => {
                let (code, ops) = read_unabbrev_record(r, block_end_bit, record_count)?;
                (code, ops, None)
            }
            abbrev_id => read_abbrev_record(r, block_end_bit, abbrev_id, &abbrevs, record_count)?,
        };

        if blob.is_some() {
            return None;
        }

        if fs_version.is_none() {
            if code != FS_VERSION || ops.len() != 1 {
                return None;
            }
            let version = ops[0];
            if !(11..=14).contains(&version) {
                return None;
            }
            fs_version = Some(version);
            continue;
        }

        match code {
            FS_VERSION => return None,
            FS_FLAGS => {
                if ops.len() != 1 || fs_flags.is_some() {
                    return None;
                }
                fs_flags = Some(ops[0]);
            }
            FS_BLOCK_COUNT => {
                if ops.len() != 1 {
                    return None;
                }
                total_block_count = total_block_count.checked_add(ops[0])?;
            }
            FS_VALUE_GUID => {
                if ops.len() != 3 || ops[1] > u32::MAX as u64 || ops[2] > u32::MAX as u64 {
                    return None;
                }
                let guid = (ops[1] << 32) | ops[2];
                if value_id_to_guid.insert(ops[0], guid).is_some() {
                    return None;
                }
            }
            FS_COMBINED | FS_COMBINED_PROFILE => {
                let is_profile = code == FS_COMBINED_PROFILE;
                if ops.len() < 9 {
                    return None;
                }
                let guid = *value_id_to_guid.get(&ops[0])?;
                let module_key = modules.get(&ops[1])?.clone();
                let raw_flags = ops[2];
                let inst_count = ops[3];
                let raw_fun_flags = ops[4];
                let extra_field_5 = ops[5];
                let num_refs = usize::try_from(ops[6]).ok()?;
                let num_ro = usize::try_from(ops[7]).ok()?;
                let num_wo = usize::try_from(ops[8]).ok()?;
                let ro_plus_wo = num_ro.checked_add(num_wo)?;
                if ro_plus_wo > num_refs {
                    return None;
                }
                let refs_end = 9usize.checked_add(num_refs)?;
                if refs_end > ops.len() {
                    return None;
                }

                let mut resolved_refs = Vec::with_capacity(num_refs);
                for &vid in &ops[9..refs_end] {
                    resolved_refs.push(*value_id_to_guid.get(&vid)?);
                }
                let regular_end = num_refs - ro_plus_wo;
                let ro_end = num_refs - num_wo;
                let mut regular_refs = resolved_refs[..regular_end].to_vec();
                let mut ro_refs = resolved_refs[regular_end..ro_end].to_vec();
                let mut wo_refs = resolved_refs[ro_end..].to_vec();
                regular_refs.sort_unstable();
                ro_refs.sort_unstable();
                wo_refs.sort_unstable();

                let tail = &ops[refs_end..];
                let mut calls = if is_profile {
                    if !tail.len().is_multiple_of(2) {
                        return None;
                    }
                    let mut out = Vec::with_capacity(tail.len() / 2);
                    for pair in tail.chunks_exact(2) {
                        let callee_guid = *value_id_to_guid.get(&pair[0])?;
                        out.push((callee_guid, pair[1]));
                    }
                    out
                } else {
                    let mut out = Vec::with_capacity(tail.len());
                    for &vid in tail {
                        let callee_guid = *value_id_to_guid.get(&vid)?;
                        out.push((callee_guid, 0u64));
                    }
                    out
                };
                calls.sort_unstable();

                let idx = summaries.len();
                summaries.push(CanonicalSummary::Function {
                    is_profile,
                    guid,
                    module_key,
                    raw_flags,
                    inst_count,
                    raw_fun_flags,
                    extra_field_5,
                    regular_refs,
                    ro_refs,
                    wo_refs,
                    calls,
                    original_name: None,
                });
                last_summary_idx = Some(idx);
            }
            FS_COMBINED_GLOBALVAR_INIT_REFS => {
                if ops.len() < 4 {
                    return None;
                }
                let guid = *value_id_to_guid.get(&ops[0])?;
                let module_key = modules.get(&ops[1])?.clone();
                let raw_flags = ops[2];
                let raw_gvar_flags = ops[3];
                let mut refs = Vec::with_capacity(ops.len() - 4);
                for &vid in &ops[4..] {
                    refs.push(*value_id_to_guid.get(&vid)?);
                }
                refs.sort_unstable();
                let idx = summaries.len();
                summaries.push(CanonicalSummary::GlobalVar {
                    guid,
                    module_key,
                    raw_flags,
                    raw_gvar_flags,
                    refs,
                    original_name: None,
                });
                last_summary_idx = Some(idx);
            }
            FS_COMBINED_ALIAS => {
                if ops.len() != 4 {
                    return None;
                }
                let guid = *value_id_to_guid.get(&ops[0])?;
                let module_key = modules.get(&ops[1])?.clone();
                let raw_flags = ops[2];
                let aliasee_guid = match value_id_to_guid.get(&ops[3]) {
                    Some(&g) => Some(g),
                    None if ops[3] == 0 => None,
                    None => return None,
                };
                let idx = summaries.len();
                summaries.push(CanonicalSummary::Alias {
                    guid,
                    module_key,
                    raw_flags,
                    aliasee_guid,
                    original_name: None,
                });
                last_summary_idx = Some(idx);
            }
            FS_COMBINED_ORIGINAL_NAME => {
                if ops.len() != 1 {
                    return None;
                }
                let idx = last_summary_idx.take()?;
                let orig_slot = match &mut summaries[idx] {
                    CanonicalSummary::Function { original_name, .. }
                    | CanonicalSummary::GlobalVar { original_name, .. }
                    | CanonicalSummary::Alias { original_name, .. } => original_name,
                };
                if orig_slot.is_some() {
                    return None;
                }
                *orig_slot = Some(ops[0]);
            }
            _ => return None,
        }
    }
    None
}

struct ParsedModuleBlock {
    module_version: Option<u64>,
    modules: HashMap<u64, ModuleKey>,
    summary: ParsedSummaryBlock,
}

fn parse_module_block(
    r: &mut BitReader<'_>,
    abbrev_width: u32,
    block_end_bit: usize,
    depth: usize,
    top_blockinfo: &BlockInfoTable,
    record_count: &mut usize,
    block_count: &mut usize,
) -> Option<ParsedModuleBlock> {
    let mut local_blockinfo = top_blockinfo.clone();
    let mut abbrevs = seeded_abbrevs_for(&local_blockinfo, MODULE_BLOCK_ID)?;
    let mut module_version: Option<u64> = None;
    let mut modules: HashMap<u64, ModuleKey> = HashMap::new();
    let mut saw_module_strtab = false;
    let mut summary: Option<ParsedSummaryBlock> = None;

    while r.bit_pos < block_end_bit {
        let id = r.read_bits(abbrev_width, block_end_bit)?;
        match id {
            END_BLOCK => {
                finish_end_block(r, block_end_bit)?;
                return Some(ParsedModuleBlock {
                    module_version,
                    modules,
                    summary: summary?,
                });
            }
            ENTER_SUBBLOCK => {
                let (child_id, child_abbrev, child_end) =
                    enter_subblock(r, block_end_bit, depth, block_count)?;
                match child_id {
                    BLOCKINFO_BLOCK_ID => {
                        parse_blockinfo_block(
                            r,
                            child_abbrev,
                            child_end,
                            &mut local_blockinfo,
                            record_count,
                        )?;
                    }
                    MODULE_STRTAB_BLOCK_ID => {
                        if saw_module_strtab {
                            return None;
                        }
                        saw_module_strtab = true;
                        parse_module_strtab_block(
                            r,
                            child_abbrev,
                            child_end,
                            &local_blockinfo,
                            record_count,
                            &mut modules,
                        )?;
                    }
                    GLOBALVAL_SUMMARY_BLOCK_ID => {
                        if summary.is_some() {
                            return None;
                        }
                        summary = Some(parse_globalval_summary_block(
                            r,
                            child_abbrev,
                            child_end,
                            &local_blockinfo,
                            record_count,
                            &modules,
                        )?);
                    }
                    _ => return None,
                }
            }
            DEFINE_ABBREV => push_abbrev(r, block_end_bit, &mut abbrevs)?,
            UNABBREV_RECORD => {
                let (code, ops) = read_unabbrev_record(r, block_end_bit, record_count)?;
                if code != MODULE_CODE_VERSION || ops.len() != 1 || module_version.is_some() {
                    return None;
                }
                module_version = Some(ops[0]);
            }
            abbrev_id => {
                let (code, ops, blob) =
                    read_abbrev_record(r, block_end_bit, abbrev_id, &abbrevs, record_count)?;
                if code != MODULE_CODE_VERSION
                    || blob.is_some()
                    || ops.len() != 1
                    || module_version.is_some()
                {
                    return None;
                }
                module_version = Some(ops[0]);
            }
        }
    }
    None
}

fn feed_u8(h: &mut blake3::Hasher, v: u8) {
    h.update(&[v]);
}

fn feed_bool(h: &mut blake3::Hasher, b: bool) {
    feed_u8(h, u8::from(b));
}

fn feed_u32(h: &mut blake3::Hasher, v: u32) {
    h.update(&v.to_le_bytes());
}

fn feed_u64(h: &mut blake3::Hasher, v: u64) {
    h.update(&v.to_le_bytes());
}

fn feed_bytes(h: &mut blake3::Hasher, bytes: &[u8]) {
    feed_u64(h, bytes.len() as u64);
    h.update(bytes);
}

fn feed_option<T>(h: &mut blake3::Hasher, opt: Option<&T>, f: impl FnOnce(&mut blake3::Hasher, &T)) {
    match opt {
        None => feed_u8(h, 0),
        Some(v) => {
            feed_u8(h, 1);
            f(h, v);
        }
    }
}

fn feed_slice<T>(h: &mut blake3::Hasher, slice: &[T], mut f: impl FnMut(&mut blake3::Hasher, &T)) {
    feed_u64(h, slice.len() as u64);
    for item in slice {
        f(h, item);
    }
}

fn feed_module_key(h: &mut blake3::Hasher, key: &ModuleKey) {
    feed_bytes(h, &key.0);
    feed_option(h, key.1.as_ref(), |h, words| {
        for &w in words {
            feed_u32(h, w);
        }
    });
}

fn feed_u64_slice(h: &mut blake3::Hasher, slice: &[u64]) {
    feed_slice(h, slice, |h, &v| feed_u64(h, v));
}

/// Computes a canonical 64-hex lowercase BLAKE3 semantic digest of an LLVM distributed ThinLTO
/// combined index file (`*.thinlto.bc`), invariant to LLVM's non-deterministic local `ValueID`
/// (`op0`) numbering and `ModuleID` / summary emission ordering.
///
/// Returns `None` (caller must fall back to raw `index_bc_digest`) if:
/// - `bytes.len() > MAX_CANONICAL_INDEX_BC_BYTES`,
/// - bitcode magic/framing is invalid or truncated,
/// - any unexpected top-level or nested block ID appears,
/// - `FS_VERSION` is outside `11..=14`,
/// - `STRTAB_BLOCK` contains non-empty data,
/// - any unsupported record code appears in `MODULE_BLOCK`, `MODULE_STRTAB_BLOCK`, or
///   `GLOBALVAL_SUMMARY_BLOCK`, or
/// - any referenced `ValueID` or `ModuleID` is missing or inconsistent.
pub fn compute_canonical_thinlto_index_digest(bytes: &[u8]) -> Option<String> {
    if bytes.len() > MAX_CANONICAL_INDEX_BC_BYTES || bytes.len() < 4 {
        return None;
    }

    let stream = if bytes[..4] == BITCODE_WRAPPER_MAGIC {
        if bytes.len() < 20 {
            return None;
        }
        let offset = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
        let size = u32::from_le_bytes(bytes[12..16].try_into().ok()?) as usize;
        if offset < 20 {
            return None;
        }
        let end = offset.checked_add(size)?;
        if end > bytes.len() {
            return None;
        }
        &bytes[offset..end]
    } else {
        bytes
    };

    if stream.len() < 4 || !stream.len().is_multiple_of(4) || stream[..4] != LLVM_BC_MAGIC {
        return None;
    }

    let mut reader = BitReader::new(stream)?;
    let total_bits = reader.total_bits;
    let mut record_count: usize = 0;
    let mut block_count: usize = 0;
    let mut blockinfo = BlockInfoTable::default();
    let mut identification_records: Option<Vec<IdentificationRecord>> = None;
    let mut saw_strtab = false;
    let mut module_block: Option<ParsedModuleBlock> = None;

    while reader.bit_pos < total_bits {
        let id = reader.read_bits(2, total_bits)?;
        if id != ENTER_SUBBLOCK {
            return None;
        }
        let (block_id, abbrev_width, block_end_bit) =
            enter_subblock(&mut reader, total_bits, 0, &mut block_count)?;
        match block_id {
            BLOCKINFO_BLOCK_ID => {
                parse_blockinfo_block(
                    &mut reader,
                    abbrev_width,
                    block_end_bit,
                    &mut blockinfo,
                    &mut record_count,
                )?;
            }
            IDENTIFICATION_BLOCK_ID => {
                if identification_records.is_some() {
                    return None;
                }
                identification_records = Some(parse_identification_block(
                    &mut reader,
                    abbrev_width,
                    block_end_bit,
                    &blockinfo,
                    &mut record_count,
                )?);
            }
            STRTAB_BLOCK_ID => {
                if saw_strtab {
                    return None;
                }
                saw_strtab = true;
                parse_strtab_block(
                    &mut reader,
                    abbrev_width,
                    block_end_bit,
                    &blockinfo,
                    &mut record_count,
                )?;
            }
            MODULE_BLOCK_ID => {
                if module_block.is_some() {
                    return None;
                }
                module_block = Some(parse_module_block(
                    &mut reader,
                    abbrev_width,
                    block_end_bit,
                    1,
                    &blockinfo,
                    &mut record_count,
                    &mut block_count,
                )?);
            }
            _ => return None,
        }
    }

    if reader.bit_pos != total_bits {
        return None;
    }

    let parsed = module_block?;
    let id_records = identification_records.unwrap_or_default();

    let mut sorted_modules: Vec<ModuleKey> = parsed.modules.into_values().collect();
    sorted_modules.sort_unstable();

    let mut declared_guids: Vec<u64> = parsed
        .summary
        .value_id_to_guid
        .values()
        .copied()
        .collect();
    declared_guids.sort_unstable();
    declared_guids.dedup();

    let mut summaries = parsed.summary.summaries;
    summaries.sort();

    let mut h = blake3::Hasher::new();
    feed_bytes(&mut h, CANONICAL_THINLTO_INDEX_HASH_DOMAIN);
    feed_option(&mut h, parsed.module_version.as_ref(), |h, &v| {
        feed_u64(h, v);
    });
    feed_slice(&mut h, &id_records, |h, rec| {
        feed_u64(h, rec.code);
        feed_u64_slice(h, &rec.ops);
        feed_option(h, rec.blob.as_ref(), |h, b| feed_bytes(h, b));
    });
    feed_u64(&mut h, parsed.summary.fs_version);
    feed_option(&mut h, parsed.summary.fs_flags.as_ref(), |h, &v| {
        feed_u64(h, v);
    });
    feed_u64(&mut h, parsed.summary.total_block_count);
    feed_slice(&mut h, &sorted_modules, feed_module_key);
    feed_u64_slice(&mut h, &declared_guids);
    feed_slice(&mut h, &summaries, |h, summary| match summary {
        CanonicalSummary::Function {
            is_profile,
            guid,
            module_key,
            raw_flags,
            inst_count,
            raw_fun_flags,
            extra_field_5,
            regular_refs,
            ro_refs,
            wo_refs,
            calls,
            original_name,
        } => {
            feed_u8(h, 0);
            feed_bool(h, *is_profile);
            feed_u64(h, *guid);
            feed_module_key(h, module_key);
            feed_u64(h, *raw_flags);
            feed_u64(h, *inst_count);
            feed_u64(h, *raw_fun_flags);
            feed_u64(h, *extra_field_5);
            feed_u64_slice(h, regular_refs);
            feed_u64_slice(h, ro_refs);
            feed_u64_slice(h, wo_refs);
            feed_slice(h, calls, |h, &(callee_guid, hotness)| {
                feed_u64(h, callee_guid);
                feed_u64(h, hotness);
            });
            feed_option(h, original_name.as_ref(), |h, &v| feed_u64(h, v));
        }
        CanonicalSummary::GlobalVar {
            guid,
            module_key,
            raw_flags,
            raw_gvar_flags,
            refs,
            original_name,
        } => {
            feed_u8(h, 1);
            feed_u64(h, *guid);
            feed_module_key(h, module_key);
            feed_u64(h, *raw_flags);
            feed_u64(h, *raw_gvar_flags);
            feed_u64_slice(h, refs);
            feed_option(h, original_name.as_ref(), |h, &v| feed_u64(h, v));
        }
        CanonicalSummary::Alias {
            guid,
            module_key,
            raw_flags,
            aliasee_guid,
            original_name,
        } => {
            feed_u8(h, 2);
            feed_u64(h, *guid);
            feed_module_key(h, module_key);
            feed_u64(h, *raw_flags);
            feed_option(h, aliasee_guid.as_ref(), |h, &v| feed_u64(h, v));
            feed_option(h, original_name.as_ref(), |h, &v| feed_u64(h, v));
        }
    });

    Some(h.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        bytes: Vec<u8>,
        cur_byte: u8,
        cur_bits: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: LLVM_BC_MAGIC.to_vec(),
                cur_byte: 0,
                cur_bits: 0,
            }
        }

        fn bit_pos(&self) -> usize {
            self.bytes.len() * 8 + self.cur_bits as usize
        }

        fn write_bits(&mut self, val: u64, n: u32) {
            for i in 0..n {
                let bit = ((val >> i) & 1) as u8;
                self.cur_byte |= bit << self.cur_bits;
                self.cur_bits += 1;
                if self.cur_bits == 8 {
                    self.bytes.push(self.cur_byte);
                    self.cur_byte = 0;
                    self.cur_bits = 0;
                }
            }
        }

        fn write_vbr(&mut self, mut val: u64, width: u32) {
            let cont_bit = 1u64 << (width - 1);
            let data_mask = cont_bit - 1;
            loop {
                let chunk = val & data_mask;
                val >>= width - 1;
                if val == 0 {
                    self.write_bits(chunk, width);
                    break;
                } else {
                    self.write_bits(chunk | cont_bit, width);
                }
            }
        }

        fn align32(&mut self) {
            let rem = self.bit_pos() % 32;
            if rem != 0 {
                self.write_bits(0, (32 - rem) as u32);
            }
        }

        fn enter_subblock(&mut self, cur_abbrev_width: u32, block_id: u64, child_abbrev_width: u32) -> usize {
            self.write_bits(ENTER_SUBBLOCK, cur_abbrev_width);
            self.write_vbr(block_id, 8);
            self.write_vbr(u64::from(child_abbrev_width), 4);
            self.align32();
            let word_len_byte_idx = self.bytes.len();
            self.write_bits(0, 32);
            word_len_byte_idx
        }

        fn end_block(&mut self, cur_abbrev_width: u32, word_len_byte_idx: usize) {
            self.write_bits(END_BLOCK, cur_abbrev_width);
            self.align32();
            let content_bytes = self.bytes.len() - (word_len_byte_idx + 4);
            assert_eq!(content_bytes % 4, 0);
            let words = (content_bytes / 4) as u32;
            self.bytes[word_len_byte_idx..word_len_byte_idx + 4].copy_from_slice(&words.to_le_bytes());
        }

        fn write_unabbrev(&mut self, cur_abbrev_width: u32, code: u64, ops: &[u64]) {
            self.write_bits(UNABBREV_RECORD, cur_abbrev_width);
            self.write_vbr(code, 6);
            self.write_vbr(ops.len() as u64, 6);
            for &op in ops {
                self.write_vbr(op, 6);
            }
        }

        fn write_define_abbrev_lit_plus_blob(&mut self, cur_abbrev_width: u32, code: u64) {
            self.write_bits(DEFINE_ABBREV, cur_abbrev_width);
            // 2 ops: Literal(code), Blob
            self.write_vbr(2, 5);
            self.write_bits(1, 1);
            self.write_vbr(code, 8);
            self.write_bits(0, 1);
            self.write_bits(5, 3);
        }

        fn write_define_abbrev_vbr6_plus_blob(&mut self, cur_abbrev_width: u32, code: u64) {
            self.write_bits(DEFINE_ABBREV, cur_abbrev_width);
            // 3 ops: Literal(code), VBR(6), Blob
            self.write_vbr(3, 5);
            self.write_bits(1, 1);
            self.write_vbr(code, 8);
            self.write_bits(0, 1);
            self.write_bits(2, 3);
            self.write_vbr(6, 5);
            self.write_bits(0, 1);
            self.write_bits(5, 3);
        }

        fn write_define_abbrev_lit_fixed_array_char6(&mut self, cur_abbrev_width: u32, code: u64) {
            self.write_bits(DEFINE_ABBREV, cur_abbrev_width);
            // 4 ops: Literal(code), Fixed(8), Array, Char6
            self.write_vbr(4, 5);
            self.write_bits(1, 1);
            self.write_vbr(code, 8);
            self.write_bits(0, 1);
            self.write_bits(1, 3);
            self.write_vbr(8, 5);
            self.write_bits(0, 1);
            self.write_bits(3, 3);
            self.write_bits(0, 1);
            self.write_bits(4, 3);
        }

        fn finish(mut self) -> Vec<u8> {
            self.align32();
            self.bytes
        }
    }

    #[derive(Clone)]
    struct SyntheticIndexSpec {
        module_version: Option<u64>,
        fs_version: u64,
        fs_flags: Option<u64>,
        block_counts: Vec<u64>,
        use_wrapper: bool,
        use_blockinfo_mst_abbrev: bool,
        use_nested_blockinfo: bool,
        strtab_blob: Option<Vec<u8>>,
        extra_strtab_op: bool,
        identification_records: Vec<(u64, Vec<u64>)>,
        /// `(modid, path, hash)`
        modules: Vec<(u64, String, Option<[u32; 5]>)>,
        /// `(value_id, guid)`
        value_guids: Vec<(u64, u64)>,
        /// `(is_profile, vid, modid, flags, inst_count, fun_flags, extra5, refs, num_ro, num_wo, calls, orig_name)`
        functions: Vec<(
            bool,
            u64,
            u64,
            u64,
            u64,
            u64,
            u64,
            Vec<u64>,
            u64,
            u64,
            Vec<(u64, u64)>,
            Option<u64>,
        )>,
        /// `(vid, modid, flags, gvar_flags, refs, orig_name)`
        gvars: Vec<(u64, u64, u64, u64, Vec<u64>, Option<u64>)>,
        /// `(vid, modid, flags, aliasee_vid, orig_name)`
        aliases: Vec<(u64, u64, u64, u64, Option<u64>)>,
        extra_summary_record: Option<(u64, Vec<u64>)>,
        extra_top_block_id: Option<u64>,
        extra_module_block_id: Option<u64>,
    }

    impl Default for SyntheticIndexSpec {
        fn default() -> Self {
            Self {
                module_version: Some(2),
                fs_version: 13,
                fs_flags: Some(0),
                block_counts: vec![12],
                use_wrapper: false,
                use_blockinfo_mst_abbrev: false,
                use_nested_blockinfo: false,
                strtab_blob: Some(Vec::new()),
                extra_strtab_op: false,
                identification_records: Vec::new(),
                modules: vec![
                    (0, "a.bc".into(), Some([1, 2, 3, 4, 5])),
                    (1, "b.bc".into(), Some([6, 7, 8, 9, 10])),
                ],
                value_guids: vec![
                    (1, 0x1111_2222_3333_4444),
                    (2, 0xaaaa_bbbb_cccc_dddd),
                    (3, 0x5555_6666_7777_8888),
                    (4, 0x9999_0000_1111_2222),
                    (5, 0xdead_beef_cafe_babe),
                ],
                functions: vec![(
                    true,
                    1,
                    0,
                    0x42,
                    15,
                    0x10,
                    0,
                    vec![2, 3, 4, 5],
                    1,
                    1,
                    vec![(2, 3), (3, 1)],
                    Some(0x7777),
                )],
                gvars: vec![(2, 1, 0x01, 0x07, vec![3, 4], Some(0x8888))],
                aliases: vec![(3, 1, 0x02, 2, None)],
                extra_summary_record: None,
                extra_top_block_id: None,
                extra_module_block_id: None,
            }
        }
    }

    fn encode_char6_byte(b: u8) -> u64 {
        match b {
            b'a'..=b'z' => u64::from(b - b'a'),
            b'A'..=b'Z' => u64::from(b - b'A' + 26),
            b'0'..=b'9' => u64::from(b - b'0' + 52),
            b'.' => 62,
            b'_' => 63,
            _ => panic!("not char6: {b}"),
        }
    }

    fn build_synthetic_bitcode(spec: &SyntheticIndexSpec) -> Vec<u8> {
        let mut w = BitWriter::new();

        if spec.use_blockinfo_mst_abbrev {
            let bi = w.enter_subblock(2, BLOCKINFO_BLOCK_ID, 4);
            w.write_unabbrev(4, BLOCKINFO_CODE_SETBID, &[MODULE_STRTAB_BLOCK_ID]);
            w.write_define_abbrev_vbr6_plus_blob(4, MST_CODE_ENTRY);
            w.end_block(4, bi);
        }

        if !spec.identification_records.is_empty() {
            let id_b = w.enter_subblock(2, IDENTIFICATION_BLOCK_ID, 4);
            for (code, ops) in &spec.identification_records {
                w.write_unabbrev(4, *code, ops);
            }
            w.end_block(4, id_b);
        }

        if let Some(extra_id) = spec.extra_top_block_id {
            let b = w.enter_subblock(2, extra_id, 4);
            w.end_block(4, b);
        }

        let mb = w.enter_subblock(2, MODULE_BLOCK_ID, 4);
        if let Some(ver) = spec.module_version {
            w.write_unabbrev(4, MODULE_CODE_VERSION, &[ver]);
        }
        if spec.use_nested_blockinfo {
            let bi = w.enter_subblock(4, BLOCKINFO_BLOCK_ID, 4);
            w.write_unabbrev(4, BLOCKINFO_CODE_SETBID, &[MODULE_STRTAB_BLOCK_ID]);
            w.write_define_abbrev_lit_fixed_array_char6(4, MST_CODE_ENTRY);
            w.end_block(4, bi);
        }
        if let Some(extra_mid) = spec.extra_module_block_id {
            let b = w.enter_subblock(4, extra_mid, 4);
            w.end_block(4, b);
        }

        let mst = w.enter_subblock(4, MODULE_STRTAB_BLOCK_ID, 4);
        let nested_abbrev_id = if spec.use_blockinfo_mst_abbrev { 5 } else { 4 };
        for (i, (modid, path, hash)) in spec.modules.iter().enumerate() {
            if spec.use_nested_blockinfo && i == 0 && path.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_') {
                // Abbrev: Literal(1), Fixed(8), Array, Char6
                w.write_bits(nested_abbrev_id, 4);
                w.write_bits(*modid, 8);
                w.write_vbr(path.len() as u64, 6);
                for b in path.bytes() {
                    w.write_bits(encode_char6_byte(b), 6);
                }
            } else if spec.use_blockinfo_mst_abbrev {
                // Abbrev ID 4: Literal(1), VBR(6), Blob
                w.write_bits(4, 4);
                w.write_vbr(*modid, 6);
                w.write_vbr(path.len() as u64, 6);
                w.align32();
                w.bytes.extend_from_slice(path.as_bytes());
                w.align32();
            } else {
                let mut ops = Vec::with_capacity(1 + path.len());
                ops.push(*modid);
                ops.extend(path.bytes().map(u64::from));
                w.write_unabbrev(4, MST_CODE_ENTRY, &ops);
            }
            if let Some(h) = hash {
                let ops: Vec<u64> = h.iter().map(|&x| u64::from(x)).collect();
                w.write_unabbrev(4, MST_CODE_HASH, &ops);
            }
        }
        w.end_block(4, mst);

        let gs = w.enter_subblock(4, GLOBALVAL_SUMMARY_BLOCK_ID, 5);
        w.write_unabbrev(5, FS_VERSION, &[spec.fs_version]);
        if let Some(flags) = spec.fs_flags {
            w.write_unabbrev(5, FS_FLAGS, &[flags]);
        }
        for &bc in &spec.block_counts {
            w.write_unabbrev(5, FS_BLOCK_COUNT, &[bc]);
        }
        for &(vid, guid) in &spec.value_guids {
            w.write_unabbrev(5, FS_VALUE_GUID, &[vid, guid >> 32, guid & 0xffff_ffff]);
        }
        for (
            is_profile,
            vid,
            modid,
            flags,
            inst_count,
            fun_flags,
            extra5,
            refs,
            num_ro,
            num_wo,
            calls,
            orig_name,
        ) in &spec.functions
        {
            let mut ops = vec![
                *vid,
                *modid,
                *flags,
                *inst_count,
                *fun_flags,
                *extra5,
                refs.len() as u64,
                *num_ro,
                *num_wo,
            ];
            ops.extend_from_slice(refs);
            for &(callee, hotness) in calls {
                ops.push(callee);
                if *is_profile {
                    ops.push(hotness);
                }
            }
            let code = if *is_profile {
                FS_COMBINED_PROFILE
            } else {
                FS_COMBINED
            };
            w.write_unabbrev(5, code, &ops);
            if let Some(orig) = orig_name {
                w.write_unabbrev(5, FS_COMBINED_ORIGINAL_NAME, &[*orig]);
            }
        }
        for (vid, modid, flags, gvar_flags, refs, orig_name) in &spec.gvars {
            let mut ops = vec![*vid, *modid, *flags, *gvar_flags];
            ops.extend_from_slice(refs);
            w.write_unabbrev(5, FS_COMBINED_GLOBALVAR_INIT_REFS, &ops);
            if let Some(orig) = orig_name {
                w.write_unabbrev(5, FS_COMBINED_ORIGINAL_NAME, &[*orig]);
            }
        }
        for (vid, modid, flags, aliasee, orig_name) in &spec.aliases {
            w.write_unabbrev(5, FS_COMBINED_ALIAS, &[*vid, *modid, *flags, *aliasee]);
            if let Some(orig) = orig_name {
                w.write_unabbrev(5, FS_COMBINED_ORIGINAL_NAME, &[*orig]);
            }
        }
        if let Some((code, ops)) = &spec.extra_summary_record {
            w.write_unabbrev(5, *code, ops);
        }
        w.end_block(5, gs);
        w.end_block(4, mb);

        if let Some(blob) = &spec.strtab_blob {
            let sb = w.enter_subblock(2, STRTAB_BLOCK_ID, 4);
            if spec.extra_strtab_op {
                w.write_unabbrev(4, STRTAB_BLOB, &[1]);
            } else {
                w.write_define_abbrev_lit_plus_blob(4, STRTAB_BLOB);
                w.write_bits(4, 4);
                w.write_vbr(blob.len() as u64, 6);
                w.align32();
                w.bytes.extend_from_slice(blob);
                w.align32();
            }
            w.end_block(4, sb);
        }

        let raw = w.finish();
        if spec.use_wrapper {
            let mut wrapped = Vec::with_capacity(20 + raw.len());
            wrapped.extend_from_slice(&BITCODE_WRAPPER_MAGIC);
            wrapped.extend_from_slice(&0u32.to_le_bytes()); // version
            wrapped.extend_from_slice(&20u32.to_le_bytes()); // offset
            wrapped.extend_from_slice(&(raw.len() as u32).to_le_bytes()); // size
            wrapped.extend_from_slice(&0u32.to_le_bytes()); // cpu
            wrapped.extend_from_slice(&raw);
            wrapped
        } else {
            raw
        }
    }

    #[test]
    fn canonical_digest_invariant_under_value_id_and_modid_and_order_permutations() {
        let base_spec = SyntheticIndexSpec::default();
        let base_bytes = build_synthetic_bitcode(&base_spec);
        let base_digest =
            compute_canonical_thinlto_index_digest(&base_bytes).expect("base bitcode must parse");

        // Permute ValueIDs (1<->5, 2<->4), swap ModuleIDs (0<->1), reorder VALUE_GUIDs,
        // reorder regular refs, reorder calls, reorder summaries, split FS_BLOCK_COUNT,
        // enable bitcode wrapper + BLOCKINFO blob/char6 abbreviations.
        let mut permuted = SyntheticIndexSpec {
            use_wrapper: true,
            use_blockinfo_mst_abbrev: true,
            use_nested_blockinfo: true,
            block_counts: vec![5, 7],
            modules: vec![
                (9, "b.bc".into(), Some([6, 7, 8, 9, 10])),
                (4, "a.bc".into(), Some([1, 2, 3, 4, 5])),
            ],
            value_guids: vec![
                (50, 0xaaaa_bbbb_cccc_dddd), // was 2
                (10, 0x9999_0000_1111_2222), // was 4
                (40, 0x5555_6666_7777_8888), // was 3
                (30, 0x1111_2222_3333_4444), // was 1
                (20, 0xdead_beef_cafe_babe), // was 5
            ],
            functions: vec![(
                true,
                30,
                4,
                0x42,
                15,
                0x10,
                0,
                vec![40, 50, 10, 20], // regular: {40, 50} (was {2, 3} reordered), ro: 10 (was 4), wo: 20 (was 5)
                1,
                1,
                vec![(40, 1), (50, 3)],
                Some(0x7777),
            )],
            gvars: vec![(50, 9, 0x01, 0x07, vec![10, 40], Some(0x8888))],
            aliases: vec![(40, 9, 0x02, 50, None)],
            ..base_spec.clone()
        };
        // Swap order of gvar and alias by also building with different bitcode wrapper padding
        let perm_bytes = build_synthetic_bitcode(&permuted);
        assert_ne!(blake3::hash(&base_bytes), blake3::hash(&perm_bytes));
        let perm_digest =
            compute_canonical_thinlto_index_digest(&perm_bytes).expect("permuted bitcode must parse");
        assert_eq!(base_digest, perm_digest);

        // Also test ValueID == 0 in FS_COMBINED_ALIAS when 0 is mapped vs unmapped:
        // Mapped ValueID 0 must resolve to its GUID!
        permuted.value_guids[0].0 = 0; // GUID 0xaaaa_bbbb_cccc_dddd mapped at ValueID 0
        permuted.functions[0].7[1] = 0;
        permuted.functions[0].10[1].0 = 0;
        permuted.gvars[0].0 = 0;
        permuted.aliases[0].3 = 0;
        let zero_vid_bytes = build_synthetic_bitcode(&permuted);
        let zero_vid_digest =
            compute_canonical_thinlto_index_digest(&zero_vid_bytes).expect("mapped vid 0 must parse");
        assert_eq!(base_digest, zero_vid_digest);
    }

    #[test]
    fn canonical_digest_diverges_on_every_semantic_change() {
        let base = SyntheticIndexSpec::default();
        let base_digest = compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&base))
            .expect("base parses");

        let mut cases: Vec<(&str, SyntheticIndexSpec)> = Vec::new();

        let mut s = base.clone();
        s.modules[0].2 = Some([1, 2, 3, 4, 99]);
        cases.push(("module_hash", s));

        let mut s = base.clone();
        s.modules[0].1 = "other.bc".into();
        cases.push(("module_path", s));

        let mut s = base.clone();
        s.functions[0].3 ^= 1;
        cases.push(("raw_flags", s));

        let mut s = base.clone();
        s.functions[0].4 += 1;
        cases.push(("inst_count", s));

        let mut s = base.clone();
        s.functions[0].5 ^= 1;
        cases.push(("raw_fun_flags", s));

        let mut s = base.clone();
        s.functions[0].6 = 1;
        cases.push(("extra_field_5", s));

        // Move one ref from regular to RO (same total refs, different RO count)
        let mut s = base.clone();
        s.functions[0].8 = 2;
        s.functions[0].9 = 0;
        cases.push(("ref_ro_wo_role", s));

        let mut s = base.clone();
        s.functions[0].10[0].1 += 1;
        cases.push(("call_hotness", s));

        let mut s = base.clone();
        s.functions[0].10[0].0 = 4;
        cases.push(("call_callee_guid", s));

        let mut s = base.clone();
        s.functions[0].11 = Some(0x9999);
        cases.push(("original_name", s));

        let mut s = base.clone();
        s.fs_flags = Some(1);
        cases.push(("fs_flags", s));

        let mut s = base.clone();
        s.block_counts = vec![13];
        cases.push(("fs_block_count", s));

        let mut s = base.clone();
        s.fs_version = 14;
        cases.push(("fs_version", s));

        let mut s = base.clone();
        s.module_version = Some(3);
        cases.push(("module_version", s));

        let mut s = base.clone();
        s.identification_records.push((1, vec![b'l' as u64, b'l' as u64]));
        cases.push(("identification_record", s));

        let mut s = base.clone();
        s.aliases[0].3 = 0; // unmapped vid 0 => aliasee_guid = None
        cases.push(("alias_none_vs_some", s));

        let mut s = base.clone();
        s.functions[0].0 = false; // FS_COMBINED (non-profile)
        s.functions[0].10 = vec![(2, 0), (3, 0)];
        cases.push(("fs_combined_vs_profile", s));

        for ver in [11u64, 12u64] {
            let mut s = base.clone();
            s.fs_version = ver;
            cases.push((if ver == 11 { "fs_version_11" } else { "fs_version_12" }, s));
        }

        for (label, spec) in cases {
            let d = compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&spec))
                .unwrap_or_else(|| panic!("{label} must parse"));
            assert_ne!(d, base_digest, "semantic change {label} must alter digest");
        }
    }

    #[test]
    fn canonical_digest_fails_open_on_unsupported_or_malformed_inputs() {
        let base = SyntheticIndexSpec::default();

        // Unsupported FS_VERSION (10 and 15)
        for v in [10u64, 15u64] {
            let mut s = base.clone();
            s.fs_version = v;
            assert_eq!(
                compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&s)),
                None,
                "FS_VERSION={v} must fail open"
            );
        }

        // Unknown record code (e.g., FS_TYPE_ID = 21)
        let mut s = base.clone();
        s.extra_summary_record = Some((21, vec![1, 2]));
        assert_eq!(
            compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&s)),
            None
        );

        // Unknown top-level block ID
        let mut s = base.clone();
        s.extra_top_block_id = Some(29);
        assert_eq!(
            compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&s)),
            None
        );

        // Unknown MODULE_BLOCK subblock ID
        let mut s = base.clone();
        s.extra_module_block_id = Some(14);
        assert_eq!(
            compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&s)),
            None
        );

        // Non-empty STRTAB_BLOCK blob
        let mut s = base.clone();
        s.strtab_blob = Some(b"hello".to_vec());
        assert_eq!(
            compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&s)),
            None
        );

        // Non-empty STRTAB_BLOCK ops
        let mut s = base.clone();
        s.extra_strtab_op = true;
        assert_eq!(
            compute_canonical_thinlto_index_digest(&build_synthetic_bitcode(&s)),
            None
        );

        // Truncated stream
        let valid = build_synthetic_bitcode(&base);
        for cut in [0, 3, 4, valid.len() - 4, valid.len() - 1] {
            assert_eq!(
                compute_canonical_thinlto_index_digest(&valid[..cut]),
                None,
                "truncated len {cut} must fail open"
            );
        }

        // Oversize slice
        let oversize = vec![0u8; MAX_CANONICAL_INDEX_BC_BYTES + 4];
        assert_eq!(compute_canonical_thinlto_index_digest(&oversize), None);

        // Nested BLOCKINFO inside MODULE_BLOCK must NOT leak to later top-level blocks
        let mut w = BitWriter::new();
        let mb = w.enter_subblock(2, MODULE_BLOCK_ID, 4);
        let bi = w.enter_subblock(4, BLOCKINFO_BLOCK_ID, 4);
        w.write_unabbrev(4, BLOCKINFO_CODE_SETBID, &[STRTAB_BLOCK_ID]);
        w.write_define_abbrev_lit_plus_blob(4, STRTAB_BLOB);
        w.end_block(4, bi);
        let mst = w.enter_subblock(4, MODULE_STRTAB_BLOCK_ID, 4);
        w.write_unabbrev(4, MST_CODE_ENTRY, &[0, b'a' as u64]);
        w.end_block(4, mst);
        let gs = w.enter_subblock(4, GLOBALVAL_SUMMARY_BLOCK_ID, 4);
        w.write_unabbrev(4, FS_VERSION, &[13]);
        w.end_block(4, gs);
        w.end_block(4, mb);
        // Top-level STRTAB_BLOCK tries to use abbrev ID 4 defined in MODULE_BLOCK's BLOCKINFO!
        let sb = w.enter_subblock(2, STRTAB_BLOCK_ID, 4);
        w.write_bits(4, 4);
        w.write_vbr(0, 6);
        w.align32();
        w.end_block(4, sb);
        assert_eq!(compute_canonical_thinlto_index_digest(&w.finish()), None);

        // Duplicate STRTAB_BLOCK at top level must fail open
        let write_minimal_module = |w: &mut BitWriter| {
            let mb = w.enter_subblock(2, MODULE_BLOCK_ID, 4);
            let mst = w.enter_subblock(4, MODULE_STRTAB_BLOCK_ID, 4);
            w.write_unabbrev(4, MST_CODE_ENTRY, &[0, b'a' as u64]);
            w.end_block(4, mst);
            let gs = w.enter_subblock(4, GLOBALVAL_SUMMARY_BLOCK_ID, 4);
            w.write_unabbrev(4, FS_VERSION, &[13]);
            w.end_block(4, gs);
            w.end_block(4, mb);
        };
        let mut w_dup_strtab = BitWriter::new();
        write_minimal_module(&mut w_dup_strtab);
        let sb1 = w_dup_strtab.enter_subblock(2, STRTAB_BLOCK_ID, 4);
        w_dup_strtab.end_block(4, sb1);
        assert!(
            compute_canonical_thinlto_index_digest(&w_dup_strtab.bytes).is_some(),
            "single empty STRTAB_BLOCK must succeed"
        );
        let sb2 = w_dup_strtab.enter_subblock(2, STRTAB_BLOCK_ID, 4);
        w_dup_strtab.end_block(4, sb2);
        assert_eq!(
            compute_canonical_thinlto_index_digest(&w_dup_strtab.finish()),
            None,
            "duplicate STRTAB_BLOCK must fail open"
        );

        // Excessive BLOCKINFO blocks (> MAX_BLOCKS) must fail open (both top-level and inside MODULE_BLOCK)
        let mut w_many_blocks = BitWriter::new();
        // Top-level BLOCKINFO blocks + 3 blocks in write_minimal_module exceeds MAX_BLOCKS
        for _ in 0..=(MAX_BLOCKS - 3) {
            let bi = w_many_blocks.enter_subblock(2, BLOCKINFO_BLOCK_ID, 4);
            w_many_blocks.end_block(4, bi);
        }
        write_minimal_module(&mut w_many_blocks);
        assert_eq!(
            compute_canonical_thinlto_index_digest(&w_many_blocks.finish()),
            None,
            "exceeding MAX_BLOCKS via BLOCKINFO must fail open"
        );

        let mut w_many_nested_blocks = BitWriter::new();
        let mb = w_many_nested_blocks.enter_subblock(2, MODULE_BLOCK_ID, 4);
        for _ in 0..=(MAX_BLOCKS - 3) {
            let bi = w_many_nested_blocks.enter_subblock(4, BLOCKINFO_BLOCK_ID, 4);
            w_many_nested_blocks.end_block(4, bi);
        }
        let mst = w_many_nested_blocks.enter_subblock(4, MODULE_STRTAB_BLOCK_ID, 4);
        w_many_nested_blocks.write_unabbrev(4, MST_CODE_ENTRY, &[0, b'a' as u64]);
        w_many_nested_blocks.end_block(4, mst);
        let gs = w_many_nested_blocks.enter_subblock(4, GLOBALVAL_SUMMARY_BLOCK_ID, 4);
        w_many_nested_blocks.write_unabbrev(4, FS_VERSION, &[13]);
        w_many_nested_blocks.end_block(4, gs);
        w_many_nested_blocks.end_block(4, mb);
        assert_eq!(
            compute_canonical_thinlto_index_digest(&w_many_nested_blocks.finish()),
            None,
            "exceeding MAX_BLOCKS via nested BLOCKINFO inside MODULE_BLOCK must fail open"
        );

        // Global BLOCKINFO abbrev cap across distinct bid's: MAX_ABBREVS passes, MAX_ABBREVS + 1 fails open
        let build_blockinfo_abbrevs = |count_a: usize, count_b: usize| -> Vec<u8> {
            let mut w = BitWriter::new();
            let bi = w.enter_subblock(2, BLOCKINFO_BLOCK_ID, 4);
            w.write_unabbrev(4, BLOCKINFO_CODE_SETBID, &[100]);
            for _ in 0..count_a {
                w.write_define_abbrev_lit_plus_blob(4, 1);
            }
            w.write_unabbrev(4, BLOCKINFO_CODE_SETBID, &[101]);
            for _ in 0..count_b {
                w.write_define_abbrev_lit_plus_blob(4, 1);
            }
            w.end_block(4, bi);
            write_minimal_module(&mut w);
            w.finish()
        };
        assert!(
            compute_canonical_thinlto_index_digest(&build_blockinfo_abbrevs(
                MAX_ABBREVS / 2,
                MAX_ABBREVS - MAX_ABBREVS / 2,
            ))
            .is_some(),
            "exactly MAX_ABBREVS across distinct bids must succeed"
        );
        assert_eq!(
            compute_canonical_thinlto_index_digest(&build_blockinfo_abbrevs(
                MAX_ABBREVS / 2 + 1,
                MAX_ABBREVS - MAX_ABBREVS / 2,
            )),
            None,
            "exceeding MAX_ABBREVS across distinct bids must fail open"
        );
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn real_rust_lld_canonical_digest_invariant_across_unimported_filename_permutations() {
        use std::process::Command;

        let Ok(sysroot_out) = Command::new("rustc").arg("--print").arg("sysroot").output() else {
            return;
        };
        let Ok(vv_out) = Command::new("rustc").arg("-vV").output() else {
            return;
        };
        if !sysroot_out.status.success() || !vv_out.status.success() {
            return;
        }
        let sysroot = String::from_utf8_lossy(&sysroot_out.stdout).trim().to_string();
        let host = String::from_utf8_lossy(&vv_out.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("host: "))
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if sysroot.is_empty() || host.is_empty() {
            return;
        }
        let rust_lld = std::path::PathBuf::from(&sysroot)
            .join("lib/rustlib")
            .join(&host)
            .join("bin/rust-lld");
        if !rust_lld.is_file() {
            return;
        }

        let tmp = tempfile::tempdir().expect("create tempdir");
        let dep_rs = tmp.path().join("dep.rs");
        let app_rs = tmp.path().join("app.rs");
        let extra_rs = tmp.path().join("extra.rs");

        std::fs::write(
            &dep_rs,
            r#"#![no_std]
#[unsafe(no_mangle)]
pub extern "C" fn dep_add(a: i32, b: i32) -> i32 {
    a.wrapping_add(b).wrapping_mul(3)
}

#[unsafe(no_mangle)]
pub extern "C" fn dep_sub(a: i32, b: i32) -> i32 {
    a.wrapping_sub(b).wrapping_mul(7)
}

#[unsafe(no_mangle)]
pub static DEP_CONST: i32 = 42;
"#,
        )
        .unwrap();

        std::fs::write(
            &app_rs,
            r#"#![no_std]
unsafe extern "C" {
    fn dep_add(a: i32, b: i32) -> i32;
    fn dep_sub(a: i32, b: i32) -> i32;
    static DEP_CONST: i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn app_entry(x: i32) -> i32 {
    unsafe { dep_add(x, DEP_CONST) + dep_sub(x, 1) }
}
"#,
        )
        .unwrap();

        std::fs::write(
            &extra_rs,
            r#"#![no_std]
#[unsafe(no_mangle)]
pub extern "C" fn unrelated_export(x: i32) -> i32 {
    x.wrapping_mul(19) ^ 0x55aa
}
"#,
        )
        .unwrap();

        let dep_bc = tmp.path().join("dep.bc");
        let app_bc = tmp.path().join("app.bc");
        let extra_base_bc = tmp.path().join("extra_base.bc");

        for (src, out) in [
            (&dep_rs, &dep_bc),
            (&app_rs, &app_bc),
            (&extra_rs, &extra_base_bc),
        ] {
            let st = Command::new("rustc")
                .args([
                    "--crate-type=lib",
                    "--emit=obj",
                    "-C",
                    "opt-level=2",
                    "-C",
                    "linker-plugin-lto",
                ])
                .arg(src)
                .arg("-o")
                .arg(out)
                .status()
                .expect("spawn rustc");
            assert!(st.success(), "rustc failed on {}", src.display());
        }

        let mut dep_canon_digests = Vec::new();
        let mut app_canon_digests = Vec::new();
        let mut dep_raw_digests = Vec::new();
        let mut app_raw_digests = Vec::new();

        for i in 0..10u8 {
            let run_dir = tmp.path().join(format!("run_{i}"));
            std::fs::create_dir_all(&run_dir).unwrap();
            let dep_rel = "000000000000000000000000000000000000000000000000000000000000000a.bc";
            let app_rel = "000000000000000000000000000000000000000000000000000000000000000b.bc";
            // Vary the 64-hex filename of the completely unimported module
            let extra_name = blake3::hash(&[i, b'u', b'n', b'r', b'e', b'l', b'a', b't', b'e', b'd'])
                .to_hex()
                .to_string();
            let extra_rel = format!("{extra_name}.bc");
            let r_dep = run_dir.join(dep_rel);
            let r_app = run_dir.join(app_rel);
            let r_extra = run_dir.join(&extra_rel);
            std::fs::copy(&dep_bc, &r_dep).unwrap();
            std::fs::copy(&app_bc, &r_app).unwrap();
            std::fs::copy(&extra_base_bc, &r_extra).unwrap();

            let out = Command::new(&rust_lld)
                .current_dir(&run_dir)
                .args(["-flavor", "gnu", "--shared"])
                .arg("--thinlto-index-only=index.rsp")
                .arg("--thinlto-emit-imports-files")
                .arg("-o")
                .arg("out.so")
                .arg(dep_rel)
                .arg(app_rel)
                .arg(&extra_rel)
                .output()
                .expect("spawn rust-lld");
            assert!(
                out.status.success(),
                "rust-lld failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );

            let dep_idx = std::fs::read(format!("{}.thinlto.bc", r_dep.display())).unwrap();
            let app_idx = std::fs::read(format!("{}.thinlto.bc", r_app.display())).unwrap();
            dep_raw_digests.push(blake3::hash(&dep_idx).to_hex().to_string());
            app_raw_digests.push(blake3::hash(&app_idx).to_hex().to_string());

            let dep_canon = compute_canonical_thinlto_index_digest(&dep_idx)
                .expect("real rust-lld dep.thinlto.bc must parse");
            let app_canon = compute_canonical_thinlto_index_digest(&app_idx)
                .expect("real rust-lld app.thinlto.bc must parse");
            assert_eq!(dep_canon.len(), 64);
            assert_eq!(app_canon.len(), 64);

            dep_canon_digests.push(dep_canon);
            app_canon_digests.push(app_canon);
        }

        for d in &dep_canon_digests[1..] {
            assert_eq!(d, &dep_canon_digests[0], "dep canonical digest must be identical across all 10 runs");
        }
        for d in &app_canon_digests[1..] {
            assert_eq!(d, &app_canon_digests[0], "app canonical digest must be identical across all 10 runs");
        }
        assert_ne!(dep_canon_digests[0], app_canon_digests[0]);
        // At least check that raw digests exist (in real runs LLVM ValueID/StringMap often differs)
        assert_eq!(dep_raw_digests.len(), 10);
        assert_eq!(app_raw_digests.len(), 10);
    }
}
