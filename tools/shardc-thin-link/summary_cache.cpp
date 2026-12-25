#include "summary_cache.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/IR/GlobalObject.h"
#include "llvm/Support/Casting.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/ErrorOr.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/xxhash.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <limits>
#include <memory>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace shardc {

namespace {

constexpr char kCacheMagic[8] = {'S', 'C', 'T', 'L', 'C', '3', '\0', '\0'};
constexpr size_t kHeaderSize = 16; // 8-byte magic + 8-byte payload xxh3_64bits

constexpr uint32_t kMaxComdatCount = 1000000;
constexpr uint32_t kMaxSymCount = 5000000;
constexpr uint32_t kMaxSummaryEntryCount = 5000000;
constexpr uint32_t kMaxEdgesPerSummary = 5000000;
constexpr uint8_t kMaxStrength = 3;
constexpr uint8_t kMaxVisibility = 2;
constexpr uint8_t kMaxLinkage =
    static_cast<uint8_t>(llvm::GlobalValue::CommonLinkage);
constexpr uint8_t kMaxImportType = 1;
constexpr uint8_t kMaxHotness =
    static_cast<uint8_t>(llvm::CalleeInfo::HotnessType::Critical);
constexpr uint8_t kMaxAccessSpecifier = 2;
constexpr uint8_t kMaxVCallVisibility = 2;

constexpr uint8_t kFlagIrNameEmpty = 1u << 0;
constexpr uint8_t kFlagIsUndefined = 1u << 1;
constexpr uint8_t kFlagIsUsed = 1u << 2;
constexpr uint8_t kFlagIsLibcall = 1u << 3;
constexpr uint8_t kValidFlagsMask =
    kFlagIrNameEmpty | kFlagIsUndefined | kFlagIsUsed | kFlagIsLibcall;

constexpr uint8_t kGvFlagNotEligibleToImport = 1u << 0;
constexpr uint8_t kGvFlagLive = 1u << 1;
constexpr uint8_t kGvFlagDSOLocal = 1u << 2;
constexpr uint8_t kGvFlagCanAutoHide = 1u << 3;
constexpr uint8_t kGvFlagNoRenameOnPromotion = 1u << 4;
constexpr uint8_t kValidGvBoolFlagsMask =
    kGvFlagNotEligibleToImport | kGvFlagLive | kGvFlagDSOLocal |
    kGvFlagCanAutoHide | kGvFlagNoRenameOnPromotion;

constexpr uint16_t kValidFuncFlagsMask = 0x3ffu;
constexpr uint8_t kValidGVarFlagsMask = 0x1fu;
constexpr uint64_t kMaxIndexFlags = 0x2ffu;

constexpr uint8_t kSummaryKindAlias = 0;
constexpr uint8_t kSummaryKindFunction = 1;
constexpr uint8_t kSummaryKindGlobalVar = 2;

std::atomic<uint64_t> g_tmp_seq{0};

std::string normalize_cache_dir(const std::string &dir) {
  std::string out = dir;
  while (out.size() > 1 && out.back() == '/') {
    out.pop_back();
  }
  return out;
}

std::string make_cache_prefix(const std::string &norm_dir) {
  if (norm_dir == "/") {
    return "/";
  }
  return norm_dir + "/";
}

class BufferReader {
public:
  BufferReader(const char *data, size_t size, size_t offset)
      : data_(data), size_(size), pos_(offset) {}

  bool at_end() const { return pos_ == size_; }
  size_t remaining() const { return size_ - pos_; }

  bool read_u8(uint8_t &out) {
    if (remaining() < 1) {
      return false;
    }
    out = static_cast<uint8_t>(data_[pos_]);
    pos_ += 1;
    return true;
  }

  bool read_u16(uint16_t &out) {
    if (remaining() < 2) {
      return false;
    }
    out = llvm::support::endian::read16le(data_ + pos_);
    pos_ += 2;
    return true;
  }

  bool read_u32(uint32_t &out) {
    if (remaining() < 4) {
      return false;
    }
    out = llvm::support::endian::read32le(data_ + pos_);
    pos_ += 4;
    return true;
  }

  bool read_i32(int32_t &out) {
    uint32_t raw = 0;
    if (!read_u32(raw)) {
      return false;
    }
    out = static_cast<int32_t>(raw);
    return true;
  }

  bool read_u64(uint64_t &out) {
    if (remaining() < 8) {
      return false;
    }
    out = llvm::support::endian::read64le(data_ + pos_);
    pos_ += 8;
    return true;
  }

  bool read_bytes_ref(llvm::StringRef &out) {
    uint32_t len = 0;
    if (!read_u32(len)) {
      return false;
    }
    if (static_cast<size_t>(len) > remaining()) {
      return false;
    }
    out = llvm::StringRef(data_ + pos_, len);
    pos_ += len;
    return true;
  }

  bool read_string(std::string &out) {
    llvm::StringRef ref;
    if (!read_bytes_ref(ref)) {
      return false;
    }
    out.assign(ref.data(), ref.size());
    return true;
  }

private:
  const char *data_;
  size_t size_;
  size_t pos_;
};

void append_u8(std::string &buf, uint8_t v) {
  buf.push_back(static_cast<char>(v));
}

void append_u16(std::string &buf, uint16_t v) {
  char tmp[2];
  llvm::support::endian::write16le(tmp, v);
  buf.append(tmp, sizeof(tmp));
}

void append_u32(std::string &buf, uint32_t v) {
  char tmp[4];
  llvm::support::endian::write32le(tmp, v);
  buf.append(tmp, sizeof(tmp));
}

void append_i32(std::string &buf, int32_t v) {
  append_u32(buf, static_cast<uint32_t>(v));
}

void append_u64(std::string &buf, uint64_t v) {
  char tmp[8];
  llvm::support::endian::write64le(tmp, v);
  buf.append(tmp, sizeof(tmp));
}

bool append_bytes(std::string &buf, llvm::StringRef bytes) {
  if (bytes.size() > std::numeric_limits<uint32_t>::max()) {
    return false;
  }
  append_u32(buf, static_cast<uint32_t>(bytes.size()));
  buf.append(bytes.data(), bytes.size());
  return true;
}

uint16_t pack_func_flags(const llvm::FunctionSummary::FFlags &ff) {
  uint16_t bits = 0;
  if (ff.ReadNone)
    bits |= 1u << 0;
  if (ff.ReadOnly)
    bits |= 1u << 1;
  if (ff.NoRecurse)
    bits |= 1u << 2;
  if (ff.ReturnDoesNotAlias)
    bits |= 1u << 3;
  if (ff.NoInline)
    bits |= 1u << 4;
  if (ff.AlwaysInline)
    bits |= 1u << 5;
  if (ff.NoUnwind)
    bits |= 1u << 6;
  if (ff.MayThrow)
    bits |= 1u << 7;
  if (ff.HasUnknownCall)
    bits |= 1u << 8;
  if (ff.MustBeUnreachable)
    bits |= 1u << 9;
  return bits;
}

llvm::FunctionSummary::FFlags unpack_func_flags(uint16_t bits) {
  llvm::FunctionSummary::FFlags ff{};
  ff.ReadNone = (bits & (1u << 0)) != 0;
  ff.ReadOnly = (bits & (1u << 1)) != 0;
  ff.NoRecurse = (bits & (1u << 2)) != 0;
  ff.ReturnDoesNotAlias = (bits & (1u << 3)) != 0;
  ff.NoInline = (bits & (1u << 4)) != 0;
  ff.AlwaysInline = (bits & (1u << 5)) != 0;
  ff.NoUnwind = (bits & (1u << 6)) != 0;
  ff.MayThrow = (bits & (1u << 7)) != 0;
  ff.HasUnknownCall = (bits & (1u << 8)) != 0;
  ff.MustBeUnreachable = (bits & (1u << 9)) != 0;
  return ff;
}

uint8_t pack_gv_bool_flags(const llvm::GlobalValueSummary &s) {
  uint8_t flags = 0;
  if (s.notEligibleToImport())
    flags |= kGvFlagNotEligibleToImport;
  if (s.isLive())
    flags |= kGvFlagLive;
  if (s.isDSOLocal())
    flags |= kGvFlagDSOLocal;
  if (s.canAutoHide())
    flags |= kGvFlagCanAutoHide;
  if (s.noRenameOnPromotion())
    flags |= kGvFlagNoRenameOnPromotion;
  return flags;
}

llvm::GlobalValueSummary::GVFlags make_gv_flags(const CachedSummaryEntry &e) {
  return llvm::GlobalValueSummary::GVFlags(
      static_cast<llvm::GlobalValue::LinkageTypes>(e.linkage),
      static_cast<llvm::GlobalValue::VisibilityTypes>(e.visibility),
      (e.gv_bool_flags & kGvFlagNotEligibleToImport) != 0,
      (e.gv_bool_flags & kGvFlagLive) != 0,
      (e.gv_bool_flags & kGvFlagDSOLocal) != 0,
      (e.gv_bool_flags & kGvFlagCanAutoHide) != 0,
      static_cast<llvm::GlobalValueSummary::ImportKind>(e.import_type),
      (e.gv_bool_flags & kGvFlagNoRenameOnPromotion) != 0);
}

void collect_refs(llvm::ArrayRef<llvm::ValueInfo> in_refs,
                  std::vector<CachedRefEdge> &out_refs) {
  out_refs.reserve(in_refs.size());
  for (const llvm::ValueInfo &r : in_refs) {
    CachedRefEdge edge;
    edge.guid = r.getGUID();
    if (r.isReadOnly()) {
      edge.access_specifier = 1;
    } else if (r.isWriteOnly()) {
      edge.access_specifier = 2;
    } else {
      edge.access_specifier = 0;
    }
    out_refs.push_back(edge);
  }
}

bool read_ref_edges(BufferReader &reader, std::vector<CachedRefEdge> &out) {
  uint32_t ref_count = 0;
  if (!reader.read_u32(ref_count) || ref_count > kMaxEdgesPerSummary) {
    return false;
  }
  if (static_cast<size_t>(ref_count) * 9 > reader.remaining()) {
    return false;
  }
  out.reserve(ref_count);
  for (uint32_t i = 0; i < ref_count; ++i) {
    CachedRefEdge re;
    if (!reader.read_u64(re.guid) || !reader.read_u8(re.access_specifier) ||
        re.access_specifier > kMaxAccessSpecifier) {
      return false;
    }
    out.push_back(re);
  }
  return true;
}

} // namespace

bool extract_cached_summary_module(const llvm::ModuleSummaryIndex &single_idx,
                                   const std::string &canonical_path,
                                   CachedSummaryModule &out) {
  if (!single_idx.cfiFunctionDefs().empty() ||
      !single_idx.cfiFunctionDecls().empty() ||
      !single_idx.typeIds().empty() ||
      !single_idx.typeIdCompatibleVtableMap().empty() ||
      !single_idx.stackIds().empty() ||
      single_idx.getBlockCount() != 0) {
    return false;
  }

  const auto &mod_paths = single_idx.modulePaths();
  auto mod_it = mod_paths.find(canonical_path);
  if (mod_it == mod_paths.end()) {
    return false;
  }

  CachedSummaryModule local;
  local.module_hash = mod_it->second;
  local.index_flags = single_idx.getFlags();

  for (const auto &kv : single_idx) {
    const llvm::GlobalValue::GUID guid = kv.first;
    for (const std::unique_ptr<llvm::GlobalValueSummary> &s_ptr :
         kv.second.getSummaryList()) {
      const llvm::GlobalValueSummary *s = s_ptr.get();
      if (!s || s->modulePath() != canonical_path || s->wasPromoted()) {
        return false;
      }

      CachedSummaryEntry entry;
      entry.guid = guid;
      entry.original_name = s->getOriginalName();
      entry.linkage = static_cast<uint8_t>(s->linkage());
      entry.visibility = static_cast<uint8_t>(s->getVisibility());
      entry.import_type = static_cast<uint8_t>(s->importType());
      entry.gv_bool_flags = pack_gv_bool_flags(*s);

      if (const auto *fs = llvm::dyn_cast<llvm::FunctionSummary>(s)) {
        if (!fs->type_tests().empty() ||
            !fs->type_test_assume_vcalls().empty() ||
            !fs->type_checked_load_vcalls().empty() ||
            !fs->type_test_assume_const_vcalls().empty() ||
            !fs->type_checked_load_const_vcalls().empty() ||
            !fs->paramAccesses().empty() || !fs->callsites().empty() ||
            !fs->allocs().empty()) {
          return false;
        }
        entry.kind = kSummaryKindFunction;
        entry.inst_count = static_cast<uint32_t>(fs->instCount());
        entry.func_flags = pack_func_flags(fs->fflags());
        entry.calls.reserve(fs->calls().size());
        for (const llvm::FunctionSummary::EdgeTy &ce : fs->calls()) {
          CachedCallEdge edge;
          edge.callee_guid = ce.first.getGUID();
          edge.hotness = static_cast<uint8_t>(ce.second.getHotness());
          edge.has_tail_call = ce.second.hasTailCall();
          entry.calls.push_back(edge);
        }
        collect_refs(fs->refs(), entry.refs);
      } else if (const auto *gvs = llvm::dyn_cast<llvm::GlobalVarSummary>(s)) {
        if (!gvs->vTableFuncs().empty()) {
          return false;
        }
        entry.kind = kSummaryKindGlobalVar;
        if (gvs->maybeReadOnly())
          entry.gvar_flags |= 1u << 0;
        if (gvs->maybeWriteOnly())
          entry.gvar_flags |= 1u << 1;
        if (gvs->isConstant())
          entry.gvar_flags |= 1u << 2;
        entry.gvar_flags |=
            (static_cast<uint8_t>(gvs->getVCallVisibility()) & 0x3u) << 3;
        collect_refs(gvs->refs(), entry.refs);
      } else if (const auto *as = llvm::dyn_cast<llvm::AliasSummary>(s)) {
        if (!as->hasAliasee() ||
            llvm::isa<llvm::AliasSummary>(&as->getAliasee())) {
          return false;
        }
        entry.kind = kSummaryKindAlias;
        entry.aliasee_guid = as->getAliaseeGUID();
      } else {
        return false;
      }

      local.entries.push_back(std::move(entry));
    }
  }

  out = std::move(local);
  return true;
}

bool validate_cached_summary_module(const CachedSummaryModule &cached) {
  bool has_alias = false;
  for (const CachedSummaryEntry &entry : cached.entries) {
    if (entry.kind != kSummaryKindAlias &&
        entry.kind != kSummaryKindFunction &&
        entry.kind != kSummaryKindGlobalVar) {
      return false;
    }
    if (entry.kind == kSummaryKindAlias) {
      has_alias = true;
    }
  }
  if (!has_alias) {
    return true;
  }
  llvm::DenseSet<llvm::GlobalValue::GUID> non_alias_guids;
  non_alias_guids.reserve(cached.entries.size());
  for (const CachedSummaryEntry &entry : cached.entries) {
    if (entry.kind == kSummaryKindFunction ||
        entry.kind == kSummaryKindGlobalVar) {
      non_alias_guids.insert(entry.guid);
    }
  }
  for (const CachedSummaryEntry &entry : cached.entries) {
    if (entry.kind == kSummaryKindAlias &&
        non_alias_guids.count(entry.aliasee_guid) == 0) {
      return false;
    }
  }
  return true;
}

void collect_cached_summary_guids(
    const CachedSummaryModule &cached,
    std::vector<llvm::GlobalValue::GUID> &out_guids) {
  out_guids.reserve(out_guids.size() + cached.entries.size() * 2 + 16);
  for (const CachedSummaryEntry &entry : cached.entries) {
    out_guids.push_back(entry.guid);
    for (const CachedRefEdge &re : entry.refs) {
      out_guids.push_back(re.guid);
    }
    for (const CachedCallEdge &ce : entry.calls) {
      out_guids.push_back(ce.callee_guid);
    }
    if (entry.kind == kSummaryKindAlias) {
      out_guids.push_back(entry.aliasee_guid);
    }
  }
}

bool build_cached_summary_module_parallel(
    const CachedSummaryModule &cached,
    const llvm::DenseMap<llvm::GlobalValue::GUID, llvm::ValueInfo> &shared_vi_map,
    BuiltCachedSummaryModule &out) {
  out.entries.clear();
  out.defined_summaries.clear();
  out.entries.reserve(cached.entries.size());
  out.defined_summaries.reserve(cached.entries.size());

  auto fail = [&]() {
    out.entries.clear();
    out.defined_summaries.clear();
    return false;
  };

  auto lookup_vi = [&](llvm::GlobalValue::GUID g, llvm::ValueInfo &vi_out) {
    auto it = shared_vi_map.find(g);
    if (it == shared_vi_map.end()) {
      return false;
    }
    vi_out = it->second;
    return true;
  };

  auto build_refs = [&](const std::vector<CachedRefEdge> &cached_refs,
                        llvm::SmallVector<llvm::ValueInfo, 0> &out_refs) {
    out_refs.clear();
    out_refs.reserve(cached_refs.size());
    for (const CachedRefEdge &re : cached_refs) {
      llvm::ValueInfo rvi;
      if (!lookup_vi(re.guid, rvi)) {
        return false;
      }
      if (re.access_specifier == 1) {
        rvi.setReadOnly();
      } else if (re.access_specifier == 2) {
        rvi.setWriteOnly();
      }
      out_refs.push_back(rvi);
    }
    return true;
  };

  bool has_alias = false;
  for (const CachedSummaryEntry &entry : cached.entries) {
    if (entry.kind == kSummaryKindAlias) {
      has_alias = true;
      continue;
    }
    if (entry.kind != kSummaryKindFunction &&
        entry.kind != kSummaryKindGlobalVar) {
      return fail();
    }

    llvm::ValueInfo vi;
    if (!lookup_vi(entry.guid, vi)) {
      return fail();
    }
    llvm::GlobalValueSummary::GVFlags gv_flags = make_gv_flags(entry);

    std::unique_ptr<llvm::GlobalValueSummary> summary;
    if (entry.kind == kSummaryKindFunction) {
      llvm::SmallVector<llvm::ValueInfo, 0> refs;
      if (!build_refs(entry.refs, refs)) {
        return fail();
      }
      llvm::SmallVector<llvm::FunctionSummary::EdgeTy, 0> edges;
      edges.reserve(entry.calls.size());
      for (const CachedCallEdge &ce : entry.calls) {
        llvm::ValueInfo cvi;
        if (!lookup_vi(ce.callee_guid, cvi)) {
          return fail();
        }
        llvm::CalleeInfo ci(
            static_cast<llvm::CalleeInfo::HotnessType>(ce.hotness),
            ce.has_tail_call);
        edges.emplace_back(cvi, ci);
      }

      summary = std::make_unique<llvm::FunctionSummary>(
          gv_flags, entry.inst_count, unpack_func_flags(entry.func_flags),
          std::move(refs), std::move(edges),
          std::vector<llvm::GlobalValue::GUID>(),
          std::vector<llvm::FunctionSummary::VFuncId>(),
          std::vector<llvm::FunctionSummary::VFuncId>(),
          std::vector<llvm::FunctionSummary::ConstVCall>(),
          std::vector<llvm::FunctionSummary::ConstVCall>(),
          std::vector<llvm::FunctionSummary::ParamAccess>(),
          std::vector<llvm::CallsiteInfo>(), std::vector<llvm::AllocInfo>());
    } else {
      llvm::GlobalVarSummary::GVarFlags gvf(
          (entry.gvar_flags & (1u << 0)) != 0,
          (entry.gvar_flags & (1u << 1)) != 0,
          (entry.gvar_flags & (1u << 2)) != 0,
          static_cast<llvm::GlobalObject::VCallVisibility>(
              (entry.gvar_flags >> 3) & 0x3u));
      llvm::SmallVector<llvm::ValueInfo, 0> refs;
      if (!build_refs(entry.refs, refs)) {
        return fail();
      }
      summary = std::make_unique<llvm::GlobalVarSummary>(
          gv_flags, gvf, std::move(refs));
    }

    summary->setOriginalName(entry.original_name);
    out.defined_summaries[entry.guid] = summary.get();
    out.entries.push_back({vi, std::move(summary)});
  }

  if (has_alias) {
    std::vector<std::pair<llvm::GlobalValue::GUID, llvm::GlobalValueSummary *>>
        alias_defined;
    for (const CachedSummaryEntry &entry : cached.entries) {
      if (entry.kind != kSummaryKindAlias) {
        continue;
      }
      llvm::ValueInfo aliasee_vi;
      if (!lookup_vi(entry.aliasee_guid, aliasee_vi)) {
        return fail();
      }
      auto aliasee_it = out.defined_summaries.find(entry.aliasee_guid);
      if (aliasee_it == out.defined_summaries.end()) {
        return fail();
      }
      llvm::ValueInfo vi;
      if (!lookup_vi(entry.guid, vi)) {
        return fail();
      }
      auto as = std::make_unique<llvm::AliasSummary>(make_gv_flags(entry));
      as->setAliasee(aliasee_vi, aliasee_it->second);
      as->setOriginalName(entry.original_name);
      alias_defined.emplace_back(entry.guid, as.get());
      out.entries.push_back({vi, std::move(as)});
    }
    for (const auto &kv : alias_defined) {
      out.defined_summaries[kv.first] = kv.second;
    }
  }

  return true;
}

void commit_built_cached_summary_module(
    BuiltCachedSummaryModule &built,
    llvm::StringRef mod_path,
    llvm::ModuleSummaryIndex &combined_index,
    llvm::GVSummaryMapTy *out_defined_summaries) {
  for (BuiltCachedSummaryEntry &item : built.entries) {
    item.summary->setModulePath(mod_path);
    combined_index.addGlobalValueSummary(item.vi, std::move(item.summary));
  }
  if (out_defined_summaries) {
    *out_defined_summaries = std::move(built.defined_summaries);
  }
}

bool is_valid_blake3_hex(const std::string &digest) {
  if (digest.size() != 64) {
    return false;
  }
  for (char c : digest) {
    const bool is_digit = (c >= '0' && c <= '9');
    const bool is_lower_hex = (c >= 'a' && c <= 'f');
    if (!is_digit && !is_lower_hex) {
      return false;
    }
  }
  return true;
}

bool try_load_summary_cache_entry(const std::string &cache_dir,
                                  const std::string &blake3_digest,
                                  const std::string &expected_canonical_path,
                                  const std::string &expected_manifest_triple,
                                  CachedBitcodeData &out) {
  if (cache_dir.empty() || !is_valid_blake3_hex(blake3_digest)) {
    return false;
  }

  const std::string norm_dir = normalize_cache_dir(cache_dir);
  const std::string entry_path =
      make_cache_prefix(norm_dir) + blake3_digest + ".tlcache";

  llvm::ErrorOr<std::unique_ptr<llvm::MemoryBuffer>> buf_or_err =
      llvm::MemoryBuffer::getFile(entry_path, /*IsText=*/false,
                                  /*RequiresNullTerminator=*/false);
  if (!buf_or_err) {
    return false;
  }

  const llvm::MemoryBuffer &buf = **buf_or_err;
  const char *raw = buf.getBufferStart();
  const size_t size = buf.getBufferSize();
  if (size < kHeaderSize) {
    return false;
  }

  if (std::memcmp(raw, kCacheMagic, sizeof(kCacheMagic)) != 0) {
    return false;
  }

  const uint64_t expected_hash = llvm::support::endian::read64le(raw + 8);
  const uint64_t actual_hash = llvm::xxh3_64bits(
      reinterpret_cast<const uint8_t *>(raw + kHeaderSize),
      size - kHeaderSize);
  if (expected_hash != actual_hash) {
    return false;
  }

  BufferReader reader(raw, size, kHeaderSize);

  llvm::StringRef llvm_version;
  if (!reader.read_bytes_ref(llvm_version) ||
      llvm_version != LLVM_VERSION_STRING) {
    return false;
  }

  llvm::StringRef canonical_path;
  if (!reader.read_bytes_ref(canonical_path) ||
      canonical_path != expected_canonical_path) {
    return false;
  }

  llvm::StringRef loaded_effective_triple;
  if (!reader.read_bytes_ref(loaded_effective_triple)) {
    return false;
  }

  CachedBitcodeData local;
  if (!reader.read_string(local.target_triple)) {
    return false;
  }

  const std::string &expected_effective_triple =
      expected_manifest_triple.empty() ? local.target_triple
                                       : expected_manifest_triple;
  if (loaded_effective_triple != expected_effective_triple) {
    return false;
  }

  uint32_t comdat_count = 0;
  if (!reader.read_u32(comdat_count) || comdat_count > kMaxComdatCount) {
    return false;
  }
  if (static_cast<size_t>(comdat_count) * 5 > reader.remaining()) {
    return false;
  }
  local.comdat_groups.reserve(comdat_count);
  for (uint32_t i = 0; i < comdat_count; ++i) {
    CachedComdatGroup grp;
    if (!reader.read_string(grp.name)) {
      return false;
    }
    uint8_t no_dedup = 0;
    if (!reader.read_u8(no_dedup) || no_dedup > 1) {
      return false;
    }
    grp.no_deduplicate = (no_dedup != 0);
    local.comdat_groups.push_back(std::move(grp));
  }

  uint32_t sym_count = 0;
  if (!reader.read_u32(sym_count) || sym_count > kMaxSymCount) {
    return false;
  }
  if (static_cast<size_t>(sym_count) * 31 > reader.remaining()) {
    return false;
  }
  local.syms.reserve(sym_count);
  for (uint32_t i = 0; i < sym_count; ++i) {
    CachedBitcodeSym sym;
    uint8_t flags = 0;
    if (!reader.read_string(sym.name) || !reader.read_u64(sym.guid) ||
        !reader.read_u8(flags) || (flags & ~kValidFlagsMask) != 0 ||
        !reader.read_u8(sym.strength) || sym.strength > kMaxStrength ||
        !reader.read_u8(sym.visibility) || sym.visibility > kMaxVisibility ||
        !reader.read_string(sym.section_name) ||
        !reader.read_i32(sym.comdat_idx) ||
        sym.comdat_idx < -1 ||
        sym.comdat_idx >= static_cast<int32_t>(comdat_count) ||
        !reader.read_u64(sym.common_size)) {
      return false;
    }
    sym.ir_name_empty = (flags & kFlagIrNameEmpty) != 0;
    sym.is_undefined = (flags & kFlagIsUndefined) != 0;
    sym.is_used = (flags & kFlagIsUsed) != 0;
    sym.is_libcall = (flags & kFlagIsLibcall) != 0;
    local.syms.push_back(std::move(sym));
  }

  for (uint32_t &h : local.summary.module_hash) {
    if (!reader.read_u32(h)) {
      return false;
    }
  }
  if (!reader.read_u64(local.summary.index_flags) ||
      local.summary.index_flags > kMaxIndexFlags) {
    return false;
  }

  uint32_t entry_count = 0;
  if (!reader.read_u32(entry_count) || entry_count > kMaxSummaryEntryCount) {
    return false;
  }
  if (static_cast<size_t>(entry_count) * 21 > reader.remaining()) {
    return false;
  }
  local.summary.entries.reserve(entry_count);
  for (uint32_t i = 0; i < entry_count; ++i) {
    CachedSummaryEntry entry;
    if (!reader.read_u8(entry.kind) || entry.kind > kSummaryKindGlobalVar ||
        !reader.read_u64(entry.guid) ||
        !reader.read_u64(entry.original_name) ||
        !reader.read_u8(entry.linkage) || entry.linkage > kMaxLinkage ||
        !reader.read_u8(entry.visibility) ||
        entry.visibility > kMaxVisibility ||
        !reader.read_u8(entry.import_type) ||
        entry.import_type > kMaxImportType ||
        !reader.read_u8(entry.gv_bool_flags) ||
        (entry.gv_bool_flags & ~kValidGvBoolFlagsMask) != 0) {
      return false;
    }

    if (entry.kind == kSummaryKindFunction) {
      uint32_t call_count = 0;
      if (!reader.read_u32(entry.inst_count) ||
          !reader.read_u16(entry.func_flags) ||
          (entry.func_flags & ~kValidFuncFlagsMask) != 0 ||
          !reader.read_u32(call_count) || call_count > kMaxEdgesPerSummary ||
          static_cast<size_t>(call_count) * 10 > reader.remaining()) {
        return false;
      }
      entry.calls.reserve(call_count);
      for (uint32_t c = 0; c < call_count; ++c) {
        CachedCallEdge ce;
        uint8_t tail_byte = 0;
        if (!reader.read_u64(ce.callee_guid) || !reader.read_u8(ce.hotness) ||
            ce.hotness > kMaxHotness || !reader.read_u8(tail_byte) ||
            tail_byte > 1) {
          return false;
        }
        ce.has_tail_call = (tail_byte != 0);
        entry.calls.push_back(ce);
      }
      if (!read_ref_edges(reader, entry.refs)) {
        return false;
      }
    } else if (entry.kind == kSummaryKindGlobalVar) {
      if (!reader.read_u8(entry.gvar_flags) ||
          (entry.gvar_flags & ~kValidGVarFlagsMask) != 0 ||
          ((entry.gvar_flags >> 3) & 0x3u) > kMaxVCallVisibility ||
          !read_ref_edges(reader, entry.refs)) {
        return false;
      }
    } else {
      if (!reader.read_u64(entry.aliasee_guid)) {
        return false;
      }
    }

    local.summary.entries.push_back(std::move(entry));
  }

  if (!reader.at_end()) {
    return false;
  }

  out = std::move(local);
  return true;
}

bool write_summary_cache_entry_atomic(const std::string &cache_dir,
                                      const std::string &blake3_digest,
                                      const std::string &canonical_path,
                                      const std::string &effective_triple,
                                      const CachedBitcodeData &data) {
  if (cache_dir.empty() || !is_valid_blake3_hex(blake3_digest)) {
    return false;
  }
  if (data.comdat_groups.size() > kMaxComdatCount ||
      data.syms.size() > kMaxSymCount ||
      data.summary.entries.size() > kMaxSummaryEntryCount ||
      data.summary.index_flags > kMaxIndexFlags) {
    return false;
  }

  std::string buf;
  buf.reserve(kHeaderSize + 512 + data.summary.entries.size() * 48);
  buf.append(kCacheMagic, sizeof(kCacheMagic));
  buf.append(8, '\0'); // placeholder for payload_xxh3

  if (!append_bytes(buf, LLVM_VERSION_STRING) ||
      !append_bytes(buf, canonical_path) ||
      !append_bytes(buf, effective_triple) ||
      !append_bytes(buf, data.target_triple)) {
    return false;
  }

  append_u32(buf, static_cast<uint32_t>(data.comdat_groups.size()));
  for (const CachedComdatGroup &grp : data.comdat_groups) {
    if (!append_bytes(buf, grp.name)) {
      return false;
    }
    append_u8(buf, grp.no_deduplicate ? 1 : 0);
  }

  append_u32(buf, static_cast<uint32_t>(data.syms.size()));
  for (const CachedBitcodeSym &sym : data.syms) {
    if (sym.strength > kMaxStrength || sym.visibility > kMaxVisibility ||
        sym.comdat_idx < -1 ||
        sym.comdat_idx >= static_cast<int32_t>(data.comdat_groups.size())) {
      return false;
    }
    if (!append_bytes(buf, sym.name)) {
      return false;
    }
    append_u64(buf, sym.guid);
    uint8_t flags = 0;
    if (sym.ir_name_empty) {
      flags |= kFlagIrNameEmpty;
    }
    if (sym.is_undefined) {
      flags |= kFlagIsUndefined;
    }
    if (sym.is_used) {
      flags |= kFlagIsUsed;
    }
    if (sym.is_libcall) {
      flags |= kFlagIsLibcall;
    }
    append_u8(buf, flags);
    append_u8(buf, sym.strength);
    append_u8(buf, sym.visibility);
    if (!append_bytes(buf, sym.section_name)) {
      return false;
    }
    append_i32(buf, sym.comdat_idx);
    append_u64(buf, sym.common_size);
  }

  for (uint32_t h : data.summary.module_hash) {
    append_u32(buf, h);
  }
  append_u64(buf, data.summary.index_flags);
  append_u32(buf, static_cast<uint32_t>(data.summary.entries.size()));

  for (const CachedSummaryEntry &entry : data.summary.entries) {
    if (entry.kind > kSummaryKindGlobalVar || entry.linkage > kMaxLinkage ||
        entry.visibility > kMaxVisibility ||
        entry.import_type > kMaxImportType ||
        (entry.gv_bool_flags & ~kValidGvBoolFlagsMask) != 0) {
      return false;
    }
    append_u8(buf, entry.kind);
    append_u64(buf, entry.guid);
    append_u64(buf, entry.original_name);
    append_u8(buf, entry.linkage);
    append_u8(buf, entry.visibility);
    append_u8(buf, entry.import_type);
    append_u8(buf, entry.gv_bool_flags);

    if (entry.kind == kSummaryKindFunction) {
      if ((entry.func_flags & ~kValidFuncFlagsMask) != 0 ||
          entry.calls.size() > kMaxEdgesPerSummary ||
          entry.refs.size() > kMaxEdgesPerSummary) {
        return false;
      }
      append_u32(buf, entry.inst_count);
      append_u16(buf, entry.func_flags);
      append_u32(buf, static_cast<uint32_t>(entry.calls.size()));
      for (const CachedCallEdge &ce : entry.calls) {
        if (ce.hotness > kMaxHotness) {
          return false;
        }
        append_u64(buf, ce.callee_guid);
        append_u8(buf, ce.hotness);
        append_u8(buf, ce.has_tail_call ? 1 : 0);
      }
      append_u32(buf, static_cast<uint32_t>(entry.refs.size()));
      for (const CachedRefEdge &re : entry.refs) {
        if (re.access_specifier > kMaxAccessSpecifier) {
          return false;
        }
        append_u64(buf, re.guid);
        append_u8(buf, re.access_specifier);
      }
    } else if (entry.kind == kSummaryKindGlobalVar) {
      if ((entry.gvar_flags & ~kValidGVarFlagsMask) != 0 ||
          ((entry.gvar_flags >> 3) & 0x3u) > kMaxVCallVisibility ||
          entry.refs.size() > kMaxEdgesPerSummary) {
        return false;
      }
      append_u8(buf, entry.gvar_flags);
      append_u32(buf, static_cast<uint32_t>(entry.refs.size()));
      for (const CachedRefEdge &re : entry.refs) {
        if (re.access_specifier > kMaxAccessSpecifier) {
          return false;
        }
        append_u64(buf, re.guid);
        append_u8(buf, re.access_specifier);
      }
    } else {
      append_u64(buf, entry.aliasee_guid);
    }
  }

  const uint64_t payload_hash = llvm::xxh3_64bits(
      reinterpret_cast<const uint8_t *>(buf.data() + kHeaderSize),
      buf.size() - kHeaderSize);
  llvm::support::endian::write64le(&buf[8], payload_hash);

  const std::string norm_dir = normalize_cache_dir(cache_dir);
  const std::string prefix = make_cache_prefix(norm_dir);
  const std::string final_path = prefix + blake3_digest + ".tlcache";
  const uint64_t seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
  const std::string tmp_path = prefix + "." + blake3_digest + ".tlcache.tmp." +
                               std::to_string(static_cast<long>(getpid())) +
                               "." + std::to_string(seq);

  {
    std::error_code ec;
    llvm::raw_fd_ostream os(tmp_path, ec, llvm::sys::fs::OF_None);
    if (ec) {
      return false;
    }
    os.write(buf.data(), buf.size());
    os.flush();
    os.close();
    if (os.has_error()) {
      os.clear_error();
      llvm::sys::fs::remove(tmp_path);
      return false;
    }
  }

  if (std::error_code rename_ec =
          llvm::sys::fs::rename(tmp_path, final_path)) {
    (void)rename_ec;
    llvm::sys::fs::remove(tmp_path);
    return false;
  }

  return true;
}

} // namespace shardc
