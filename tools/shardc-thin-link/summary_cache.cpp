#include "summary_cache.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/ErrorOr.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Support/xxhash.h"

#include <atomic>
#include <cstddef>
#include <cstring>
#include <limits>
#include <system_error>
#include <unistd.h>

namespace shardc {

namespace {

constexpr char kCacheMagic[8] = {'S', 'C', 'T', 'L', 'C', '1', '\0', '\0'};
constexpr size_t kHeaderSize = 16; // 8-byte magic + 8-byte payload xxh3_64bits

constexpr uint32_t kMaxComdatCount = 1000000;
constexpr uint32_t kMaxSymCount = 5000000;
constexpr uint8_t kMaxStrength = 3;
constexpr uint8_t kMaxVisibility = 2;

constexpr uint8_t kFlagIrNameEmpty = 1u << 0;
constexpr uint8_t kFlagIsUndefined = 1u << 1;
constexpr uint8_t kFlagIsUsed = 1u << 2;
constexpr uint8_t kFlagIsLibcall = 1u << 3;
constexpr uint8_t kValidFlagsMask =
    kFlagIrNameEmpty | kFlagIsUndefined | kFlagIsUsed | kFlagIsLibcall;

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

} // namespace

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
  // Ensure even a malformed count cannot cause an absurd allocation if bounded
  // by remaining bytes (each comdat group is at least 5 bytes).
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
  // Each symbol record is at least 31 bytes (4+8+1+1+1+4+4+8).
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

  llvm::StringRef summary_slice;
  if (!reader.read_bytes_ref(summary_slice) || summary_slice.empty()) {
    return false;
  }

  if (!reader.at_end()) {
    return false;
  }

  local.summary_bc_buffer =
      llvm::MemoryBuffer::getMemBufferCopy(summary_slice,
                                           expected_canonical_path);
  if (!local.summary_bc_buffer) {
    return false;
  }

  out = std::move(local);
  return true;
}

bool write_summary_cache_entry_atomic(const std::string &cache_dir,
                                      const std::string &blake3_digest,
                                      const std::string &canonical_path,
                                      const std::string &effective_triple,
                                      const CachedBitcodeData &data,
                                      llvm::StringRef summary_bc_bytes) {
  if (cache_dir.empty() || !is_valid_blake3_hex(blake3_digest) ||
      summary_bc_bytes.empty()) {
    return false;
  }
  if (data.comdat_groups.size() > kMaxComdatCount ||
      data.syms.size() > kMaxSymCount) {
    return false;
  }

  std::string buf;
  buf.reserve(kHeaderSize + 256 + summary_bc_bytes.size());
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

  if (!append_bytes(buf, summary_bc_bytes)) {
    return false;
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
