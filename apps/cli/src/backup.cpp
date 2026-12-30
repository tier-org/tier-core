#include "backup.hpp"

#include <fcntl.h>
#include <grp.h>
#include <lmdb.h>
#include <pwd.h>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <span>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

#include "config.hpp"  // apps/node: tier::node::parse_config
#include "tier/crypto/aead.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/kdf.hpp"
#include "tier/crypto/random.hpp"

namespace tier::backup {
namespace {

namespace fs = std::filesystem;
using Byte = std::uint8_t;

constexpr std::array<char, 8> kMagic = {'T', 'I', 'E', 'R', 'B', 'A', 'K', '1'};
constexpr Byte kModePlain = 0;
constexpr Byte kModeEncrypted = 1;
constexpr std::size_t kSaltLen = 16;
constexpr std::size_t kPrefixLen = 8;
constexpr std::uint32_t kKdfIterations = 262144;
constexpr std::size_t kChunk = std::size_t{64} * 1024U;
constexpr std::uint32_t kFinalBit = 0x80000000U;
constexpr std::size_t kMaxManifest = std::size_t{16} * 1024U * 1024U;
constexpr std::uint64_t kMaxFile = 4ULL * 1024ULL * 1024ULL * 1024ULL;

std::string hex_of(std::span<const Byte> b) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(b.size() * 2);
  for (const Byte x : b) {
    out.push_back(kHex[x >> 4]);
    out.push_back(kHex[x & 0x0F]);
  }
  return out;
}

void put_u32(std::vector<Byte>& v, std::uint32_t x) {
  v.push_back(static_cast<Byte>(x >> 24));
  v.push_back(static_cast<Byte>(x >> 16));
  v.push_back(static_cast<Byte>(x >> 8));
  v.push_back(static_cast<Byte>(x));
}

std::uint32_t get_u32(const Byte* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

std::optional<std::vector<Byte>> read_file(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  std::vector<Byte> out((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());
  if (in.bad()) {
    return std::nullopt;
  }
  return out;
}

bool write_file(const fs::path& p, std::span<const Byte> data, mode_t mode) {
  const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
  if (fd < 0) {
    return false;
  }
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
    if (n <= 0) {
      ::close(fd);
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  const bool ok = ::fsync(fd) == 0;
  return ::close(fd) == 0 && ok;
}

// ---- Paths in a user's home --------------------------------------------------
// Backup and restore run as root, and a user owns everything under their home:
// a symlink planted there must not make root read or write a file elsewhere.
// So below the home (opened as is) every level is opened with O_NOFOLLOW from
// the one above, and files are read, created and renamed relative to the open
// directory; nothing is resolved by name again in between.

class Fd {
 public:
  explicit Fd(int fd = -1) : fd_(fd) {}
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
  Fd& operator=(Fd&& o) noexcept {
    if (this != &o) {
      reset();
      fd_ = o.fd_;
      o.fd_ = -1;
    }
    return *this;
  }
  ~Fd() { reset(); }
  [[nodiscard]] int get() const { return fd_; }
  [[nodiscard]] bool ok() const { return fd_ >= 0; }

 private:
  void reset() {
    if (fd_ >= 0) {
      (void)::close(fd_);
      fd_ = -1;
    }
  }
  int fd_;
};

struct Owner {
  uid_t uid = 0;
  gid_t gid = 0;
};

// The directory `rel` (relative, no ".." - archive names are checked by
// safe_relative) under `base`. Missing levels are made 0700 when `create`,
// owned by `owner` if given. Invalid on failure (errno set).
Fd open_dir_under(const fs::path& base, const fs::path& rel, bool create,
                  const std::optional<Owner>& owner) {
  Fd dir(::open(base.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
  for (const auto& part : rel) {
    if (!dir.ok()) {
      break;
    }
    const std::string name = part.string();
    if (name.empty() || name == ".") {
      continue;
    }
    if (name == "..") {
      errno = EINVAL;
      return Fd();
    }
    int fd = ::openat(dir.get(), name.c_str(),
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT && create) {
      if (::mkdirat(dir.get(), name.c_str(), 0700) != 0 && errno != EEXIST) {
        return Fd();
      }
      fd = ::openat(dir.get(), name.c_str(),
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
      if (fd >= 0 && owner && ::fchown(fd, owner->uid, owner->gid) != 0) {
        (void)::close(fd);
        return Fd();
      }
    }
    dir = Fd(fd);
  }
  return dir;
}

// A regular file `name` in `dir`, not through a symlink. nullopt if absent,
// not regular or unreadable.
std::optional<std::vector<Byte>> read_at(int dir, const std::string& name) {
  Fd fd(::openat(dir, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
  struct stat st {};
  if (!fd.ok() || ::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
    return std::nullopt;
  }
  std::vector<Byte> out;
  std::array<Byte, 65536> buf{};
  for (;;) {
    const ssize_t n = ::read(fd.get(), buf.data(), buf.size());
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n < 0) {
      return std::nullopt;
    }
    if (n == 0) {
      return out;
    }
    out.insert(out.end(), buf.begin(), buf.begin() + n);
  }
}

// Write `data` to a new file `name` in `dir` (never through a symlink or over
// an existing file), mode and owner set on the open file.
bool create_at(int dir, const std::string& name, std::span<const Byte> data,
               mode_t mode, const std::optional<Owner>& owner) {
  Fd fd(::openat(dir, name.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                 mode));
  if (!fd.ok()) {
    return false;
  }
  bool ok = ::fchmod(fd.get(), mode) == 0;
  if (ok && owner) {
    ok = ::fchown(fd.get(), owner->uid, owner->gid) == 0;
    ok = ok && ::fchmod(fd.get(), mode) == 0;  // chown clears setuid/setgid bits
  }
  std::size_t off = 0;
  while (ok && off < data.size()) {
    const ssize_t n = ::write(fd.get(), data.data() + off, data.size() - off);
    if (n < 0 && errno == EINTR) {
      continue;
    }
    ok = n > 0;
    if (ok) {
      off += static_cast<std::size_t>(n);
    }
  }
  ok = ok && ::fsync(fd.get()) == 0;
  if (!ok) {
    (void)::unlinkat(dir, name.c_str(), 0);
  }
  return ok;
}

tier::crypto::AeadKey derive_key(const std::string& passphrase,
                                 std::span<const Byte> salt,
                                 std::uint32_t iterations) {
  const auto k = tier::crypto::pbkdf2_sha256(
      tier::crypto::ByteSpan(reinterpret_cast<const Byte*>(passphrase.data()),
                             passphrase.size()),
      salt, iterations, tier::crypto::kAeadKeySize);
  tier::crypto::AeadKey key{};
  std::copy(k.begin(), k.end(), key.begin());
  return key;
}

// AAD of one chunk: the archive header, the chunk index and the final flag.
std::vector<Byte> chunk_aad(const std::vector<Byte>& header, std::uint64_t index,
                            bool final) {
  std::vector<Byte> aad = header;
  for (int s = 56; s >= 0; s -= 8) {
    aad.push_back(static_cast<Byte>(index >> s));
  }
  aad.push_back(final ? 1 : 0);
  return aad;
}

tier::crypto::AeadNonce chunk_nonce(const std::array<Byte, kPrefixLen>& prefix,
                                    std::uint64_t index) {
  tier::crypto::AeadNonce n{};
  std::copy(prefix.begin(), prefix.end(), n.begin());
  const auto idx = static_cast<std::uint32_t>(index);
  n[8] = static_cast<Byte>(idx >> 24);
  n[9] = static_cast<Byte>(idx >> 16);
  n[10] = static_cast<Byte>(idx >> 8);
  n[11] = static_cast<Byte>(idx);
  return n;
}

// --- chunked writer / reader ------------------------------------------------

class ArchiveWriter {
 public:
  ArchiveWriter(std::FILE* f, const std::optional<std::string>& passphrase)
      : f_(f), encrypted_(passphrase.has_value()) {
    header_.assign(kMagic.begin(), kMagic.end());
    header_.push_back(encrypted_ ? kModeEncrypted : kModePlain);
    if (encrypted_) {
      std::array<Byte, kSaltLen> salt{};
      tier::crypto::random_bytes(salt);
      tier::crypto::random_bytes(prefix_);
      header_.insert(header_.end(), salt.begin(), salt.end());
      put_u32(header_, kKdfIterations);
      header_.insert(header_.end(), prefix_.begin(), prefix_.end());
      key_ = derive_key(*passphrase, salt, kKdfIterations);
    }
    ok_ = std::fwrite(header_.data(), 1, header_.size(), f_) == header_.size();
  }
  ArchiveWriter(const ArchiveWriter&) = delete;
  ArchiveWriter& operator=(const ArchiveWriter&) = delete;
  ~ArchiveWriter() { key_.fill(0); }

  void write(std::span<const Byte> data) {
    while (!data.empty() && ok_) {
      const std::size_t take = std::min(kChunk - buf_.size(), data.size());
      buf_.insert(buf_.end(), data.begin(),
                  data.begin() + static_cast<std::ptrdiff_t>(take));
      data = data.subspan(take);
      if (buf_.size() == kChunk) {
        flush(false);
      }
    }
  }
  bool finish() {
    flush(true);
    return ok_ && std::fflush(f_) == 0;
  }
  [[nodiscard]] bool ok() const { return ok_; }

 private:
  void flush(bool final) {
    if (!ok_) {
      return;
    }
    std::vector<Byte> frame;
    std::uint32_t len = static_cast<std::uint32_t>(buf_.size());
    put_u32(frame, final ? (len | kFinalBit) : len);
    if (encrypted_) {
      const auto ct = tier::crypto::aead_seal(
          key_, chunk_nonce(prefix_, index_), chunk_aad(header_, index_, final),
          buf_);
      frame.insert(frame.end(), ct.begin(), ct.end());
    } else {
      frame.insert(frame.end(), buf_.begin(), buf_.end());
    }
    ok_ = std::fwrite(frame.data(), 1, frame.size(), f_) == frame.size();
    buf_.clear();
    ++index_;
  }

  std::FILE* f_;
  bool encrypted_;
  bool ok_ = true;
  std::vector<Byte> header_;
  std::array<Byte, kPrefixLen> prefix_{};
  tier::crypto::AeadKey key_{};
  std::vector<Byte> buf_;
  std::uint64_t index_ = 0;
};

class ArchiveReader {
 public:
  explicit ArchiveReader(std::FILE* f) : f_(f) {}
  ArchiveReader(const ArchiveReader&) = delete;
  ArchiveReader& operator=(const ArchiveReader&) = delete;
  ~ArchiveReader() { key_.fill(0); }

  // Read and check the header; asks for the passphrase if encrypted.
  bool open(const std::function<std::optional<std::string>()>& passphrase,
            std::string& err) {
    std::array<char, kMagic.size()> magic{};
    if (std::fread(magic.data(), 1, magic.size(), f_) != magic.size() ||
        magic != kMagic) {
      err = "not a tier backup archive";
      return false;
    }
    header_.assign(kMagic.begin(), kMagic.end());
    int mode = std::fgetc(f_);
    if (mode != kModePlain && mode != kModeEncrypted) {
      err = "unknown archive mode";
      return false;
    }
    header_.push_back(static_cast<Byte>(mode));
    encrypted_ = mode == kModeEncrypted;
    if (!encrypted_) {
      return true;
    }
    std::array<Byte, kSaltLen + 4 + kPrefixLen> rest{};
    if (std::fread(rest.data(), 1, rest.size(), f_) != rest.size()) {
      err = "truncated archive header";
      return false;
    }
    header_.insert(header_.end(), rest.begin(), rest.end());
    const std::uint32_t iterations = get_u32(rest.data() + kSaltLen);
    if (iterations == 0 || iterations > 100000000U) {
      err = "bad key-derivation parameters";
      return false;
    }
    std::copy_n(rest.begin() + kSaltLen + 4, kPrefixLen, prefix_.begin());
    const auto pass = passphrase ? passphrase() : std::nullopt;
    if (!pass) {
      err = "the archive is encrypted and no passphrase was given";
      return false;
    }
    key_ = derive_key(*pass, std::span<const Byte>(rest.data(), kSaltLen),
                      iterations);
    return true;
  }

  bool read(std::span<Byte> out, std::string& err) {
    while (!out.empty()) {
      if (pos_ == buf_.size()) {
        if (!next_chunk(err)) {
          return false;
        }
        continue;
      }
      const std::size_t take = std::min(out.size(), buf_.size() - pos_);
      std::copy_n(buf_.begin() + static_cast<std::ptrdiff_t>(pos_), take,
                  out.begin());
      pos_ += take;
      out = out.subspan(take);
    }
    return true;
  }

  // True if the final chunk was read, fully consumed, and nothing follows.
  bool at_clean_end() {
    return final_seen_ && pos_ == buf_.size() && std::fgetc(f_) == EOF;
  }

 private:
  bool next_chunk(std::string& err) {
    if (final_seen_) {
      err = "archive ends early";
      return false;
    }
    std::array<Byte, 4> lb{};
    if (std::fread(lb.data(), 1, lb.size(), f_) != lb.size()) {
      err = "archive is truncated";
      return false;
    }
    const std::uint32_t word = get_u32(lb.data());
    const bool final = (word & kFinalBit) != 0;
    const std::size_t len = word & ~kFinalBit;
    if (len > kChunk) {
      err = "corrupt archive (chunk too large)";
      return false;
    }
    const std::size_t wire = len + (encrypted_ ? tier::crypto::kAeadTagSize : 0);
    std::vector<Byte> data(wire);
    if (std::fread(data.data(), 1, wire, f_) != wire) {
      err = "archive is truncated";
      return false;
    }
    if (encrypted_) {
      auto pt = tier::crypto::aead_open(key_, chunk_nonce(prefix_, index_),
                                        chunk_aad(header_, index_, final), data);
      if (!pt) {
        err = index_ == 0 ? "wrong passphrase or damaged archive"
                          : "archive is damaged (authentication failed)";
        return false;
      }
      buf_ = std::move(*pt);
    } else {
      buf_ = std::move(data);
    }
    pos_ = 0;
    final_seen_ = final;
    ++index_;
    return true;
  }

  std::FILE* f_;
  bool encrypted_ = false;
  std::vector<Byte> header_;
  std::array<Byte, kPrefixLen> prefix_{};
  tier::crypto::AeadKey key_{};
  std::vector<Byte> buf_;
  std::size_t pos_ = 0;
  std::uint64_t index_ = 0;
  bool final_seen_ = false;
};

// --- manifest ----------------------------------------------------------------

struct Entry {
  Category category = Category::node;
  unsigned mode = 0600;
  std::string owner;
  std::string group;
  std::uint64_t size = 0;
  std::string sha256;
  std::string name;  // logical, layout-relative
};

struct Manifest {
  std::int64_t created = 0;
  std::string host;
  std::string version;
  std::set<Category> categories;
  std::vector<Entry> files;
};

std::string join_categories(const std::set<Category>& cats) {
  std::string out;
  for (const auto c : cats) {
    if (!out.empty()) {
      out.push_back(',');
    }
    out += category_name(c);
  }
  return out;
}

std::string encode_manifest(const Manifest& m) {
  std::ostringstream o;
  o << "tier-backup 1\n";
  o << "created " << m.created << "\n";
  o << "host " << (m.host.empty() ? "-" : m.host) << "\n";
  o << "version " << (m.version.empty() ? "-" : m.version) << "\n";
  o << "categories " << join_categories(m.categories) << "\n";
  for (const auto& e : m.files) {
    char mode[8];
    std::snprintf(mode, sizeof mode, "%04o", e.mode & 07777U);
    o << "file " << category_name(e.category) << ' ' << mode << ' ' << e.owner
      << ' ' << e.group << ' ' << e.size << ' ' << e.sha256 << ' ' << e.name
      << "\n";
  }
  return o.str();
}

std::optional<Manifest> decode_manifest(const std::string& text, std::string& err) {
  Manifest m;
  std::istringstream in(text);
  std::string line;
  if (!std::getline(in, line) || line != "tier-backup 1") {
    err = "unsupported archive version";
    return std::nullopt;
  }
  while (std::getline(in, line)) {
    std::istringstream ls(line);
    std::string key;
    ls >> key;
    if (key == "created") {
      ls >> m.created;
    } else if (key == "host") {
      ls >> m.host;
    } else if (key == "version") {
      ls >> m.version;
    } else if (key == "categories") {
      std::string list;
      ls >> list;
      std::string e2;
      auto cats = parse_categories(list, e2);
      if (!cats) {
        err = "manifest: " + e2;
        return std::nullopt;
      }
      m.categories = *cats;
    } else if (key == "file") {
      Entry e;
      std::string cat;
      std::string mode;
      ls >> cat >> mode >> e.owner >> e.group >> e.size >> e.sha256;
      std::getline(ls >> std::ws, e.name);
      const auto c = category_from_name(cat);
      if (!c || e.sha256.size() != 64 || e.name.empty() || e.size > kMaxFile) {
        err = "manifest: malformed file line";
        return std::nullopt;
      }
      e.category = *c;
      e.mode = static_cast<unsigned>(std::strtoul(mode.c_str(), nullptr, 8)) & 07777U;
      m.files.push_back(std::move(e));
    } else if (!key.empty()) {
      err = "manifest: unknown line '" + key + "'";
      return std::nullopt;
    }
  }
  return m;
}

// --- collection --------------------------------------------------------------

enum class Method : std::uint8_t { copy, sqlite, lmdb };

struct Source {
  Entry entry;
  fs::path path;
  Method method = Method::copy;
  // Set for a file in a user's home: read only through open_dir_under(home, ..)
  // and O_NOFOLLOW, or (sqlite) with that user's ids (path is home / rel).
  std::optional<HomeUser> user;
  fs::path rel;
};

std::string owner_name(uid_t uid) {
  if (const passwd* pw = ::getpwuid(uid); pw != nullptr && pw->pw_name != nullptr) {
    return pw->pw_name;
  }
  return std::to_string(uid);
}

std::string group_name(gid_t gid) {
  if (const group* gr = ::getgrgid(gid); gr != nullptr && gr->gr_name != nullptr) {
    return gr->gr_name;
  }
  return std::to_string(gid);
}

bool is_side_file(const std::string& name) {
  const auto ends = [&](std::string_view s) {
    return name.size() >= s.size() &&
           name.compare(name.size() - s.size(), s.size(), s) == 0;
  };
  return ends("-wal") || ends("-shm") || ends("-journal") || ends("-lock") ||
         ends("lock.mdb") || name.find(".bak-") != std::string::npos ||
         name.find(".tmp-") != std::string::npos;
}

bool ends_with(const std::string& s, std::string_view suffix) {
  return s.size() >= suffix.size() &&
         s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// Say what a home's symbolic link kept out of the archive: the run succeeds
// without it, so it must not go unnoticed.
void note_symlink_skipped(std::FILE* log, const fs::path& p) {
  if (log != nullptr) {
    std::fprintf(log, "  skipped %s: a symbolic link in a home is not followed\n", p.c_str());
    std::fflush(log);
  }
}

void add_source(std::vector<Source>& out, Category cat, const fs::path& p,
                const std::string& name, Method method,
                const std::optional<HomeUser>& user = std::nullopt, std::FILE* log = nullptr) {
  struct stat st {};
  // In a home: no symlinks (lstat); system paths are root's own.
  if ((user ? ::lstat(p.c_str(), &st) : ::stat(p.c_str(), &st)) != 0) {
    return;
  }
  if (!S_ISREG(st.st_mode)) {
    if (user && S_ISLNK(st.st_mode)) {
      note_symlink_skipped(log, p);
    }
    return;
  }
  Source s;
  s.entry.category = cat;
  s.entry.mode = static_cast<unsigned>(st.st_mode) & 07777U;
  s.entry.owner = owner_name(st.st_uid);
  s.entry.group = group_name(st.st_gid);
  s.entry.name = name;
  s.path = p;
  s.method = method;
  if (user) {
    s.user = *user;
    s.rel = p.lexically_relative(user->home);
    if (s.rel.empty() || *s.rel.begin() == "..") {
      return;
    }
  }
  out.push_back(std::move(s));
}

Method method_for(const std::string& filename) {
  return ends_with(filename, ".db") ? Method::sqlite : Method::copy;
}

// Every regular file under `dir` (recursive), skipping DB side files.
void add_tree(std::vector<Source>& out, Category cat, const fs::path& dir,
              const std::string& prefix) {
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) {
    return;
  }
  std::vector<fs::path> files;
  for (auto it = fs::recursive_directory_iterator(dir, ec);
       !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
    if (it->is_regular_file(ec) && !is_side_file(it->path().filename().string())) {
      files.push_back(it->path());
    }
  }
  std::sort(files.begin(), files.end());
  for (const auto& f : files) {
    const std::string rel = fs::relative(f, dir, ec).generic_string();
    add_source(out, cat, f, prefix + rel, method_for(f.filename().string()));
  }
}

// Files directly in `dir` whose name ends with `suffix`. Under a user's
// `home`, `dir` and every level between them must be real directories.
void add_matching(std::vector<Source>& out, Category cat, const fs::path& dir,
                  std::string_view suffix, const std::string& prefix,
                  const std::optional<HomeUser>& user = std::nullopt, std::FILE* log = nullptr) {
  std::error_code ec;
  if (!fs::is_directory(dir, ec)) {
    return;
  }
  if (user && !open_dir_under(user->home, dir.lexically_relative(user->home), false,
                              std::nullopt)
                   .ok()) {
    note_symlink_skipped(log, dir);  // a symlinked level in the user's home: not followed
    return;
  }
  std::vector<fs::path> files;
  for (const auto& de : fs::directory_iterator(dir, ec)) {
    const std::string n = de.path().filename().string();
    // A symlink is listed too (under a home add_source refuses and notes it).
    const bool file = user ? (de.is_symlink(ec) || de.is_regular_file(ec)) : de.is_regular_file(ec);
    if (file && ends_with(n, suffix) && !is_side_file(n)) {
      files.push_back(de.path());
    }
  }
  std::sort(files.begin(), files.end());
  for (const auto& f : files) {
    add_source(out, cat, f, prefix + f.filename().string(),
               method_for(f.filename().string()), user, log);
  }
}

std::vector<Source> collect(const BackupOptions& opt, std::FILE* log) {
  std::vector<Source> out;
  const auto has = [&](Category c) { return opt.categories.count(c) != 0; };
  const fs::path state(opt.layout.state_dir);
  if (has(Category::node)) {
    add_source(out, Category::node, state / "node_key", "state/node_key",
               Method::copy);
    add_matching(out, Category::node, state / "users", ".seed", "state/users/");
  }
  if (has(Category::state)) {
    add_source(out, Category::state, state / "mailbox.db", "state/mailbox.db",
               Method::sqlite);
    add_source(out, Category::state, opt.layout.shard_path, "state/shard.db",
               Method::sqlite);
    add_source(out, Category::state, opt.layout.coins_path, "state/coins",
               Method::lmdb);
    add_source(out, Category::state, opt.layout.keeper_path, "state/keeper.db",
               Method::sqlite);
  }
  if (has(Category::config)) {
    add_tree(out, Category::config, opt.layout.etc_dir, "etc/");
  }
  if (has(Category::agent)) {
    add_tree(out, Category::agent, opt.layout.agent_dir, "agent/");
  }
  for (const auto& u : opt.users) {
    const std::optional<HomeUser> home = u;
    const fs::path t = fs::path(u.home) / ".tier";
    const std::string pre = "home/" + u.name + "/";
    if (has(Category::wallet)) {
      add_matching(out, Category::wallet, t / "wallet" / "keystore", ".json",
                   pre + "wallet/keystore/", home, log);
      add_matching(out, Category::wallet, t / "wallet", ".db", pre + "wallet/", home, log);
    }
    if (has(Category::messenger)) {
      add_matching(out, Category::messenger, t / "messenger" / "keystore", ".json",
                   pre + "messenger/keystore/", home, log);
    }
    if (has(Category::history)) {
      add_matching(out, Category::history, t / "messenger", ".db",
                   pre + "messenger/", home, log);
    }
  }
  return out;
}

bool sqlite_copy(const fs::path& src, const fs::path& dst, std::string& err) {
  sqlite3* in = nullptr;
  sqlite3* out = nullptr;
  bool ok = false;
  if (sqlite3_open_v2(src.c_str(), &in, SQLITE_OPEN_READONLY, nullptr) ==
          SQLITE_OK &&
      sqlite3_open_v2(dst.c_str(), &out, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                      nullptr) == SQLITE_OK) {
    sqlite3_busy_timeout(in, 5000);
    if (sqlite3_backup* b = sqlite3_backup_init(out, "main", in, "main")) {
      int rc = SQLITE_OK;
      do {
        rc = sqlite3_backup_step(b, -1);
        if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) {
          sqlite3_sleep(100);
        }
      } while (rc == SQLITE_OK || rc == SQLITE_BUSY || rc == SQLITE_LOCKED);
      ok = sqlite3_backup_finish(b) == SQLITE_OK && rc == SQLITE_DONE;
      // A self-contained single file (no -wal needed to read it); the
      // application switches back to WAL itself when it opens the DB.
      ok = ok && sqlite3_exec(out, "PRAGMA journal_mode=DELETE;", nullptr, nullptr,
                              nullptr) == SQLITE_OK;
    }
  }
  if (!ok) {
    err = "sqlite copy of " + src.string() + " failed: " +
          (in != nullptr ? sqlite3_errmsg(in) : "cannot open");
  }
  sqlite3_close(out);
  sqlite3_close(in);
  return ok;
}

bool lmdb_copy(const fs::path& src, const fs::path& dst, std::string& err) {
  MDB_env* env = nullptr;
  int rc = mdb_env_create(&env);
  if (rc == 0) {
    rc = mdb_env_set_mapsize(env, std::size_t{1} << 30);
  }
  if (rc == 0) {
    rc = mdb_env_open(env, src.c_str(), MDB_NOSUBDIR | MDB_RDONLY, 0600);
  }
  if (rc == 0) {
    rc = mdb_env_copy2(env, dst.c_str(), MDB_CP_COMPACT);
  }
  if (env != nullptr) {
    mdb_env_close(env);
  }
  if (rc != 0) {
    err = "lmdb copy of " + src.string() + " failed: " + mdb_strerror(rc);
    return false;
  }
  return true;
}

// A private temporary directory, removed on destruction.
class Staging {
 public:
  Staging() {
    std::string tmpl = (fs::temp_directory_path() / "tier-backup-XXXXXX").string();
    if (::mkdtemp(tmpl.data()) != nullptr) {
      dir_ = tmpl;
    }
  }
  Staging(const Staging&) = delete;
  Staging& operator=(const Staging&) = delete;
  ~Staging() {
    if (!dir_.empty()) {
      std::error_code ec;
      fs::remove_all(dir_, ec);
    }
  }
  [[nodiscard]] bool ok() const { return !dir_.empty(); }
  [[nodiscard]] fs::path file(std::size_t i) const {
    return dir_ / std::to_string(i);
  }

 private:
  fs::path dir_;
};

// Run `f` with the effective uid, gid and groups of `user` when we are root,
// so the kernel checks its file accesses as that user's; as is otherwise (a
// non-root caller acts on its own files anyway). Not restoring root's ids
// afterwards would leave the rest of the run wrong: that aborts.
template <class F>
bool as_user(const HomeUser& user, const F& f) {
  if (::geteuid() != 0) {
    return f();
  }
  const int n = ::getgroups(0, nullptr);
  std::vector<gid_t> groups(n > 0 ? static_cast<std::size_t>(n) : 0);
  if (n > 0 && ::getgroups(n, groups.data()) != n) {
    return false;
  }
  const gid_t egid = ::getegid();
  const std::array<gid_t, 1> one{user.gid};
  const bool ok = ::setgroups(one.size(), one.data()) == 0 && ::setegid(user.gid) == 0 &&
                  ::seteuid(user.uid) == 0;
  bool r = false;
  if (ok) {
    r = f();
  }
  if (::seteuid(0) != 0 || ::setegid(egid) != 0 ||
      ::setgroups(groups.size(), groups.data()) != 0) {
    std::fputs("tierctl: cannot restore root's ids; stopping\n", stderr);
    std::abort();
  }
  return ok && r;
}

// Copy the regular file `name` in the directory `dir` (an fd) to `out`, a new
// 0600 file. The file must be `owner`'s (when we are root) and have no other
// link, and it is opened without following a symlink, so a file in a directory
// its user controls cannot make us read anything but what they wrote there.
bool copy_out_of(int dir, const char* name, std::optional<uid_t> owner, const fs::path& out) {
  const int in = ::openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (in < 0) {
    return false;
  }
  struct stat st {};
  bool ok = ::fstat(in, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
            (!owner || st.st_uid == *owner);
  const int o = ok ? ::open(out.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                            0600)
                   : -1;
  ok = ok && o >= 0;
  std::array<char, 65536> buf{};
  while (ok) {
    const ssize_t n = ::read(in, buf.data(), buf.size());
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      ok = n == 0;
      break;
    }
    std::size_t done = 0;
    while (ok && done < static_cast<std::size_t>(n)) {
      const ssize_t w = ::write(o, buf.data() + done, static_cast<std::size_t>(n) - done);
      if (w < 0 && errno == EINTR) {
        continue;
      }
      ok = w > 0;
      done += ok ? static_cast<std::size_t>(w) : 0;
    }
  }
  if (o >= 0 && ::close(o) != 0) {
    ok = false;
  }
  ::close(in);
  if (!ok && o >= 0) {
    std::error_code ec;
    fs::remove(out, ec);
  }
  return ok;
}

// sqlite_copy of a database in `user`'s home, read with their ids. With their
// ids the private staging directory (root's, 0700) cannot be entered, so the
// copy is written in a box of its own: a fresh private directory given to the
// user, held open by fd. The copy is then taken out of that fd (not by path:
// the user may move their box) into `staged`, and the box is removed.
bool sqlite_copy_as(const HomeUser& user, const fs::path& src, const fs::path& staged,
                    std::string& err) {
  err = "cannot stage " + src.string();
  std::string tmpl = (fs::temp_directory_path() / "tier-backup-user-XXXXXX").string();
  if (::mkdtemp(tmpl.data()) == nullptr) {
    return false;
  }
  const fs::path box = tmpl;
  const bool root = ::geteuid() == 0;
  const int dir = ::open(box.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  bool ok = dir >= 0 && (!root || ::fchown(dir, user.uid, user.gid) == 0);
  if (ok) {
    std::string copy_err;
    ok = as_user(user, [&] { return sqlite_copy(src, box / "db", copy_err); });
    if (!ok && !copy_err.empty()) {
      err = copy_err;
    }
  }
  if (ok) {
    ok = copy_out_of(dir, "db", root ? std::optional<uid_t>(user.uid) : std::nullopt, staged);
  }
  if (dir >= 0) {
    for (const char* f : {"db", "db-journal", "db-wal", "db-shm"}) {
      (void)::unlinkat(dir, f, 0);
    }
    ::close(dir);
  }
  std::error_code ec;
  fs::remove_all(box, ec);  // does not follow a symlink put in its place
  if (ok) {
    err.clear();
  }
  return ok;
}

// --- restore helpers -----------------------------------------------------------

bool safe_relative(const std::string& rel) {
  if (rel.empty() || rel.front() == '/') {
    return false;
  }
  for (const auto& part : fs::path(rel)) {
    if (part == ".." || part == ".") {
      return false;
    }
  }
  return true;
}

struct Target {
  fs::path path;
  std::optional<HomeUser> user;  // set for home/ entries
  std::string skip_reason;       // non-empty = cannot be placed here
};

Target map_target(const Entry& e, const RestoreOptions& opt) {
  Target t;
  const auto& name = e.name;
  const auto rest = [&](std::string_view pre) { return name.substr(pre.size()); };
  if (name == "state/coins") {
    t.path = opt.layout.coins_path;
  } else if (name == "state/shard.db") {
    t.path = opt.layout.shard_path;
  } else if (name == "state/keeper.db") {
    t.path = opt.layout.keeper_path;
  } else if (name.rfind("state/", 0) == 0 && safe_relative(rest("state/"))) {
    t.path = fs::path(opt.layout.state_dir) / rest("state/");
  } else if (name.rfind("etc/", 0) == 0 && safe_relative(rest("etc/"))) {
    t.path = fs::path(opt.layout.etc_dir) / rest("etc/");
  } else if (name.rfind("agent/", 0) == 0 && safe_relative(rest("agent/"))) {
    t.path = fs::path(opt.layout.agent_dir) / rest("agent/");
  } else if (name.rfind("home/", 0) == 0) {
    const std::string after = rest("home/");
    const auto slash = after.find('/');
    const std::string user = after.substr(0, slash);
    const std::string rel =
        slash == std::string::npos ? std::string() : after.substr(slash + 1);
    if (user.empty() || !safe_relative(rel)) {
      t.skip_reason = "bad name in archive";
      return t;
    }
    t.user = opt.find_user ? opt.find_user(user) : std::nullopt;
    if (!t.user) {
      t.skip_reason = "no user '" + user + "' on this system";
      return t;
    }
    t.path = fs::path(t.user->home) / ".tier" / rel;
  } else {
    t.skip_reason = "bad name in archive";
  }
  return t;
}

std::optional<std::string> file_sha256(const fs::path& p) {
  const auto data = read_file(p);
  if (!data) {
    return std::nullopt;
  }
  const auto d = tier::crypto::sha256(*data);
  return hex_of(d);
}

// Create missing parent directories (0700), owned by `user` under their home.
bool make_parents(const fs::path& target, const std::optional<HomeUser>& user,
                  bool set_owner) {
  std::vector<fs::path> missing;
  std::error_code ec;
  for (fs::path p = target.parent_path(); !p.empty() && !fs::exists(p, ec);
       p = p.parent_path()) {
    missing.push_back(p);
    if (p == p.root_path()) {
      break;
    }
  }
  for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
    if (::mkdir(it->c_str(), 0700) != 0 && errno != EEXIST) {
      return false;
    }
    if (set_owner && user && ::chown(it->c_str(), user->uid, user->gid) != 0) {
      return false;
    }
  }
  return true;
}

void owner_ids(const Entry& e, const std::optional<HomeUser>& user, uid_t& uid,
               gid_t& gid) {
  uid = 0;
  gid = 0;
  if (user) {
    uid = user->uid;
    gid = user->gid;
    return;
  }
  if (const passwd* pw = ::getpwnam(e.owner.c_str()); pw != nullptr) {
    uid = pw->pw_uid;
  }
  if (const group* gr = ::getgrnam(e.group.c_str()); gr != nullptr) {
    gid = gr->gr_gid;
  }
}

// What is at a restore target now. A home target is looked at without
// following symlinks: a symlinked level, or anything but a regular file at the
// name, is `other` and is left alone.
enum class Have : std::uint8_t { none, file, other };
struct Existing {
  Have have = Have::none;
  std::optional<std::string> sha256;
};

Existing existing_at(const fs::path& path, const std::optional<HomeUser>& user) {
  Existing x;
  std::error_code ec;
  if (!user) {
    if (fs::exists(path, ec)) {
      x.have = Have::file;
      x.sha256 = file_sha256(path);
    }
    return x;
  }
  const fs::path rel = path.lexically_relative(user->home);
  if (rel.empty() || *rel.begin() == "..") {
    x.have = Have::other;
    return x;
  }
  const Fd dir = open_dir_under(user->home, rel.parent_path(), false, std::nullopt);
  if (!dir.ok()) {
    x.have = errno == ENOENT ? Have::none : Have::other;
    return x;
  }
  struct stat st {};
  if (::fstatat(dir.get(), rel.filename().c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
    x.have = errno == ENOENT ? Have::none : Have::other;
    return x;
  }
  if (!S_ISREG(st.st_mode)) {
    x.have = Have::other;
    return x;
  }
  x.have = Have::file;
  if (const auto data = read_at(dir.get(), rel.filename().string())) {
    x.sha256 = hex_of(tier::crypto::sha256(*data));
  }
  return x;
}

// move_aside in an open directory (no names resolved through symlinks).
bool move_aside_at(int dir, const std::string& name, const std::string& stamp) {
  for (const char* side : {"", "-wal", "-shm", "-journal", "-lock"}) {
    const std::string from = name + side;
    std::string to = from;
    to += ".bak-";
    to += stamp;
    struct stat st {};
    if (::fstatat(dir, from.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
        ::renameat(dir, from.c_str(), dir, to.c_str()) != 0) {
      return false;
    }
  }
  return true;
}

// Move a file and its DB side files aside as <name>.bak-<ts>.
bool move_aside(const fs::path& p, const std::string& stamp) {
  std::error_code ec;
  for (const char* side : {"", "-wal", "-shm", "-journal", "-lock"}) {
    const fs::path from = p.string() + side;
    if (fs::exists(from, ec)) {
      fs::rename(from, p.string() + side + ".bak-" + stamp, ec);
      if (ec) {
        return false;
      }
    }
  }
  return true;
}

}  // namespace

const char* category_name(Category c) {
  switch (c) {
    case Category::node:
      return "node";
    case Category::agent:
      return "agent";
    case Category::config:
      return "config";
    case Category::wallet:
      return "wallet";
    case Category::messenger:
      return "messenger";
    case Category::state:
      return "state";
    case Category::history:
      return "history";
  }
  return "?";
}

std::optional<Category> category_from_name(const std::string& s) {
  for (const auto c : {Category::node, Category::agent, Category::config,
                       Category::wallet, Category::messenger, Category::state,
                       Category::history}) {
    if (s == category_name(c)) {
      return c;
    }
  }
  return std::nullopt;
}

std::set<Category> default_categories() {
  return {Category::node, Category::agent, Category::config, Category::wallet,
          Category::messenger};
}

std::set<Category> full_categories() {
  auto all = default_categories();
  all.insert(Category::state);
  all.insert(Category::history);
  return all;
}

std::optional<std::set<Category>> parse_categories(const std::string& list,
                                                   std::string& err) {
  std::set<Category> out;
  std::size_t pos = 0;
  while (pos <= list.size()) {
    const auto comma = list.find(',', pos);
    const std::string item =
        list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
    if (!item.empty()) {
      const auto c = category_from_name(item);
      if (!c) {
        err = "unknown category '" + item +
              "' (node, agent, config, wallet, messenger, state, history)";
        return std::nullopt;
      }
      out.insert(*c);
    }
    if (comma == std::string::npos) {
      break;
    }
    pos = comma + 1;
  }
  return out;
}

void resolve_state_paths(Layout& layout) {
  layout.coins_path = layout.state_dir + "/coins";
  layout.shard_path = layout.state_dir + "/shard.db";
  // keeper.db lives next to the coin store, wherever [payments] store puts it.
  const auto set_keeper = [&] {
    layout.keeper_path = (fs::path(layout.coins_path).parent_path() / "keeper.db").string();
  };
  set_keeper();
  const auto text = read_file(fs::path(layout.etc_dir) / "tierd.toml");
  if (!text) {
    return;
  }
  std::string err;
  const auto cfg = tier::node::parse_config(
      std::string_view(reinterpret_cast<const char*>(text->data()), text->size()),
      err);
  if (!cfg) {
    return;
  }
  if (cfg->payments && !cfg->payments->store.empty()) {
    layout.coins_path = cfg->payments->store;
    set_keeper();
  }
  if (cfg->shard && !cfg->shard->log.empty()) {
    layout.shard_path = cfg->shard->log;
  }
}

std::vector<HomeUser> users_with_tier_home() {
  std::vector<HomeUser> out;
  std::set<std::string> homes;
  ::setpwent();
  while (const passwd* pw = ::getpwent()) {  // NOLINT(concurrency-mt-unsafe)
    if (pw->pw_dir == nullptr || pw->pw_name == nullptr) {
      continue;
    }
    std::error_code ec;
    const std::string home = pw->pw_dir;
    if (!fs::is_directory(fs::path(home) / ".tier", ec) || !homes.insert(home).second) {
      continue;
    }
    out.push_back(HomeUser{pw->pw_name, home, pw->pw_uid, pw->pw_gid});
  }
  ::endpwent();
  return out;
}

std::optional<HomeUser> find_user(const std::string& name) {
  const passwd* pw = ::getpwnam(name.c_str());
  if (pw == nullptr || pw->pw_dir == nullptr) {
    return std::nullopt;
  }
  return HomeUser{name, pw->pw_dir, pw->pw_uid, pw->pw_gid};
}

bool create_backup(const BackupOptions& opt, const std::string& out_path,
                   std::FILE* log, std::string& err) {
  Staging staging;
  if (!staging.ok()) {
    err = "cannot create a staging directory";
    return false;
  }
  std::vector<Source> sources = collect(opt, log);

  // Snapshot every file into staging first (DBs through their own copy APIs),
  // so the manifest can carry final sizes and hashes.
  Manifest m;
  m.created = static_cast<std::int64_t>(std::time(nullptr));
  m.host = opt.host;
  m.version = opt.tier_version;
  m.categories = opt.categories;
  for (std::size_t i = 0; i < sources.size(); ++i) {
    auto& s = sources[i];
    const fs::path staged = staging.file(i);
    bool ok = false;
    // A file in a user's home: a plain file is read through its open directory
    // (open_dir_under, O_NOFOLLOW); a database is copied with the user's own ids
    // (as_user), so the kernel refuses whatever a symlink of theirs points to.
    switch (s.method) {
      case Method::copy: {
        std::optional<std::vector<Byte>> data;
        if (s.user) {
          const Fd dir =
              open_dir_under(s.user->home, s.rel.parent_path(), false, std::nullopt);
          if (dir.ok()) {
            data = read_at(dir.get(), s.rel.filename().string());
          }
        } else {
          data = read_file(s.path);
        }
        if (!data) {
          err = "cannot read " + s.path.string() +
                (s.user ? " (a symbolic link in a home is not followed)" : " (run as root?)");
          return false;
        }
        ok = write_file(staged, *data, 0600);
        break;
      }
      case Method::sqlite:
        ok = s.user ? sqlite_copy_as(*s.user, s.path, staged, err)
                    : sqlite_copy(s.path, staged, err);
        break;
      case Method::lmdb:
        ok = lmdb_copy(s.path, staged, err);
        break;
    }
    if (!ok) {
      if (err.empty()) {
        err = "cannot stage " + s.path.string();
      }
      return false;
    }
    const auto data = read_file(staged);
    if (!data) {
      err = "cannot read staged copy of " + s.path.string();
      return false;
    }
    s.entry.size = data->size();
    s.entry.sha256 = hex_of(tier::crypto::sha256(*data));
    m.files.push_back(s.entry);
    if (log != nullptr) {
      std::fprintf(log, "  + %-9s %s\n", category_name(s.entry.category),
                   s.path.c_str());
    }
  }

  const int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
                        0600);
  if (fd < 0) {
    err = "cannot create " + out_path + ": " + std::strerror(errno);
    return false;
  }
  std::FILE* f = ::fdopen(fd, "wb");
  if (f == nullptr) {
    ::close(fd);
    err = "cannot open " + out_path;
    return false;
  }
  bool ok = true;
  {
    ArchiveWriter w(f, opt.passphrase);
    const std::string text = encode_manifest(m);
    std::vector<Byte> len;
    put_u32(len, static_cast<std::uint32_t>(text.size()));
    w.write(len);
    w.write(std::span<const Byte>(reinterpret_cast<const Byte*>(text.data()),
                                  text.size()));
    for (std::size_t i = 0; i < sources.size() && w.ok(); ++i) {
      const auto data = read_file(staging.file(i));
      if (!data) {
        ok = false;
        break;
      }
      w.write(*data);
    }
    ok = ok && w.finish();
  }
  ok = ::fsync(::fileno(f)) == 0 && ok;
  ok = std::fclose(f) == 0 && ok;
  if (!ok) {
    std::error_code ec;
    fs::remove(out_path, ec);
    err = "writing " + out_path + " failed";
    return false;
  }
  if (log != nullptr) {
    std::fprintf(log, "%zu file(s) -> %s (%s)\n", m.files.size(), out_path.c_str(),
                 opt.passphrase ? "encrypted" : "NOT encrypted");
  }
  return true;
}

namespace {

// Put a staged file in place in a user's home: directories below the home
// opened (and made) with O_NOFOLLOW, the file created, aside-moved and renamed
// in that open directory, mode and owner set on the open file.
bool restore_home_file(const Entry& e, const Target& t, bool set_owner, bool replace,
                       const fs::path& staged, const std::string& stamp,
                       std::string& err) {
  if (!t.user) {
    err = "not a home target: " + t.path.string();
    return false;
  }
  const HomeUser& user = *t.user;
  const fs::path rel = t.path.lexically_relative(user.home);
  if (rel.empty() || *rel.begin() == "..") {
    err = "cannot place " + t.path.string();
    return false;
  }
  std::optional<Owner> dir_owner;
  std::optional<Owner> file_owner;
  if (set_owner) {
    dir_owner = Owner{user.uid, user.gid};
    Owner o;
    owner_ids(e, t.user, o.uid, o.gid);
    file_owner = o;
  }
  // A home not there yet is made as before (its parents are not the user's).
  std::error_code hec;
  if (!fs::exists(user.home, hec) &&
      !make_parents(fs::path(user.home) / ".", t.user, set_owner)) {
    err = "cannot create the home " + user.home;
    return false;
  }
  const Fd dir = open_dir_under(user.home, rel.parent_path(), true, dir_owner);
  if (!dir.ok()) {
    err = "cannot open the directory for " + t.path.string() + ": " +
          std::strerror(errno) + " (a symbolic link in the home is not followed)";
    return false;
  }
  const auto data = read_file(staged);
  const std::string name = rel.filename().string();
  const std::string tmp = name + ".tmp-" + std::to_string(::getpid());
  (void)::unlinkat(dir.get(), tmp.c_str(), 0);  // a leftover (or planted) name
  if (!data || !create_at(dir.get(), tmp, *data, static_cast<mode_t>(e.mode), file_owner)) {
    err = "cannot write " + (t.path.parent_path() / tmp).string();
    return false;
  }
  if (replace && !move_aside_at(dir.get(), name, stamp)) {
    (void)::unlinkat(dir.get(), tmp.c_str(), 0);
    err = "cannot move the existing " + t.path.string() + " aside";
    return false;
  }
  if (::renameat(dir.get(), tmp.c_str(), dir.get(), name.c_str()) != 0) {
    err = "cannot put " + t.path.string() + " in place: " + std::strerror(errno);
    return false;
  }
  return true;
}

}  // namespace

bool restore_backup(const std::string& archive_path, const RestoreOptions& opt,
                    std::FILE* log, RestoreReport& report, std::string& err) {
  std::FILE* f = std::fopen(archive_path.c_str(), "rb");
  if (f == nullptr) {
    err = "cannot open " + archive_path;
    return false;
  }
  struct Closer {
    std::FILE* f;
    ~Closer() { std::fclose(f); }
  } closer{f};

  ArchiveReader r(f);
  if (!r.open(opt.passphrase, err)) {
    return false;
  }
  std::array<Byte, 4> lb{};
  if (!r.read(lb, err)) {
    return false;
  }
  const std::uint32_t mlen = get_u32(lb.data());
  if (mlen > kMaxManifest) {
    err = "corrupt archive (manifest too large)";
    return false;
  }
  std::string text(mlen, '\0');
  if (!r.read(std::span<Byte>(reinterpret_cast<Byte*>(text.data()), text.size()),
              err)) {
    return false;
  }
  const auto m = decode_manifest(text, err);
  if (!m) {
    return false;
  }

  // Verify the whole archive into staging before planning any write.
  Staging staging;
  if (!staging.ok()) {
    err = "cannot create a staging directory";
    return false;
  }
  for (std::size_t i = 0; i < m->files.size(); ++i) {
    const auto& e = m->files[i];
    std::vector<Byte> data(static_cast<std::size_t>(e.size));
    if (!r.read(data, err)) {
      return false;
    }
    if (hex_of(tier::crypto::sha256(data)) != e.sha256) {
      err = "archive is damaged: checksum mismatch for " + e.name;
      return false;
    }
    if (!write_file(staging.file(i), data, 0600)) {
      err = "cannot write to the staging directory";
      return false;
    }
  }
  if (!r.at_clean_end()) {
    err = "archive has trailing or missing data";
    return false;
  }

  if (log != nullptr) {
    std::fprintf(log, "archive: host %s, tier %s, %zu file(s), categories %s\n",
                 m->host.c_str(), m->version.c_str(), m->files.size(),
                 join_categories(m->categories).c_str());
  }

  enum class Action : std::uint8_t { create, replace, same, skip };
  struct Step {
    std::size_t index;
    Target target;
    Action action;
    std::string why;
  };
  std::vector<Step> plan;
  bool touches_node = false;
  bool writes_node_key = false;
  for (std::size_t i = 0; i < m->files.size(); ++i) {
    const auto& e = m->files[i];
    if (opt.categories.count(e.category) == 0) {
      continue;
    }
    Step s{i, map_target(e, opt), Action::skip, {}};
    if (!s.target.skip_reason.empty()) {
      s.why = s.target.skip_reason;
    } else {
      const Existing x = existing_at(s.target.path, s.target.user);
      if (x.have == Have::none) {
        s.action = Action::create;
      } else if (x.have == Have::other) {
        s.why = "not a regular file, or behind a symbolic link in the home; left alone";
      } else if (x.sha256 == e.sha256) {
        s.action = Action::same;
      } else if (opt.override_existing) {
        s.action = Action::replace;
      } else {
        s.why = "exists and differs (--override replaces it)";
      }
    }
    if ((s.action == Action::create || s.action == Action::replace) &&
        (e.category == Category::node || e.category == Category::state)) {
      touches_node = true;
      writes_node_key = writes_node_key || e.name == "state/node_key";
    }
    plan.push_back(std::move(s));
  }

  for (const auto& s : plan) {
    const auto& e = m->files[s.index];
    const char* verb = s.action == Action::create    ? "create "
                       : s.action == Action::replace ? "replace"
                       : s.action == Action::same    ? "same   "
                                                     : "skip   ";
    if (log != nullptr) {
      std::fprintf(log, "  %s %-9s %s%s%s\n", verb, category_name(e.category),
                   s.target.path.empty() ? e.name.c_str() : s.target.path.c_str(),
                   s.why.empty() ? "" : "  - ", s.why.c_str());
    }
  }
  if (writes_node_key && !m->host.empty() && m->host != opt.host && log != nullptr) {
    std::fprintf(log,
                 "WARNING: the node key comes from host '%s'. Two machines must "
                 "never run the same node key; stop the old one for good.\n",
                 m->host.c_str());
  }
  if (touches_node && opt.node_running) {
    err = "tierd is running: stop it first (systemctl stop tierd) - node keys "
          "and state are not replaced under a live node";
    return false;
  }
  if (opt.dry_run) {
    for (const auto& s : plan) {
      switch (s.action) {
        case Action::create: ++report.created; break;
        case Action::replace: ++report.replaced; break;
        case Action::same: ++report.unchanged; break;
        case Action::skip: ++report.skipped; break;
      }
    }
    return true;
  }

  char stamp[32];
  const std::time_t now = std::time(nullptr);
  std::tm tm{};
  ::localtime_r(&now, &tm);
  std::strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", &tm);

  for (const auto& s : plan) {
    const auto& e = m->files[s.index];
    if (s.action == Action::same) {
      ++report.unchanged;
      continue;
    }
    if (s.action == Action::skip) {
      ++report.skipped;
      continue;
    }
    const fs::path& target = s.target.path;
    if (s.target.user) {
      if (!restore_home_file(e, s.target, opt.set_owner, s.action == Action::replace,
                             staging.file(s.index), stamp, err)) {
        return false;
      }
      if (s.action == Action::create) {
        ++report.created;
      } else {
        ++report.replaced;
      }
      continue;
    }
    if (!make_parents(target, s.target.user, opt.set_owner)) {
      err = "cannot create the directory for " + target.string();
      return false;
    }
    const auto data = read_file(staging.file(s.index));
    const fs::path tmp = target.string() + ".tmp-" + std::to_string(::getpid());
    if (!data || !write_file(tmp, *data, static_cast<mode_t>(e.mode))) {
      err = "cannot write " + tmp.string();
      return false;
    }
    (void)::chmod(tmp.c_str(), static_cast<mode_t>(e.mode));
    if (opt.set_owner) {
      uid_t uid = 0;
      gid_t gid = 0;
      owner_ids(e, s.target.user, uid, gid);
      if (::chown(tmp.c_str(), uid, gid) != 0) {
        err = "cannot set the owner of " + target.string();
        return false;
      }
    }
    if (s.action == Action::replace && !move_aside(target, stamp)) {
      err = "cannot move the existing " + target.string() + " aside";
      return false;
    }
    std::error_code ec;
    fs::rename(tmp, target, ec);
    if (ec) {
      err = "cannot put " + target.string() + " in place: " + ec.message();
      return false;
    }
    if (s.action == Action::create) {
      ++report.created;
    } else {
      ++report.replaced;
    }
  }
  return true;
}

}  // namespace tier::backup
