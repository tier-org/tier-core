#pragma once

#include <sys/types.h>

#include <cstdint>
#include <cstdio>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>

// `tierctl backup` / `tierctl restore`: one archive with everything on a host
// that the network cannot give back - node and hosted-user keys, agent keys,
// configs, and every system user's tier wallet / messenger keystores and wallet
// DB - optionally the node's state databases as well.
//
// Archive (.tbk): a header, then a chunked stream. Encrypted by default: the key
// is PBKDF2-SHA256(passphrase) and each 64 KiB chunk is ChaCha20-Poly1305 sealed
// with its index and a final-chunk flag in the AAD, so reordering, tampering
// and truncation are all detected. The stream is a text manifest (one line per
// file: category, mode, owner, group, size, sha256, logical name) followed by
// the file bodies in manifest order. Logical names are layout-relative
// ("state/node_key", "etc/tierd.toml", "home/<user>/wallet/keystore/x.json"),
// so a restore maps them onto the target machine's layout and users.
//
// Live databases are never copied byte-for-byte: SQLite files go through the
// online backup API and the LMDB coin store through mdb_env_copy2, both safe
// while tierd runs. Restore decrypts and verifies everything into a staging
// directory before touching a single target file.
namespace tier::backup {

enum class Category : std::uint8_t {
  node,
  agent,
  config,
  wallet,
  messenger,
  state,
  history
};

[[nodiscard]] const char* category_name(Category c);
[[nodiscard]] std::optional<Category> category_from_name(const std::string& s);
// What a plain `backup` / `restore` covers, and what --full adds on top.
[[nodiscard]] std::set<Category> default_categories();
[[nodiscard]] std::set<Category> full_categories();
// "wallet,messenger" -> set; nullopt on an unknown name (err names it).
[[nodiscard]] std::optional<std::set<Category>> parse_categories(
    const std::string& list, std::string& err);

// Where the node-side files live on this machine.
struct Layout {
  std::string state_dir = "/var/lib/tier";        // node_key, users/, mailbox.db
  std::string etc_dir = "/etc/tier";              // tierd.toml, tierd.env, agent tomls
  std::string agent_dir = "/var/lib/tier-agent";  // agent seeds and store
  std::string coins_path;  // LMDB coin store file (default <state_dir>/coins)
  std::string shard_path;  // shard log (default <state_dir>/shard.db)
  std::string keeper_path;  // keeper records, next to the coin store (keeper.db)
};
// Fill coins_path/shard_path/keeper_path from <etc_dir>/tierd.toml ([payments]
// store, [shard] log) or the packaged defaults. keeper.db sits in the coin
// store's directory, as tierd places it.
void resolve_state_paths(Layout& layout);

// A system user whose home may hold ~/.tier.
struct HomeUser {
  std::string name;
  std::string home;
  uid_t uid = 0;
  gid_t gid = 0;
};
// Every passwd user whose home has a .tier directory.
[[nodiscard]] std::vector<HomeUser> users_with_tier_home();
[[nodiscard]] std::optional<HomeUser> find_user(const std::string& name);

struct BackupOptions {
  std::set<Category> categories;
  Layout layout;
  std::vector<HomeUser> users;           // whose ~/.tier to include
  std::optional<std::string> passphrase;  // nullopt = unencrypted archive
  std::string host;
  std::string tier_version;
};

// Write the archive to `out_path` (created 0600, never overwriting). Progress
// lines go to `log`. Returns false with `err` set; a partial file is removed.
bool create_backup(const BackupOptions& opt, const std::string& out_path,
                   std::FILE* log, std::string& err);

struct RestoreOptions {
  std::set<Category> categories;
  Layout layout;
  std::function<std::optional<HomeUser>(const std::string&)> find_user;
  // Called only if the archive is encrypted.
  std::function<std::optional<std::string>()> passphrase;
  bool override_existing = false;  // replace differing files (old -> .bak-<ts>)
  bool dry_run = false;            // print the plan, change nothing
  bool node_running = false;       // tierd is up: refuse node/state writes
  bool set_owner = true;           // chown restored files (off in tests)
  std::string host;                // this machine, for the node-key warning
};

struct RestoreReport {
  int created = 0;
  int replaced = 0;
  int unchanged = 0;
  int skipped = 0;
};

// Restore `archive_path`. Prints the plan (and, unless dry_run, applies it) to
// `log`. Returns false with `err` set on a bad archive, wrong passphrase, or a
// refused write; nothing is written unless the whole archive verified.
bool restore_backup(const std::string& archive_path, const RestoreOptions& opt,
                    std::FILE* log, RestoreReport& report, std::string& err);

}  // namespace tier::backup
