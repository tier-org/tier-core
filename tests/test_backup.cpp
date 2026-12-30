// tierctl backup / restore core (apps/cli/src/backup.*): archive round trip
// (encrypted and plain), live SQLite / LMDB snapshots, layout remapping, users
// missing on the target, skip / override / same, dry run, refusal under a
// running node, and rejection of a wrong passphrase, tampering and truncation.
#include <lmdb.h>
#include <sqlite3.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <vector>

#include "backup.hpp"

namespace {

namespace fs = std::filesystem;
using tier::backup::Category;

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

void put(const fs::path& p, const std::string& text) {
  fs::create_directories(p.parent_path());
  std::ofstream(p, std::ios::binary) << text;
}

std::string get(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void make_sqlite(const fs::path& p, const std::string& value) {
  fs::create_directories(p.parent_path());
  sqlite3* db = nullptr;
  sqlite3_open(p.c_str(), &db);
  sqlite3_exec(db, "PRAGMA journal_mode=WAL; CREATE TABLE t(v TEXT);", nullptr,
               nullptr, nullptr);
  const std::string ins = "INSERT INTO t VALUES('" + value + "');";
  sqlite3_exec(db, ins.c_str(), nullptr, nullptr, nullptr);
  sqlite3_close(db);
}

std::string read_sqlite(const fs::path& p) {
  sqlite3* db = nullptr;
  std::string out;
  if (sqlite3_open_v2(p.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) == SQLITE_OK) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT v FROM t", -1, &st, nullptr) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) {
      out = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
    }
    sqlite3_finalize(st);
  }
  sqlite3_close(db);
  return out;
}

void make_lmdb(const fs::path& p, const std::string& value) {
  fs::create_directories(p.parent_path());
  MDB_env* env = nullptr;
  mdb_env_create(&env);
  mdb_env_set_mapsize(env, std::size_t{1} << 24);
  mdb_env_open(env, p.c_str(), MDB_NOSUBDIR, 0600);
  MDB_txn* txn = nullptr;
  mdb_txn_begin(env, nullptr, 0, &txn);
  MDB_dbi dbi = 0;
  mdb_dbi_open(txn, nullptr, 0, &dbi);
  std::string k = "k";
  std::string v = value;
  MDB_val key{k.size(), k.data()};
  MDB_val val{v.size(), v.data()};
  mdb_put(txn, dbi, &key, &val, 0);
  mdb_txn_commit(txn);
  mdb_env_close(env);
}

std::string read_lmdb(const fs::path& p) {
  MDB_env* env = nullptr;
  std::string out;
  mdb_env_create(&env);
  if (mdb_env_open(env, p.c_str(), MDB_NOSUBDIR | MDB_RDONLY, 0600) == 0) {
    MDB_txn* txn = nullptr;
    mdb_txn_begin(env, nullptr, MDB_RDONLY, &txn);
    MDB_dbi dbi = 0;
    mdb_dbi_open(txn, nullptr, 0, &dbi);
    std::string k = "k";
    MDB_val key{k.size(), k.data()};
    MDB_val val{};
    if (mdb_get(txn, dbi, &key, &val) == 0) {
      out.assign(static_cast<const char*>(val.mv_data), val.mv_size);
    }
    mdb_txn_abort(txn);
  }
  mdb_env_close(env);
  return out;
}

tier::backup::Layout layout_at(const fs::path& root) {
  tier::backup::Layout l;
  l.state_dir = (root / "var/lib/tier").string();
  l.etc_dir = (root / "etc/tier").string();
  l.agent_dir = (root / "var/lib/tier-agent").string();
  tier::backup::resolve_state_paths(l);
  return l;
}

tier::backup::HomeUser user_at(const std::string& name, const fs::path& home) {
  return tier::backup::HomeUser{name, home.string(), ::getuid(), ::getgid()};
}

tier::backup::RestoreOptions restore_opts(const fs::path& root,
                                          const fs::path& alice_home,
                                          const std::string& pass) {
  tier::backup::RestoreOptions o;
  o.categories = tier::backup::default_categories();
  o.layout = layout_at(root);
  o.find_user = [alice_home](const std::string& n)
      -> std::optional<tier::backup::HomeUser> {
    if (n == "alice") {
      return user_at("alice", alice_home);
    }
    return std::nullopt;  // bob does not exist on the target
  };
  o.passphrase = [pass]() -> std::optional<std::string> { return pass; };
  o.set_owner = false;
  o.host = "target-host";
  return o;
}

bool restore(const std::string& archive, const tier::backup::RestoreOptions& o,
             tier::backup::RestoreReport& rep, std::string& err) {
  rep = {};
  err.clear();
  return tier::backup::restore_backup(archive, o, nullptr, rep, err);
}

}  // namespace

int main() {
  const fs::path base = fs::temp_directory_path() /
                        ("tier_backup_test_" + std::to_string(::getpid()));
  fs::remove_all(base);
  const fs::path src = base / "src";
  const fs::path dst = base / "dst";
  const auto sl = layout_at(src);

  // Source machine.
  put(fs::path(sl.state_dir) / "node_key", "NODEKEY");
  put(fs::path(sl.state_dir) / "users/abc.seed", "USERSEED");
  make_sqlite(fs::path(sl.state_dir) / "mailbox.db", "mail");
  make_lmdb(fs::path(sl.coins_path), "coins");
  make_sqlite(fs::path(sl.keeper_path), "kept");
  put(fs::path(sl.etc_dir) / "tierd.toml", "preset = \"validator\"\n");
  put(fs::path(sl.etc_dir) / "agent.toml", "x = 1\n");
  put(fs::path(sl.agent_dir) / "agent-agent.seed", "AGENTSEED");
  const fs::path alice_src = src / "home/alice";
  const fs::path bob_src = src / "home/bob";
  put(alice_src / ".tier/wallet/keystore/main.json", "{\"alice\":1}");
  make_sqlite(alice_src / ".tier/wallet/mainnet.db", "coins-of-alice");
  put(alice_src / ".tier/messenger/keystore/me.json", "{\"msg\":1}");
  make_sqlite(alice_src / ".tier/messenger/mainnet.db", "history");
  put(bob_src / ".tier/wallet/keystore/bob.json", "{\"bob\":1}");

  tier::backup::BackupOptions bo;
  bo.categories = tier::backup::full_categories();
  bo.layout = sl;
  bo.users = {user_at("alice", alice_src), user_at("bob", bob_src)};
  bo.passphrase = "correct horse";
  bo.host = "src-host";
  bo.tier_version = "0.0.0";
  const std::string archive = (base / "full.tbk").string();
  std::string err;
  check(tier::backup::create_backup(bo, archive, nullptr, err), "full backup written");
  if (!err.empty()) {
    std::fprintf(stderr, "  create_backup: %s\n", err.c_str());
  }
  check(!tier::backup::create_backup(bo, archive, nullptr, err),
        "backup never overwrites an existing archive");
  check(get(archive).find("NODEKEY") == std::string::npos,
        "encrypted archive does not contain the key in clear");

  const fs::path alice_dst = dst / "home/alice";
  tier::backup::RestoreReport rep;

  // Wrong passphrase: refused, nothing written.
  {
    auto o = restore_opts(dst, alice_dst, "wrong");
    check(!restore(archive, o, rep, err), "wrong passphrase refused");
    check(!fs::exists(dst), "nothing written on a wrong passphrase");
  }

  // Running node: node/state writes refused.
  {
    auto o = restore_opts(dst, alice_dst, "correct horse");
    o.node_running = true;
    check(!restore(archive, o, rep, err), "restore refused while tierd runs");
    check(!fs::exists(dst), "nothing written when refused");
  }

  // Dry run: plan only.
  {
    auto o = restore_opts(dst, alice_dst, "correct horse");
    o.dry_run = true;
    check(restore(archive, o, rep, err) && rep.created > 0, "dry run plans creates");
    check(!fs::exists(dst), "dry run writes nothing");
  }

  // Default restore: keys, configs, wallet + messenger keystores; bob skipped;
  // state and history not restored (not in the default set).
  const auto dl = layout_at(dst);
  {
    auto o = restore_opts(dst, alice_dst, "correct horse");
    check(restore(archive, o, rep, err), "default restore succeeds");
    check(get(fs::path(dl.state_dir) / "node_key") == "NODEKEY", "node key restored");
    check(get(fs::path(dl.state_dir) / "users/abc.seed") == "USERSEED",
          "hosted user seed restored");
    check(get(fs::path(dl.etc_dir) / "agent.toml") == "x = 1\n", "config restored");
    check(get(fs::path(dl.agent_dir) / "agent-agent.seed") == "AGENTSEED",
          "agent seed restored");
    check(get(alice_dst / ".tier/wallet/keystore/main.json") == "{\"alice\":1}",
          "wallet keystore restored for an existing user");
    check(read_sqlite(alice_dst / ".tier/wallet/mainnet.db") == "coins-of-alice",
          "wallet DB restored (live sqlite snapshot)");
    check(get(alice_dst / ".tier/messenger/keystore/me.json") == "{\"msg\":1}",
          "messenger keystore restored");
    check(!fs::exists(dst / "home/bob"), "missing user skipped");
    check(rep.skipped == 1, "one file skipped (bob's)");
    check(!fs::exists(fs::path(dl.state_dir) / "mailbox.db") &&
              !fs::exists(dl.coins_path) && !fs::exists(dl.keeper_path) &&
              !fs::exists(alice_dst / ".tier/messenger/mainnet.db"),
          "state and history need --full");
  }

  // Again: everything already in place.
  {
    auto o = restore_opts(dst, alice_dst, "correct horse");
    check(restore(archive, o, rep, err) && rep.created == 0 && rep.replaced == 0 &&
              rep.unchanged > 0,
          "second restore finds everything unchanged");
  }

  // A differing file is kept unless --override; with it, the old one is kept
  // as .bak-<time>.
  const fs::path cfg = fs::path(dl.etc_dir) / "tierd.toml";
  put(cfg, "edited\n");
  {
    auto o = restore_opts(dst, alice_dst, "correct horse");
    check(restore(archive, o, rep, err) && get(cfg) == "edited\n" && rep.skipped == 2,
          "differing file kept without --override");
    o.override_existing = true;
    check(restore(archive, o, rep, err) && rep.replaced == 1 &&
              get(cfg) == "preset = \"validator\"\n",
          "--override replaces the differing file");
    bool bak = false;
    for (const auto& de : fs::directory_iterator(dl.etc_dir)) {
      bak = bak || (de.path().filename().string().rfind("tierd.toml.bak-", 0) == 0 &&
                    get(de.path()) == "edited\n");
    }
    check(bak, "the replaced file is kept as .bak-<time>");
  }

  // --full: state (live sqlite + LMDB) and history.
  {
    auto o = restore_opts(dst, alice_dst, "correct horse");
    o.categories = tier::backup::full_categories();
    check(restore(archive, o, rep, err), "full restore succeeds");
    check(read_sqlite(fs::path(dl.state_dir) / "mailbox.db") == "mail",
          "mailbox restored");
    check(read_lmdb(dl.coins_path) == "coins", "coin store restored (LMDB copy)");
    check(read_sqlite(dl.keeper_path) == "kept", "keeper records restored");
    check(read_sqlite(alice_dst / ".tier/messenger/mainnet.db") == "history",
          "messenger history restored");
  }

  // Tampering and truncation are detected.
  {
    std::string bytes = get(archive);
    std::string tampered = bytes;
    tampered[bytes.size() / 2] = static_cast<char>(tampered[bytes.size() / 2] ^ 0x01);
    const std::string tpath = (base / "tampered.tbk").string();
    std::ofstream(tpath, std::ios::binary) << tampered;
    auto o = restore_opts(base / "t1", base / "t1/home/alice", "correct horse");
    check(!restore(tpath, o, rep, err), "tampered archive refused");
    check(!fs::exists(base / "t1"), "nothing written from a tampered archive");

    const std::string cpath = (base / "cut.tbk").string();
    std::ofstream(cpath, std::ios::binary) << bytes.substr(0, bytes.size() - 20);
    check(!restore(cpath, o, rep, err), "truncated archive refused");
  }

  // Plain (unencrypted) archive, wallet-only selection.
  {
    tier::backup::BackupOptions po = bo;
    po.passphrase.reset();
    po.categories = {Category::wallet};
    const std::string plain = (base / "plain.tbk").string();
    check(tier::backup::create_backup(po, plain, nullptr, err), "plain backup written");
    auto o = restore_opts(base / "p", base / "p/home/alice", "unused");
    o.passphrase = nullptr;
    check(restore(plain, o, rep, err) && rep.created == 2,
          "plain archive restores without a passphrase");
    check(!fs::exists(base / "p/var/lib/tier/node_key"),
          "only the selected category was archived");
  }

  // Symbolic links in a user's home (theirs to plant; backup and restore run as
  // root) are not followed: not to read a file elsewhere into the archive, not
  // to write a restored one elsewhere.
  {
    const fs::path out = base / "outside";
    put(out / "secret.json", "SECRET-FILE");
    put(out / "ks/x.json", "SECRET-DIR");
    make_sqlite(out / "other.db", "SECRET-DB");
    const fs::path mal = base / "m/home/mallory";
    put(mal / ".tier/wallet/keystore/ok.json", "MALLORY-OK");
    fs::create_symlink(out / "secret.json", mal / ".tier/wallet/keystore/k.json");
    fs::create_symlink(out / "other.db", mal / ".tier/wallet/w.db");
    fs::create_directories(mal / ".tier/messenger");
    fs::create_symlink(out / "ks", mal / ".tier/messenger/keystore");
    tier::backup::BackupOptions mo;
    mo.categories = {Category::wallet, Category::messenger};
    mo.layout = layout_at(base / "m");
    mo.users = {user_at("mallory", mal)};
    mo.host = "m";
    mo.tier_version = "0.0.0";
    const std::string marc = (base / "mallory.tbk").string();
    std::FILE* mlog = std::tmpfile();
    check(tier::backup::create_backup(mo, marc, mlog, err), "symlinks: backup written");
    std::string logged;
    if (mlog != nullptr) {
      std::rewind(mlog);
      std::array<char, 4096> chunk{};
      std::size_t got = 0;
      while ((got = std::fread(chunk.data(), 1, chunk.size(), mlog)) > 0) {
        logged.append(chunk.data(), got);
      }
      std::fclose(mlog);
    }
    // Skipped, but not silently: the run says what it left out.
    check(logged.find("keystore/k.json: a symbolic link") != std::string::npos &&
              logged.find("w.db: a symbolic link") != std::string::npos &&
              logged.find("messenger/keystore: a symbolic link") != std::string::npos,
          "symlinks: each skipped symlink is reported");
    const std::string text = get(marc);
    check(text.find("MALLORY-OK") != std::string::npos,
          "symlinks: the user's real file is archived");
    check(text.find("SECRET-FILE") == std::string::npos &&
              text.find("SECRET-DIR") == std::string::npos &&
              text.find("SECRET-DB") == std::string::npos,
          "symlinks: nothing a home symlink points to is archived");

    // Restore of alice's wallet (the plain archive) into a home where the
    // wallet directory is a symlink elsewhere and a keystore file is a symlink.
    const fs::path home = base / "r/home/alice";
    const fs::path trap = base / "trap";
    fs::create_directories(trap);
    fs::create_directories(home / ".tier");
    fs::create_symlink(trap, home / ".tier/wallet");
    auto o = restore_opts(base / "r", home, "unused");
    o.passphrase = nullptr;
    o.categories = {Category::wallet};
    const std::string plain = (base / "plain.tbk").string();
    // The archive: alice's keystore and wallet DB, and bob's keystore (no bob
    // here: always skipped).
    check(restore(plain, o, rep, err) && rep.created == 0 && rep.skipped == 3,
          "symlinks: a symlinked wallet directory is left alone");
    check(fs::is_empty(trap), "symlinks: nothing written where it points");

    fs::remove(home / ".tier/wallet");
    put(home / ".tier/wallet/mainnet.db.keep", "x");  // the directory, for real
    fs::create_directories(home / ".tier/wallet/keystore");
    fs::create_symlink(out / "secret.json", home / ".tier/wallet/keystore/main.json");
    o.override_existing = true;
    check(restore(plain, o, rep, err) && rep.created == 1 && rep.skipped == 2,
          "symlinks: a symlinked target file is left alone, the other created");
    check(get(out / "secret.json") == "SECRET-FILE",
          "symlinks: the file a target symlink points to is untouched");
    check(fs::is_symlink(home / ".tier/wallet/keystore/main.json"),
          "symlinks: the symlink itself is not replaced either");
  }

  fs::remove_all(base);
  if (g_failures == 0) {
    std::puts("backup: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
