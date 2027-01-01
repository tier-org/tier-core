#include <cstdio>
#include <string>

#include "config.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

tier::node::Config parse_ok(const char* text) {
  std::string err;
  auto cfg = tier::node::parse_config(text, err);
  if (!cfg) {
    std::fprintf(stderr, "unexpected parse error: %s\n", err.c_str());
    ++g_failures;
    return {};
  }
  return *cfg;
}

bool parse_fails(const char* text) {
  std::string err;
  return !tier::node::parse_config(text, err).has_value();
}

}  // namespace

int main() {
  // Full, well-formed config exercising every key, arrays, quoting and comments.
  {
    const auto cfg = parse_ok(
        "# node config\n"
        "network = \"testnet\"\n"
        "version_range = \"1.4.0,1.5.0\"\n"
        "roles = [\"validator\", \"keeper\"]   # primary + storage\n"
        "seeds = [\"[fd00::2]:7777\", \"10.0.0.2:7777\"]\n");
    check(cfg.network && *cfg.network == "testnet", "network parsed");
    check(cfg.version_range && *cfg.version_range == "1.4.0,1.5.0",
          "version_range parsed");
    check(cfg.roles && cfg.roles->size() == 2 && (*cfg.roles)[0] == "validator" &&
              (*cfg.roles)[1] == "keeper",
          "roles array parsed");
    check(cfg.seeds && cfg.seeds->size() == 2 &&
              (*cfg.seeds)[0] == "[fd00::2]:7777" &&
              (*cfg.seeds)[1] == "10.0.0.2:7777",
          "seeds array parsed (IPv6 bracket preserved)");
  }

  // Absent keys stay unset; the daemon then falls back to env/baked.
  {
    const auto cfg = parse_ok("network = \"mainnet\"\n");
    check(cfg.network.has_value(), "present key set");
    check(!cfg.roles && !cfg.seeds && !cfg.version_range,
          "absent keys remain unset");
  }

  // Empty and comment-only input is valid and yields an all-unset config.
  {
    const auto cfg = parse_ok("\n  \n# just a comment\n");
    check(!cfg.network && !cfg.roles && !cfg.seeds && !cfg.version_range,
          "empty config is all-unset");
  }

  // A bare scalar is accepted for an array key as a single element, and a bare
  // scalar for a string key works too.
  {
    const auto cfg = parse_ok("roles = transmitter\nnetwork = testnet\n");
    check(cfg.roles && cfg.roles->size() == 1 && (*cfg.roles)[0] == "transmitter",
          "bare scalar becomes single-element array");
    check(cfg.network && *cfg.network == "testnet", "bare scalar string");
  }

  // An empty array is valid (an explicit "no seeds" / isolated node).
  {
    const auto cfg = parse_ok("seeds = []\n");
    check(cfg.seeds && cfg.seeds->empty(), "empty array parsed");
  }

  // The [payments] table: the coin-store path (genesis is resolved by network,
  // not configured here).
  {
    const auto cfg = parse_ok(
        "network = \"testnet\"\n"
        "roles = [\"validator\"]\n"
        "[payments]\n"
        "store = \"/var/lib/tier/coins\"   # LMDB\n");
    check(cfg.payments.has_value(), "payments table present");
    check(cfg.payments && cfg.payments->store == "/var/lib/tier/coins",
          "payments store parsed");
  }

  // No [payments] table = payments stays unset.
  {
    const auto cfg = parse_ok("network = \"testnet\"\n");
    check(!cfg.payments.has_value(), "payments absent stays unset");
  }

  // Payment error cases.
  check(parse_fails("[payments]\nstore = \"a\"\nstore = \"b\"\n"),
        "duplicate payments key rejected");
  check(parse_fails("[payments]\ngenesis = \"a\"\n"),
        "genesis key rejected (resolved by network, not configured)");
  check(parse_fails("[payments]\nbogus = \"a\"\n"),
        "unknown payments key rejected");
  check(parse_fails("[payments]\nstore = \"\"\n"),
        "empty payments path rejected");
  check(parse_fails("[payments]\nstore = [\"a\"]\n"),
        "payments key given array rejected");
  check(parse_fails("[payments]\n[payments]\n"), "duplicate payments table rejected");

  // The [shard] table: just a log path (the instance comes from genesis).
  {
    const auto cfg = parse_ok(
        "roles = [\"validator\"]\n"
        "[shard]\n"
        "log = \"/var/lib/tier/shard.db\"\n");
    check(cfg.shard.has_value(), "shard table present");
    check(cfg.shard && cfg.shard->log == "/var/lib/tier/shard.db",
          "shard log parsed");
  }
  {
    const auto cfg = parse_ok("network = \"testnet\"\n");
    check(!cfg.shard.has_value(), "shard absent stays unset");
  }
  // Shard error cases.
  check(parse_fails("[shard]\nlog = \"a\"\nlog = \"b\"\n"),
        "duplicate shard log rejected");
  check(parse_fails("[shard]\nbogus = \"a\"\n"), "unknown shard key rejected");
  check(parse_fails("[shard]\nlog = [\"a\"]\n"),
        "shard scalar key given array rejected");
  check(parse_fails("[shard]\nmembers = [\"aa\"]\n"),
        "removed shard members key rejected");
  check(parse_fails("[shard]\n[shard]\n"), "duplicate shard table rejected");

  // The [mailbox] table: positive integers, each optional.
  {
    const auto cfg = parse_ok(
        "[mailbox]\n"
        "max_bytes = 1048576   # 1 MiB\n"
        "max_messages = 50\n"
        "ttl_days = 7\n"
        "max_clients = 3\n"
        "max_total_bytes = 1073741824\n");
    check(cfg.mailbox.has_value(), "mailbox table present");
    check(cfg.mailbox && cfg.mailbox->max_bytes == 1048576u &&
              cfg.mailbox->max_messages == 50u && cfg.mailbox->ttl_days == 7u &&
              cfg.mailbox->max_clients == 3u && cfg.mailbox->max_total_bytes == 1073741824u,
          "mailbox limits parsed");
  }
  {
    const auto cfg = parse_ok("[mailbox]\nttl_days = 90\n");
    check(cfg.mailbox && cfg.mailbox->ttl_days == 90u && !cfg.mailbox->max_bytes &&
              !cfg.mailbox->max_messages && !cfg.mailbox->max_clients &&
              !cfg.mailbox->max_total_bytes,
          "an unset mailbox key stays unset");
    check(!parse_ok("network = \"testnet\"\n").mailbox.has_value(),
          "mailbox absent stays unset");
  }
  check(parse_fails("[mailbox]\nmax_bytes = 0\n"), "zero mailbox limit rejected");
  check(parse_fails("[mailbox]\nmax_bytes = -1\n"), "negative mailbox limit rejected");
  check(parse_fails("[mailbox]\nmax_bytes = 1k\n"), "non-numeric mailbox limit rejected");
  check(parse_fails("[mailbox]\nmax_bytes = 9223372036854775808\n"),
        "mailbox limit past int64 rejected");
  check(parse_fails("[mailbox]\nttl_days = 106751991167301\n"),
        "ttl_days past int64 seconds rejected");
  check(!parse_fails("[mailbox]\nttl_days = 106751991167300\n"),
        "largest ttl_days accepted");
  check(parse_fails("[mailbox]\nmax_messages = 1\nmax_messages = 2\n"),
        "duplicate mailbox key rejected");
  check(parse_fails("[mailbox]\nbogus = 1\n"), "unknown mailbox key rejected");
  check(parse_fails("[mailbox]\nmax_bytes = [1]\n"), "mailbox key given array rejected");
  check(parse_fails("[mailbox]\n[mailbox]\n"), "duplicate mailbox table rejected");

  // Error cases, each fails closed with a diagnostic.
  check(parse_fails("bogus = 1\n"), "unknown key rejected");
  check(parse_fails("network\n"), "line without '=' rejected");
  check(parse_fails("network =\n"), "missing value rejected");
  check(parse_fails("network = \"unterminated\n"), "unterminated string rejected");
  check(parse_fails("network = [\"a\"]\n"), "string key given array rejected");
  check(parse_fails("network = \"a\"\nnetwork = \"b\"\n"), "duplicate key rejected");

  if (g_failures == 0) {
    std::puts("ok");
    return 0;
  }
  std::fprintf(stderr, "%d check(s) failed\n", g_failures);
  return 1;
}
