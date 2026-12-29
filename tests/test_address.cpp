#include <cctype>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>

#include "tier/core/address.hpp"
#include "tier/core/membership.hpp"
#include "tier/core/printable.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::core::PeerId;

PeerId id_from_hex(const std::string& hex) {
  PeerId id{};
  for (std::size_t i = 0; i < id.size(); ++i) {
    id[i] = static_cast<std::uint8_t>(std::stoul(hex.substr(2 * i, 2), nullptr, 16));
  }
  return id;
}

// Known vector, computed independently from the bech32m reference routines.
const char* const kVecHex =
    "05ca62c8eff20c96a64b37062000806ffa8cd06b185798db92b35fdff45d944f";
const char* const kVecElided =
    "qh9x9j807gxfdfjtxurzqqyqdlage5rtrpte3kujkd0alazaj38snd9pcx";
// Same 52 data symbols but checksummed under a different prefix ("tiert"): a
// foreign-network address that must NOT verify here.
const char* const kForeign =
    "qh9x9j807gxfdfjtxurzqqyqdlage5rtrpte3kujkd0alazaj38sqk7gas";

}  // namespace

// tier::core::printable: someone else's text, safe for a terminal.
void test_printable() {
  using tier::core::printable;
  check(printable("hello, \xd0\xbc\xd0\xb8\xd1\x80 \xe2\x82\xac \xf0\x9f\x98\x80\tok") ==
            "hello, \xd0\xbc\xd0\xb8\xd1\x80 \xe2\x82\xac \xf0\x9f\x98\x80\tok",
        "printable: UTF-8 text and tab pass unchanged");
  // OSC 52 (write the clipboard), terminated by BEL.
  check(printable("pay \x1b]52;c;dGllcg==\x07now") == "pay \\x1b]52;c;dGllcg==\\x07now",
        "printable: ESC and BEL are shown, not sent");
  check(printable("a\nPASS: fake\rb") == "a\\nPASS: fake\\rb",
        "printable: a newline cannot fake a line of output");
  check(printable(std::string("x\0y\x7f", 4)) == "x\\x00y\\x7f", "printable: NUL and DEL");
  check(printable("\xc2\x9b" "31m") == "\\u009b31m", "printable: C1 CSI (U+009B) is shown");
  check(printable("\x9b" "31m") == "\\x9b31m", "printable: a raw 0x9B byte is shown");
  check(printable("\xc0\xaf \xed\xa0\x80 \xe2\x82") == "\\xc0\\xaf \\xed\\xa0\\x80 \\xe2\\x82",
        "printable: overlong, surrogate and cut sequences are shown byte by byte");
}

int main() {
  test_printable();
  const PeerId vec = id_from_hex(kVecHex);

  // --- module (multisig) addresses: same length, never a key address ---
  {
    const std::string m = tier::core::module_address_from_id(vec);
    check(m.size() == 58, "module address has the key address length");
    check(m.substr(0, 52) == std::string(kVecElided).substr(0, 52) &&
              m != kVecElided,
          "same data symbols, different checksum");
    const auto back = tier::core::module_id_from_address(m);
    check(back && *back == vec, "module address decodes to the id");
    const auto pre = tier::core::module_id_from_address("tierm1" + m);
    check(pre && *pre == vec, "tierm1-prefixed form decodes too");
    check(!tier::core::id_from_address(m), "module address is not a key address");
    check(!tier::core::id_from_address("tierm1" + m),
          "prefixed module address is not a key address");
    check(!tier::core::module_id_from_address(kVecElided),
          "key address is not a module address");
    check(!tier::core::module_id_from_address(
              tier::core::address_from_id_prefixed(vec)),
          "prefixed key address is not a module address");
  }

  // --- asset addresses: same length, neither a key nor a module address ---
  {
    const std::string a = tier::core::asset_address_from_id(vec);
    check(a.size() == 58, "asset address has the key address length");
    check(a.substr(0, 52) == std::string(kVecElided).substr(0, 52) && a != kVecElided &&
              a != tier::core::module_address_from_id(vec),
          "asset address: same data symbols, its own checksum");
    const auto back = tier::core::asset_id_from_address(a);
    check(back && *back == vec, "asset address decodes to the id");
    const auto pre = tier::core::asset_id_from_address("tiera1" + a);
    check(pre && *pre == vec, "tiera1-prefixed form decodes too");
    check(!tier::core::id_from_address(a), "asset address is not a key address");
    check(!tier::core::module_id_from_address(a), "asset address is not a module address");
    check(!tier::core::asset_id_from_address(kVecElided), "key address is not an asset address");
    check(!tier::core::asset_id_from_address(tier::core::module_address_from_id(vec)),
          "module address is not an asset address");
  }

  // --- known vector, both forms ---
  check(tier::core::address_from_id(vec) == kVecElided,
        "elided encoding matches vector");
  check(tier::core::address_from_id(vec).size() == 58, "elided length is 58");
  check(tier::core::address_from_id_prefixed(vec) ==
            std::string("tier1") + kVecElided,
        "prefixed encoding is tier1 + body");
  check(tier::core::address_from_id_prefixed(vec).size() == 63,
        "prefixed length is 63");

  // --- decode both forms back to the id ---
  {
    const auto a = tier::core::id_from_address(kVecElided);
    const auto b = tier::core::id_from_address(std::string("tier1") + kVecElided);
    check(a && *a == vec, "elided decodes to id");
    check(b && *b == vec, "prefixed decodes to id");
  }

  // --- case handling ---
  {
    std::string upper = std::string("TIER1") + kVecElided;
    for (char& c : upper) {
      if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    const auto u = tier::core::id_from_address(upper);
    check(u && *u == vec, "all-uppercase decodes to id");
    // Mixed case is rejected. Index 5 is the first body char ('q'), a letter,
    // so upper-casing it against the lowercase "tier1" guarantees mixed case.
    std::string mixed = std::string("tier1") + kVecElided;
    mixed[5] = static_cast<char>(std::toupper(mixed[5]));
    check(!tier::core::id_from_address(mixed), "mixed case rejected");
  }

  // --- round-trip over a spread of ids ---
  for (int t = 0; t < 256; ++t) {
    PeerId id{};
    for (std::size_t i = 0; i < id.size(); ++i) {
      id[i] = static_cast<std::uint8_t>(
          (static_cast<std::size_t>(t) * 31 + i * 7) & 0xFF);
    }
    const auto back = tier::core::id_from_address(tier::core::address_from_id(id));
    check(back && *back == id, "round-trip elided");
    const auto back2 =
        tier::core::id_from_address(tier::core::address_from_id_prefixed(id));
    check(back2 && *back2 == id, "round-trip prefixed");
  }
  {
    PeerId zero{};
    PeerId ones{};
    for (auto& b : ones) b = 0xFF;
    check(tier::core::id_from_address(tier::core::address_from_id(zero)) == zero,
          "round-trip all-zero id");
    check(tier::core::id_from_address(tier::core::address_from_id(ones)) == ones,
          "round-trip all-ones id");
  }

  // --- rejections ---
  check(!tier::core::id_from_address(kForeign),
        "foreign-network (tiert) checksum rejected under tier");
  {
    // Single-character corruption fails the checksum.
    std::string bad = kVecElided;
    bad[0] = (bad[0] == 'q') ? 'p' : 'q';
    check(!tier::core::id_from_address(bad), "flipped first char rejected");
    std::string bad2 = kVecElided;
    bad2[57] = (bad2[57] == 'q') ? 'p' : 'q';
    check(!tier::core::id_from_address(bad2), "flipped checksum char rejected");
  }
  check(!tier::core::id_from_address(""), "empty string rejected");
  check(!tier::core::id_from_address(std::string(kVecElided) + "q"),
        "too long rejected");
  check(!tier::core::id_from_address(std::string(kVecElided).substr(0, 57)),
        "too short rejected");
  {
    // An out-of-charset character ('b' is not in the bech32 alphabet).
    std::string bad = kVecElided;
    bad[3] = 'b';
    check(!tier::core::id_from_address(bad), "out-of-charset char rejected");
  }

  if (g_failures != 0) {
    std::fprintf(stderr, "%d check(s) failed\n", g_failures);
    return 1;
  }
  std::puts("all address checks passed");
  return 0;
}
