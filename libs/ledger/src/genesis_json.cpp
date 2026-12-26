#include "tier/ledger/genesis_json.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "tier/codec/coin.hpp"
#include "tier/codec/committee.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"
#include "tier/core/address.hpp"
#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/crypto/primitives.hpp"

namespace tier::ledger {
namespace {

using tier::codec::CommitteeMember;
using tier::codec::Owner;
using tier::crypto::Byte;
using tier::crypto::ByteSpan;

// ---- a minimal, strict JSON reader (enough for the fixed genesis schema) ----
// Objects, arrays, strings (ASCII, with the standard escapes), unsigned/decimal
// numbers kept as raw tokens, booleans and null. Duplicate object keys and
// trailing bytes are rejected. Not a general-purpose parser; the genesis file
// is trusted repo content, not arbitrary network input.

struct JsonValue {
  enum class Type : std::uint8_t { Null, Bool, Number, String, Array, Object };
  Type type = Type::Null;
  bool boolean = false;
  std::string text;               // String: decoded value; Number: raw token
  std::vector<JsonValue> array;   // Array elements
  std::vector<std::string> keys;  // Object keys, parallel to values
  std::vector<JsonValue> values;  // Object values (a std::pair member would
                                  // force clang to complete this recursive type
                                  // eagerly, so keep key/value in step instead)

  [[nodiscard]] const JsonValue* find(std::string_view key) const {
    for (std::size_t i = 0; i < keys.size(); ++i) {
      if (keys[i] == key) {
        return &values[i];
      }
    }
    return nullptr;
  }
};

class JsonParser {
 public:
  explicit JsonParser(std::string_view s) : s_(s) {}

  std::optional<JsonValue> parse() {
    skip_ws();
    auto v = value();
    if (!v) {
      return std::nullopt;
    }
    skip_ws();
    if (i_ != s_.size()) {
      return std::nullopt;  // trailing bytes
    }
    return v;
  }

 private:
  std::string_view s_;
  std::size_t i_ = 0;

  [[nodiscard]] bool eof() const { return i_ >= s_.size(); }
  [[nodiscard]] char peek() const { return s_[i_]; }

  void skip_ws() {
    while (!eof()) {
      const char c = s_[i_];
      if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
        ++i_;
      } else {
        break;
      }
    }
  }

  std::optional<JsonValue> value() {
    if (eof()) {
      return std::nullopt;
    }
    const char c = peek();
    switch (c) {
      case '{':
        return object();
      case '[':
        return array();
      case '"': {
        std::string out;
        if (!string(out)) {
          return std::nullopt;
        }
        JsonValue v;
        v.type = JsonValue::Type::String;
        v.text = std::move(out);
        return v;
      }
      case 't':
      case 'f':
        return boolean();
      case 'n':
        return null();
      default:
        if (c == '-' || (c >= '0' && c <= '9')) {
          return number();
        }
        return std::nullopt;
    }
  }

  std::optional<JsonValue> object() {
    JsonValue v;
    v.type = JsonValue::Type::Object;
    ++i_;  // consume '{'
    skip_ws();
    if (!eof() && peek() == '}') {
      ++i_;
      return v;
    }
    for (;;) {
      skip_ws();
      if (eof() || peek() != '"') {
        return std::nullopt;
      }
      std::string key;
      if (!string(key)) {
        return std::nullopt;
      }
      skip_ws();
      if (eof() || peek() != ':') {
        return std::nullopt;
      }
      ++i_;  // consume ':'
      skip_ws();
      auto val = value();
      if (!val) {
        return std::nullopt;
      }
      for (const auto& existing : v.keys) {
        if (existing == key) {
          return std::nullopt;  // duplicate key
        }
      }
      v.keys.push_back(std::move(key));
      v.values.push_back(std::move(*val));
      skip_ws();
      if (eof()) {
        return std::nullopt;
      }
      const char c = peek();
      if (c == ',') {
        ++i_;
        continue;
      }
      if (c == '}') {
        ++i_;
        return v;
      }
      return std::nullopt;
    }
  }

  std::optional<JsonValue> array() {
    JsonValue v;
    v.type = JsonValue::Type::Array;
    ++i_;  // consume '['
    skip_ws();
    if (!eof() && peek() == ']') {
      ++i_;
      return v;
    }
    for (;;) {
      skip_ws();
      auto val = value();
      if (!val) {
        return std::nullopt;
      }
      v.array.push_back(std::move(*val));
      skip_ws();
      if (eof()) {
        return std::nullopt;
      }
      const char c = peek();
      if (c == ',') {
        ++i_;
        continue;
      }
      if (c == ']') {
        ++i_;
        return v;
      }
      return std::nullopt;
    }
  }

  bool string(std::string& out) {
    out.clear();
    if (eof() || peek() != '"') {
      return false;
    }
    ++i_;  // consume opening quote
    while (!eof()) {
      const char c = s_[i_++];
      if (c == '"') {
        return true;
      }
      if (c == '\\') {
        if (eof()) {
          return false;
        }
        const char e = s_[i_++];
        switch (e) {
          case '"':
            out.push_back('"');
            break;
          case '\\':
            out.push_back('\\');
            break;
          case '/':
            out.push_back('/');
            break;
          case 'b':
            out.push_back('\b');
            break;
          case 'f':
            out.push_back('\f');
            break;
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          case 'u': {
            // Genesis needs no non-ASCII; accept \uXXXX only up to 0x7f.
            if (i_ + 4 > s_.size()) {
              return false;
            }
            unsigned cp = 0;
            for (int k = 0; k < 4; ++k) {
              const char h = s_[i_++];
              cp <<= 4U;
              if (h >= '0' && h <= '9') {
                cp |= static_cast<unsigned>(h - '0');
              } else if (h >= 'a' && h <= 'f') {
                cp |= static_cast<unsigned>(h - 'a' + 10);
              } else if (h >= 'A' && h <= 'F') {
                cp |= static_cast<unsigned>(h - 'A' + 10);
              } else {
                return false;
              }
            }
            if (cp > 0x7fU) {
              return false;
            }
            out.push_back(static_cast<char>(cp));
            break;
          }
          default:
            return false;
        }
      } else if (static_cast<unsigned char>(c) < 0x20) {
        return false;  // a raw control character must be escaped
      } else {
        out.push_back(c);
      }
    }
    return false;  // unterminated string
  }

  std::optional<JsonValue> number() {
    const std::size_t start = i_;
    if (!eof() && peek() == '-') {
      ++i_;
    }
    while (!eof() && peek() >= '0' && peek() <= '9') {
      ++i_;
    }
    if (!eof() && peek() == '.') {
      ++i_;
      while (!eof() && peek() >= '0' && peek() <= '9') {
        ++i_;
      }
    }
    if (!eof() && (peek() == 'e' || peek() == 'E')) {
      ++i_;
      if (!eof() && (peek() == '+' || peek() == '-')) {
        ++i_;
      }
      while (!eof() && peek() >= '0' && peek() <= '9') {
        ++i_;
      }
    }
    if (i_ == start) {
      return std::nullopt;
    }
    JsonValue v;
    v.type = JsonValue::Type::Number;
    v.text = std::string(s_.substr(start, i_ - start));
    return v;
  }

  std::optional<JsonValue> boolean() {
    if (s_.compare(i_, 4, "true") == 0) {
      i_ += 4;
      JsonValue v;
      v.type = JsonValue::Type::Bool;
      v.boolean = true;
      return v;
    }
    if (s_.compare(i_, 5, "false") == 0) {
      i_ += 5;
      JsonValue v;
      v.type = JsonValue::Type::Bool;
      v.boolean = false;
      return v;
    }
    return std::nullopt;
  }

  std::optional<JsonValue> null() {
    if (s_.compare(i_, 4, "null") == 0) {
      i_ += 4;
      JsonValue v;
      v.type = JsonValue::Type::Null;
      return v;
    }
    return std::nullopt;
  }
};

[[nodiscard]] int hex_nibble(char c) {
  if (c >= '0' && c <= '9') {
    return c - '0';
  }
  if (c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if (c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

[[nodiscard]] std::optional<tier::crypto::Ed25519PublicKey> parse_pubkey_hex(
    std::string_view h) {
  if (h.size() != 2 * tier::crypto::kEd25519PublicKeySize) {
    return std::nullopt;
  }
  tier::crypto::Ed25519PublicKey out{};
  for (std::size_t k = 0; k < tier::crypto::kEd25519PublicKeySize; ++k) {
    const int hi = hex_nibble(h[2 * k]);
    const int lo = hex_nibble(h[2 * k + 1]);
    if (hi < 0 || lo < 0) {
      return std::nullopt;
    }
    out[k] = static_cast<Byte>((static_cast<unsigned>(hi) << 4U) |
                               static_cast<unsigned>(lo));
  }
  return out;
}

// A JSON number that is a plain non-negative integer within [0, max].
[[nodiscard]] bool parse_uint(const JsonValue& v, std::uint64_t max,
                              std::uint64_t& out) {
  if (v.type != JsonValue::Type::Number || v.text.empty()) {
    return false;
  }
  std::uint64_t acc = 0;
  for (const char c : v.text) {
    if (c < '0' || c > '9') {
      return false;  // sign, dot or exponent is not an integer coin field
    }
    const auto d = static_cast<std::uint64_t>(c - '0');
    if (acc > (std::numeric_limits<std::uint64_t>::max() - d) / 10) {
      return false;  // overflow
    }
    acc = acc * 10 + d;
  }
  if (acc > max) {
    return false;
  }
  out = acc;
  return true;
}

}  // namespace

Digest256 compute_network_id(std::string_view network,
                             const std::vector<CommitteeMember>& sorted_members,
                             const std::vector<Output>& outputs,
                             const std::vector<GenesisModule>& modules) {
  tier::codec::Encoder e;
  e.bytes_u16(ByteSpan(reinterpret_cast<const Byte*>(network.data()),
                       network.size()));
  e.count_u8(sorted_members.size());
  for (const auto& m : sorted_members) {
    e.fixed(ByteSpan(m.node_key.data(), m.node_key.size()));
    e.u32(m.weight);
  }
  e.count_u16(outputs.size());
  for (const auto& o : outputs) {
    e.u8(o.owner.kind);
    e.fixed(ByteSpan(o.owner.id.data(), o.owner.id.size()));
    e.fixed(ByteSpan(o.asset_id.data(), o.asset_id.size()));
    e.u64(o.amount);
  }
  // Module instances are part of the allocation identity: a different foundation
  // signer set or salt yields a different network_id. The mda is derived from
  // (type, salt) and committed via the owning coins' owner.id already, but the
  // full initial instance is committed here so it cannot diverge unnoticed.
  e.count_u8(modules.size());
  for (const auto& mod : modules) {
    e.u16(mod.type);
    e.fixed(ByteSpan(mod.salt.data(), mod.salt.size()));
    e.u16(mod.threshold);
    e.count_u16(mod.members.size());
    for (const auto& k : mod.members) {
      e.fixed(ByteSpan(k.data(), k.size()));
    }
  }
  return tier::codec::tagged_hash("tier-network-v1", e.bytes());
}

std::optional<GenesisFile> load_genesis_json(std::string_view text,
                                             std::string_view expected_network,
                                             std::string* error) {
  const auto fail = [&](const char* m) -> std::optional<GenesisFile> {
    if (error != nullptr) {
      *error = m;
    }
    return std::nullopt;
  };

  JsonParser parser(text);
  const auto root = parser.parse();
  if (!root || root->type != JsonValue::Type::Object) {
    return fail("genesis is not a JSON object");
  }

  const auto* net = root->find("network");
  if (net == nullptr || net->type != JsonValue::Type::String) {
    return fail("genesis: missing \"network\" string");
  }
  if (!expected_network.empty() && net->text != expected_network) {
    return fail("genesis: \"network\" does not match the requested network");
  }

  const auto* committee = root->find("committee");
  if (committee == nullptr || committee->type != JsonValue::Type::Array) {
    return fail("genesis: missing \"committee\" array");
  }
  if (committee->array.empty() ||
      committee->array.size() > tier::codec::kMaxCommitteeMembers) {
    return fail("genesis: committee must have 1..64 members");
  }
  std::vector<CommitteeMember> members;
  members.reserve(committee->array.size());
  for (const auto& m : committee->array) {
    if (m.type != JsonValue::Type::Object) {
      return fail("genesis: committee member must be an object");
    }
    const auto* key = m.find("key");
    const auto* weight = m.find("weight");
    if (key == nullptr || key->type != JsonValue::Type::String) {
      return fail("genesis: committee member needs a \"key\" string");
    }
    const auto pub = parse_pubkey_hex(key->text);
    if (!pub) {
      return fail("genesis: committee member \"key\" must be 64 hex chars");
    }
    std::uint64_t w = 0;
    if (weight == nullptr || !parse_uint(*weight, 0xffffffffULL, w) || w == 0) {
      return fail("genesis: committee member \"weight\" must be in 1..2^32-1");
    }
    members.push_back(CommitteeMember{*pub, static_cast<std::uint32_t>(w)});
  }
  std::sort(members.begin(), members.end(),
            [](const CommitteeMember& a, const CommitteeMember& b) {
              return a.node_key < b.node_key;
            });
  for (std::size_t k = 1; k < members.size(); ++k) {
    if (members[k].node_key == members[k - 1].node_key) {
      return fail("genesis: duplicate committee member key");
    }
  }

  // Optional "modules": declared state-module instances. Parsed before coins so
  // a coin can reference one by index. Each instance's address is derived from
  // its random salt alone, keyless.
  std::vector<GenesisModule> modules;
  if (const auto* mods = root->find("modules"); mods != nullptr) {
    if (mods->type != JsonValue::Type::Array) {
      return fail("genesis: \"modules\" must be an array");
    }
    if (mods->array.size() > kMaxGenesisModules) {
      return fail("genesis: too many modules (max 255)");
    }
    modules.reserve(mods->array.size());
    for (const auto& mj : mods->array) {
      if (mj.type != JsonValue::Type::Object) {
        return fail("genesis: module must be an object");
      }
      const auto* type = mj.find("type");
      const auto* salt = mj.find("salt");
      const auto* threshold = mj.find("threshold");
      const auto* members_j = mj.find("members");
      std::uint64_t type_v = 0;
      if (type == nullptr || !parse_uint(*type, 0xffffULL, type_v)) {
        return fail("genesis: module \"type\" must be in 0..2^16-1");
      }
      if (salt == nullptr || salt->type != JsonValue::Type::String) {
        return fail("genesis: module needs a \"salt\" string");
      }
      const auto salt_bytes = parse_pubkey_hex(salt->text);  // 32-byte field
      if (!salt_bytes) {
        return fail("genesis: module \"salt\" must be 64 hex chars");
      }
      std::uint64_t thr = 0;
      if (threshold == nullptr || !parse_uint(*threshold, 0xffffULL, thr) ||
          thr == 0) {
        return fail("genesis: module \"threshold\" must be in 1..2^16-1");
      }
      if (members_j == nullptr || members_j->type != JsonValue::Type::Array ||
          members_j->array.empty() ||
          members_j->array.size() > tier::codec::kMaxCommitteeMembers) {
        return fail("genesis: module \"members\" must be 1..64 keys");
      }
      if (thr > members_j->array.size()) {
        return fail("genesis: module \"threshold\" exceeds member count");
      }
      GenesisModule mod;
      mod.type = static_cast<std::uint16_t>(type_v);
      std::copy(salt_bytes->begin(), salt_bytes->end(), mod.salt.begin());
      mod.threshold = static_cast<std::uint16_t>(thr);
      mod.members.reserve(members_j->array.size());
      for (const auto& mk : members_j->array) {
        if (mk.type != JsonValue::Type::String) {
          return fail("genesis: module member must be a hex string");
        }
        const auto pk = parse_pubkey_hex(mk.text);
        if (!pk) {
          return fail("genesis: module member must be 64 hex chars");
        }
        mod.members.push_back(*pk);
      }
      mod.mda = tier::codec::compute_module_address(
          mod.type, ByteSpan(mod.salt.data(), mod.salt.size()));
      modules.push_back(std::move(mod));
    }
  }

  const auto* coins = root->find("coins");
  if (coins == nullptr || coins->type != JsonValue::Type::Array) {
    return fail("genesis: missing \"coins\" array");
  }
  if (coins->array.size() > kMaxGenesisOutputs) {
    return fail("genesis: too many coins (max 65535)");
  }
  std::vector<Output> outputs;
  outputs.reserve(coins->array.size());
  for (const auto& c : coins->array) {
    if (c.type != JsonValue::Type::Object) {
      return fail("genesis: coin must be an object");
    }
    const auto* owner = c.find("owner");
    const auto* asset = c.find("asset");
    const auto* amount = c.find("amount");
    const auto* kind = c.find("kind");
    const auto* module_ref = c.find("module");
    if ((owner != nullptr) == (module_ref != nullptr)) {
      return fail("genesis: coin needs exactly one of \"owner\" or \"module\"");
    }
    Owner coin_owner;
    if (module_ref != nullptr) {
      // MDA-owned coin: "module" indexes modules[]; the owner is that instance's
      // derived address (kind=3, keyless). "kind" is not allowed here.
      if (kind != nullptr) {
        return fail("genesis: a \"module\" coin must not set \"kind\"");
      }
      std::uint64_t idx = 0;
      if (!parse_uint(*module_ref, 0xffULL, idx) || idx >= modules.size()) {
        return fail("genesis: coin \"module\" is not a valid module index");
      }
      coin_owner = Owner{tier::codec::kOwnerKindModule, modules[idx].mda};
    } else {
      if (owner->type != JsonValue::Type::String) {
        return fail("genesis: coin \"owner\" must be a string");
      }
      const auto owner_bytes = parse_pubkey_hex(owner->text);  // 32-byte field
      if (!owner_bytes) {
        return fail("genesis: coin \"owner\" must be 64 hex chars");
      }
      // Owner kind: absent = 1 (a single Ed25519 key; "owner" is its pubkey, the
      // id is sha256(pubkey)). 3 = module/MDA stated verbatim (prefer a "module"
      // reference instead). Other kinds are reserved and not accepted here.
      std::uint64_t owner_kind = tier::codec::kOwnerKindSingleKey;
      if (kind != nullptr && !parse_uint(*kind, 0xffULL, owner_kind)) {
        return fail("genesis: coin \"kind\" must be a byte");
      }
      if (owner_kind == tier::codec::kOwnerKindSingleKey) {
        coin_owner = Owner{tier::codec::kOwnerKindSingleKey,
                           tier::crypto::sha256(ByteSpan(owner_bytes->data(),
                                                         owner_bytes->size()))};
      } else if (owner_kind == tier::codec::kOwnerKindModule) {
        Digest256 mda{};
        std::copy(owner_bytes->begin(), owner_bytes->end(), mda.begin());
        coin_owner = Owner{tier::codec::kOwnerKindModule, mda};
      } else {
        return fail("genesis: coin \"kind\" must be 1 (key) or 3 (module)");
      }
    }
    // "asset": the asset's address (bech32m under "tiera", as the wallet and
    // the witness print it).
    if (asset == nullptr || asset->type != JsonValue::Type::String) {
      return fail("genesis: coin \"asset\" must be an asset address string");
    }
    const auto asset_id = tier::core::asset_id_from_address(asset->text);
    if (!asset_id) {
      return fail("genesis: coin \"asset\" is not a valid asset address");
    }
    std::uint64_t amt = 0;
    if (amount == nullptr ||
        !parse_uint(*amount, std::numeric_limits<std::uint64_t>::max(), amt) ||
        amt == 0) {
      return fail("genesis: coin \"amount\" must be > 0");
    }
    Output out;
    out.owner = coin_owner;
    out.asset_id = *asset_id;
    out.amount = amt;
    outputs.push_back(out);
  }

  GenesisFile g;
  g.committee.network_id =
      compute_network_id(net->text, members, outputs, modules);
  g.committee.number = 0;
  g.committee.prev_hash = {};
  g.committee.members = std::move(members);
  g.outputs = std::move(outputs);
  g.modules = std::move(modules);

  // The committee must be canonical (sorted, 1..64) - encode_committee_version
  // throws otherwise. We already sorted and checked, so this is a final guard.
  try {
    (void)tier::codec::encode_committee_version(g.committee);
  } catch (const std::exception&) {
    return fail("genesis: committee is not canonical");
  }
  return g;
}

}  // namespace tier::ledger
