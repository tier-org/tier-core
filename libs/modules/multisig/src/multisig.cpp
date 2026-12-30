#include "tier/modules/multisig/multisig.hpp"

#include <algorithm>
#include <set>
#include <string_view>
#include <utility>

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"
#include "tier/crypto/hash.hpp"

namespace tier::modules::multisig {
namespace {

using tier::codec::CodecError;
using tier::codec::Decoder;
using tier::codec::Encoder;
using tier::state::KeyValue;
using tier::state::Overlay;
using tier::state::StateView;
using tier::state::WriteSet;

constexpr std::size_t kKeyLen = 32;
constexpr std::size_t kSigLen = tier::crypto::kEd25519SignatureSize;
// An anchor body in a part's authorization (one transfer body, a few KiB).
constexpr std::size_t kMaxBody = std::size_t{64} * 1024;
// Merkle path: 2^32 parts at most.
constexpr std::size_t kMaxPath = 32;

ByteSpan span(const Bytes& b) { return ByteSpan(b.data(), b.size()); }

Digest256 tagged(std::string_view domain, const Encoder& e) {
  return tier::codec::tagged_hash(domain, e.bytes());
}

// Every user signature the module checks is over the network-bound digest.
bool verify(const Digest256& network_id, const Ed25519PublicKey& key, const Digest256& digest,
            const Signature& sig) {
  return tier::crypto::ed25519_verify_strict(
      key, tier::codec::network_bound(network_id, digest), sig);
}

// ---- Signer sets ----

void put_signers(Encoder& e, const SignerConfig& c) {
  e.u16(c.threshold);
  e.count_u16(c.members.size());
  for (const auto& m : c.members) {
    e.fixed(m);
  }
}

SignerConfig get_signers(Decoder& d) {
  SignerConfig c;
  c.threshold = d.u16();
  const std::size_t n = d.count_u16(kMaxMembers);
  c.members.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    c.members.push_back(d.fixed<kKeyLen>());
  }
  if (!valid_config(c)) {
    throw CodecError("multisig: invalid signer set");
  }
  return c;
}

void put_approvals(Encoder& e, const std::vector<Approval>& a) {
  e.count_u16(a.size());
  for (const auto& x : a) {
    e.u16(x.member);
    e.fixed(x.sig);
  }
}

std::vector<Approval> get_approvals(Decoder& d) {
  const std::size_t n = d.count_u16(kMaxMembers);
  std::vector<Approval> a(n);
  for (auto& x : a) {
    x.member = d.u16();
    x.sig = d.fixed<kSigLen>();
  }
  return a;
}

void put_output(Encoder& e, const Output& o) {
  tier::codec::encode_owner(e, o.owner);
  e.fixed(o.asset_id);
  e.u64(o.amount);
}

Output get_output(Decoder& d) {
  Output o;
  o.owner = tier::codec::decode_owner(d);
  o.asset_id = d.fixed<tier::crypto::kDigest256Size>();
  o.amount = d.u64();
  if (o.amount == 0) {
    throw CodecError("multisig: zero payment");
  }
  return o;
}

void put_optional_member(Encoder& e, std::optional<std::uint16_t> m) {
  e.boolean(m.has_value());
  e.u16(m.value_or(0));
}

std::optional<std::uint16_t> get_optional_member(Decoder& d) {
  const bool has = d.boolean();
  const std::uint16_t m = d.u16();
  if (!has) {
    if (m != 0) {
      throw CodecError("multisig: stray member index");
    }
    return std::nullopt;
  }
  return m;
}

// ---- Registry records ----

Bytes config_key(const Digest256& mda) {
  Bytes k;
  k.reserve(1 + kKeyLen);
  k.push_back('C');
  k.insert(k.end(), mda.begin(), mda.end());
  return k;
}

struct Record {
  std::uint64_t epoch = 0;
  SignerConfig signers;
  std::optional<std::uint16_t> executor;
  std::uint64_t lease = 0;
};

Bytes encode_record(const Record& r) {
  Encoder e;
  e.u64(r.epoch);
  put_optional_member(e, r.executor);
  e.u64(r.lease);
  put_signers(e, r.signers);
  return e.take();
}

Record decode_record(ByteSpan b) {
  Decoder d(b);
  Record r;
  r.epoch = d.u64();
  r.executor = get_optional_member(d);
  r.lease = d.u64();
  r.signers = get_signers(d);
  d.expect_end();
  return r;
}

std::optional<Record> get_record(const StateView& s, const Digest256& mda) {
  const auto key = config_key(mda);
  const auto v = s.get(span(key));
  if (!v) {
    return std::nullopt;
  }
  return decode_record(span(*v));
}

void put_record(Overlay& o, const Digest256& mda, const Record& r) {
  const auto key = config_key(mda);
  const auto val = encode_record(r);
  o.put(span(key), span(val));
}

// The executor after a rotation: the same key, at its index in the new set.
std::optional<std::uint16_t> carry_executor(const Record& old, const SignerConfig& next) {
  if (!old.executor || *old.executor >= old.signers.members.size()) {
    return std::nullopt;
  }
  const auto& key = old.signers.members[*old.executor];
  for (std::size_t i = 0; i < next.members.size(); ++i) {
    if (next.members[i] == key) {
      return static_cast<std::uint16_t>(i);
    }
  }
  return std::nullopt;
}

bool op_register(Overlay& o, Decoder& d) {
  const Digest256 salt = d.fixed<kKeyLen>();
  const SignerConfig initial = get_signers(d);
  d.expect_end();
  const Digest256 mda = address_of(salt, initial);
  if (get_record(o, mda)) {
    return false;
  }
  Record r;
  r.signers = initial;
  put_record(o, mda, r);
  return true;
}

bool op_rotate(const Digest256& net, Overlay& o, Decoder& d) {
  const Digest256 mda = d.fixed<kKeyLen>();
  const std::uint64_t epoch = d.u64();
  const SignerConfig next = get_signers(d);
  const auto approvals = get_approvals(d);
  d.expect_end();
  auto r = get_record(o, mda);
  if (!r || r->epoch != epoch ||
      !approved(net, r->signers, rotate_digest(mda, epoch, next), approvals)) {
    return false;
  }
  Record n;
  n.epoch = epoch + 1;
  n.executor = carry_executor(*r, next);
  n.lease = r->lease + 1;
  n.signers = next;
  put_record(o, mda, n);
  return true;
}

bool op_claim(const Digest256& net, Overlay& o, Decoder& d) {
  const Digest256 mda = d.fixed<kKeyLen>();
  const std::uint64_t epoch = d.u64();
  const std::uint64_t lease = d.u64();
  const std::uint16_t member = d.u16();
  const Signature sig = d.fixed<kSigLen>();
  d.expect_end();
  auto r = get_record(o, mda);
  if (!r || r->epoch != epoch || r->lease != lease || r->executor ||
      member >= r->signers.members.size() ||
      !verify(net, r->signers.members[member], claim_digest(mda, epoch, lease, member), sig)) {
    return false;
  }
  r->executor = member;
  r->lease += 1;
  put_record(o, mda, *r);
  return true;
}

bool op_release(const Digest256& net, Overlay& o, Decoder& d) {
  const Digest256 mda = d.fixed<kKeyLen>();
  const std::uint64_t epoch = d.u64();
  const std::uint64_t lease = d.u64();
  const Signature sig = d.fixed<kSigLen>();
  d.expect_end();
  auto r = get_record(o, mda);
  if (!r || r->epoch != epoch || r->lease != lease || !r->executor ||
      *r->executor >= r->signers.members.size() ||
      !verify(net, r->signers.members[*r->executor], release_digest(mda, epoch, lease), sig)) {
    return false;
  }
  r->executor.reset();
  r->lease += 1;
  put_record(o, mda, *r);
  return true;
}

bool op_assign(const Digest256& net, Overlay& o, Decoder& d) {
  const Digest256 mda = d.fixed<kKeyLen>();
  const std::uint64_t epoch = d.u64();
  const std::uint64_t lease = d.u64();
  const auto executor = get_optional_member(d);
  const auto approvals = get_approvals(d);
  d.expect_end();
  auto r = get_record(o, mda);
  if (!r || r->epoch != epoch || r->lease != lease ||
      (executor && *executor >= r->signers.members.size()) ||
      !approved(net, r->signers, assign_digest(mda, epoch, lease, executor), approvals)) {
    return false;
  }
  r->executor = executor;
  r->lease += 1;
  put_record(o, mda, *r);
  return true;
}

Bytes encode_view(const Digest256& mda, const Record& r) {
  Encoder e;
  e.fixed(mda);
  e.u64(r.epoch);
  put_optional_member(e, r.executor);
  e.u64(r.lease);
  put_signers(e, r.signers);
  return e.take();
}

void put_payment(Encoder& e, const Payment& p) {
  put_output(e, p.output);
  e.boolean(p.hint.has_value());
  if (p.hint) {
    e.fixed(*p.hint);
  }
}

Payment get_payment(Decoder& d) {
  Payment p;
  p.output = get_output(d);
  if (d.boolean()) {
    p.hint = d.fixed<kKeyLen>();
  }
  return p;
}

bool owned_by(const Output& o, const Digest256& mda) {
  return o.owner.kind == tier::codec::kOwnerKindModule && o.owner.id == mda;
}

}  // namespace

// ---- Signer sets ----

bool valid_config(const SignerConfig& c) {
  if (c.members.empty() || c.members.size() > kMaxMembers || c.threshold == 0 ||
      c.threshold > c.members.size()) {
    return false;
  }
  std::set<Ed25519PublicKey> seen(c.members.begin(), c.members.end());
  return seen.size() == c.members.size();
}

Bytes encode_signers(const SignerConfig& c) {
  Encoder e;
  put_signers(e, c);
  return e.take();
}

std::optional<SignerConfig> decode_signers(ByteSpan b) {
  try {
    Decoder d(b);
    auto c = get_signers(d);
    d.expect_end();
    return c;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Digest256 address_of(const Digest256& salt, const SignerConfig& initial) {
  Encoder e;
  e.fixed(salt);
  put_signers(e, initial);
  const Digest256 seed = tagged("tier-ms-seed-v1", e);
  return tier::codec::compute_module_address(kType, ByteSpan(seed.data(), seed.size()));
}

std::optional<ConfigView> read_config(const StateView& s, const Digest256& mda) {
  try {
    const auto r = get_record(s, mda);
    if (!r) {
      return std::nullopt;
    }
    ConfigView v;
    v.mda = mda;
    v.epoch = r->epoch;
    v.signers = r->signers;
    v.executor = r->executor;
    v.lease = r->lease;
    return v;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Bytes encode_registry_config(const std::vector<GenesisInstance>& genesis) {
  Encoder e;
  e.count_u32(genesis.size());
  for (const auto& g : genesis) {
    e.fixed(g.mda);
    put_signers(e, g.signers);
  }
  return e.take();
}

bool approved(const Digest256& network_id, const SignerConfig& c, const Digest256& digest,
              const std::vector<Approval>& approvals) {
  // Each member index is checked at most once, pass or fail, so a request
  // repeating a bad index costs one signature check, not one per repeat.
  std::set<std::uint16_t> tried;
  std::set<std::uint16_t> ok;
  for (const auto& a : approvals) {
    if (a.member >= c.members.size() || !tried.insert(a.member).second) {
      continue;
    }
    if (verify(network_id, c.members[a.member], digest, a.sig)) {
      ok.insert(a.member);
    }
  }
  return ok.size() >= c.threshold;
}

// ---- Requests ----

Bytes encode_register(const Digest256& salt, const SignerConfig& initial) {
  Encoder e;
  e.u8(kOpRegister);
  e.fixed(salt);
  put_signers(e, initial);
  return e.take();
}

Digest256 rotate_digest(const Digest256& mda, std::uint64_t epoch, const SignerConfig& next) {
  Encoder e;
  e.fixed(mda);
  e.u64(epoch);
  put_signers(e, next);
  return tagged("tier-ms-rotate-v1", e);
}

Bytes encode_rotate(const Digest256& mda, std::uint64_t epoch, const SignerConfig& next,
                    const std::vector<Approval>& approvals) {
  Encoder e;
  e.u8(kOpRotate);
  e.fixed(mda);
  e.u64(epoch);
  put_signers(e, next);
  put_approvals(e, approvals);
  return e.take();
}

Digest256 assign_digest(const Digest256& mda, std::uint64_t epoch, std::uint64_t lease,
                        std::optional<std::uint16_t> executor) {
  Encoder e;
  e.fixed(mda);
  e.u64(epoch);
  e.u64(lease);
  put_optional_member(e, executor);
  return tagged("tier-ms-assign-v1", e);
}

Bytes encode_assign(const Digest256& mda, std::uint64_t epoch, std::uint64_t lease,
                    std::optional<std::uint16_t> executor,
                    const std::vector<Approval>& approvals) {
  Encoder e;
  e.u8(kOpAssign);
  e.fixed(mda);
  e.u64(epoch);
  e.u64(lease);
  put_optional_member(e, executor);
  put_approvals(e, approvals);
  return e.take();
}

Digest256 claim_digest(const Digest256& mda, std::uint64_t epoch, std::uint64_t lease,
                       std::uint16_t member) {
  Encoder e;
  e.fixed(mda);
  e.u64(epoch);
  e.u64(lease);
  e.u16(member);
  return tagged("tier-ms-claim-v1", e);
}

Bytes encode_claim(const Digest256& mda, std::uint64_t epoch, std::uint64_t lease,
                   std::uint16_t member, const Signature& sig) {
  Encoder e;
  e.u8(kOpClaim);
  e.fixed(mda);
  e.u64(epoch);
  e.u64(lease);
  e.u16(member);
  e.fixed(sig);
  return e.take();
}

Digest256 release_digest(const Digest256& mda, std::uint64_t epoch, std::uint64_t lease) {
  Encoder e;
  e.fixed(mda);
  e.u64(epoch);
  e.u64(lease);
  return tagged("tier-ms-release-v1", e);
}

Bytes encode_release(const Digest256& mda, std::uint64_t epoch, std::uint64_t lease,
                     const Signature& sig) {
  Encoder e;
  e.u8(kOpRelease);
  e.fixed(mda);
  e.u64(epoch);
  e.u64(lease);
  e.fixed(sig);
  return e.take();
}

// ---- The registry module ----

WriteSet RegistryModule::init(ByteSpan config) const {
  Decoder d(config);
  const std::size_t n = d.count_u32(std::size_t{1} << 20);
  WriteSet w;
  for (std::size_t i = 0; i < n; ++i) {
    const Digest256 mda = d.fixed<kKeyLen>();
    Record r;
    r.signers = get_signers(d);
    auto key = config_key(mda);
    if (w.count(key) != 0) {
      throw CodecError("multisig: duplicate genesis multisig");
    }
    w[std::move(key)] = encode_record(r);
  }
  d.expect_end();
  return w;
}

tier::state::ApplyResult RegistryModule::apply(const StateView& state,
                                               ByteSpan request) const {
  tier::state::ApplyResult res;
  try {
    Overlay o(state);
    Decoder d(request);
    bool ok = false;
    switch (d.u8()) {
      case kOpRegister:
        ok = op_register(o, d);
        break;
      case kOpRotate:
        ok = op_rotate(network_id_, o, d);
        break;
      case kOpClaim:
        ok = op_claim(network_id_, o, d);
        break;
      case kOpRelease:
        ok = op_release(network_id_, o, d);
        break;
      case kOpAssign:
        ok = op_assign(network_id_, o, d);
        break;
      default:
        break;
    }
    if (ok) {
      res.ok = true;
      res.writes = o.take();
    }
  } catch (const CodecError&) {
    res = tier::state::ApplyResult{};
  }
  return res;
}

Bytes query_config(const Digest256& mda) {
  Encoder e;
  e.u8(kQueryConfig);
  e.fixed(mda);
  return e.take();
}

std::optional<Bytes> answer_query(const StateView& s, ByteSpan query) {
  try {
    Decoder d(query);
    if (d.u8() != kQueryConfig) {
      return std::nullopt;
    }
    const Digest256 mda = d.fixed<kKeyLen>();
    d.expect_end();
    const auto r = get_record(s, mda);
    Encoder e;
    e.boolean(r.has_value());
    if (r) {
      e.fixed(span(encode_view(mda, *r)));
    }
    return e.take();
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<std::optional<ConfigView>> decode_config_view(ByteSpan b) {
  try {
    Decoder d(b);
    if (!d.boolean()) {
      d.expect_end();
      return std::optional<ConfigView>{};
    }
    ConfigView v;
    v.mda = d.fixed<kKeyLen>();
    v.epoch = d.u64();
    v.executor = get_optional_member(d);
    v.lease = d.u64();
    v.signers = get_signers(d);
    d.expect_end();
    if (v.executor && *v.executor >= v.signers.members.size()) {
      return std::nullopt;
    }
    return std::optional<ConfigView>{std::move(v)};
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

const Digest256& registry_id() {
  static const Digest256 id = [] {
    const Digest256 seed{};
    return tier::codec::compute_module_address(kRegistryType,
                                               ByteSpan(seed.data(), seed.size()));
  }();
  return id;
}

// ---- Intents ----

std::vector<std::vector<Output>> split_parts(const std::vector<Output>& all,
                                             std::size_t part_size) {
  std::vector<std::vector<Output>> parts;
  if (all.empty() || part_size == 0) {
    parts.emplace_back();
    return parts;
  }
  const std::size_t size = std::min(part_size, kMaxPartOutputs);
  for (std::size_t at = 0; at < all.size(); at += size) {
    const std::size_t end = std::min(all.size(), at + size);
    parts.emplace_back(all.begin() + static_cast<std::ptrdiff_t>(at),
                       all.begin() + static_cast<std::ptrdiff_t>(end));
  }
  return parts;
}

Digest256 part_leaf(std::uint32_t index, std::uint32_t parts,
                    const std::vector<Output>& outputs) {
  Encoder e;
  e.u32(index);
  e.u32(parts);
  e.count_u8(outputs.size());
  for (const auto& o : outputs) {
    put_output(e, o);
  }
  return tagged("tier-ms-part-v1", e);
}

namespace {
Digest256 node_hash(const Digest256& l, const Digest256& r) {
  Encoder e;
  e.fixed(l);
  e.fixed(r);
  return tagged("tier-ms-node-v1", e);
}
}  // namespace

Digest256 merkle_root(const std::vector<Digest256>& leaves) {
  if (leaves.empty()) {
    return Digest256{};
  }
  std::vector<Digest256> level = leaves;
  while (level.size() > 1) {
    std::vector<Digest256> next;
    next.reserve((level.size() + 1) / 2);
    for (std::size_t i = 0; i < level.size(); i += 2) {
      next.push_back(i + 1 < level.size() ? node_hash(level[i], level[i + 1]) : level[i]);
    }
    level = std::move(next);
  }
  return level.front();
}

std::vector<Digest256> merkle_path(const std::vector<Digest256>& leaves, std::size_t index) {
  std::vector<Digest256> path;
  std::vector<Digest256> level = leaves;
  std::size_t i = index;
  while (level.size() > 1) {
    const std::size_t sib = i ^ 1U;
    if (sib < level.size()) {
      path.push_back(level[sib]);
    }
    std::vector<Digest256> next;
    next.reserve((level.size() + 1) / 2);
    for (std::size_t j = 0; j < level.size(); j += 2) {
      next.push_back(j + 1 < level.size() ? node_hash(level[j], level[j + 1]) : level[j]);
    }
    level = std::move(next);
    i /= 2;
  }
  return path;
}

bool merkle_verify(const Digest256& leaf, std::size_t index, std::size_t count,
                   const std::vector<Digest256>& path, const Digest256& root) {
  if (count == 0 || index >= count) {
    return false;
  }
  Digest256 h = leaf;
  std::size_t i = index;
  std::size_t n = count;
  std::size_t at = 0;
  while (n > 1) {
    if ((i ^ 1U) < n) {
      if (at >= path.size()) {
        return false;
      }
      h = (i % 2 == 0) ? node_hash(h, path[at]) : node_hash(path[at], h);
      ++at;
    }
    i /= 2;
    n = (n + 1) / 2;
  }
  return at == path.size() && h == root;
}

Intent make_intent(const Digest256& mda, std::uint64_t slot,
                   const std::vector<std::vector<Output>>& parts) {
  std::vector<Digest256> leaves;
  leaves.reserve(parts.size());
  const auto n = static_cast<std::uint32_t>(parts.size());
  for (std::uint32_t i = 0; i < n; ++i) {
    leaves.push_back(part_leaf(i, n, parts[i]));
  }
  return Intent{mda, slot, merkle_root(leaves), n};
}

Digest256 intent_id(const Intent& i) {
  Encoder e;
  e.fixed(i.mda);
  e.u64(i.slot);
  e.fixed(i.root);
  e.u32(i.parts);
  return tagged("tier-ms-intent-v1", e);
}

Digest256 approve_digest(const Digest256& mda, std::uint64_t epoch, const Digest256& subject) {
  Encoder e;
  e.fixed(mda);
  e.u64(epoch);
  e.fixed(subject);
  return tagged("tier-ms-approve-v1", e);
}

Digest256 reject_digest(const Digest256& digest) {
  Encoder e;
  e.fixed(digest);
  return tagged("tier-ms-reject-v1", e);
}

Digest256 slot_marker(std::uint64_t slot) {
  Encoder e;
  e.u64(slot);
  return tagged("tier-ms-slot-v1", e);
}

Digest256 part_marker(const Digest256& intent, std::uint32_t index) {
  Encoder e;
  e.fixed(intent);
  e.u32(index);
  return tagged("tier-ms-mark-v1", e);
}

Digest256 anchor_memo(const Digest256& intent) {
  Encoder e;
  e.fixed(intent);
  return tagged("tier-ms-anchor-v1", e);
}

Digest256 executor_digest(const Digest256& tx_hash) {
  Encoder e;
  e.fixed(tx_hash);
  return tagged("tier-ms-exec-v1", e);
}

// ---- Spend authorization ----

Bytes encode_spend_auth(const SpendAuth& a) {
  Encoder e;
  e.u8(a.kind);
  e.u64(a.epoch);
  e.fixed(a.executor_sig);
  if (a.kind == kAuthAnchor || a.kind == kAuthPart) {
    e.u64(a.slot);
    e.fixed(a.root);
    e.u32(a.parts);
    if (a.kind == kAuthPart) {
      e.u32(a.part);
    }
    e.u8(a.paid);
    e.count_u8(a.path.size());
    for (const auto& p : a.path) {
      e.fixed(p);
    }
    if (a.kind == kAuthPart) {
      e.bytes_u32(a.anchor_body);
    }
    put_approvals(e, a.approvals);
  }
  return e.take();
}

std::optional<SpendAuth> decode_spend_auth(ByteSpan b) {
  try {
    Decoder d(b);
    SpendAuth a;
    a.kind = d.u8();
    if (a.kind != kAuthAnchor && a.kind != kAuthPart && a.kind != kAuthConsolidate) {
      return std::nullopt;
    }
    a.epoch = d.u64();
    a.executor_sig = d.fixed<kSigLen>();
    if (a.kind != kAuthConsolidate) {
      a.slot = d.u64();
      a.root = d.fixed<kKeyLen>();
      a.parts = d.u32();
      if (a.kind == kAuthPart) {
        a.part = d.u32();
      }
      a.paid = d.u8();
      const std::size_t n = d.count_u8(kMaxPath);
      a.path.reserve(n);
      for (std::size_t i = 0; i < n; ++i) {
        a.path.push_back(d.fixed<kKeyLen>());
      }
      if (a.kind == kAuthPart) {
        a.anchor_body = d.bytes_u32(kMaxBody);
      }
      a.approvals = get_approvals(d);
    }
    d.expect_end();
    return a;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

bool verify_spend(const Digest256& network_id, const StateView& registry,
                  const LockLookup& locks, const Digest256& mda,
                  const tier::codec::TransferBody& body, const Digest256& tx_hash,
                  ByteSpan auth) {
  const auto cfg = read_config(registry, mda);
  const auto a = decode_spend_auth(auth);
  if (!cfg || !a || a->epoch != cfg->epoch || !cfg->executor ||
      *cfg->executor >= cfg->signers.members.size() || body.fee != 0) {
    return false;
  }
  if (!verify(network_id, cfg->signers.members[*cfg->executor], executor_digest(tx_hash),
              a->executor_sig)) {
    return false;
  }
  // The markers of this multisig the transfer spends.
  std::vector<Digest256> markers;
  for (const auto& in : body.inputs) {
    if (in.source == tier::codec::InputSource::marker && in.module_id == mda) {
      markers.push_back(in.marker);
    }
  }
  if (a->kind == kAuthConsolidate) {
    return markers.empty() &&
           std::all_of(body.outputs.begin(), body.outputs.end(),
                       [&](const Output& o) { return owned_by(o, mda); });
  }
  const std::uint32_t part = a->kind == kAuthAnchor ? 0 : a->part;
  if (a->parts == 0 || part >= a->parts || (a->kind == kAuthPart && part == 0) ||
      a->paid > body.outputs.size()) {
    return false;
  }
  const auto paid_end = body.outputs.begin() + a->paid;
  if (!std::all_of(paid_end, body.outputs.end(),
                   [&](const Output& o) { return owned_by(o, mda); })) {
    return false;
  }
  const std::vector<Output> payments(body.outputs.begin(), paid_end);
  if (!merkle_verify(part_leaf(part, a->parts, payments), part, a->parts, a->path,
                     a->root)) {
    return false;
  }
  const Digest256 intent = intent_id(Intent{mda, a->slot, a->root, a->parts});
  if (!approved(network_id, cfg->signers, approve_digest(mda, cfg->epoch, intent),
                a->approvals)) {
    return false;
  }
  if (a->kind == kAuthAnchor) {
    return markers.size() == 1 && markers[0] == slot_marker(a->slot) &&
           body.memo_hash == anchor_memo(intent);
  }
  if (markers.size() != 1 || markers[0] != part_marker(intent, part)) {
    return false;
  }
  // The anchor took the slot: its memo names this intent, it spends the slot
  // marker, and this validator holds that marker bound to it.
  const auto anchor = tier::codec::decode_transfer_body(span(a->anchor_body));
  if (!anchor || anchor->memo_hash != anchor_memo(intent)) {
    return false;
  }
  const Digest256 slot = slot_marker(a->slot);
  const bool spends_slot = std::any_of(
      anchor->inputs.begin(), anchor->inputs.end(), [&](const tier::codec::InputRef& in) {
        return in.source == tier::codec::InputSource::marker && in.module_id == mda &&
               in.marker == slot;
      });
  if (!spends_slot || !locks) {
    return false;
  }
  const auto bound = locks(tier::codec::compute_marker_coin_id(mda, slot));
  return bound && *bound == tier::codec::transfer_tx_hash(*anchor);
}

// ---- Coordination ----

Digest256 proposal_subject(const Proposal& p) {
  switch (p.kind) {
    case kKindPay:
      return approve_digest(p.mda, p.epoch, intent_id(Intent{p.mda, p.slot, p.root, p.parts}));
    case kKindRotate:
      return rotate_digest(p.mda, p.epoch, p.next);
    case kKindAssign:
      return assign_digest(p.mda, p.epoch, p.lease, p.executor);
    case kKindAsset:
    case kKindSeize:
      return approve_digest(p.mda, p.epoch, p.inner);
    default:
      return Digest256{};
  }
}

Digest256 proposal_digest(const Proposal& p) {
  Encoder e;
  e.fixed(proposal_subject(p));
  e.fixed(p.creator);
  e.u64(p.created);
  e.bytes_u16(ByteSpan(reinterpret_cast<const Byte*>(p.memo.data()), p.memo.size()));
  e.u32(p.part_size);
  e.u32(p.payments);
  if (p.kind == kKindAsset || p.kind == kKindSeize) {
    e.fixed(tier::crypto::sha256(ByteSpan(p.payload.data(), p.payload.size())));
  }
  return tagged("tier-ms-proposal-v1", e);
}

Bytes encode_proposal(const Proposal& p) {
  Encoder e;
  e.u8(kTagProposal);
  e.u8(p.kind);
  e.fixed(p.mda);
  e.u64(p.epoch);
  e.fixed(p.creator);
  e.u64(p.created);
  e.bytes_u16(ByteSpan(reinterpret_cast<const Byte*>(p.memo.data()), p.memo.size()));
  switch (p.kind) {
    case kKindPay:
      e.u64(p.slot);
      e.u32(p.part_size);
      e.u32(p.payments);
      e.fixed(p.root);
      e.u32(p.parts);
      break;
    case kKindRotate:
      put_signers(e, p.next);
      break;
    case kKindAssign:
      e.u64(p.lease);
      put_optional_member(e, p.executor);
      break;
    case kKindAsset:
    case kKindSeize:
      e.fixed(p.inner);
      e.bytes_u16(ByteSpan(p.payload.data(), p.payload.size()));
      break;
    default:
      break;
  }
  e.fixed(p.sig);
  return e.take();
}

std::optional<Proposal> decode_proposal(const Digest256& network_id, ByteSpan b) {
  try {
    Decoder d(b);
    if (d.u8() != kTagProposal) {
      return std::nullopt;
    }
    Proposal p;
    p.kind = d.u8();
    p.mda = d.fixed<kKeyLen>();
    p.epoch = d.u64();
    p.creator = d.fixed<kKeyLen>();
    p.created = d.u64();
    const auto memo = d.bytes_u16(kMaxMemo);
    p.memo.assign(memo.begin(), memo.end());
    switch (p.kind) {
      case kKindPay: {
        p.slot = d.u64();
        p.part_size = d.u32();
        p.payments = d.u32();
        p.root = d.fixed<kKeyLen>();
        p.parts = d.u32();
        if (p.part_size == 0 || p.part_size > kMaxPartOutputs ||
            p.payments > kMaxPayments) {
          return std::nullopt;
        }
        const std::uint64_t want =
            p.payments == 0 ? 1 : (std::uint64_t{p.payments} + p.part_size - 1) / p.part_size;
        if (p.parts != want) {
          return std::nullopt;
        }
        break;
      }
      case kKindRotate:
        p.next = get_signers(d);
        break;
      case kKindAssign:
        p.lease = d.u64();
        p.executor = get_optional_member(d);
        break;
      case kKindAsset:
      case kKindSeize:
        p.inner = d.fixed<kKeyLen>();
        p.payload = d.bytes_u16(kMaxPayload);
        if (p.payload.empty()) {
          return std::nullopt;
        }
        break;
      default:
        return std::nullopt;
    }
    p.sig = d.fixed<kSigLen>();
    d.expect_end();
    if (!verify(network_id, p.creator, proposal_digest(p), p.sig)) {
      return std::nullopt;
    }
    return p;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Digest256 chunk_digest(const Chunk& c) {
  Encoder e;
  e.fixed(c.subject);
  e.u32(c.index);
  e.count_u16(c.payments.size());
  for (const auto& p : c.payments) {
    put_payment(e, p);
  }
  return tagged("tier-ms-chunk-v1", e);
}

Bytes encode_chunk(const Chunk& c) {
  Encoder e;
  e.u8(kTagChunk);
  e.fixed(c.subject);
  e.u32(c.index);
  e.count_u16(c.payments.size());
  for (const auto& p : c.payments) {
    put_payment(e, p);
  }
  e.fixed(c.creator);
  e.fixed(c.sig);
  return e.take();
}

std::optional<Chunk> decode_chunk(const Digest256& network_id, ByteSpan b) {
  try {
    Decoder d(b);
    if (d.u8() != kTagChunk) {
      return std::nullopt;
    }
    Chunk c;
    c.subject = d.fixed<kKeyLen>();
    c.index = d.u32();
    const std::size_t n = d.count_u16(kChunkPayments);
    c.payments.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      c.payments.push_back(get_payment(d));
    }
    c.creator = d.fixed<kKeyLen>();
    c.sig = d.fixed<kSigLen>();
    d.expect_end();
    if (!verify(network_id, c.creator, chunk_digest(c), c.sig)) {
      return std::nullopt;
    }
    return c;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Bytes encode_vote(const Vote& v) {
  Encoder e;
  e.u8(kTagVote);
  e.fixed(v.subject);
  e.u16(v.member);
  e.boolean(v.approve);
  e.fixed(v.sig);
  return e.take();
}

std::optional<Vote> decode_vote(ByteSpan b) {
  try {
    Decoder d(b);
    if (d.u8() != kTagVote) {
      return std::nullopt;
    }
    Vote v;
    v.subject = d.fixed<kKeyLen>();
    v.member = d.u16();
    v.approve = d.boolean();
    v.sig = d.fixed<kSigLen>();
    d.expect_end();
    return v;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

bool vote_valid(const Digest256& network_id, const Vote& v, const SignerConfig& c) {
  if (v.member >= c.members.size()) {
    return false;
  }
  return verify(network_id, c.members[v.member],
                v.approve ? v.subject : reject_digest(v.subject), v.sig);
}

Digest256 withdraw_digest(const Digest256& subject) {
  Encoder e;
  e.fixed(subject);
  return tagged("tier-ms-withdraw-v1", e);
}

Bytes encode_withdraw(const Withdraw& w) {
  Encoder e;
  e.u8(kTagWithdraw);
  e.fixed(w.subject);
  e.fixed(w.creator);
  e.fixed(w.sig);
  return e.take();
}

std::optional<Withdraw> decode_withdraw(const Digest256& network_id, ByteSpan b) {
  try {
    Decoder d(b);
    if (d.u8() != kTagWithdraw) {
      return std::nullopt;
    }
    Withdraw w;
    w.subject = d.fixed<kKeyLen>();
    w.creator = d.fixed<kKeyLen>();
    w.sig = d.fixed<kSigLen>();
    d.expect_end();
    if (!verify(network_id, w.creator, withdraw_digest(w.subject), w.sig)) {
      return std::nullopt;
    }
    return w;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

bool payments_match(const Proposal& p, const std::vector<Payment>& all) {
  if (p.kind != kKindPay || all.size() != p.payments) {
    return false;
  }
  std::vector<Output> outs;
  outs.reserve(all.size());
  for (const auto& x : all) {
    if (x.hint) {
      if (x.output.owner.kind != tier::codec::kOwnerKindSingleKey ||
          tier::crypto::sha256(ByteSpan(x.hint->data(), x.hint->size())) != x.output.owner.id) {
        return false;
      }
    }
    outs.push_back(x.output);
  }
  const Intent i = make_intent(p.mda, p.slot, split_parts(outs, p.part_size));
  return i.root == p.root && i.parts == p.parts;
}

}  // namespace tier::modules::multisig
