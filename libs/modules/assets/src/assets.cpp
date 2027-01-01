#include "tier/modules/assets/assets.hpp"

#include <algorithm>
#include <limits>
#include <string_view>
#include <utility>

#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"

namespace tier::modules::assets {
namespace {

namespace ms = tier::modules::multisig;
using tier::codec::CodecError;
using tier::codec::Decoder;
using tier::codec::Encoder;
using tier::state::Overlay;
using tier::state::StateView;

constexpr std::size_t kKeyLen = 32;
constexpr std::size_t kSigLen = tier::crypto::kEd25519SignatureSize;
constexpr std::size_t kMaxApprovals = ms::kMaxMembers;

constexpr std::string_view kIdDomain = "tier-asset-v1";
constexpr std::string_view kCreateDomain = "tier-asset-create-v1";
constexpr std::string_view kOpDomain = "tier-asset-op-v1";
constexpr std::string_view kMintDomain = "tier-mint-v1";
constexpr std::string_view kSeizeDomain = "tier-seize-v1";

// State keys.
constexpr Byte kKeyAsset = 'I';   // 'I' asset:32 -> record
constexpr Byte kKeyMint = 'N';    // 'N' marker:32 -> mint record
constexpr Byte kKeyFrozen = 'F';  // 'F' asset:32 kind:1 id:32 -> [1]

ByteSpan span(const Bytes& b) { return ByteSpan(b.data(), b.size()); }

Bytes asset_key(const AssetId& asset_id) {
  Bytes k{kKeyAsset};
  k.insert(k.end(), asset_id.begin(), asset_id.end());
  return k;
}

Bytes mint_key(const Digest256& marker) {
  Bytes k{kKeyMint};
  k.insert(k.end(), marker.begin(), marker.end());
  return k;
}

Bytes frozen_key(const AssetId& asset_id, const Owner& owner) {
  Bytes k{kKeyFrozen};
  k.insert(k.end(), asset_id.begin(), asset_id.end());
  k.push_back(owner.kind);
  k.insert(k.end(), owner.id.begin(), owner.id.end());
  return k;
}

// ---- Field codecs ----

// Printable ASCII with no space: a ticker or a uri.
bool printable(const std::string& s) {
  return std::all_of(s.begin(), s.end(),
                     [](char c) { return c > 0x20 && c < 0x7F; });
}

// Well-formed UTF-8 (shortest forms, no surrogates, at most U+10FFFF) with no
// control characters: a name.
bool utf8_text(const std::string& s) {
  std::size_t i = 0;
  while (i < s.size()) {
    const auto c = static_cast<unsigned char>(s[i]);
    if (c < 0x80) {
      if (c < 0x20 || c == 0x7F) {
        return false;
      }
      ++i;
      continue;
    }
    std::size_t len = 0;
    std::uint32_t cp = 0;
    std::uint32_t min = 0;
    if ((c & 0xE0) == 0xC0) {
      len = 2;
      cp = c & 0x1FU;
      min = 0x80;
    } else if ((c & 0xF0) == 0xE0) {
      len = 3;
      cp = c & 0x0FU;
      min = 0x800;
    } else if ((c & 0xF8) == 0xF0) {
      len = 4;
      cp = c & 0x07U;
      min = 0x10000;
    } else {
      return false;
    }
    if (i + len > s.size()) {
      return false;
    }
    for (std::size_t k = 1; k < len; ++k) {
      const auto cc = static_cast<unsigned char>(s[i + k]);
      if ((cc & 0xC0) != 0x80) {
        return false;
      }
      cp = (cp << 6) | (cc & 0x3FU);
    }
    if (cp < min || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) ||
        (cp >= 0x80 && cp < 0xA0)) {
      return false;
    }
    i += len;
  }
  return true;
}

bool valid_meta(const Metadata& m) {
  return !m.ticker.empty() && m.ticker.size() <= kMaxTicker && printable(m.ticker) &&
         m.name.size() <= kMaxName && utf8_text(m.name) && m.uri.size() <= kMaxUri &&
         printable(m.uri);
}

ByteSpan str_span(const std::string& s) {
  return ByteSpan(reinterpret_cast<const Byte*>(s.data()), s.size());
}

std::string get_str_u8(Decoder& d, std::size_t max) {
  const Bytes b = d.bytes_u8(max);
  return std::string(b.begin(), b.end());
}

std::string get_str_u16(Decoder& d, std::size_t max) {
  const Bytes b = d.bytes_u16(max);
  return std::string(b.begin(), b.end());
}

void put_meta(Encoder& e, const Metadata& m) {
  e.bytes_u8(str_span(m.ticker));
  e.bytes_u8(str_span(m.name));
  e.bytes_u16(str_span(m.uri));
  e.fixed(m.metadata_hash);
}

Metadata get_meta(Decoder& d) {
  Metadata m;
  m.ticker = get_str_u8(d, kMaxTicker);
  m.name = get_str_u8(d, kMaxName);
  m.uri = get_str_u16(d, kMaxUri);
  m.metadata_hash = d.fixed<kKeyLen>();
  if (!valid_meta(m)) {
    throw CodecError("assets: invalid metadata");
  }
  return m;
}

void put_authority(Encoder& e, const std::optional<Authority>& a) {
  e.boolean(a.has_value());
  if (a) {
    e.u8(a->kind);
    e.fixed(a->id);
  }
}

std::optional<Authority> get_authority(Decoder& d) {
  if (!d.boolean()) {
    return std::nullopt;
  }
  Authority a;
  a.kind = d.u8();
  if (a.kind != kAuthorityKey && a.kind != kAuthorityMultisig) {
    throw CodecError("assets: unknown authority kind");
  }
  a.id = d.fixed<kKeyLen>();
  return a;
}

void put_max_supply(Encoder& e, const std::optional<std::uint64_t>& m) {
  e.boolean(m.has_value());
  if (m) {
    e.u64(*m);
  }
}

std::optional<std::uint64_t> get_max_supply(Decoder& d) {
  if (!d.boolean()) {
    return std::nullopt;
  }
  return d.u64();
}

// Mint outputs: [count:1] x ([owner:33][amount:8]); the asset is the mint's.
bool valid_mint_owner(const Owner& o) {
  return o.kind == tier::codec::kOwnerKindSingleKey ||
         o.kind == tier::codec::kOwnerKindModule;
}

void put_mint_outputs(Encoder& e, const std::vector<Output>& outs) {
  e.count_u8(outs.size());
  for (const auto& o : outs) {
    tier::codec::encode_owner(e, o.owner);
    e.u64(o.amount);
  }
}

std::vector<Output> get_mint_outputs(Decoder& d, const AssetId& asset_id) {
  const std::size_t n = d.count_u8(kMaxMintOutputs);
  if (n == 0) {
    throw CodecError("assets: empty mint");
  }
  std::vector<Output> outs(n);
  for (auto& o : outs) {
    o.owner = tier::codec::decode_owner(d);
    o.asset_id = asset_id;
    o.amount = d.u64();
    if (o.amount == 0 || !valid_mint_owner(o.owner)) {
      throw CodecError("assets: invalid mint output");
    }
  }
  return outs;
}

// The sum of `outs`, or nullopt on overflow.
std::optional<std::uint64_t> total(const std::vector<Output>& outs) {
  std::uint64_t sum = 0;
  for (const auto& o : outs) {
    if (sum > std::numeric_limits<std::uint64_t>::max() - o.amount) {
      return std::nullopt;
    }
    sum += o.amount;
  }
  return sum;
}

void put_params(Encoder& e, const CreateParams& p) {
  e.fixed(p.creator);
  e.fixed(p.seed);
  e.u8(p.decimals);
  e.u8(p.caps);
  put_max_supply(e, p.max_supply);
  put_meta(e, p.meta);
  put_authority(e, p.mint_authority);
  put_authority(e, p.freeze_authority);
  put_authority(e, p.update_authority);
}

CreateParams get_params(Decoder& d) {
  CreateParams p;
  p.creator = d.fixed<kKeyLen>();
  p.seed = d.fixed<kKeyLen>();
  p.decimals = d.u8();
  p.caps = d.u8();
  p.max_supply = get_max_supply(d);
  p.meta = get_meta(d);
  p.mint_authority = get_authority(d);
  p.freeze_authority = get_authority(d);
  p.update_authority = get_authority(d);
  return p;
}

// ---- Records ----

// A created asset's id is the hash of its creator and seed; a built-in one has
// its reserved id.
bool valid_record(const Asset& i) {
  return (is_builtin(i.asset_id) || i.asset_id == compute_asset_id(i.creator, i.seed)) &&
         i.decimals <= kMaxDecimals && (i.caps & ~kCapsKnown) == 0 &&
         (!i.max_supply || i.minted <= *i.max_supply) && valid_meta(i.meta);
}

void put_asset(Encoder& e, const Asset& i) {
  e.fixed(i.asset_id);
  e.fixed(i.creator);
  e.fixed(i.seed);
  e.u8(i.decimals);
  e.u8(i.caps);
  put_max_supply(e, i.max_supply);
  put_meta(e, i.meta);
  put_authority(e, i.mint_authority);
  put_authority(e, i.freeze_authority);
  put_authority(e, i.update_authority);
  e.u64(i.minted);
  e.boolean(i.paused);
  e.u64(i.nonce);
}

Asset get_asset(Decoder& d) {
  Asset i;
  i.asset_id = d.fixed<kKeyLen>();
  i.creator = d.fixed<kKeyLen>();
  i.seed = d.fixed<kKeyLen>();
  i.decimals = d.u8();
  i.caps = d.u8();
  i.max_supply = get_max_supply(d);
  i.meta = get_meta(d);
  i.mint_authority = get_authority(d);
  i.freeze_authority = get_authority(d);
  i.update_authority = get_authority(d);
  i.minted = d.u64();
  i.paused = d.boolean();
  i.nonce = d.u64();
  if (!valid_record(i)) {
    throw CodecError("assets: invalid record");
  }
  return i;
}

void put_record(Overlay& o, const Asset& i) {
  Encoder e;
  put_asset(e, i);
  o.put(span(asset_key(i.asset_id)), e.bytes());
}

// ---- Authorities ----

AuthProof get_proof(Decoder& d, const Authority& a) {
  AuthProof p;
  if (a.kind == kAuthorityKey) {
    p.sig = d.fixed<kSigLen>();
    return p;
  }
  p.epoch = d.u64();
  const std::size_t n = d.count_u16(kMaxApprovals);
  p.approvals.resize(n);
  for (auto& x : p.approvals) {
    x.member = d.u16();
    x.sig = d.fixed<kSigLen>();
  }
  return p;
}

void put_proof(Encoder& e, const Authority& a, const AuthProof& p) {
  if (a.kind == kAuthorityKey) {
    e.fixed(p.sig);
    return;
  }
  e.u64(p.epoch);
  e.count_u16(p.approvals.size());
  for (const auto& x : p.approvals) {
    e.u16(x.member);
    e.fixed(x.sig);
  }
}

// Did `a` sign `digest`? A multisig: a threshold of its current members
// approved approve_digest(mda, epoch, digest) under its current epoch.
bool signed_by(const Digest256& net, const StateView& s, const Authority& a,
               const Digest256& digest, const AuthProof& p) {
  if (a.kind == kAuthorityKey) {
    return tier::crypto::ed25519_verify_strict(
        a.id, tier::codec::network_bound(net, digest), p.sig);
  }
  const auto cfg = ms::read_config(s, a.id);
  return cfg && p.epoch == cfg->epoch &&
         ms::approved(net, cfg->signers, ms::approve_digest(a.id, cfg->epoch, digest),
                      p.approvals);
}

// A multisig authority must exist when it is set (a key always does).
bool authority_exists(const StateView& s, const std::optional<Authority>& a) {
  return !a || a->kind == kAuthorityKey || ms::read_config(s, a->id).has_value();
}

// ---- Ops ----

// The bytes of `request` read so far: what an authority signs.
ByteSpan signed_part(ByteSpan request, const Decoder& d) {
  return request.subspan(0, request.size() - d.remaining());
}

bool op_create(const Digest256& net, Overlay& o, Decoder& d, ByteSpan request) {
  const CreateParams p = get_params(d);
  const Digest256 digest = create_digest(signed_part(request, d));
  const Signature sig = d.fixed<kSigLen>();
  d.expect_end();
  if (!valid_params(p) || !tier::crypto::ed25519_verify_strict(p.creator, tier::codec::network_bound(net, digest), sig) ||
      !authority_exists(o, p.mint_authority) || !authority_exists(o, p.freeze_authority) ||
      !authority_exists(o, p.update_authority)) {
    return false;
  }
  const AssetId id = compute_asset_id(p.creator, p.seed);
  if (is_builtin(id) || o.get(span(asset_key(id)))) {
    return false;  // one asset per (creator, seed)
  }
  Asset i;
  i.asset_id = id;
  i.creator = p.creator;
  i.seed = p.seed;
  i.decimals = p.decimals;
  i.caps = p.caps;
  i.max_supply = p.max_supply;
  i.meta = p.meta;
  i.mint_authority = p.mint_authority;
  i.freeze_authority = p.freeze_authority;
  i.update_authority = p.update_authority;
  put_record(o, i);
  return true;
}

// The common head of an authority op: [asset:32][nonce:8]; the asset when
// it exists, is not built in (BYTE, TIER) and the nonce is its current one.
std::optional<Asset> head(const StateView& s, Decoder& d) {
  const AssetId asset_id = d.fixed<kKeyLen>();
  const std::uint64_t nonce = d.u64();
  if (is_builtin(asset_id)) {
    return std::nullopt;
  }
  auto inst = read_asset(s, asset_id);
  if (!inst || inst->nonce != nonce) {
    return std::nullopt;
  }
  return inst;
}

// Read the proof for `a` and check it signs the request so far; the request
// must end there.
bool authorized(const Digest256& net, const StateView& s, Decoder& d, ByteSpan request,
                const std::optional<Authority>& a) {
  if (!a) {
    return false;
  }
  const Digest256 digest = op_digest(signed_part(request, d));
  const AuthProof p = get_proof(d, *a);
  d.expect_end();
  return signed_by(net, s, *a, digest, p);
}

void bump(Overlay& o, Asset& inst) {
  ++inst.nonce;
  put_record(o, inst);
}

bool op_update_meta(const Digest256& net, Overlay& o, Decoder& d, ByteSpan request) {
  auto inst = head(o, d);
  if (!inst) {
    return false;
  }
  Metadata meta = get_meta(d);
  if (!authorized(net, o, d, request, inst->update_authority)) {
    return false;
  }
  inst->meta = std::move(meta);
  bump(o, *inst);
  return true;
}

bool op_mint(const Digest256& net, Overlay& o, Decoder& d, ByteSpan request) {
  auto inst = head(o, d);
  if (!inst) {
    return false;
  }
  const std::vector<Output> outs = get_mint_outputs(d, inst->asset_id);
  if (!authorized(net, o, d, request, inst->mint_authority)) {
    return false;
  }
  const auto sum = total(outs);
  if (!sum || inst->minted > std::numeric_limits<std::uint64_t>::max() - *sum) {
    return false;
  }
  const std::uint64_t minted = inst->minted + *sum;
  if (inst->max_supply && minted > *inst->max_supply) {
    return false;
  }
  // A frozen recipient could never receive it.
  if ((inst->caps & kCapFreezable) != 0) {
    for (const auto& out : outs) {
      if (is_frozen(o, inst->asset_id, out.owner)) {
        return false;
      }
    }
  }
  const Digest256 marker = mint_marker(inst->asset_id, inst->nonce);
  Encoder e;
  e.fixed(inst->asset_id);
  put_mint_outputs(e, outs);
  o.put(span(mint_key(marker)), e.bytes());
  inst->minted = minted;
  bump(o, *inst);
  return true;
}

bool op_set_authority(const Digest256& net, Overlay& o, Decoder& d, ByteSpan request) {
  auto inst = head(o, d);
  if (!inst) {
    return false;
  }
  const std::uint8_t which = d.u8();
  const std::optional<Authority> next = get_authority(d);
  std::optional<Authority>* field = nullptr;
  switch (which) {
    case kWhichMint:
      field = &inst->mint_authority;
      break;
    case kWhichFreeze:
      field = &inst->freeze_authority;
      break;
    case kWhichUpdate:
      field = &inst->update_authority;
      break;
    default:
      return false;
  }
  if (!authorized(net, o, d, request, *field) || !authority_exists(o, next)) {
    return false;
  }
  *field = next;
  bump(o, *inst);
  return true;
}

bool op_freeze(const Digest256& net, Overlay& o, Decoder& d, ByteSpan request, bool freeze) {
  auto inst = head(o, d);
  if (!inst) {
    return false;
  }
  const Owner owner = tier::codec::decode_owner(d);
  if ((inst->caps & kCapFreezable) == 0 ||
      !authorized(net, o, d, request, inst->freeze_authority)) {
    return false;
  }
  const Bytes k = frozen_key(inst->asset_id, owner);
  const bool frozen = o.get(span(k)).has_value();
  if (frozen == freeze) {
    return false;  // already so
  }
  if (freeze) {
    const Bytes mark{1};
    o.put(span(k), span(mark));
  } else {
    o.erase(span(k));
  }
  bump(o, *inst);
  return true;
}

bool op_pause(const Digest256& net, Overlay& o, Decoder& d, ByteSpan request, bool pause) {
  auto inst = head(o, d);
  if (!inst) {
    return false;
  }
  if ((inst->caps & kCapPausable) == 0 ||
      !authorized(net, o, d, request, inst->freeze_authority) || inst->paused == pause) {
    return false;
  }
  inst->paused = pause;
  bump(o, *inst);
  return true;
}

// The asset a seizure in `transfer` names, if it carries one.
std::optional<AssetId> seize_asset(const tier::ledger::Transfer& transfer) {
  for (const auto& a : transfer.module_auths) {
    if (a.module_id != assets_id()) {
      continue;
    }
    try {
      Decoder d(span(a.auth));
      if (d.u8() != kSpendSeize) {
        return std::nullopt;
      }
      const AssetId id = d.fixed<kKeyLen>();
      return id;
    } catch (const CodecError&) {
      return std::nullopt;
    }
  }
  return std::nullopt;
}

}  // namespace

// ---- Ids ----

const Digest256& assets_id() {
  static const Digest256 id = [] {
    const Digest256 seed{};
    return tier::codec::compute_module_address(kType, ByteSpan(seed.data(), seed.size()));
  }();
  return id;
}

const Digest256& burn_address() {
  static const Digest256 id = [] {
    constexpr std::string_view kSeed = "burn";
    return tier::codec::compute_module_address(
        kType, ByteSpan(reinterpret_cast<const Byte*>(kSeed.data()), kSeed.size()));
  }();
  return id;
}

Owner burn_owner() { return Owner{tier::codec::kOwnerKindModule, burn_address()}; }

// ---- Records ----

AssetId compute_asset_id(const Ed25519PublicKey& creator, const Digest256& seed) {
  Encoder e;
  e.fixed(creator);
  e.fixed(seed);
  return tier::codec::tagged_hash(kIdDomain, e.bytes());
}

const Asset& byte_asset() {
  static const Asset b = [] {
    Asset i;
    i.asset_id = kByteAsset;
    i.decimals = kByteDecimals;
    i.meta.ticker = "BYTE";
    i.meta.name = "Byte";
    return i;
  }();
  return b;
}

const Asset& tier_asset() {
  static const Asset t = [] {
    Asset i;
    i.asset_id = kTierAsset;
    i.decimals = kTierDecimals;
    i.max_supply = kTierSupply;
    i.minted = kTierSupply;
    i.meta.ticker = "TIER";
    i.meta.name = "Tier";
    return i;
  }();
  return t;
}

std::optional<Asset> read_asset(const StateView& s, const AssetId& asset_id) {
  if (asset_id == kByteAsset) {
    return byte_asset();
  }
  if (asset_id == kTierAsset) {
    return tier_asset();
  }
  const auto v = s.get(span(asset_key(asset_id)));
  if (!v) {
    return std::nullopt;
  }
  Decoder d(span(*v));
  Asset i = get_asset(d);
  d.expect_end();
  return i;
}

AssetPage list_assets(const StateView& s, const std::optional<AssetId>& after,
                      std::size_t limit) {
  AssetPage page;
  if (limit == 0) {
    return page;
  }
  // One entry past the page tells whether there is more.
  const std::size_t want =
      limit == std::numeric_limits<std::size_t>::max() ? limit : limit + 1;
  for (const Asset* b : {&byte_asset(), &tier_asset()}) {
    if (page.assets.size() < want && (!after || *after < b->asset_id)) {
      page.assets.push_back(*b);
    }
  }
  if (page.assets.size() < want) {
    // Stored assets never have a built-in id, so after a built-in the scan
    // starts at the first stored one.
    const Bytes from = after ? tier::state::key_after(span(asset_key(*after))) : Bytes{};
    const Bytes prefix{kKeyAsset};
    for (const auto& kv : s.scan(span(prefix), span(from), want - page.assets.size())) {
      Decoder d(span(kv.value));
      page.assets.push_back(get_asset(d));
      d.expect_end();
    }
  }
  if (page.assets.size() > limit) {
    page.assets.resize(limit);
    page.more = true;
  }
  return page;
}

bool is_frozen(const StateView& s, const AssetId& asset_id, const Owner& owner) {
  return s.get(span(frozen_key(asset_id, owner))).has_value();
}

Digest256 mint_marker(const AssetId& asset_id, std::uint64_t nonce) {
  Encoder e;
  e.fixed(asset_id);
  e.u64(nonce);
  return tier::codec::tagged_hash(kMintDomain, e.bytes());
}

std::optional<MintRecord> read_mint(const StateView& s, const Digest256& marker) {
  const auto v = s.get(span(mint_key(marker)));
  if (!v) {
    return std::nullopt;
  }
  Decoder d(span(*v));
  MintRecord r;
  r.asset_id = d.fixed<kKeyLen>();
  r.outputs = get_mint_outputs(d, r.asset_id);
  d.expect_end();
  return r;
}

// ---- Requests ----

bool valid_params(const CreateParams& p) {
  const bool needs_freeze = (p.caps & (kCapFreezable | kCapPausable)) != 0;
  return p.decimals <= kMaxDecimals && (p.caps & ~kCapsKnown) == 0 &&
         (p.caps & kCapShielded) == 0 &&
         ((p.caps & kCapSeizable) == 0 || (p.caps & kCapFreezable) != 0) &&
         needs_freeze == p.freeze_authority.has_value() && p.mint_authority.has_value() &&
         (!p.max_supply || *p.max_supply > 0) && valid_meta(p.meta);
}

Bytes create_signed(const CreateParams& p) {
  Encoder e;
  e.u8(kOpCreate);
  put_params(e, p);
  return e.take();
}

Digest256 create_digest(ByteSpan signed_bytes) {
  return tier::codec::tagged_hash(kCreateDomain, signed_bytes);
}

Bytes encode_create(const CreateParams& p, const Signature& creator_sig) {
  Bytes b = create_signed(p);
  b.insert(b.end(), creator_sig.begin(), creator_sig.end());
  return b;
}

Digest256 op_digest(ByteSpan signed_bytes) {
  return tier::codec::tagged_hash(kOpDomain, signed_bytes);
}

namespace {

Encoder op_head(std::uint8_t op, const AssetId& asset_id, std::uint64_t nonce) {
  Encoder e;
  e.u8(op);
  e.fixed(asset_id);
  e.u64(nonce);
  return e;
}

}  // namespace

Bytes update_meta_signed(const AssetId& asset_id, std::uint64_t nonce, const Metadata& meta) {
  Encoder e = op_head(kOpUpdateMeta, asset_id, nonce);
  put_meta(e, meta);
  return e.take();
}

Bytes mint_signed(const AssetId& asset_id, std::uint64_t nonce,
                  const std::vector<Output>& outputs) {
  Encoder e = op_head(kOpMint, asset_id, nonce);
  put_mint_outputs(e, outputs);
  return e.take();
}

Bytes set_authority_signed(const AssetId& asset_id, std::uint64_t nonce, std::uint8_t which,
                           const std::optional<Authority>& next) {
  Encoder e = op_head(kOpSetAuthority, asset_id, nonce);
  e.u8(which);
  put_authority(e, next);
  return e.take();
}

Bytes freeze_signed(std::uint8_t op, const AssetId& asset_id, std::uint64_t nonce,
                    const Owner& owner) {
  Encoder e = op_head(op, asset_id, nonce);
  tier::codec::encode_owner(e, owner);
  return e.take();
}

Bytes pause_signed(std::uint8_t op, const AssetId& asset_id, std::uint64_t nonce) {
  Encoder e = op_head(op, asset_id, nonce);
  return e.take();
}

Bytes with_proof(const Bytes& signed_bytes, const Authority& authority,
                 const AuthProof& proof) {
  Encoder e;
  put_proof(e, authority, proof);
  Bytes b = signed_bytes;
  b.insert(b.end(), e.bytes().begin(), e.bytes().end());
  return b;
}

std::optional<OpView> decode_op_signed(ByteSpan signed_bytes) {
  try {
    Decoder d(signed_bytes);
    OpView v;
    v.op = d.u8();
    if (!is_asset_op(v.op) || v.op == kOpCreate) {
      return std::nullopt;
    }
    v.asset_id = d.fixed<kKeyLen>();
    v.nonce = d.u64();
    switch (v.op) {
      case kOpUpdateMeta:
        v.meta = get_meta(d);
        break;
      case kOpMint:
        v.outputs = get_mint_outputs(d, v.asset_id);
        break;
      case kOpSetAuthority:
        v.which = d.u8();
        if (v.which != kWhichMint && v.which != kWhichFreeze && v.which != kWhichUpdate) {
          return std::nullopt;
        }
        v.next = get_authority(d);
        break;
      case kOpFreeze:
      case kOpThaw:
        v.owner = tier::codec::decode_owner(d);
        break;
      default:  // Pause / Unpause: no fields
        break;
    }
    d.expect_end();
    return v;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

tier::state::ApplyResult apply(const Digest256& network_id, const StateView& state,
                               ByteSpan request) {
  tier::state::ApplyResult res;
  try {
    Overlay o(state);
    Decoder d(request);
    bool ok = false;
    switch (d.u8()) {
      case kOpCreate:
        ok = op_create(network_id, o, d, request);
        break;
      case kOpUpdateMeta:
        ok = op_update_meta(network_id, o, d, request);
        break;
      case kOpMint:
        ok = op_mint(network_id, o, d, request);
        break;
      case kOpSetAuthority:
        ok = op_set_authority(network_id, o, d, request);
        break;
      case kOpFreeze:
        ok = op_freeze(network_id, o, d, request, true);
        break;
      case kOpThaw:
        ok = op_freeze(network_id, o, d, request, false);
        break;
      case kOpPause:
        ok = op_pause(network_id, o, d, request, true);
        break;
      case kOpUnpause:
        ok = op_pause(network_id, o, d, request, false);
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

// ---- Queries ----

Bytes query_asset(const AssetId& asset_id) {
  Encoder e;
  e.u8(kQueryAsset);
  e.fixed(asset_id);
  return e.take();
}

Bytes query_frozen(const AssetId& asset_id, const Owner& owner) {
  Encoder e;
  e.u8(kQueryFrozen);
  e.fixed(asset_id);
  tier::codec::encode_owner(e, owner);
  return e.take();
}

Bytes query_mint(const Digest256& marker) {
  Encoder e;
  e.u8(kQueryMint);
  e.fixed(marker);
  return e.take();
}

std::optional<Bytes> answer_query(const StateView& s, ByteSpan query) {
  try {
    Decoder d(query);
    Encoder e;
    switch (d.u8()) {
      case kQueryAsset: {
        const AssetId id = d.fixed<kKeyLen>();
        d.expect_end();
        const auto i = read_asset(s, id);
        e.boolean(i.has_value());
        if (i) {
          put_asset(e, *i);
        }
        break;
      }
      case kQueryFrozen: {
        const AssetId id = d.fixed<kKeyLen>();
        const Owner owner = tier::codec::decode_owner(d);
        d.expect_end();
        e.boolean(is_frozen(s, id, owner));
        break;
      }
      case kQueryMint: {
        const Digest256 marker = d.fixed<kKeyLen>();
        d.expect_end();
        const auto r = read_mint(s, marker);
        e.boolean(r.has_value());
        if (r) {
          e.fixed(r->asset_id);
          put_mint_outputs(e, r->outputs);
        }
        break;
      }
      default:
        return std::nullopt;
    }
    return e.take();
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Bytes encode_asset(const Asset& i) {
  Encoder e;
  put_asset(e, i);
  return e.take();
}

std::optional<Asset> decode_asset(ByteSpan b) {
  try {
    Decoder d(b);
    Asset i = get_asset(d);
    d.expect_end();
    return i;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<std::optional<Asset>> decode_asset_answer(ByteSpan b) {
  try {
    Decoder d(b);
    if (!d.boolean()) {
      d.expect_end();
      return std::optional<Asset>{};
    }
    Asset i = get_asset(d);
    d.expect_end();
    return std::optional<Asset>{std::move(i)};
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<bool> decode_frozen_answer(ByteSpan b) {
  try {
    Decoder d(b);
    const bool f = d.boolean();
    d.expect_end();
    return f;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<std::optional<MintRecord>> decode_mint_answer(ByteSpan b) {
  try {
    Decoder d(b);
    if (!d.boolean()) {
      d.expect_end();
      return std::optional<MintRecord>{};
    }
    MintRecord r;
    r.asset_id = d.fixed<kKeyLen>();
    r.outputs = get_mint_outputs(d, r.asset_id);
    d.expect_end();
    return std::optional<MintRecord>{std::move(r)};
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

// ---- The ledger side ----

std::optional<tier::ledger::IssuedValue> issued(const StateView& s, const Digest256& module_id,
                                                const Digest256& marker) {
  if (module_id != assets_id()) {
    return std::nullopt;
  }
  try {
    const auto r = read_mint(s, marker);
    if (!r) {
      return std::nullopt;
    }
    const auto sum = total(r->outputs);
    if (!sum) {
      return std::nullopt;
    }
    return tier::ledger::IssuedValue{r->asset_id, *sum};
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

Bytes encode_mint_auth() { return Bytes{kSpendMint}; }

Digest256 seize_digest(const AssetId& asset_id, const Digest256& tx_hash) {
  Encoder e;
  e.fixed(asset_id);
  e.fixed(tx_hash);
  return tier::codec::tagged_hash(kSeizeDomain, e.bytes());
}

Bytes encode_seize_auth(const AssetId& asset_id, const Authority& authority,
                        const AuthProof& proof) {
  Encoder e;
  e.u8(kSpendSeize);
  e.fixed(asset_id);
  put_proof(e, authority, proof);
  return e.take();
}

bool verify_spend(const Digest256& network_id, const StateView& s,
                  const tier::codec::TransferBody& body, const Digest256& tx_hash,
                  ByteSpan auth) {
  try {
    Decoder d(auth);
    const std::uint8_t kind = d.u8();
    if (kind == kSpendMint) {
      d.expect_end();
      if (body.inputs.size() != 1 || body.fee != 0) {
        return false;
      }
      const auto& in = body.inputs[0];
      if (in.source != tier::codec::InputSource::marker || in.module_id != assets_id()) {
        return false;
      }
      const auto r = read_mint(s, in.marker);
      if (!r || r->outputs.size() != body.outputs.size()) {
        return false;
      }
      // Never to this module itself: such a coin has no spend path but a
      // seizure, so it would be value nobody owns. Refused here, at the claim
      // (validators' votes), and not in the mint request, whose rule replays
      // with the shard log.
      for (const Output& o : r->outputs) {
        if (o.owner.kind == tier::codec::kOwnerKindModule && o.owner.id == assets_id()) {
          return false;
        }
      }
      for (std::size_t k = 0; k < body.outputs.size(); ++k) {
        const Output& want = r->outputs[k];
        const Output& got = body.outputs[k];
        if (got.owner.kind != want.owner.kind || got.owner.id != want.owner.id ||
            got.asset_id != want.asset_id || got.amount != want.amount) {
          return false;
        }
      }
      return true;
    }
    if (kind == kSpendSeize) {
      // A seizure spends coins, never a registry marker: a recorded mint's
      // value would otherwise go wherever the seizure sends it.
      const bool spends_marker =
          std::any_of(body.inputs.begin(), body.inputs.end(), [](const tier::codec::InputRef& in) {
            return in.source == tier::codec::InputSource::marker &&
                   in.module_id == assets_id();
          });
      if (spends_marker) {
        return false;
      }
      const AssetId asset_id = d.fixed<kKeyLen>();
      const auto inst = read_asset(s, asset_id);
      if (!inst || (inst->caps & kCapSeizable) == 0 || !inst->freeze_authority) {
        return false;
      }
      const AuthProof p = get_proof(d, *inst->freeze_authority);
      d.expect_end();
      return signed_by(network_id, s, *inst->freeze_authority,
                       seize_digest(asset_id, tx_hash), p);
    }
    return false;
  } catch (const CodecError&) {
    return false;
  }
}

const char* check_assets(const StateView& s, const tier::ledger::Transfer& transfer,
                         const std::vector<tier::ledger::SpentInput>& inputs) {
  try {
    const auto seizing = seize_asset(transfer);
    // The assets module holds no coins: one paid to it (before this rule, or
    // by any transfer now) would be spendable only through its ModuleAuth -
    // that is, by anyone's seizure of their own asset, whatever coin it names.
    // So it is never paid and never spent (such a coin is burned). Checked at
    // the vote, not at commit: certificates already issued stay valid.
    const auto held_by_module = [](const Output& o) {
      return o.owner.kind == tier::codec::kOwnerKindModule && o.owner.id == assets_id();
    };
    for (const auto& in : inputs) {
      if (held_by_module(in.coin)) {
        return "a coin held by the assets module cannot be spent";
      }
    }
    for (const auto& out : transfer.body.outputs) {
      if (held_by_module(out)) {
        return "the assets module cannot be paid";
      }
    }
    for (const auto& in : inputs) {
      const auto inst = read_asset(s, in.coin.asset_id);
      if (!inst) {
        return "unknown asset";
      }
      const bool frozen = is_frozen(s, in.coin.asset_id, in.coin.owner);
      if (in.seized) {
        if (!seizing || *seizing != in.coin.asset_id || (inst->caps & kCapSeizable) == 0 ||
            !frozen) {
          return "seizure not allowed";
        }
        continue;
      }
      if (inst->paused) {
        return "asset paused";
      }
      if ((inst->caps & kCapFreezable) != 0 && frozen) {
        return "owner frozen";
      }
    }
    for (const auto& out : transfer.body.outputs) {
      const auto inst = read_asset(s, out.asset_id);
      if (!inst) {
        return "unknown asset";
      }
      if ((inst->caps & kCapFreezable) != 0 && is_frozen(s, out.asset_id, out.owner)) {
        return "recipient frozen";
      }
    }
    return nullptr;
  } catch (const CodecError&) {
    return "bad asset record";
  }
}

}  // namespace tier::modules::assets
