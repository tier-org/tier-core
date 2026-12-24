#include "tier/modules/multisig/multisig.hpp"

#include <algorithm>
#include <utility>

#include "tier/codec/certificate.hpp"
#include "tier/codec/decoder.hpp"
#include "tier/codec/encoder.hpp"
#include "tier/codec/hash.hpp"
#include "tier/codec/transfer.hpp"
#include "tier/crypto/hash.hpp"
#include "tier/ledger/quorum.hpp"

namespace tier::modules::multisig {
namespace {

using tier::codec::CodecError;
using tier::codec::Decoder;
using tier::codec::Encoder;
using tier::state::Bytes;
using tier::state::Overlay;
using tier::state::StateView;

constexpr std::size_t kHashLen = 32;
constexpr std::size_t kSigLen = 64;
constexpr char kContentDomain[] = "tier-ms2-content";
// Outputs per transfer: recipients, plus room for change.
constexpr std::size_t kTxOutputs = tier::codec::kMaxTransferOutputs;
constexpr std::size_t kTxInputs = tier::codec::kMaxTransferInputs;
// When a proposal has more parts left than the multisig has free coins, a
// transfer pays fewer recipients and splits its change into this many coins,
// so later parts can run in parallel instead of waiting for one change coin.
constexpr std::size_t kFanRecipients = 12;
constexpr std::size_t kFanChange = 4;
// Small per-request housekeeping budgets.
constexpr std::size_t kPrunePerRequest = 64;  // output chunks deleted
constexpr std::size_t kSweepPerRequest = 4;   // proposals checked for staleness
constexpr std::size_t kMaxConfigPayload = 4 + (kMaxMembers * kHashLen);
constexpr std::size_t kMaxRequestBody = std::size_t{60} * 1024;
constexpr std::size_t kMaxStoredBlob = std::size_t{64} * 1024;

// --- Keys --------------------------------------------------------------------

Bytes key1(char p) { return Bytes{static_cast<Byte>(p)}; }
void put_be(Bytes& k, std::uint64_t v, int bytes) {
  for (int i = bytes - 1; i >= 0; --i) {
    k.push_back(static_cast<Byte>(v >> (8 * i)));
  }
}
void put_hash(Bytes& k, const Digest256& h) { k.insert(k.end(), h.begin(), h.end()); }
std::uint64_t get_be(const Bytes& k, std::size_t at, int bytes) {
  std::uint64_t v = 0;
  for (int i = 0; i < bytes; ++i) {
    v = (v << 8) | k[at + static_cast<std::size_t>(i)];
  }
  return v;
}

const Bytes kKeyConfig = key1('C');
const Bytes kKeyHeight = key1('H');
Bytes key_member(std::uint64_t epoch, std::uint16_t m) {
  Bytes k = key1('Q');
  put_be(k, epoch, 8);
  put_be(k, m, 2);
  return k;
}
Bytes key_proposal(std::uint64_t id) {
  Bytes k = key1('P');
  put_be(k, id, 8);
  return k;
}
Bytes key_chunk(std::uint64_t id, std::uint32_t chunk) {
  Bytes k = key1('O');
  put_be(k, id, 8);
  put_be(k, chunk, 4);
  return k;
}
Bytes key_coin(const Digest256& c) {
  Bytes k = key1('K');
  put_hash(k, c);
  return k;
}
Bytes key_free_prefix(std::uint32_t asset) {
  Bytes k = key1('F');
  put_be(k, asset, 4);
  return k;
}
Bytes key_free(std::uint32_t asset, std::uint64_t amount, const Digest256& c) {
  Bytes k = key_free_prefix(asset);
  put_be(k, ~amount, 8);  // ascending keys = descending amounts
  put_hash(k, c);
  return k;
}
Bytes key_parent(const Digest256& tx) {
  Bytes k = key1('X');
  put_hash(k, tx);
  return k;
}
Bytes key_tx(const Digest256& tx) {
  Bytes k = key1('T');
  put_hash(k, tx);
  return k;
}
Bytes key_asset(std::uint32_t asset) {
  Bytes k = key1('S');
  put_be(k, asset, 4);
  return k;
}
Bytes key_exec(std::uint64_t id) {
  Bytes k = key1('E');
  put_be(k, id, 8);
  return k;
}
Bytes key_retain(std::uint64_t height, std::uint64_t id) {
  Bytes k = key1('R');
  put_be(k, height, 8);
  put_be(k, id, 8);
  return k;
}
Bytes key_paid(std::uint64_t id, std::uint32_t n) {
  Bytes k = key1('D');
  put_be(k, id, 8);
  put_be(k, n, 4);
  return k;
}
Bytes key_seen(const Digest256& tx) {
  Bytes k = key1('Y');
  put_hash(k, tx);
  return k;
}

ByteSpan span(const Bytes& b) { return ByteSpan(b.data(), b.size()); }

// --- Records -----------------------------------------------------------------

struct Config {
  std::uint64_t epoch = 0;
  SignerConfig signers;
  Digest256 salt{};
  Digest256 network_id{};
  Digest256 mda{};
};

Bytes encode_config_rec(const Config& c) {
  Encoder e;
  e.u64(c.epoch);
  e.u16(c.signers.threshold);
  e.count_u16(c.signers.members.size());
  for (const auto& m : c.signers.members) {
    e.fixed(ByteSpan(m.data(), m.size()));
  }
  e.fixed(ByteSpan(c.salt.data(), c.salt.size()));
  e.fixed(ByteSpan(c.network_id.data(), c.network_id.size()));
  e.fixed(ByteSpan(c.mda.data(), c.mda.size()));
  return e.take();
}

Config decode_config_rec(ByteSpan b) {
  Decoder d(b);
  Config c;
  c.epoch = d.u64();
  c.signers.threshold = d.u16();
  const std::size_t n = d.count_u16(kMaxMembers);
  c.signers.members.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    c.signers.members.push_back(d.fixed<kHashLen>());
  }
  c.salt = d.fixed<kHashLen>();
  c.network_id = d.fixed<kHashLen>();
  c.mda = d.fixed<kHashLen>();
  d.expect_end();
  return c;
}

struct Height {
  std::uint64_t height = 0;
  std::uint64_t next_id = 1;
  std::uint64_t sweep = 0;  // next proposal id the stale sweep looks at
};

Bytes encode_height(const Height& h) {
  Encoder e;
  e.u64(h.height);
  e.u64(h.next_id);
  e.u64(h.sweep);
  return e.take();
}

Height decode_height(ByteSpan b) {
  Decoder d(b);
  Height h;
  h.height = d.u64();
  h.next_id = d.u64();
  h.sweep = d.u64();
  d.expect_end();
  return h;
}

Bytes encode_member_rec(const MemberView& m) {
  Encoder e;
  e.u32(m.open);
  e.u64(m.open_bytes);
  e.u64(m.nonce_floor);
  e.u64(m.nonce_bits);
  return e.take();
}

MemberView decode_member_rec(ByteSpan b) {
  Decoder d(b);
  MemberView m;
  m.open = d.u32();
  m.open_bytes = d.u64();
  m.nonce_floor = d.u64();
  m.nonce_bits = d.u64();
  d.expect_end();
  return m;
}

// A proposal as stored.
struct Proposal {
  std::uint8_t kind = kKindSpend;
  Status status = Status::draft;
  std::uint16_t creator = 0;
  std::uint64_t epoch = 0;
  std::uint32_t asset_id = 0;
  Digest256 memo_hash{};
  std::uint32_t outputs = 0;
  std::uint64_t total = 0;
  Digest256 digest{};
  std::vector<std::uint16_t> yes;
  std::vector<std::uint16_t> no;
  std::uint32_t cursor = 0;
  std::uint32_t inflight = 0;
  FailReason fail = FailReason::none;
  std::uint64_t bytes = 0;   // output/payload bytes charged to the quota
  std::uint32_t chunks = 0;  // stored chunks (O keys)
  std::uint32_t paid = 0;    // committed transfers kept (D keys)
};

void put_indices(Encoder& e, const std::vector<std::uint16_t>& v) {
  e.count_u16(v.size());
  for (const auto i : v) {
    e.u16(i);
  }
}
std::vector<std::uint16_t> get_indices(Decoder& d) {
  const std::size_t n = d.count_u16(kMaxMembers);
  std::vector<std::uint16_t> v;
  v.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    v.push_back(d.u16());
  }
  return v;
}

Bytes encode_proposal(const Proposal& p) {
  Encoder e;
  e.u8(p.kind);
  e.u8(static_cast<std::uint8_t>(p.status));
  e.u16(p.creator);
  e.u64(p.epoch);
  e.u32(p.asset_id);
  e.fixed(ByteSpan(p.memo_hash.data(), p.memo_hash.size()));
  e.u32(p.outputs);
  e.u64(p.total);
  e.fixed(ByteSpan(p.digest.data(), p.digest.size()));
  put_indices(e, p.yes);
  put_indices(e, p.no);
  e.u32(p.cursor);
  e.u32(p.inflight);
  e.u8(static_cast<std::uint8_t>(p.fail));
  e.u64(p.bytes);
  e.u32(p.chunks);
  e.u32(p.paid);
  return e.take();
}

Proposal decode_proposal(ByteSpan b) {
  Decoder d(b);
  Proposal p;
  p.kind = d.u8();
  const std::uint8_t st = d.u8();
  if (st > static_cast<std::uint8_t>(Status::stale)) {
    throw CodecError("multisig: bad proposal status");
  }
  p.status = static_cast<Status>(st);
  p.creator = d.u16();
  p.epoch = d.u64();
  p.asset_id = d.u32();
  p.memo_hash = d.fixed<kHashLen>();
  p.outputs = d.u32();
  p.total = d.u64();
  p.digest = d.fixed<kHashLen>();
  p.yes = get_indices(d);
  p.no = get_indices(d);
  p.cursor = d.u32();
  p.inflight = d.u32();
  p.fail = static_cast<FailReason>(d.u8());
  p.bytes = d.u64();
  p.chunks = d.u32();
  p.paid = d.u32();
  d.expect_end();
  return p;
}

// A coin of the multisig and where it came from (enough to spend it).
struct Coin {
  std::uint32_t asset_id = 0;
  std::uint64_t amount = 0;
  tier::codec::InputSource source = tier::codec::InputSource::genesis;
  std::uint16_t genesis_index = 0;
  Digest256 parent{};
  std::uint16_t output_index = 0;
  bool locked = false;
  Digest256 lock_tx{};
};

Bytes encode_coin(const Coin& c) {
  Encoder e;
  e.u32(c.asset_id);
  e.u64(c.amount);
  e.u8(static_cast<std::uint8_t>(c.source));
  e.u16(c.genesis_index);
  e.fixed(ByteSpan(c.parent.data(), c.parent.size()));
  e.u16(c.output_index);
  e.boolean(c.locked);
  e.fixed(ByteSpan(c.lock_tx.data(), c.lock_tx.size()));
  return e.take();
}

Coin decode_coin(ByteSpan b) {
  Decoder d(b);
  Coin c;
  c.asset_id = d.u32();
  c.amount = d.u64();
  const std::uint8_t src = d.u8();
  if (src > 1) {
    throw CodecError("multisig: bad coin source");
  }
  c.source = static_cast<tier::codec::InputSource>(src);
  c.genesis_index = d.u16();
  c.parent = d.fixed<kHashLen>();
  c.output_index = d.u16();
  c.locked = d.boolean();
  c.lock_tx = d.fixed<kHashLen>();
  d.expect_end();
  return c;
}

struct Counters {
  std::uint64_t free = 0;
  std::uint64_t free_coins = 0;
  std::uint64_t change = 0;
  std::uint64_t reserved = 0;
};

Bytes encode_counters(const Counters& c) {
  Encoder e;
  e.u64(c.free);
  e.u64(c.free_coins);
  e.u64(c.change);
  e.u64(c.reserved);
  return e.take();
}

Counters decode_counters(ByteSpan b) {
  Decoder d(b);
  Counters c;
  c.free = d.u64();
  c.free_coins = d.u64();
  c.change = d.u64();
  c.reserved = d.u64();
  d.expect_end();
  return c;
}

struct TxRec {
  std::uint64_t proposal = 0;
  std::uint64_t change = 0;  // change this transfer returns to the multisig
  Bytes body;
};

Bytes encode_txrec(const TxRec& t) {
  Encoder e;
  e.u64(t.proposal);
  e.u64(t.change);
  e.bytes_u32(span(t.body));
  return e.take();
}

TxRec decode_txrec(ByteSpan b) {
  Decoder d(b);
  TxRec t;
  t.proposal = d.u64();
  t.change = d.u64();
  t.body = d.bytes_u32(kMaxStoredBlob);
  d.expect_end();
  return t;
}


// --- Outputs -----------------------------------------------------------------

void put_output(Encoder& e, const PayOutput& o) {
  tier::codec::encode_owner(e, o.owner);
  e.u64(o.amount);
  e.boolean(o.hint.has_value());
  if (o.hint) {
    e.fixed(ByteSpan(o.hint->data(), o.hint->size()));
  }
}

PayOutput get_output(Decoder& d) {
  PayOutput o;
  o.owner = tier::codec::decode_owner(d);
  o.amount = d.u64();
  if (d.boolean()) {
    o.hint = d.fixed<kHashLen>();
  }
  return o;
}

std::vector<PayOutput> decode_outputs(Decoder& d, std::size_t max) {
  const std::size_t n = d.count_u16(max);
  std::vector<PayOutput> v;
  v.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    v.push_back(get_output(d));
  }
  return v;
}

// A payment the module can carry out: a positive amount to a key owner (with a
// hint that matches it) or to a module address.
bool valid_output(const PayOutput& o) {
  if (o.amount == 0) {
    return false;
  }
  if (o.owner.kind == tier::codec::kOwnerKindSingleKey) {
    return o.hint.has_value() &&
           tier::crypto::sha256(ByteSpan(o.hint->data(), o.hint->size())) ==
               o.owner.id;
  }
  return o.owner.kind == tier::codec::kOwnerKindModule && !o.hint.has_value();
}

// Sum of amounts into `total`; false on an invalid output or overflow.
bool add_outputs(const std::vector<PayOutput>& outs, std::uint64_t& total) {
  for (const auto& o : outs) {
    if (!valid_output(o) || o.amount > UINT64_MAX - total) {
      return false;
    }
    total += o.amount;
  }
  return true;
}

SignerConfig decode_signers(ByteSpan payload) {
  Decoder d(payload);
  SignerConfig c;
  c.threshold = d.u16();
  const std::size_t n = d.count_u16(kMaxMembers);
  c.members.reserve(n);
  for (std::size_t i = 0; i < n; ++i) {
    c.members.push_back(d.fixed<kHashLen>());
  }
  d.expect_end();
  return c;
}

Bytes encode_signers(const SignerConfig& c) {
  Encoder e;
  e.u16(c.threshold);
  e.count_u16(c.members.size());
  for (const auto& m : c.members) {
    e.fixed(ByteSpan(m.data(), m.size()));
  }
  return e.take();
}

bool valid_signers(const SignerConfig& c) {
  if (c.members.empty() || c.members.size() > kMaxMembers || c.threshold == 0 ||
      c.threshold > c.members.size()) {
    return false;
  }
  std::vector<Ed25519PublicKey> sorted = c.members;
  std::sort(sorted.begin(), sorted.end());
  return std::adjacent_find(sorted.begin(), sorted.end()) == sorted.end();
}

// --- The request context -------------------------------------------------------

struct Ctx {
  Overlay& ov;
  const tier::codec::CommitteeVersion* committee;  // null: no Committed reports
  Config cfg;
  Height h;
  std::vector<tier::state::Output> outputs;
};

template <class T, class F>
std::optional<T> load(const StateView& s, const Bytes& key, F decode) {
  const auto raw = s.get(span(key));
  if (!raw) {
    return std::nullopt;
  }
  return decode(span(*raw));
}

std::optional<Proposal> get_proposal(const StateView& s, std::uint64_t id) {
  return load<Proposal>(s, key_proposal(id), decode_proposal);
}
void put_proposal(Ctx& c, std::uint64_t id, const Proposal& p) {
  c.ov.put(span(key_proposal(id)), span(encode_proposal(p)));
}
MemberView get_member(const StateView& s, std::uint64_t epoch, std::uint16_t m) {
  return load<MemberView>(s, key_member(epoch, m), decode_member_rec)
      .value_or(MemberView{});
}
void put_member(Ctx& c, std::uint64_t epoch, std::uint16_t m, const MemberView& v) {
  c.ov.put(span(key_member(epoch, m)), span(encode_member_rec(v)));
}
Counters get_counters(const StateView& s, std::uint32_t asset) {
  return load<Counters>(s, key_asset(asset), decode_counters).value_or(Counters{});
}
void put_counters(Ctx& c, std::uint32_t asset, const Counters& v) {
  c.ov.put(span(key_asset(asset)), span(encode_counters(v)));
}

Status effective(const Proposal& p, std::uint64_t epoch) {
  if (is_open(p.status) && p.epoch != epoch) {
    return Status::stale;
  }
  return p.status;
}

bool has_index(const std::vector<std::uint16_t>& v, std::uint16_t i) {
  return std::find(v.begin(), v.end(), i) != v.end();
}

// Move a proposal to an end status (or to executing): an open proposal leaves
// its creator's quota; an ended one is queued for pruning after kRetention.
void set_status(Ctx& c, std::uint64_t id, Proposal& p, Status to) {
  if (is_open(p.status) && !is_open(to)) {
    MemberView m = get_member(c.ov, p.epoch, p.creator);
    m.open = m.open > 0 ? m.open - 1 : 0;
    m.open_bytes = m.open_bytes >= p.bytes ? m.open_bytes - p.bytes : 0;
    put_member(c, p.epoch, p.creator, m);
  }
  p.status = to;
  if (to != Status::executing) {
    c.ov.put(span(key_retain(c.h.height, id)), ByteSpan{});
  }
  put_proposal(c, id, p);
}

// A spend proposal reached the threshold: reserve its total or fail it.
void approve_spend(Ctx& c, std::uint64_t id, Proposal& p) {
  Counters k = get_counters(c.ov, p.asset_id);
  // available = free + change - reserved, without overflow.
  const std::uint64_t have =
      k.free > UINT64_MAX - k.change ? UINT64_MAX : k.free + k.change;
  const std::uint64_t avail = have > k.reserved ? have - k.reserved : 0;
  if (avail < p.total) {
    p.fail = FailReason::insufficient_funds;
    set_status(c, id, p, Status::failed);
    return;
  }
  k.reserved += p.total;
  put_counters(c, p.asset_id, k);
  c.ov.put(span(key_exec(id)), ByteSpan{});
  set_status(c, id, p, Status::executing);
}

void approve_config(Ctx& c, std::uint64_t id, Proposal& p) {
  const auto payload = c.ov.get(span(key_chunk(id, 0)));
  if (!payload) {
    throw CodecError("multisig: config payload missing");
  }
  const SignerConfig next = decode_signers(span(*payload));
  set_status(c, id, p, Status::executed);
  c.cfg.signers = next;
  c.cfg.epoch += 1;
  c.ov.put(span(kKeyConfig), span(encode_config_rec(c.cfg)));
  // Open proposals of the old epoch are stale from now on (effective());
  // the sweep in housekeeping() ends them one by one.
}

// After a vote: approve at the threshold, reject when it can no longer be
// reached (more against than members - threshold).
void tally(Ctx& c, std::uint64_t id, Proposal& p) {
  const std::size_t n = c.cfg.signers.members.size();
  const std::size_t t = c.cfg.signers.threshold;
  if (p.yes.size() >= t) {
    if (p.kind == kKindSpend) {
      approve_spend(c, id, p);
    } else {
      approve_config(c, id, p);
    }
  } else if (p.no.size() > n - t) {
    set_status(c, id, p, Status::rejected);
  } else {
    put_proposal(c, id, p);
  }
}

// --- Outputs storage ---------------------------------------------------------

std::vector<PayOutput> load_chunk(const StateView& s, std::uint64_t id,
                                  std::uint32_t chunk) {
  const auto raw = s.get(span(key_chunk(id, chunk)));
  if (!raw) {
    return {};
  }
  Decoder d(span(*raw));
  auto v = decode_outputs(d, kMaxOutputsPerRequest);
  d.expect_end();
  return v;
}

void store_chunk(Ctx& c, std::uint64_t id, std::uint32_t chunk,
                 const std::vector<PayOutput>& v) {
  c.ov.put(span(key_chunk(id, chunk)), span(encode_outputs(v)));
}

std::size_t output_size(const PayOutput& o) {
  return 1 + kHashLen + 8 + 1 + (o.hint ? kHashLen : 0);
}

// Append outputs to a spend proposal: fixed chunks of kMaxOutputsPerRequest by
// index (output i lives in chunk i / kMaxOutputsPerRequest), the content
// digest chained over every output in order.
void append_outputs(Ctx& c, std::uint64_t id, Proposal& p,
                    const std::vector<PayOutput>& outs) {
  std::size_t i = 0;
  while (i < outs.size()) {
    const auto chunk = static_cast<std::uint32_t>(p.outputs / kMaxOutputsPerRequest);
    std::vector<PayOutput> cur = load_chunk(c.ov, id, chunk);
    while (i < outs.size() && cur.size() < kMaxOutputsPerRequest) {
      Encoder one;
      put_output(one, outs[i]);
      p.digest = content_step(p.digest, span(one.bytes()));
      p.bytes += output_size(outs[i]);
      cur.push_back(outs[i]);
      ++p.outputs;
      ++i;
    }
    store_chunk(c, id, chunk, cur);
    p.chunks = chunk + 1;
  }
}

std::vector<PayOutput> outputs_range(const StateView& s, std::uint64_t id,
                                     std::uint32_t from, std::uint32_t count) {
  std::vector<PayOutput> out;
  std::uint32_t at = from;
  while (out.size() < count) {
    const auto chunk = static_cast<std::uint32_t>(at / kMaxOutputsPerRequest);
    const std::vector<PayOutput> v = load_chunk(s, id, chunk);
    std::size_t off = at % kMaxOutputsPerRequest;
    if (off >= v.size()) {
      break;
    }
    while (off < v.size() && out.size() < count) {
      out.push_back(v[off]);
      ++off;
      ++at;
    }
  }
  return out;
}

// --- Execution ---------------------------------------------------------------

enum class Built : std::uint8_t { tx, consolidation, wait };

tier::codec::InputRef input_of(const Digest256& coin_id, const Coin& k) {
  tier::codec::InputRef in;
  in.coin_id = coin_id;
  in.source = k.source;
  in.genesis_index = k.genesis_index;
  in.parent_tx_hash = k.parent;
  in.output_index = k.output_index;
  return in;  // owner_pub stays zero: a module input is keyless
}

// Authorize one transfer spending `coins` (locked from now on) paying `pays`
// and returning `change_parts` coins of change; records it for the clients and
// for the Committed report that settles it.
void authorize(Ctx& c, std::uint64_t proposal, std::uint32_t asset,
               const std::vector<std::pair<Digest256, Coin>>& coins,
               const std::vector<tier::codec::Output>& pays, std::uint64_t sum,
               std::size_t change_parts, const Digest256& memo) {
  std::uint64_t paid = 0;
  tier::codec::TransferBody body;
  body.network_id = c.cfg.network_id;
  body.committee_hash = tier::codec::committee_version_hash(*c.committee);
  for (const auto& [id, k] : coins) {
    body.inputs.push_back(input_of(id, k));
  }
  for (const auto& o : pays) {
    body.outputs.push_back(o);
    paid += o.amount;
  }
  const std::uint64_t change = sum - paid;
  if (change > 0) {
    const std::uint64_t parts = std::min<std::uint64_t>(change_parts, change);
    const tier::codec::Owner self{tier::codec::kOwnerKindModule, c.cfg.mda};
    for (std::uint64_t i = 0; i < parts; ++i) {
      std::uint64_t amt = change / parts;
      if (i + 1 == parts) {
        amt += change % parts;
      }
      body.outputs.push_back(tier::codec::Output{self, asset, amt});
    }
  }
  body.fee = 0;
  body.memo_hash = memo;
  const Bytes enc = tier::codec::encode_transfer_body(body);
  const Digest256 tx = tier::codec::transfer_tx_hash(body);

  TxRec rec;
  rec.proposal = proposal;
  rec.change = change;
  rec.body = enc;
  c.ov.put(span(key_tx(tx)), span(encode_txrec(rec)));
  for (const auto& [id, k] : coins) {
    Coin locked = k;
    locked.locked = true;
    locked.lock_tx = tx;
    c.ov.put(span(key_coin(id)), span(encode_coin(locked)));
    c.ov.erase(span(key_free(asset, k.amount, id)));
  }
  Counters cnt = get_counters(c.ov, asset);
  cnt.free -= sum;
  cnt.free_coins -= coins.size();
  cnt.change += change;
  cnt.reserved -= proposal != 0 ? paid : 0;
  put_counters(c, asset, cnt);

  tier::state::Output out;
  out.type = kOutputAuthorizeSpend;
  out.payload.assign(tx.begin(), tx.end());
  c.outputs.push_back(std::move(out));
}

// Build the next transfer of an executing spend proposal, or a consolidation
// when the coins that would cover it are too many for one transfer.
Built build_next(Ctx& c, std::uint64_t id, Proposal& p) {
  if (c.committee == nullptr) {
    return Built::wait;
  }
  const Counters cnt = get_counters(c.ov, p.asset_id);
  const std::uint32_t remaining = p.outputs - p.cursor;
  const std::uint64_t parts = (remaining + (kTxOutputs - 2)) / (kTxOutputs - 1);
  const bool fan = parts > 1 && cnt.free_coins < parts;
  const std::size_t want = fan ? kFanRecipients : kTxOutputs - 1;
  const auto r = static_cast<std::uint32_t>(std::min<std::size_t>(want, remaining));
  const std::vector<PayOutput> next = outputs_range(c.ov, id, p.cursor, r);
  if (next.size() != r) {
    throw CodecError("multisig: proposal outputs missing");
  }
  std::uint64_t need = 0;
  std::vector<tier::codec::Output> pays;
  pays.reserve(next.size());
  for (const auto& o : next) {
    need += o.amount;  // bounded by p.total, checked at create/append
    pays.push_back(tier::codec::Output{o.owner, p.asset_id, o.amount});
  }

  std::vector<std::pair<Digest256, Coin>> coins;
  std::uint64_t sum = 0;
  const Bytes pfx = key_free_prefix(p.asset_id);
  for (const auto& kv : c.ov.scan(span(pfx), ByteSpan{}, kTxInputs)) {
    Digest256 cid{};
    std::copy(kv.key.end() - static_cast<std::ptrdiff_t>(kHashLen), kv.key.end(),
              cid.begin());
    const auto k = load<Coin>(c.ov, key_coin(cid), decode_coin);
    if (!k || k->locked) {
      throw CodecError("multisig: free index out of step with coins");
    }
    coins.emplace_back(cid, *k);
    sum += k->amount;
    if (sum >= need) {
      break;
    }
  }
  if (sum < need) {
    if (coins.size() == kTxInputs) {
      authorize(c, 0, p.asset_id, coins, {}, sum, 1, Digest256{});
      return Built::consolidation;
    }
    return Built::wait;  // the rest is change still on its way back
  }
  authorize(c, id, p.asset_id, coins, pays, sum, fan ? kFanChange : 1, p.memo_hash);
  p.cursor += r;
  p.inflight += 1;
  put_proposal(c, id, p);
  return Built::tx;
}

// Authorize as many transfers of executing proposals as the free coins allow,
// oldest proposal first, at most kMaxTxPerRequest per request.
void drive(Ctx& c) {
  std::size_t budget = kMaxTxPerRequest;
  Bytes from;
  const Bytes pfx = key1('E');
  while (budget > 0) {
    const auto queue = c.ov.scan(span(pfx), span(from), 16);
    if (queue.empty()) {
      return;
    }
    for (const auto& kv : queue) {
      const std::uint64_t id = get_be(kv.key, 1, 8);
      auto p_opt = get_proposal(c.ov, id);
      if (!p_opt) {
        c.ov.erase(span(kv.key));
        continue;
      }
      Proposal& p = *p_opt;
      while (budget > 0 && p.cursor < p.outputs) {
        const Built b = build_next(c, id, p);
        if (b == Built::wait) {
          break;
        }
        --budget;
      }
      if (p.cursor >= p.outputs) {
        c.ov.erase(span(kv.key));
      }
      if (budget == 0) {
        return;
      }
    }
    if (queue.size() < 16) {
      return;
    }
    from = tier::state::key_after(span(queue.back().key));
  }
}

// --- Committed reports ---------------------------------------------------------

// A transfer the payment committee certified: settle it if it is one of ours,
// take in every output paid to the multisig. Refused when it changes nothing
// (already reported, or unrelated to the multisig).
bool committed(Ctx& c, Decoder& d) {
  if (c.committee == nullptr) {
    return false;
  }
  const Bytes body_bytes = d.bytes_u32(kMaxStoredBlob);
  const Bytes cert_bytes = d.bytes_u32(kMaxStoredBlob);
  d.expect_end();
  const auto body = tier::codec::decode_transfer_body(span(body_bytes));
  const auto cert = tier::codec::decode_certificate(span(cert_bytes));
  if (!body || !cert || body->network_id != c.cfg.network_id) {
    return false;
  }
  const Digest256 tx = tier::codec::transfer_tx_hash(*body);
  if (cert->tx_hash != tx || !tier::ledger::verify_certificate(*cert, *c.committee)) {
    return false;
  }
  if (c.ov.get(span(key_seen(tx)))) {
    return false;  // already taken in
  }
  const auto rec = load<TxRec>(c.ov, key_tx(tx), decode_txrec);
  std::vector<std::uint16_t> mine;
  for (std::size_t i = 0; i < body->outputs.size(); ++i) {
    const auto& o = body->outputs[i];
    if (o.owner.kind == tier::codec::kOwnerKindModule && o.owner.id == c.cfg.mda) {
      mine.push_back(static_cast<std::uint16_t>(i));
    }
  }
  if (!rec && mine.empty()) {
    return false;
  }
  c.ov.put(span(key_seen(tx)), ByteSpan{});

  if (rec) {
    // Settle: the locked inputs are spent for good.
    for (const auto& in : body->inputs) {
      const auto k = load<Coin>(c.ov, key_coin(in.coin_id), decode_coin);
      if (!k) {
        continue;
      }
      c.ov.erase(span(key_coin(in.coin_id)));
      if (k->source == tier::codec::InputSource::transaction) {
        Bytes pk = key_parent(k->parent);
        if (const auto raw = c.ov.get(span(pk))) {
          Decoder pd(span(*raw));
          Bytes pb = pd.bytes_u32(kMaxStoredBlob);
          Bytes pc = pd.bytes_u32(kMaxStoredBlob);
          const std::uint32_t refs = pd.u32();
          if (refs <= 1) {
            c.ov.erase(span(pk));
          } else {
            Encoder pe;
            pe.bytes_u32(span(pb));
            pe.bytes_u32(span(pc));
            pe.u32(refs - 1);
            c.ov.put(span(pk), span(pe.bytes()));
          }
        }
      }
    }
    c.ov.erase(span(key_tx(tx)));
    std::uint32_t asset = 0;
    if (!body->outputs.empty()) {
      asset = body->outputs.front().asset_id;
    }
    Counters cnt = get_counters(c.ov, asset);
    cnt.change -= std::min(cnt.change, rec->change);
    put_counters(c, asset, cnt);
    if (rec->proposal != 0) {
      if (auto p = get_proposal(c.ov, rec->proposal)) {
        // Kept for the recipients: a signer's wallet delivers each transfer.
        Encoder pe;
        pe.bytes_u32(span(body_bytes));
        pe.bytes_u32(span(cert_bytes));
        c.ov.put(span(key_paid(rec->proposal, p->paid)), span(pe.bytes()));
        p->paid += 1;
        p->inflight = p->inflight > 0 ? p->inflight - 1 : 0;
        if (p->cursor >= p->outputs && p->inflight == 0) {
          set_status(c, rec->proposal, *p, Status::executed);
        } else {
          put_proposal(c, rec->proposal, *p);
        }
      }
    }
  }

  if (!mine.empty()) {
    // The commit is the input proof of every coin it gives us.
    Encoder pe;
    pe.bytes_u32(span(body_bytes));
    pe.bytes_u32(span(cert_bytes));
    pe.u32(static_cast<std::uint32_t>(mine.size()));
    c.ov.put(span(key_parent(tx)), span(pe.bytes()));
    for (const std::uint16_t i : mine) {
      const auto& o = body->outputs[i];
      const Digest256 cid = tier::codec::compute_coin_id(tx, i);
      Coin k;
      k.asset_id = o.asset_id;
      k.amount = o.amount;
      k.source = tier::codec::InputSource::transaction;
      k.parent = tx;
      k.output_index = i;
      c.ov.put(span(key_coin(cid)), span(encode_coin(k)));
      c.ov.put(span(key_free(o.asset_id, o.amount, cid)), ByteSpan{});
      Counters cnt = get_counters(c.ov, o.asset_id);
      if (o.amount > UINT64_MAX - cnt.free) {
        throw CodecError("multisig: balance overflow");
      }
      cnt.free += o.amount;
      cnt.free_coins += 1;
      put_counters(c, o.asset_id, cnt);
    }
  }
  return true;
}

// --- Housekeeping --------------------------------------------------------------

// Prune proposals that ended more than kRetention requests ago, and end the
// open proposals of an earlier config epoch (stale), a few per request.
void housekeeping(Ctx& c) {
  std::size_t budget = kPrunePerRequest;
  const Bytes rp = key1('R');
  for (const auto& kv : c.ov.scan(span(rp), ByteSpan{}, 4)) {
    const std::uint64_t ended = get_be(kv.key, 1, 8);
    const std::uint64_t id = get_be(kv.key, 9, 8);
    if (ended + kRetention > c.h.height || budget == 0) {
      break;
    }
    auto p = get_proposal(c.ov, id);
    if (!p) {
      c.ov.erase(span(kv.key));
      continue;
    }
    while (p->paid > 0 && budget > 0) {
      --p->paid;
      c.ov.erase(span(key_paid(id, p->paid)));
      --budget;
    }
    while (p->paid == 0 && p->chunks > 0 && budget > 0) {
      --p->chunks;
      c.ov.erase(span(key_chunk(id, p->chunks)));
      --budget;
    }
    if (p->chunks == 0 && p->paid == 0) {
      c.ov.erase(span(key_proposal(id)));
      c.ov.erase(span(kv.key));
    } else {
      put_proposal(c, id, *p);
    }
  }

  const Bytes pp = key1('P');
  const Bytes from = key_proposal(c.h.sweep);
  const auto page = c.ov.scan(span(pp), span(from), kSweepPerRequest);
  for (const auto& kv : page) {
    const std::uint64_t id = get_be(kv.key, 1, 8);
    Proposal p = decode_proposal(span(kv.value));
    if (is_open(p.status) && p.epoch != c.cfg.epoch) {
      set_status(c, id, p, Status::stale);
    }
    c.h.sweep = id + 1;
  }
  if (page.size() < kSweepPerRequest) {
    c.h.sweep = 0;
  }
}

// --- Signed operations ---------------------------------------------------------

bool op_create(Ctx& c, std::uint16_t member, ByteSpan body) {
  Decoder d(body);
  const std::uint8_t kind = d.u8();
  const bool open = d.boolean();
  MemberView m = get_member(c.ov, c.cfg.epoch, member);
  if (m.open >= kMaxOpenPerMember) {
    return false;
  }
  Proposal p;
  p.kind = kind;
  p.creator = member;
  p.epoch = c.cfg.epoch;
  const std::uint64_t id = c.h.next_id;
  if (kind == kKindSpend) {
    p.asset_id = d.u32();
    p.memo_hash = d.fixed<kHashLen>();
    const std::vector<PayOutput> outs = decode_outputs(d, kMaxOutputsPerRequest);
    d.expect_end();
    if (outs.empty() || !add_outputs(outs, p.total)) {
      return false;
    }
    append_outputs(c, id, p, outs);
  } else if (kind == kKindConfig) {
    const Bytes payload = d.bytes_u32(kMaxConfigPayload);
    d.expect_end();
    if (!valid_signers(decode_signers(span(payload)))) {
      return false;
    }
    p.digest = content_step(Digest256{}, span(payload));
    p.bytes = payload.size();
    p.chunks = 1;
    c.ov.put(span(key_chunk(id, 0)), span(payload));
  } else {
    return false;
  }
  if (m.open_bytes + p.bytes > kMaxOpenBytesPerMember) {
    return false;
  }
  m.open += 1;
  m.open_bytes += p.bytes;
  put_member(c, c.cfg.epoch, member, m);
  c.h.next_id += 1;
  if (open) {
    p.status = Status::active;
    p.yes.push_back(member);
    tally(c, id, p);
  } else {
    put_proposal(c, id, p);
  }
  return true;
}

// The open proposal `id` as `member` may act on it, or nullopt.
std::optional<Proposal> proposal_for(Ctx& c, std::uint64_t id) {
  auto p = get_proposal(c.ov, id);
  if (!p) {
    return std::nullopt;
  }
  p->status = effective(*p, c.cfg.epoch);
  return p;
}

bool op_append(Ctx& c, std::uint16_t member, ByteSpan body) {
  Decoder d(body);
  const std::uint64_t id = d.u64();
  const std::vector<PayOutput> outs = decode_outputs(d, kMaxOutputsPerRequest);
  d.expect_end();
  auto p = proposal_for(c, id);
  if (!p || p->kind != kKindSpend || p->status != Status::draft ||
      p->creator != member || outs.empty()) {
    return false;
  }
  if (p->outputs > UINT32_MAX - outs.size() || !add_outputs(outs, p->total)) {
    return false;
  }
  const std::uint64_t before = p->bytes;
  append_outputs(c, id, *p, outs);
  MemberView m = get_member(c.ov, p->epoch, member);
  const std::uint64_t added = p->bytes - before;
  if (m.open_bytes + added > kMaxOpenBytesPerMember) {
    return false;
  }
  m.open_bytes += added;
  put_member(c, p->epoch, member, m);
  put_proposal(c, id, *p);
  return true;
}

bool op_open(Ctx& c, std::uint16_t member, ByteSpan body) {
  Decoder d(body);
  const std::uint64_t id = d.u64();
  d.expect_end();
  auto p = proposal_for(c, id);
  if (!p || p->status != Status::draft || p->creator != member) {
    return false;
  }
  p->status = Status::active;
  p->yes.push_back(member);
  tally(c, id, *p);
  return true;
}

bool op_vote(Ctx& c, std::uint16_t member, ByteSpan body) {
  Decoder d(body);
  const std::uint64_t id = d.u64();
  const bool approve = d.boolean();
  const Digest256 digest = d.fixed<kHashLen>();
  d.expect_end();
  auto p = proposal_for(c, id);
  if (!p || p->status != Status::active || p->digest != digest ||
      has_index(p->yes, member) || has_index(p->no, member)) {
    return false;
  }
  (approve ? p->yes : p->no).push_back(member);
  tally(c, id, *p);
  return true;
}

bool op_withdraw(Ctx& c, std::uint16_t member, ByteSpan body) {
  Decoder d(body);
  const std::uint64_t id = d.u64();
  d.expect_end();
  auto p = proposal_for(c, id);
  if (!p || !is_open(p->status) || p->creator != member) {
    return false;
  }
  set_status(c, id, *p, Status::withdrawn);
  return true;
}

// Check the signature and consume the nonce of a signed request.
bool admit(Ctx& c, std::uint8_t op, std::uint64_t epoch, std::uint16_t member,
           std::uint64_t nonce, ByteSpan body, ByteSpan sig) {
  if (epoch != c.cfg.epoch || member >= c.cfg.signers.members.size()) {
    return false;
  }
  const Digest256 digest = request_digest(c.cfg.mda, op, epoch, member, nonce, body);
  if (!tier::crypto::ed25519_verify_strict(c.cfg.signers.members[member],
                                           ByteSpan(digest.data(), digest.size()),
                                           sig)) {
    return false;
  }
  MemberView m = get_member(c.ov, epoch, member);
  if (nonce < m.nonce_floor || nonce - m.nonce_floor >= kNonceWindow) {
    return false;
  }
  const std::uint64_t bit = std::uint64_t{1} << (nonce - m.nonce_floor);
  if ((m.nonce_bits & bit) != 0) {
    return false;  // replay
  }
  m.nonce_bits |= bit;
  while ((m.nonce_bits & 1U) != 0) {
    ++m.nonce_floor;
    m.nonce_bits >>= 1U;
  }
  put_member(c, epoch, member, m);
  return true;
}

}  // namespace

// --- Public helpers -------------------------------------------------------------

const char* status_name(Status s) {
  switch (s) {
    case Status::draft:
      return "draft";
    case Status::active:
      return "active";
    case Status::executing:
      return "executing";
    case Status::executed:
      return "executed";
    case Status::failed:
      return "failed";
    case Status::rejected:
      return "rejected";
    case Status::withdrawn:
      return "withdrawn";
    case Status::stale:
      return "stale";
  }
  return "?";
}

bool is_open(Status s) { return s == Status::draft || s == Status::active; }

std::vector<Byte> encode_config(const SignerConfig& signers, const Digest256& salt,
                                const Digest256& network_id,
                                const std::vector<GenesisCoin>& coins) {
  Encoder e;
  const Bytes sc = encode_signers(signers);
  e.bytes_u32(span(sc));
  e.fixed(ByteSpan(salt.data(), salt.size()));
  e.fixed(ByteSpan(network_id.data(), network_id.size()));
  e.count_u16(coins.size());
  for (const auto& k : coins) {
    e.u16(k.genesis_index);
    e.u32(k.asset_id);
    e.u64(k.amount);
  }
  return e.take();
}

std::vector<Byte> encode_outputs(const std::vector<PayOutput>& outputs) {
  Encoder e;
  e.count_u16(outputs.size());
  for (const auto& o : outputs) {
    put_output(e, o);
  }
  return e.take();
}

std::vector<Byte> encode_create_spend(const CreateSpend& cs) {
  Encoder e;
  e.u8(kKindSpend);
  e.boolean(cs.open);
  e.u32(cs.asset_id);
  e.fixed(ByteSpan(cs.memo_hash.data(), cs.memo_hash.size()));
  const Bytes outs = encode_outputs(cs.outputs);
  e.fixed(span(outs));
  return e.take();
}

std::vector<Byte> encode_create_config(const SignerConfig& next, bool open) {
  Encoder e;
  e.u8(kKindConfig);
  e.boolean(open);
  const Bytes payload = encode_signers(next);
  e.bytes_u32(span(payload));
  return e.take();
}

std::vector<Byte> encode_append(std::uint64_t id,
                                const std::vector<PayOutput>& outputs) {
  Encoder e;
  e.u64(id);
  const Bytes outs = encode_outputs(outputs);
  e.fixed(span(outs));
  return e.take();
}

std::vector<Byte> encode_open(std::uint64_t id) {
  Encoder e;
  e.u64(id);
  return e.take();
}

std::vector<Byte> encode_vote(std::uint64_t id, bool approve,
                              const Digest256& content_digest) {
  Encoder e;
  e.u64(id);
  e.boolean(approve);
  e.fixed(ByteSpan(content_digest.data(), content_digest.size()));
  return e.take();
}

std::vector<Byte> encode_withdraw(std::uint64_t id) { return encode_open(id); }

Digest256 request_digest(const Digest256& mda, std::uint8_t op, std::uint64_t epoch,
                         std::uint16_t member, std::uint64_t nonce, ByteSpan body) {
  Encoder e;
  e.fixed(ByteSpan(mda.data(), mda.size()));
  e.u8(op);
  e.u64(epoch);
  e.u16(member);
  e.u64(nonce);
  e.bytes_u32(body);
  return tier::codec::tagged_hash(kRequestDomain, span(e.bytes()));
}

std::vector<Byte> encode_signed(std::uint8_t op, std::uint64_t epoch,
                                std::uint16_t member, std::uint64_t nonce,
                                ByteSpan body, ByteSpan signature) {
  Encoder e;
  e.u8(op);
  e.u64(epoch);
  e.u16(member);
  e.u64(nonce);
  e.bytes_u32(body);
  e.fixed(signature);
  return e.take();
}

std::vector<Byte> encode_committed(ByteSpan transfer_body, ByteSpan certificate) {
  Encoder e;
  e.u8(kOpCommitted);
  e.bytes_u32(transfer_body);
  e.bytes_u32(certificate);
  return e.take();
}

Digest256 content_step(const Digest256& prev, ByteSpan chunk) {
  Encoder e;
  e.fixed(ByteSpan(prev.data(), prev.size()));
  e.bytes_u32(chunk);
  return tier::codec::tagged_hash(kContentDomain, span(e.bytes()));
}

Digest256 spend_digest(const std::vector<PayOutput>& all_outputs) {
  Digest256 d{};
  for (const auto& o : all_outputs) {
    Encoder one;
    put_output(one, o);
    d = content_step(d, span(one.bytes()));
  }
  return d;
}

Digest256 config_digest(const SignerConfig& next) {
  const Bytes payload = encode_signers(next);
  return content_step(Digest256{}, span(payload));
}

std::optional<Digest256> decode_authorize_spend(ByteSpan payload) {
  try {
    Decoder d(payload);
    Digest256 h = d.fixed<kHashLen>();
    d.expect_end();
    return h;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

// --- The module -------------------------------------------------------------------

tier::state::WriteSet MultisigModule::init(ByteSpan config) const {
  Decoder d(config);
  Config c;
  const Bytes sc = d.bytes_u32(kMaxConfigPayload);
  c.signers = decode_signers(span(sc));
  c.salt = d.fixed<kHashLen>();
  c.network_id = d.fixed<kHashLen>();
  const std::size_t nc = d.count_u16(0xFFFF);
  if (!valid_signers(c.signers)) {
    throw CodecError("multisig: bad initial signers");
  }
  c.mda = tier::codec::compute_module_address(kType, ByteSpan(c.salt.data(), c.salt.size()));

  tier::state::MemStore empty;
  Overlay ov(empty);
  ov.put(span(kKeyConfig), span(encode_config_rec(c)));
  ov.put(span(kKeyHeight), span(encode_height(Height{})));
  std::vector<std::pair<std::uint32_t, Counters>> counters;
  for (std::size_t i = 0; i < nc; ++i) {
    Coin k;
    k.genesis_index = d.u16();
    k.asset_id = d.u32();
    k.amount = d.u64();
    k.source = tier::codec::InputSource::genesis;
    if (k.amount == 0) {
      throw CodecError("multisig: zero genesis coin");
    }
    const Digest256 cid = tier::codec::compute_coin_id(c.network_id, k.genesis_index);
    if (ov.get(span(key_coin(cid)))) {
      throw CodecError("multisig: duplicate genesis coin");
    }
    ov.put(span(key_coin(cid)), span(encode_coin(k)));
    ov.put(span(key_free(k.asset_id, k.amount, cid)), ByteSpan{});
    auto it = std::find_if(counters.begin(), counters.end(),
                           [&](const auto& e) { return e.first == k.asset_id; });
    if (it == counters.end()) {
      counters.emplace_back(k.asset_id, Counters{});
      it = std::prev(counters.end());
    }
    if (k.amount > UINT64_MAX - it->second.free) {
      throw CodecError("multisig: genesis balance overflow");
    }
    it->second.free += k.amount;
    it->second.free_coins += 1;
  }
  d.expect_end();
  for (const auto& [asset, cnt] : counters) {
    ov.put(span(key_asset(asset)), span(encode_counters(cnt)));
  }
  return ov.take();
}

tier::state::ApplyResult MultisigModule::apply(const tier::state::StateView& state,
                                               ByteSpan request) const {
  tier::state::ApplyResult r;
  try {
    Overlay ov(state);
    const auto cfg_raw = ov.get(span(kKeyConfig));
    const auto h_raw = ov.get(span(kKeyHeight));
    if (!cfg_raw || !h_raw) {
      return r;
    }
    Ctx c{ov, committee_ ? &*committee_ : nullptr, decode_config_rec(span(*cfg_raw)),
          decode_height(span(*h_raw)), {}};
    Decoder d(request);
    const std::uint8_t op = d.u8();
    bool ok = false;
    if (op == kOpCommitted) {
      ok = committed(c, d);
    } else {
      const std::uint64_t epoch = d.u64();
      const std::uint16_t member = d.u16();
      const std::uint64_t nonce = d.u64();
      const Bytes body = d.bytes_u32(kMaxRequestBody);
      const auto sig = d.fixed<kSigLen>();
      d.expect_end();
      if (!admit(c, op, epoch, member, nonce, span(body),
                 ByteSpan(sig.data(), sig.size()))) {
        return r;
      }
      switch (op) {
        case kOpCreate:
          ok = op_create(c, member, span(body));
          break;
        case kOpAppend:
          ok = op_append(c, member, span(body));
          break;
        case kOpOpen:
          ok = op_open(c, member, span(body));
          break;
        case kOpVote:
          ok = op_vote(c, member, span(body));
          break;
        case kOpWithdraw:
          ok = op_withdraw(c, member, span(body));
          break;
        default:
          ok = false;
      }
    }
    if (!ok) {
      return r;
    }
    housekeeping(c);
    drive(c);
    c.h.height += 1;
    ov.put(span(kKeyHeight), span(encode_height(c.h)));
    r.ok = true;
    r.writes = ov.take();
    r.outputs = std::move(c.outputs);
    return r;
  } catch (const CodecError&) {
    return tier::state::ApplyResult{};
  }
}

// --- State views ---------------------------------------------------------------

namespace {

ProposalView view_of(const StateView& s, std::uint64_t id, const Proposal& p,
                     std::uint64_t epoch, bool with_config) {
  ProposalView v;
  v.id = id;
  v.kind = p.kind;
  v.status = effective(p, epoch);
  v.creator = p.creator;
  v.epoch = p.epoch;
  v.asset_id = p.asset_id;
  v.memo_hash = p.memo_hash;
  v.outputs = p.outputs;
  v.total = p.total;
  v.digest = p.digest;
  v.yes = p.yes;
  v.no = p.no;
  v.cursor = p.cursor;
  v.inflight = p.inflight;
  v.paid = p.paid;
  v.fail = p.fail;
  if (with_config && p.kind == kKindConfig) {
    if (const auto raw = s.get(span(key_chunk(id, 0)))) {
      v.config = decode_signers(span(*raw));
    }
  }
  return v;
}

std::optional<Config> config_of(const StateView& s) {
  return load<Config>(s, kKeyConfig, decode_config_rec);
}

}  // namespace

std::optional<ConfigView> read_config(const StateView& s) {
  try {
    const auto c = config_of(s);
    const auto h = load<Height>(s, kKeyHeight, decode_height);
    if (!c || !h) {
      return std::nullopt;
    }
    ConfigView v;
    v.epoch = c->epoch;
    v.signers = c->signers;
    v.mda = c->mda;
    v.network_id = c->network_id;
    v.next_id = h->next_id;
    v.height = h->height;
    return v;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<MemberView> read_member(const StateView& s, std::uint64_t epoch,
                                      std::uint16_t member) {
  try {
    return get_member(s, epoch, member);
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::optional<ProposalView> read_proposal(const StateView& s, std::uint64_t id) {
  try {
    const auto c = config_of(s);
    const auto p = get_proposal(s, id);
    if (!c || !p) {
      return std::nullopt;
    }
    return view_of(s, id, *p, c->epoch, true);
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::vector<PayOutput> read_outputs(const StateView& s, std::uint64_t id,
                                    std::uint32_t from, std::uint32_t limit) {
  try {
    return outputs_range(s, id, from, std::min<std::uint32_t>(limit, kMaxOutputsPerRequest));
  } catch (const CodecError&) {
    return {};
  }
}

std::vector<ProposalView> read_proposals(const StateView& s, std::uint64_t from_id,
                                         std::size_t limit, bool open_only) {
  std::vector<ProposalView> out;
  try {
    const auto c = config_of(s);
    if (!c) {
      return out;
    }
    const Bytes pfx = key1('P');
    Bytes from = key_proposal(from_id);
    while (out.size() < limit) {
      const auto page = s.scan(span(pfx), span(from), 64);
      for (const auto& kv : page) {
        const std::uint64_t id = get_be(kv.key, 1, 8);
        const ProposalView v =
            view_of(s, id, decode_proposal(span(kv.value)), c->epoch, false);
        if (!open_only || is_open(v.status)) {
          out.push_back(v);
          if (out.size() >= limit) {
            break;
          }
        }
      }
      if (page.size() < 64) {
        break;
      }
      from = tier::state::key_after(span(page.back().key));
    }
  } catch (const CodecError&) {
    out.clear();
  }
  return out;
}

std::vector<AssetView> read_assets(const StateView& s) {
  std::vector<AssetView> out;
  try {
    const Bytes pfx = key1('S');
    for (const auto& kv : s.scan(span(pfx), ByteSpan{}, 256)) {
      const Counters c = decode_counters(span(kv.value));
      AssetView a;
      a.asset_id = static_cast<std::uint32_t>(get_be(kv.key, 1, 4));
      a.free = c.free;
      a.change = c.change;
      a.reserved = c.reserved;
      out.push_back(a);
    }
  } catch (const CodecError&) {
    out.clear();
  }
  return out;
}

std::vector<CoinView> read_coins(const StateView& s, const Digest256& from,
                                 std::size_t limit) {
  std::vector<CoinView> out;
  try {
    const Bytes pfx = key1('K');
    const Bytes start = key_coin(from);
    for (const auto& kv : s.scan(span(pfx), span(start), limit)) {
      const Coin k = decode_coin(span(kv.value));
      CoinView v;
      std::copy(kv.key.begin() + 1, kv.key.end(), v.coin_id.begin());
      v.asset_id = k.asset_id;
      v.amount = k.amount;
      v.locked = k.locked;
      out.push_back(v);
    }
  } catch (const CodecError&) {
    out.clear();
  }
  return out;
}

std::vector<TxView> read_txs(const StateView& s, const Digest256& from,
                             std::size_t limit) {
  std::vector<TxView> out;
  try {
    const Bytes pfx = key1('T');
    const Bytes start = key_tx(from);
    for (const auto& kv : s.scan(span(pfx), span(start), limit)) {
      TxRec t = decode_txrec(span(kv.value));
      TxView v;
      std::copy(kv.key.begin() + 1, kv.key.end(), v.tx_hash.begin());
      v.proposal = t.proposal;
      v.body = std::move(t.body);
      out.push_back(std::move(v));
    }
  } catch (const CodecError&) {
    out.clear();
  }
  return out;
}

std::optional<TxView> read_tx(const StateView& s, const Digest256& tx_hash) {
  const auto v = read_txs(s, tx_hash, 1);
  if (v.empty() || v.front().tx_hash != tx_hash) {
    return std::nullopt;
  }
  return v.front();
}

std::optional<ParentView> read_parent(const StateView& s, const Digest256& tx_hash) {
  try {
    const auto raw = s.get(span(key_parent(tx_hash)));
    if (!raw) {
      return std::nullopt;
    }
    Decoder d(span(*raw));
    ParentView v;
    v.body = d.bytes_u32(kMaxStoredBlob);
    v.certificate = d.bytes_u32(kMaxStoredBlob);
    (void)d.u32();
    d.expect_end();
    return v;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

std::vector<ParentView> read_paid(const StateView& s, std::uint64_t id,
                                  std::uint32_t from, std::size_t limit) {
  std::vector<ParentView> out;
  try {
    Bytes pfx = key1('D');
    put_be(pfx, id, 8);
    const Bytes start = key_paid(id, from);
    for (const auto& kv : s.scan(span(pfx), span(start), limit)) {
      Decoder d(span(kv.value));
      ParentView v;
      v.body = d.bytes_u32(kMaxStoredBlob);
      v.certificate = d.bytes_u32(kMaxStoredBlob);
      d.expect_end();
      out.push_back(std::move(v));
    }
  } catch (const CodecError&) {
    out.clear();
  }
  return out;
}

bool authorizes(const StateView& s, const Digest256& tx_hash) {
  return s.get(span(key_tx(tx_hash))).has_value();
}

std::optional<tier::ledger::Transfer> build_transfer(const StateView& s,
                                                     const Digest256& tx_hash) {
  try {
    const auto rec = load<TxRec>(s, key_tx(tx_hash), decode_txrec);
    if (!rec) {
      return std::nullopt;
    }
    auto body = tier::codec::decode_transfer_body(span(rec->body));
    if (!body) {
      return std::nullopt;
    }
    tier::ledger::Transfer t;
    t.witnesses.assign(body->inputs.size(), tier::ledger::Signature{});
    for (const auto& in : body->inputs) {
      if (in.source != tier::codec::InputSource::transaction) {
        continue;
      }
      const auto parent = read_parent(s, in.parent_tx_hash);
      if (!parent) {
        return std::nullopt;
      }
      auto pb = tier::codec::decode_transfer_body(span(parent->body));
      auto pc = tier::codec::decode_certificate(span(parent->certificate));
      if (!pb || !pc) {
        return std::nullopt;
      }
      t.input_proofs.push_back(tier::ledger::InputProof{std::move(*pb), std::move(*pc)});
    }
    t.body = std::move(*body);
    return t;
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

// --- Queries ---------------------------------------------------------------------

namespace {

void put_signers(Encoder& e, const SignerConfig& c) {
  const Bytes b = encode_signers(c);
  e.bytes_u32(span(b));
}
SignerConfig get_signers(Decoder& d) {
  const Bytes b = d.bytes_u32(kMaxConfigPayload);
  return decode_signers(span(b));
}

void put_view(Encoder& e, const ProposalView& v) {
  e.u64(v.id);
  e.u8(v.kind);
  e.u8(static_cast<std::uint8_t>(v.status));
  e.u16(v.creator);
  e.u64(v.epoch);
  e.u32(v.asset_id);
  e.fixed(ByteSpan(v.memo_hash.data(), v.memo_hash.size()));
  e.u32(v.outputs);
  e.u64(v.total);
  e.fixed(ByteSpan(v.digest.data(), v.digest.size()));
  put_indices(e, v.yes);
  put_indices(e, v.no);
  e.u32(v.cursor);
  e.u32(v.inflight);
  e.u32(v.paid);
  e.u8(static_cast<std::uint8_t>(v.fail));
  e.boolean(v.config.has_value());
  if (v.config) {
    put_signers(e, *v.config);
  }
}
ProposalView get_view(Decoder& d) {
  ProposalView v;
  v.id = d.u64();
  v.kind = d.u8();
  const std::uint8_t st = d.u8();
  if (st > static_cast<std::uint8_t>(Status::stale)) {
    throw CodecError("multisig: bad status");
  }
  v.status = static_cast<Status>(st);
  v.creator = d.u16();
  v.epoch = d.u64();
  v.asset_id = d.u32();
  v.memo_hash = d.fixed<kHashLen>();
  v.outputs = d.u32();
  v.total = d.u64();
  v.digest = d.fixed<kHashLen>();
  v.yes = get_indices(d);
  v.no = get_indices(d);
  v.cursor = d.u32();
  v.inflight = d.u32();
  v.paid = d.u32();
  v.fail = static_cast<FailReason>(d.u8());
  if (d.boolean()) {
    v.config = get_signers(d);
  }
  return v;
}

Bytes q(QueryKind k, const Bytes& args = {}) {
  Bytes out{static_cast<Byte>(k)};
  out.insert(out.end(), args.begin(), args.end());
  return out;
}

template <class F>
auto guarded(F f) -> decltype(f()) {
  try {
    return f();
  } catch (const CodecError&) {
    return std::nullopt;
  }
}

}  // namespace

std::vector<Byte> query_config() { return q(QueryKind::config); }
std::vector<Byte> query_member(std::uint64_t epoch, std::uint16_t member) {
  Encoder e;
  e.u64(epoch);
  e.u16(member);
  return q(QueryKind::member, e.bytes());
}
std::vector<Byte> query_proposal(std::uint64_t id) {
  Encoder e;
  e.u64(id);
  return q(QueryKind::proposal, e.bytes());
}
std::vector<Byte> query_outputs(std::uint64_t id, std::uint32_t from,
                                std::uint16_t limit) {
  Encoder e;
  e.u64(id);
  e.u32(from);
  e.u16(limit);
  return q(QueryKind::outputs, e.bytes());
}
std::vector<Byte> query_proposals(std::uint64_t from_id, std::uint16_t limit,
                                  bool open_only) {
  Encoder e;
  e.u64(from_id);
  e.u16(limit);
  e.boolean(open_only);
  return q(QueryKind::proposals, e.bytes());
}
std::vector<Byte> query_assets() { return q(QueryKind::assets); }
std::vector<Byte> query_coins(const Digest256& from, std::uint16_t limit) {
  Encoder e;
  e.fixed(ByteSpan(from.data(), from.size()));
  e.u16(limit);
  return q(QueryKind::coins, e.bytes());
}
std::vector<Byte> query_txs(const Digest256& from, std::uint16_t limit) {
  Encoder e;
  e.fixed(ByteSpan(from.data(), from.size()));
  e.u16(limit);
  return q(QueryKind::txs, e.bytes());
}
std::vector<Byte> query_parent(const Digest256& tx_hash) {
  Encoder e;
  e.fixed(ByteSpan(tx_hash.data(), tx_hash.size()));
  return q(QueryKind::parent, e.bytes());
}

std::optional<std::vector<Byte>> answer_query(const StateView& s, ByteSpan query) {
  return guarded([&]() -> std::optional<std::vector<Byte>> {
    Decoder d(query);
    const auto kind = static_cast<QueryKind>(d.u8());
    Encoder e;
    switch (kind) {
      case QueryKind::config: {
        d.expect_end();
        const auto v = read_config(s);
        if (!v) {
          return std::nullopt;
        }
        e.u64(v->epoch);
        put_signers(e, v->signers);
        e.fixed(ByteSpan(v->mda.data(), v->mda.size()));
        e.fixed(ByteSpan(v->network_id.data(), v->network_id.size()));
        e.u64(v->next_id);
        e.u64(v->height);
        break;
      }
      case QueryKind::member: {
        const std::uint64_t epoch = d.u64();
        const std::uint16_t member = d.u16();
        d.expect_end();
        const MemberView m = read_member(s, epoch, member).value_or(MemberView{});
        e.u32(m.open);
        e.u64(m.open_bytes);
        e.u64(m.nonce_floor);
        e.u64(m.nonce_bits);
        break;
      }
      case QueryKind::proposal: {
        const std::uint64_t id = d.u64();
        d.expect_end();
        const auto v = read_proposal(s, id);
        e.boolean(v.has_value());
        if (v) {
          put_view(e, *v);
        }
        break;
      }
      case QueryKind::outputs: {
        const std::uint64_t id = d.u64();
        const std::uint32_t from = d.u32();
        const std::uint16_t limit = d.u16();
        d.expect_end();
        const Bytes outs = encode_outputs(read_outputs(s, id, from, limit));
        e.fixed(span(outs));
        break;
      }
      case QueryKind::proposals: {
        const std::uint64_t from = d.u64();
        const std::uint16_t limit = d.u16();
        const bool open_only = d.boolean();
        d.expect_end();
        // Bounded by bytes too: a vote list can hold up to kMaxMembers.
        const auto all = read_proposals(s, from, std::min<std::size_t>(limit, 200),
                                        open_only);
        Encoder body;
        std::size_t n = 0;
        for (const auto& v : all) {
          Encoder one;
          put_view(one, v);
          if (body.size() + one.size() > kMaxQueryResult - 16) {
            break;
          }
          body.fixed(span(one.bytes()));
          ++n;
        }
        e.count_u16(n);
        e.fixed(span(body.bytes()));
        break;
      }
      case QueryKind::assets: {
        d.expect_end();
        const auto v = read_assets(s);
        e.count_u16(v.size());
        for (const auto& a : v) {
          e.u32(a.asset_id);
          e.u64(a.free);
          e.u64(a.change);
          e.u64(a.reserved);
        }
        break;
      }
      case QueryKind::coins: {
        const Digest256 from = d.fixed<kHashLen>();
        const std::uint16_t limit = d.u16();
        d.expect_end();
        const auto v = read_coins(s, from, std::min<std::size_t>(limit, 500));
        e.count_u16(v.size());
        for (const auto& k : v) {
          e.fixed(ByteSpan(k.coin_id.data(), k.coin_id.size()));
          e.u32(k.asset_id);
          e.u64(k.amount);
          e.boolean(k.locked);
        }
        break;
      }
      case QueryKind::txs: {
        const Digest256 from = d.fixed<kHashLen>();
        const std::uint16_t limit = d.u16();
        d.expect_end();
        const auto v = read_txs(s, from, std::min<std::size_t>(limit, 64));
        Encoder body;
        std::size_t n = 0;
        for (const auto& t : v) {
          if (body.size() + t.body.size() + 64 > kMaxQueryResult - 16) {
            break;
          }
          body.fixed(ByteSpan(t.tx_hash.data(), t.tx_hash.size()));
          body.u64(t.proposal);
          body.bytes_u32(span(t.body));
          ++n;
        }
        e.count_u16(n);
        e.fixed(span(body.bytes()));
        break;
      }
      case QueryKind::parent: {
        const Digest256 tx = d.fixed<kHashLen>();
        d.expect_end();
        const auto v = read_parent(s, tx);
        e.boolean(v.has_value());
        if (v) {
          e.bytes_u32(span(v->body));
          e.bytes_u32(span(v->certificate));
        }
        break;
      }
      case QueryKind::paid: {
        const std::uint64_t id = d.u64();
        const std::uint32_t from = d.u32();
        const std::uint16_t limit = d.u16();
        d.expect_end();
        const auto v = read_paid(s, id, from, std::min<std::size_t>(limit, 64));
        Encoder body;
        std::size_t n = 0;
        for (const auto& p : v) {
          if (body.size() + p.body.size() + p.certificate.size() + 8 >
              kMaxQueryResult - 16) {
            break;
          }
          body.bytes_u32(span(p.body));
          body.bytes_u32(span(p.certificate));
          ++n;
        }
        e.count_u16(n);
        e.fixed(span(body.bytes()));
        break;
      }
      default:
        return std::nullopt;
    }
    return e.take();
  });
}

std::optional<ConfigView> decode_config_view(ByteSpan b) {
  return guarded([&]() -> std::optional<ConfigView> {
    Decoder d(b);
    ConfigView v;
    v.epoch = d.u64();
    v.signers = get_signers(d);
    v.mda = d.fixed<kHashLen>();
    v.network_id = d.fixed<kHashLen>();
    v.next_id = d.u64();
    v.height = d.u64();
    d.expect_end();
    return v;
  });
}

std::optional<MemberView> decode_member_view(ByteSpan b) {
  return guarded([&]() -> std::optional<MemberView> { return decode_member_rec(b); });
}

std::optional<std::optional<ProposalView>> decode_proposal_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::optional<ProposalView>> {
    Decoder d(b);
    std::optional<ProposalView> v;
    if (d.boolean()) {
      v = get_view(d);
    }
    d.expect_end();
    return v;
  });
}

std::optional<std::vector<PayOutput>> decode_outputs_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::vector<PayOutput>> {
    Decoder d(b);
    auto v = decode_outputs(d, kMaxOutputsPerRequest);
    d.expect_end();
    return v;
  });
}

std::optional<std::vector<ProposalView>> decode_proposals_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::vector<ProposalView>> {
    Decoder d(b);
    const std::size_t n = d.count_u16(200);
    std::vector<ProposalView> v;
    v.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
      v.push_back(get_view(d));
    }
    d.expect_end();
    return v;
  });
}

std::optional<std::vector<AssetView>> decode_assets_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::vector<AssetView>> {
    Decoder d(b);
    const std::size_t n = d.count_u16(256);
    std::vector<AssetView> v;
    for (std::size_t i = 0; i < n; ++i) {
      AssetView a;
      a.asset_id = d.u32();
      a.free = d.u64();
      a.change = d.u64();
      a.reserved = d.u64();
      v.push_back(a);
    }
    d.expect_end();
    return v;
  });
}

std::optional<std::vector<CoinView>> decode_coins_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::vector<CoinView>> {
    Decoder d(b);
    const std::size_t n = d.count_u16(500);
    std::vector<CoinView> v;
    for (std::size_t i = 0; i < n; ++i) {
      CoinView k;
      k.coin_id = d.fixed<kHashLen>();
      k.asset_id = d.u32();
      k.amount = d.u64();
      k.locked = d.boolean();
      v.push_back(k);
    }
    d.expect_end();
    return v;
  });
}

std::optional<std::vector<TxView>> decode_txs_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::vector<TxView>> {
    Decoder d(b);
    const std::size_t n = d.count_u16(64);
    std::vector<TxView> v;
    for (std::size_t i = 0; i < n; ++i) {
      TxView t;
      t.tx_hash = d.fixed<kHashLen>();
      t.proposal = d.u64();
      t.body = d.bytes_u32(kMaxStoredBlob);
      v.push_back(std::move(t));
    }
    d.expect_end();
    return v;
  });
}

std::vector<Byte> query_paid(std::uint64_t id, std::uint32_t from, std::uint16_t limit) {
  Encoder e;
  e.u64(id);
  e.u32(from);
  e.u16(limit);
  return q(QueryKind::paid, e.bytes());
}

std::optional<std::vector<ParentView>> decode_paid_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::vector<ParentView>> {
    Decoder d(b);
    const std::size_t n = d.count_u16(64);
    std::vector<ParentView> v;
    for (std::size_t i = 0; i < n; ++i) {
      ParentView p;
      p.body = d.bytes_u32(kMaxStoredBlob);
      p.certificate = d.bytes_u32(kMaxStoredBlob);
      v.push_back(std::move(p));
    }
    d.expect_end();
    return v;
  });
}

std::optional<std::optional<ParentView>> decode_parent_view(ByteSpan b) {
  return guarded([&]() -> std::optional<std::optional<ParentView>> {
    Decoder d(b);
    std::optional<ParentView> v;
    if (d.boolean()) {
      ParentView p;
      p.body = d.bytes_u32(kMaxStoredBlob);
      p.certificate = d.bytes_u32(kMaxStoredBlob);
      v = std::move(p);
    }
    d.expect_end();
    return v;
  });
}

}  // namespace tier::modules::multisig
