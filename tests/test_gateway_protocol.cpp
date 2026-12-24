// libs/gateway: every client<->tierd message round-trips through encode/decode,
// and decode rejects unknown type tags, truncation and trailing bytes without
// throwing.
#include <cstdio>
#include <variant>
#include <vector>

#include "tier/gateway/protocol.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using namespace tier::gateway;

template <class T>
const T* round_trip(const Message& m) {
  const auto bytes = encode(m);
  static Message decoded;  // keep alive for the returned pointer
  auto d = decode(bytes);
  if (!d) {
    return nullptr;
  }
  decoded = *d;
  return std::get_if<T>(&decoded);
}

Pubkey pk(Byte b) {
  Pubkey p{};
  p.fill(b);
  return p;
}

void test_each_message() {
  {
    const auto* h = round_trip<Hello>(Hello{pk(0x11)});
    check(h && h->pubkey == pk(0x11), "Hello round-trips");
  }
  {
    Nonce n{};
    n.fill(0x22);
    const auto* c = round_trip<Challenge>(Challenge{n});
    check(c && c->nonce == n, "Challenge round-trips");
  }
  {
    Signature s{};
    s.fill(0x33);
    const auto* a = round_trip<Auth>(Auth{s});
    check(a && a->sig == s, "Auth round-trips");
  }
  check(round_trip<AuthOk>(AuthOk{}) != nullptr, "AuthOk round-trips");
  {
    Register r;
    r.record = {1, 2, 3, 4, 5};
    const auto* g = round_trip<Register>(r);
    check(g && g->record == r.record, "Register round-trips");
  }
  {
    SendSealed s;
    s.recipient = pk(0x44);
    s.sealed = {9, 8, 7};
    const auto* g = round_trip<SendSealed>(s);
    check(g && g->recipient == s.recipient && g->sealed == s.sealed,
          "SendSealed round-trips");
  }
  check(round_trip<Subscribe>(Subscribe{}) != nullptr, "Subscribe round-trips");
  {
    Deliver dl;
    dl.id.fill(0x55);
    dl.sealed = {0, 1, 2, 3};
    const auto* g = round_trip<Deliver>(dl);
    check(g && g->id == dl.id && g->sealed == dl.sealed, "Deliver round-trips");
  }
  {
    Ack a;
    a.id.fill(0x66);
    const auto* g = round_trip<Ack>(a);
    check(g && g->id == a.id, "Ack round-trips");
  }
  {
    SubmitTransfer s;
    s.transfer = {4, 4, 4};
    const auto* g = round_trip<SubmitTransfer>(s);
    check(g && g->transfer == s.transfer, "SubmitTransfer round-trips");
  }
  {
    SubmitShardEnvelope s;
    s.frame = {7, 7};
    const auto* g = round_trip<SubmitShardEnvelope>(s);
    check(g && g->frame == s.frame, "SubmitShardEnvelope round-trips");
  }
  {
    SubmitResult s;
    s.ok = true;
    s.detail = {1};
    const auto* g = round_trip<SubmitResult>(s);
    check(g && g->ok && g->detail == s.detail, "SubmitResult round-trips");
  }
  {
    Error e;
    e.code = 42;
    e.message = "no quorum";
    const auto* g = round_trip<Error>(e);
    check(g && g->code == 42 && g->message == "no quorum", "Error round-trips");
  }
  {
    const auto* g = round_trip<Lookup>(Lookup{pk(0x77)});
    check(g && g->pubkey == pk(0x77), "Lookup round-trips");
  }
  {
    LookupResult r;
    r.pubkey = pk(0x78);
    r.found = true;
    r.record = {6, 5, 4};
    const auto* g = round_trip<LookupResult>(r);
    check(g && g->pubkey == r.pubkey && g->found && g->record == r.record,
          "LookupResult round-trips");
  }
  {
    LookupResult r;
    r.pubkey = pk(0x79);
    const auto* g = round_trip<LookupResult>(r);
    check(g && !g->found && g->record.empty(), "not-found LookupResult ok");
  }
  {
    const auto* g = round_trip<NodeInfo>(NodeInfo{pk(0x7A)});
    check(g && g->node_id == pk(0x7A), "NodeInfo round-trips");
  }
  {
    Delegate d;
    d.credential = {1, 2, 3, 4};
    const auto* g = round_trip<Delegate>(d);
    check(g && g->credential == d.credential, "Delegate round-trips");
  }
  {
    const auto* g = round_trip<ModuleQuery>(ModuleQuery{pk(0x5C), {3, 0, 0, 1}});
    check(g && g->mda == pk(0x5C) && g->query == std::vector<std::uint8_t>{3, 0, 0, 1},
          "ModuleQuery round-trips");
  }
  {
    ModuleState m;
    m.mda = pk(0x5D);
    m.ok = true;
    m.seq = 0x0102030405060708ULL;
    m.query = {1};
    m.state = {9, 8, 7};
    const auto* g = round_trip<ModuleState>(m);
    check(g && g->mda == m.mda && g->ok && g->seq == m.seq && g->query == m.query &&
              g->state == m.state,
          "ModuleState round-trips");
  }
  {
    KeeperRequest r;
    r.tag = 0x01020304;
    r.op = kKeeperGet;
    r.replica = 3;
    r.body = {1, 2, 3};
    const auto* g = round_trip<KeeperRequest>(r);
    check(g && g->tag == r.tag && g->op == r.op && g->replica == 3 && g->body == r.body,
          "KeeperRequest round-trips");
    r.op = 9;
    const auto bad = encode(r);
    check(!decode(ByteSpan(bad.data(), bad.size())), "KeeperRequest with an unknown op refused");
  }
  {
    KeeperReply r;
    r.tag = 7;
    r.op = kKeeperPut;
    r.ok = true;
    r.replica = 1;
    r.replicas = 5;
    r.data = {'o', 'k'};
    const auto* g = round_trip<KeeperReply>(r);
    check(g && g->tag == 7 && g->op == kKeeperPut && g->ok && g->replica == 1 &&
              g->replicas == 5 && g->data == r.data,
          "KeeperReply round-trips");
  }
  {
    // Empty variable fields are valid.
    SendSealed s;
    s.recipient = pk(0x01);
    const auto* g = round_trip<SendSealed>(s);
    check(g && g->sealed.empty(), "empty sealed field ok");
  }
}

void test_rejections() {
  check(!decode(std::vector<Byte>{}).has_value(), "empty input rejected");
  check(!decode(std::vector<Byte>{0x00}).has_value(), "type tag 0 rejected");
  check(!decode(std::vector<Byte>{0xFF}).has_value(), "unknown type rejected");
  // Hello with a truncated pubkey (only 3 of 32 bytes).
  check(!decode(std::vector<Byte>{1, 0, 0, 0}).has_value(),
        "truncated Hello rejected");
  // AuthOk with trailing garbage.
  check(!decode(std::vector<Byte>{4, 0xAA}).has_value(),
        "trailing bytes rejected");
}

}  // namespace

int main() {
  test_each_message();
  test_rejections();
  if (g_failures == 0) {
    std::puts("gateway_protocol: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
