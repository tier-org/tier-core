// libs/keystore: a passphrase-encrypted Ed25519 seed round-trips, the public
// header reads without the passphrase, and a wrong passphrase or any tampering
// fails to decrypt (never returns a wrong seed, never throws on bad input).
#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"
#include "tier/keystore/keystore.hpp"

namespace {

int g_failures = 0;
void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::crypto::Byte;
using tier::crypto::ByteSpan;

std::string to_str(const std::vector<Byte>& b) {
  return std::string(b.begin(), b.end());
}

void test_round_trip() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const auto seed = id.seed();
  const std::string pass = "correct horse battery staple";

  const auto doc = tier::keystore::encrypt("alice", seed, pass);
  check(!doc.empty(), "encrypt produced a document");

  // Header reads without the passphrase.
  const auto hdr = tier::keystore::read_header(doc);
  check(hdr.has_value(), "header reads");
  if (hdr) {
    check(hdr->label == "alice", "label in header");
    check(hdr->pubkey == id.public_key(), "pubkey in header");
  }

  // Correct passphrase recovers the exact seed.
  const auto got = tier::keystore::decrypt(doc, pass);
  check(got.has_value(), "decrypt with correct passphrase");
  if (got) {
    check(std::equal(got->begin(), got->end(), seed.begin()), "seed round-trips");
  }
}

void test_wrong_passphrase() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const auto doc = tier::keystore::encrypt("bob", id.seed(), "hunter2");
  check(!tier::keystore::decrypt(doc, "hunter3").has_value(),
        "wrong passphrase fails");
  check(!tier::keystore::decrypt(doc, "").has_value(),
        "empty passphrase fails");
}

void test_tamper() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const std::string pass = "s3cret";
  auto doc = tier::keystore::encrypt("carol", id.seed(), pass);
  std::string s = to_str(doc);

  // Flip one hex digit of the ciphertext -> AEAD tag must reject.
  const auto ctpos = s.find("\"ct\":\"");
  check(ctpos != std::string::npos, "found ct field");
  if (ctpos != std::string::npos) {
    const std::size_t p = ctpos + 6;
    s[p] = (s[p] == 'a') ? 'b' : 'a';
    const std::vector<Byte> tampered(s.begin(), s.end());
    check(!tier::keystore::decrypt(tampered, pass).has_value(),
          "tampered ciphertext fails");
  }

  // Editing the label (authenticated as AAD) must also break decryption.
  std::string s2 = to_str(doc);
  const auto lpos = s2.find("\"label\":\"carol\"");
  check(lpos != std::string::npos, "found label field");
  if (lpos != std::string::npos) {
    s2.replace(lpos, std::string("\"label\":\"carol\"").size(),
               "\"label\":\"mallory\"");
    const std::vector<Byte> relabeled(s2.begin(), s2.end());
    check(!tier::keystore::decrypt(relabeled, pass).has_value(),
          "relabeled document fails (label is AAD)");
  }
}

// W9: a file asking for more than kMaxIterations is refused at once (it
// would otherwise spin the CPU for hours before failing).
void test_iterations_capped() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const auto doc = tier::keystore::encrypt("dave", id.seed(), "pw");
  std::string s = to_str(doc);
  const std::string field = "\"iter\":" + std::to_string(tier::keystore::kDefaultIterations);
  const auto pos = s.find(field);
  check(pos != std::string::npos, "found iter field");
  if (pos != std::string::npos) {
    s.replace(pos, field.size(), "\"iter\":4294967295");
    const std::vector<Byte> huge(s.begin(), s.end());
    check(!tier::keystore::decrypt(huge, "pw").has_value(),
          "an iteration count past the cap is refused");
  }
}

void test_malformed() {
  const std::string junk = "not a keystore at all";
  const std::vector<Byte> b(junk.begin(), junk.end());
  check(!tier::keystore::read_header(b).has_value(), "header of junk is nullopt");
  check(!tier::keystore::decrypt(b, "x").has_value(), "decrypt of junk is nullopt");
  check(!tier::keystore::read_header(std::vector<Byte>{}).has_value(),
        "header of empty is nullopt");
}

void test_distinct_ciphertexts() {
  // Same seed + passphrase -> different documents (fresh salt and nonce).
  const auto id = tier::crypto::NodeIdentity::generate();
  const auto a = tier::keystore::encrypt("x", id.seed(), "p");
  const auto b = tier::keystore::encrypt("x", id.seed(), "p");
  check(a != b, "fresh salt/nonce each time");
  check(tier::keystore::decrypt(a, "p").has_value() &&
            tier::keystore::decrypt(b, "p").has_value(),
        "both still decrypt");
}
// A label that is also a field name ("salt", "ct", ...) is written before that
// field; the file must still open, header and seed alike.
void test_label_named_like_a_field() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const std::vector<std::string> labels = {"v",     "label",  "pubkey", "kdf", "iter",
                                           "salt",  "cipher", "nonce",  "ct"};
  for (const auto& label : labels) {
    const auto doc = tier::keystore::encrypt(label, id.seed(), "p");
    const auto hdr = tier::keystore::read_header(doc);
    const auto got = tier::keystore::decrypt(doc, "p");
    const bool ok = hdr && hdr->label == label && hdr->pubkey == id.public_key() && got &&
                    std::equal(got->begin(), got->end(), id.seed().begin());
    if (!ok) {
      std::fprintf(stderr, "  label \"%s\"\n", label.c_str());
    }
    check(ok, "a label named like a field opens");
  }
}

}  // namespace

int main() {
  test_round_trip();
  test_wrong_passphrase();
  test_tamper();
  test_malformed();
  test_iterations_capped();
  test_distinct_ciphertexts();
  test_label_named_like_a_field();
  if (g_failures == 0) {
    std::puts("keystore: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
