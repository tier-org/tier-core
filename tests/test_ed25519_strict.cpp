// Strict Ed25519 verification (payments-v0-design.md section 2.1).
//
// Pins ed25519_verify_strict to the "Taming the many EdDSAs" (Chalkias et al.,
// 2020) edge-case vectors, via their companion tool ed25519-speccheck. Under the
// strict (cofactorless, small-order- and non-canonical-rejecting) rule - the one
// libsodium crypto_sign_verify_detached and ed25519-dalek verify_strict follow -
// exactly one of the twelve vectors (#3) is accepted; the rest are rejected.
#include <array>
#include <cstddef>
#include <cstdio>
#include <string>
#include <vector>

#include "tier/crypto/ed25519.hpp"
#include "tier/crypto/identity.hpp"

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++g_failures;
  }
}

using tier::crypto::Byte;

std::vector<Byte> unhex(const std::string& h) {
  std::vector<Byte> out;
  out.reserve(h.size() / 2);
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
  };
  for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
    out.push_back(static_cast<Byte>((nib(h[i]) << 4) | nib(h[i + 1])));
  }
  return out;
}

bool verify_hex(const std::string& msg_hex, const std::string& pub_hex,
                const std::string& sig_hex) {
  const auto msg = unhex(msg_hex);
  const auto pub_bytes = unhex(pub_hex);
  const auto sig = unhex(sig_hex);
  tier::crypto::Ed25519PublicKey pub{};
  for (std::size_t i = 0; i < pub.size() && i < pub_bytes.size(); ++i) {
    pub[i] = pub_bytes[i];
  }
  return tier::crypto::ed25519_verify_strict(pub, msg, sig);
}

struct Vector {
  const char* msg;
  const char* pub;
  const char* sig;
  bool expect_accept;
  const char* note;
};

// ed25519-speccheck cases.json, numbered as in its README.
const Vector kVectors[] = {
    {"8c93255d71dcab10e8f379c26200f3c7bd5f09d9bc3068d3ef4edeb4853022b6",
     "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
     "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"
     "0000000000000000000000000000000000000000000000000000000000000000",
     false, "0: S=0, small A and R"},
    {"9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
     "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
     "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43"
     "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
     false, "1: small A only"},
    {"aebf3f2601a0c8c5d39cc7d8911642f740b78168218da8471772b35f9d35b9ab",
     "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
     "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
     "8c4bd45aecaca5b24fb97bc10ac27ac8751a7dfe1baff8b953ec9f5833ca260e",
     false, "2: small R only"},
    {"9bd9f44f4dcc75bd531b56b2cd280b0bb38fc1cd6d1230e14861d861de092e79",
     "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
     "9046a64750444938de19f227bb80485e92b83fdb4b6506c160484c016cc1852f"
     "87909e14428a7a1d62e9f22f3d3ad7802db02eb2e688b6c52fcd6648a98bd009",
     true, "3: mixed A and R, accepted by strict"},
    {"e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
     "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
     "160a1cb0dc9c0258cd0a7d23e94d8fa878bcb1925f2c64246b2dee1796bed512"
     "5ec6bc982a269b723e0668e540911a9a6a58921d6925e434ab10aa7940551a09",
     false, "4: mixed, cofactored accepts / cofactorless rejects"},
    {"e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec4011eaccd55b53f56c",
     "cdb267ce40c5cd45306fa5d2f29731459387dbf9eb933b7bd5aed9a765b88d4d",
     "21122a84e0b5fca4052f5b1235c80a537878b38f3142356b2c2384ebad4668b7"
     "e40bc836dac0f71076f9abe3a53f9c03c1ceeeddb658d0030494ace586687405",
     false, "5: A mixed, R prime-order"},
    {"85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
     "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
     "e96f66be976d82e60150baecff9906684aebb1ef181f67a7189ac78ea23b6c0e"
     "547f7690a0e2ddcd04d87dbc3490dc19b3b3052f7ff0538cb68afb369ba3a514",
     false, "6: S > L"},
    {"85e241a07d148b41e47d62c63f830dc7a6851a0b1f33ae4bb2f507fb6cffec40",
     "442aad9f089ad9e14647b1ef9099a1ff4798d78589e66f28eca69c11f582a623",
     "8ce5b96c8f26d0ab6c47958c9e68b937104cd36e13c33566acd2fe8d38aa1942"
     "7e71f98a473474f2f13f06f97c20d58cc3f54b8bd0d272f42b695dd7e89a8c22",
     false, "7: S >> L"},
    {"9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
     "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
     "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
     "03be9678ac102edcd92b0210bb34d7428d12ffc5df5f37e359941266a4e35f0f",
     false, "8: non-canonical R, reduced"},
    {"9bedc267423725d473888631ebf45988bad3db83851ee85c85e241a07d148b41",
     "f7badec5b8abeaf699583992219b7b223f1df3fbbea919844e3f7c554a43dd43",
     "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
     "ca8c5b64cd208982aa38d4936621a4775aa233aa0505711d8fdcfdaa943d4908",
     false, "9: non-canonical R, not reduced"},
    {"e96b7021eb39c1a163b6da4e3093dcd3f21387da4cc4572be588fafae23c155b",
     "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
     "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc"
     "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
     false, "10: non-canonical A, reduced"},
    {"39a591f5321bbe07fd5a23dc2f39d025d74526615746727ceefd6e82ae65c06f",
     "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
     "a9d55260f765261eb9b84e106f665e00b867287a761990d7135963ee0a7d59dc"
     "a5bb704786be79fc476f91d3f3f89b03984d8068dcf1bb7dfc6637b45450ac04",
     false, "11: non-canonical A, not reduced"},
};

void test_speccheck_vectors() {
  for (const auto& v : kVectors) {
    const bool got = verify_hex(v.msg, v.pub, v.sig);
    check(got == v.expect_accept, v.note);
  }
}

void test_real_signature_round_trip() {
  const auto id = tier::crypto::NodeIdentity::generate();
  const std::vector<Byte> msg = unhex("deadbeefcafe0011223344556677");
  const auto sig = id.signer().sign(msg);
  check(sig.size() == tier::crypto::kEd25519SignatureSize, "sig is 64 bytes");
  check(tier::crypto::ed25519_verify_strict(id.public_key(), msg, sig),
        "genuine signature accepted by strict verify");

  // Tamper the signature: must be rejected.
  auto bad = sig;
  bad[0] = static_cast<Byte>(bad[0] ^ 0x01);
  check(!tier::crypto::ed25519_verify_strict(id.public_key(), msg, bad),
        "tampered signature rejected");

  // Wrong length: rejected.
  std::vector<Byte> short_sig(sig.begin(), sig.end() - 1);
  check(!tier::crypto::ed25519_verify_strict(id.public_key(), msg, short_sig),
        "short signature rejected");
}

}  // namespace

int main() {
  test_speccheck_vectors();
  test_real_signature_round_trip();
  if (g_failures == 0) {
    std::puts("ed25519_strict: all checks passed");
  }
  return g_failures == 0 ? 0 : 1;
}
