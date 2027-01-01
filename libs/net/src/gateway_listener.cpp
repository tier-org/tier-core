#include "tier/net/gateway_listener.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <utility>
#include <vector>

namespace tier::net {
namespace {

// Per poll() pass, accept at most this many new connections and read at most
// this many chunks per connection, so a flood can never monopolise the loop.
constexpr int kMaxAcceptPerPass = 8;
constexpr int kReadChunk = 16384;
// What is left past these chunks stays in the socket: poll() reports it again
// next pass (level-triggered), after every other connection had its turn.
constexpr int kMaxReadChunksPerPass = 8;
constexpr std::size_t kCompactAt = std::size_t{1} << 20;

std::array<GatewayListener::Byte, 4> u32_be(std::uint32_t v) {
  return {static_cast<GatewayListener::Byte>((v >> 24) & 0xFF),
          static_cast<GatewayListener::Byte>((v >> 16) & 0xFF),
          static_cast<GatewayListener::Byte>((v >> 8) & 0xFF),
          static_cast<GatewayListener::Byte>(v & 0xFF)};
}

std::uint32_t read_u32_be(const GatewayListener::Byte* p) {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

}  // namespace

GatewayListener::GatewayListener(std::string path) : path_(std::move(path)) {
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (path_.size() + 1 > sizeof(addr.sun_path)) {
    throw std::runtime_error("gateway socket path too long: " + path_);
  }
  std::memcpy(addr.sun_path, path_.c_str(), path_.size() + 1);

  ::unlink(path_.c_str());  // remove a stale socket from a previous run
  fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd_ < 0) {
    throw std::runtime_error("gateway socket() failed");
  }
  if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd_);
    fd_ = -1;
    throw std::runtime_error("gateway bind() failed: " + path_);
  }
  if (::listen(fd_, 16) != 0) {
    ::close(fd_);
    fd_ = -1;
    ::unlink(path_.c_str());
    throw std::runtime_error("gateway listen() failed");
  }
  // World-connectable: identity is proven cryptographically, not by the socket
  // mode, so any local OS user may attach the identities they hold keys for.
  ::chmod(path_.c_str(), 0666);
}

GatewayListener::~GatewayListener() {
  for (auto& [id, c] : conns_) {
    if (c.fd >= 0) {
      ::close(c.fd);
    }
  }
  if (fd_ >= 0) {
    ::close(fd_);
  }
  if (!path_.empty()) {
    ::unlink(path_.c_str());
  }
}

void GatewayListener::drop(ConnId id, const OnClose& on_close) {
  const auto it = conns_.find(id);
  if (it == conns_.end()) {
    return;
  }
  if (it->second.fd >= 0) {
    ::close(it->second.fd);
  }
  conns_.erase(it);
  if (on_close) {
    on_close(id);
  }
}

void GatewayListener::send(ConnId id, std::span<const Byte> payload) {
  const auto it = conns_.find(id);
  if (it == conns_.end()) {
    return;
  }
  if (payload.size() > kMaxFrame) {
    return;  // never emit a frame we would ourselves reject
  }
  Conn& c = it->second;
  if (c.overflow) {
    return;
  }
  if (c.wbuf.size() - c.wsent + 4 + payload.size() > kMaxQueued) {
    // A client that does not read: free what it holds, close it next poll.
    c.overflow = true;
    std::vector<Byte>().swap(c.wbuf);
    c.wsent = 0;
    return;
  }
  const auto len = u32_be(static_cast<std::uint32_t>(payload.size()));
  auto& w = c.wbuf;
  w.insert(w.end(), len.begin(), len.end());
  w.insert(w.end(), payload.begin(), payload.end());
}

std::optional<std::uint32_t> GatewayListener::uid(ConnId id) const {
  const auto it = conns_.find(id);
  if (it == conns_.end()) {
    return std::nullopt;
  }
  return it->second.uid;
}

std::size_t GatewayListener::queued(ConnId id) const {
  const auto it = conns_.find(id);
  if (it == conns_.end() || it->second.overflow) {
    return kMaxQueued;  // nothing more goes there
  }
  return it->second.wbuf.size() - it->second.wsent;
}

void GatewayListener::trust(ConnId id) {
  const auto it = conns_.find(id);
  if (it != conns_.end()) {
    it->second.trusted = true;
  }
}

void GatewayListener::untrust(ConnId id) {
  const auto it = conns_.find(id);
  // Only a trusted one goes back on the clock: an untrusted one keeps the
  // time it has left (a Hello every few seconds must not hold a slot forever).
  if (it != conns_.end() && it->second.trusted) {
    it->second.trusted = false;
    it->second.accepted_at = std::chrono::steady_clock::now();
  }
}

void GatewayListener::close(ConnId id) {
  const auto it = conns_.find(id);
  if (it != conns_.end()) {
    it->second.want_close = true;
  }
}

void GatewayListener::poll(const OnMessage& on_message,
                           const OnClose& on_close) {
  // 1. Accept new connections.
  for (int i = 0; i < kMaxAcceptPerPass; ++i) {
    const int c = ::accept4(fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c < 0) {
      break;  // EAGAIN: no more pending
    }
    ucred cred{};
    socklen_t cl = sizeof(cred);
    if (::getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cred, &cl) != 0) {
      ::close(c);
      continue;
    }
    std::size_t same_uid = 0;
    for (const auto& [cid, conn] : conns_) {
      if (conn.uid == cred.uid) {
        ++same_uid;
      }
    }
    if (conns_.size() >= kMaxConnections || same_uid >= kMaxConnectionsPerUid) {
      ::close(c);  // over the limit: never announced, so no on_close
      continue;
    }
    const ConnId id = next_id_++;
    conns_[id].fd = c;
    conns_[id].uid = cred.uid;
    conns_[id].accepted_at = std::chrono::steady_clock::now();
  }

  // 2. Build a pollfd set: each connection wants read, and write when it has
  // queued output.
  std::vector<pollfd> pfds;
  std::vector<ConnId> ids;
  pfds.reserve(conns_.size());
  ids.reserve(conns_.size());
  for (auto& [id, c] : conns_) {
    pollfd p{};
    p.fd = c.fd;
    p.events = POLLIN;
    if (c.wsent < c.wbuf.size()) {
      p.events |= POLLOUT;
    }
    pfds.push_back(p);
    ids.push_back(id);
  }
  if (!pfds.empty()) {
    ::poll(pfds.data(), pfds.size(), 0);  // non-blocking: 0ms timeout
  }

  // 3. Service each connection. Collect ids to drop so we do not mutate the map
  // mid-iteration.
  std::vector<ConnId> to_drop;
  for (std::size_t k = 0; k < pfds.size(); ++k) {
    const ConnId id = ids[k];
    const auto it = conns_.find(id);
    if (it == conns_.end()) {
      continue;
    }
    Conn& c = it->second;
    if (c.overflow) {
      to_drop.push_back(id);
      continue;
    }
    if (!c.trusted && std::chrono::steady_clock::now() - c.accepted_at >= auth_timeout_) {
      to_drop.push_back(id);  // not authenticated in time (kAuthTimeout)
      continue;
    }
    const short re = pfds[k].revents;

    // Writable: flush as much of wbuf as the socket accepts.
    if ((re & POLLOUT) != 0) {
      while (c.wsent < c.wbuf.size()) {
        const ssize_t n =
            ::send(c.fd, c.wbuf.data() + c.wsent, c.wbuf.size() - c.wsent,
                   MSG_NOSIGNAL);
        if (n > 0) {
          c.wsent += static_cast<std::size_t>(n);
        } else {
          if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;  // socket buffer full; retry next pass
          }
          to_drop.push_back(id);
          break;
        }
      }
      if (c.wsent == c.wbuf.size()) {
        c.wbuf.clear();
        c.wsent = 0;
      } else if (c.wsent >= kCompactAt && c.wsent * 2 >= c.wbuf.size()) {
        // Kept topped up, wbuf may never drain: drop the written prefix so it
        // holds only what is queued.
        c.wbuf.erase(c.wbuf.begin(),
                     c.wbuf.begin() + static_cast<std::ptrdiff_t>(c.wsent));
        c.wsent = 0;
      }
    }

    // Readable: pull bytes and extract complete frames.
    if ((re & (POLLIN | POLLHUP | POLLERR)) != 0) {
      std::array<Byte, kReadChunk> buf{};
      bool closed = false;
      for (int chunk = 0; chunk < kMaxReadChunksPerPass; ++chunk) {
        const ssize_t n = ::recv(c.fd, buf.data(), buf.size(), 0);
        if (n > 0) {
          c.rbuf.insert(c.rbuf.end(), buf.data(), buf.data() + n);
          if (n < static_cast<ssize_t>(buf.size())) {
            break;  // drained for now
          }
          continue;  // more may be waiting
        }
        if (n == 0) {
          closed = true;  // peer closed
          break;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          break;
        }
        closed = true;  // error
        break;
      }

      // Extract frames: [len:u32][payload].
      std::size_t off = 0;
      bool protocol_error = false;
      while (c.rbuf.size() - off >= 4) {
        const std::uint32_t len = read_u32_be(c.rbuf.data() + off);
        if (len > kMaxFrame) {
          protocol_error = true;
          break;
        }
        if (c.rbuf.size() - off - 4 < len) {
          break;  // full frame not yet arrived
        }
        const std::span<const Byte> frame(c.rbuf.data() + off + 4, len);
        if (on_message) {
          on_message(id, frame);
        }
        // The handler may have closed/erased this connection; re-find.
        if (conns_.find(id) == conns_.end()) {
          off = 0;
          c.rbuf.clear();
          break;
        }
        off += 4 + len;
      }
      if (conns_.find(id) != conns_.end() && off > 0) {
        c.rbuf.erase(c.rbuf.begin(),
                     c.rbuf.begin() + static_cast<std::ptrdiff_t>(off));
      }
      if (protocol_error || closed) {
        to_drop.push_back(id);
      }
    }

    // A close requested by the handler takes effect once writes have drained.
    if (conns_.find(id) != conns_.end() && c.want_close &&
        c.wsent == c.wbuf.size()) {
      to_drop.push_back(id);
    }
  }

  for (const ConnId id : to_drop) {
    drop(id, on_close);
  }
}

}  // namespace tier::net
