// SPDX-License-Identifier: GPL-3.0-or-later
#include "relay.hpp"

#include <netinet/in.h>
#include <sys/epoll.h>

#include <algorithm>
#include <chrono>

#include "dns.hpp"

namespace six {

Loop::Loop() : ep_(epoll_create1(EPOLL_CLOEXEC)) {
    if (!ep_) failErrno("epoll");
}

void Loop::watch(int fd, uint32_t events, std::function<void(uint32_t)> f) {
    epoll_event e{};
    e.events = events;
    e.data.u64 = uint64_t(++number_) << 32 | uint32_t(fd);
    if (epoll_ctl(ep_.get(), EPOLL_CTL_ADD, fd, &e) < 0) failErrno("epoll_ctl");
    f_[fd] = {number_, std::make_shared<std::function<void(uint32_t)>>(std::move(f))};
}

void Loop::change(int fd, uint32_t events) {
    auto it = f_.find(fd);
    if (it == f_.end()) return;
    epoll_event e{};
    e.events = events;
    e.data.u64 = uint64_t(it->second.number) << 32 | uint32_t(fd);
    epoll_ctl(ep_.get(), EPOLL_CTL_MOD, fd, &e);
}

void Loop::drop(int fd) {
    if (f_.erase(fd)) epoll_ctl(ep_.get(), EPOLL_CTL_DEL, fd, nullptr);
}

void Loop::turn(int timeoutMs) {
    epoll_event e[32];
    handled_ = epoll_wait(ep_.get(), e, 32, timeoutMs);
    if (handled_ < 0) handled_ = 0;
    for (int i = 0; i < handled_; ++i) {
        auto it = f_.find(int(uint32_t(e[i].data.u64)));
        if (it == f_.end() || it->second.number != e[i].data.u64 >> 32) continue;  // dropped by an earlier callback
        auto keep = it->second.f;
        (*keep)(e[i].events);
    }
}

namespace {

constexpr size_t kMaxBuffer = 256 * 1024;
constexpr size_t kMaxDestinations = 1024;
constexpr size_t kMaxQuestions = 1024;  // at the same time
constexpr std::chrono::seconds kPatience{4}, kDnsPatience{1};

Fd dial(const Addr& to, int type) {
    Fd fd(socket(to.v6 ? AF_INET6 : AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    sockaddr_storage ss;
    socklen_t len = to.to(ss);
    if (!fd || (connect(fd.get(), reinterpret_cast<sockaddr*>(&ss), len) < 0 && errno != EINPROGRESS)) return {};
    return fd;
}

}  // namespace

struct Relay::Question {
    std::vector<Fd> up;
    size_t first = 0, tried = 0, waiting = 0;  // resolvers
    int back;  // where the question came in
    sockaddr_storage peer;
    socklen_t peerLen = sizeof peer;
    std::vector<uint8_t> packet;
    // DNS64: what the program asked while packet is about the A record, and what
    // it gets if there is none.
    std::vector<uint8_t> aaaa, without;
    bool dns64 = false;
    std::chrono::steady_clock::time_point came = std::chrono::steady_clock::now(), asked = came;
};

// Side 0 is the program, side 1 the real destination.
struct Relay::Pipe {
    Fd fd[2];
    std::string buf[2];             // read from side i, not yet written to the other one
    bool eof[2] = {}, shut[2] = {};
    bool connected = false;
    Addr to;
    std::string name;
    std::vector<Addr> next;
    Addr dialed;
    std::chrono::steady_clock::time_point since;
    bool refused6 = false;
    std::string tap;                // DNS over TCP answers
    std::string asked;              // and the questions, until one of the answers helps
    bool ownDns = false, helped = false;
    int made = 0;                   // AAAA records that were asked for once more, see pump
    bool elsewhere() const { return ownDns && !helped && !next.empty(); }
};

Relay::Relay(Loop& loop, Sandbox& box, const RunOptions& o, Run& run) : loop_(loop), box_(box), o_(o), run_(run) {
    openDns(*Addr::parse(kGate6, 53));
    if (o_.sandbox.ipv4) openDns(*Addr::parse(kGate4, 53));
    for (auto& [a, fd] : box_.hostSockets()) {
        loop_.watch(fd.get(), EPOLLIN, [this, n = fd.get(), to = a](uint32_t) { accept(n, to); });
        sockets_[{Proto::Tcp, a}] = std::move(fd);
    }
}

Relay::~Relay() {
    while (!pipes_.empty()) finish(*pipes_.begin(), true);
    while (!questions_.empty()) forget(std::shared_ptr(questions_.front()));
    for (auto& [k, fd] : sockets_)
        if (fd) loop_.drop(fd.get());
}

void Relay::learn(std::span<const uint8_t> packet) {
    auto m = dns::parse(packet);
    if (!m || m->name.empty()) return;
    if (m->type != dns::kA && m->type != dns::kAaaa) return;
    if (run_.lookups.size() >= kMostRemembered && !run_.lookups.contains(m->name)) {
        run_.blind.insert("The program looked up more than " + std::to_string(kMostRemembered) + " names, the rest was not checked.");
        return;
    }
    auto& l = run_.lookups[m->name];
    (m->type == dns::kA ? l.askedA : l.askedAaaa) = true;
    if (m->response)
        for (auto& a : m->addresses) (a.v6 ? l.aaaa : l.a).insert(a);
}

void Relay::openDns(const Addr& at) {
    Fd u = box_.outsideSocket(SOCK_DGRAM, at), t = box_.outsideSocket(SOCK_STREAM, at);
    if (!u || !t) throw SetupError("could not start the DNS relay");
    int ufd = u.get(), tfd = t.get();
    loop_.watch(ufd, EPOLLIN, [this, ufd, at](uint32_t) { answerDns(ufd, at); });
    loop_.watch(tfd, EPOLLIN, [this, tfd, at](uint32_t) { accept(tfd, at); });
    sockets_[{Proto::Udp, at}] = std::move(u);
    sockets_[{Proto::Tcp, at}] = std::move(t);
}

void Relay::answerDns(int fd, const Addr& at) {
    uint8_t b[65535];
    auto q = std::make_shared<Question>();
    q->back = fd;
    ssize_t n = recvfrom(fd, b, sizeof b, 0, reinterpret_cast<sockaddr*>(&q->peer), &q->peerLen);
    if (n <= 0) return;
    run_.udpArrived.insert(at);
    if (auto own = dns::local({b, size_t(n)}, o_.nat64); !own.empty()) {
        sendto(fd, own.data(), own.size(), 0, reinterpret_cast<sockaddr*>(&q->peer), q->peerLen);
        return;
    }
    learn({b, size_t(n)});
    q->first = dns::preferred;
    q->packet.assign(b, b + n);
    // Only the name server of the network does it, and not for a program that
    // checks signatures itself.
    if (auto m = dns::parse(q->packet)) q->dns64 = o_.nat64 && at.scope() == Scope::Inside && m->type == dns::kAaaa && !(b[3] & 0x10);
    if (questions_.size() >= kMaxQuestions) return failDns(*q);
    questions_.push_back(q);
    if (!askNext(q)) failDns(*q), forget(q);
}

// Asks one more of the machine's resolvers. False if there is none left.
bool Relay::askNext(const std::shared_ptr<Question>& q) {
    while (q->tried < o_.resolvers.size()) {
        size_t which = (q->first + q->tried++) % o_.resolvers.size();
        Fd up = dial(o_.resolvers[which], SOCK_DGRAM);
        if (!up || send(up.get(), q->packet.data(), q->packet.size(), 0) < 0) continue;
        int fd = up.get();
        q->up.push_back(std::move(up));
        q->asked = std::chrono::steady_clock::now();
        ++q->waiting;
        loop_.watch(fd, EPOLLIN, [this, fd, which, w = std::weak_ptr(q)](uint32_t) {
            auto q = w.lock();
            if (!q) return;
            uint8_t r[65535];
            ssize_t n = recv(fd, r, sizeof r, 0);
            if (n > 0 && q->aaaa.empty()) learn({r, size_t(n)});
            if (n > 0 && !dns::unhelpful({r, size_t(n)})) {
                dns::preferred = which;
                if (makeAaaa(q, {r, size_t(n)})) return;
                sendto(q->back, r, size_t(n), 0, reinterpret_cast<sockaddr*>(&q->peer), q->peerLen);
                return forget(q);
            }
            loop_.drop(fd);
            --q->waiting;
            if (askNext(q) || q->waiting > 0 || makeAaaa(q, {})) return;
            failDns(*q);
            forget(q);
        });
        return true;
    }
    return false;
}

// DNS64. True if the question is taken care of. An empty answer means that no
// resolver gave a usable one.
bool Relay::makeAaaa(const std::shared_ptr<Question>& q, std::span<const uint8_t> answer) {
    if (!q->dns64) return false;
    if (q->aaaa.empty()) {
        if (!answer.empty() && !dns::lacksAaaa(answer)) return false;
        q->aaaa = q->packet;
        q->without.assign(answer.begin(), answer.end());
        q->packet = dns::askForA(q->packet);
        for (auto& fd : q->up) loop_.drop(fd.get());
        q->up.clear();
        q->tried = q->waiting = 0;
        q->first = dns::preferred;
        if (askNext(q)) return true;
    }
    auto made = dns::dns64(answer, dns::roomFor(q->aaaa));
    if (made.empty()) {
        made = q->without;
        if (answer.size() > 2 && made.size() > 2) made[2] |= answer[2] & 2;  // cut, so TCP has more
    }
    else learn(made);
    if (made.empty()) failDns(*q);
    else sendto(q->back, made.data(), made.size(), 0, reinterpret_cast<sockaddr*>(&q->peer), q->peerLen);
    forget(q);
    return true;
}

void Relay::forget(const std::shared_ptr<Question>& q) {
    for (auto& fd : q->up) loop_.drop(fd.get());
    questions_.remove(q);
}

// The machine's own resolver cannot be reached. Saying so spares the program the
// wait for an answer.
void Relay::failDns(const Question& q) {
    auto r = q.aaaa.empty() ? q.packet : q.aaaa;
    if (r.size() < 12) return;
    r[2] |= 0x80;
    r[3] = uint8_t((r[3] & 0xf0) | 2);  // SERVFAIL
    sendto(q.back, r.data(), r.size(), 0, reinterpret_cast<const sockaddr*>(&q.peer), q.peerLen);
}

// Gets ready for a connection that is about to be made.
void Relay::expect(Proto proto, const Addr& to) {
    auto s = to.scope();
    if ((s != Scope::External && s != Scope::TestNet) || to.port == 0) return;
    if (to.v6 && o_.sandbox.lossy6) return;  // that is the point
    if (!to.v6 && !o_.sandbox.ipv4) return;  // the kernel answers "network is unreachable"
    if (sockets_.contains({proto, to})) return;
    if (sockets_.size() >= kMaxDestinations) {
        run_.blind.insert("The program contacted more than " + std::to_string(kMaxDestinations) + " addresses, the rest was not relayed.");
        return;
    }
    if (auto four = behindNat64(to); four && o_.nat64 && privateIpv4(*four)) {
        run_.relayNotes.insert("A NAT64 gateway does not pass connections on to " + four->ipText() + ", which is no public address.");
        return;
    }
    if (to.port == 53) return openDns(to);
    Fd fd = box_.outsideSocket(proto == Proto::Tcp ? SOCK_STREAM : SOCK_DGRAM, to);
    if (!fd) {
        run_.relayNotes.insert("The relay could not take connections for " + to.text() + ".");
        return;
    }
    int n = fd.get();
    if (proto == Proto::Tcp) {
        loop_.watch(n, EPOLLIN, [this, n, to](uint32_t) { accept(n, to); });
    } else {
        // UDP is taken but not passed on.
        loop_.watch(n, EPOLLIN, [this, n, to](uint32_t) {
            char b[2048];
            while (recv(n, b, sizeof b, 0) >= 0) {}
            run_.udpArrived.insert(to);
            run_.relayNotes.insert("UDP to " + to.text() + " was sent, but the relay does not pass UDP on.");
        });
    }
    sockets_[{proto, to}] = std::move(fd);
}

// The program has often asked for these addresses as well. If not, everything
// waits while the relay asks, so that happens once for each name.
const std::vector<Addr>& Relay::ipv4Of(const std::string& name) {
    auto [it, first] = four_.try_emplace(name);
    if (auto& seen = run_.lookups[name].a; !seen.empty()) {
        it->second.assign(seen.begin(), seen.end());
    } else if (first && !o_.resolvers.empty()) {
        if (auto a = dns::ask(o_.resolvers, name, dns::kA))
            for (auto& x : *a)
                if (!x.v6) it->second.push_back(x);
    }
    return it->second;
}

std::vector<Addr> Relay::targets(const Addr& to, std::string& name) {
    if (to.scope() == Scope::Loopback) return {to};  // --host-port
    if (to.port == 53) {
        auto all = o_.resolvers;
        std::ranges::rotate(all, all.begin() + long(dns::preferred % all.size()));
        if (to.scope() != Scope::Inside) std::ranges::stable_partition(all, [&](auto& r) { return r.v6 == to.v6; });
        return all;
    }
    for (auto& [n, l] : run_.lookups)
        if ((to.v6 ? l.aaaa : l.a).contains(to.host())) {
            name = n;
            break;
        }
    if (auto it = o_.connectTo.find(name); it != o_.connectTo.end()) return {it->second};
    if (auto four = behindNat64(to); four && o_.nat64) return {*four};
    std::vector<Addr> out{to};
    if (to.v6 && !name.empty())
        // Build machines often have no IPv6 of their own. The same name over
        // IPv4 is the next best thing.
        for (Addr x : ipv4Of(name)) x.port = to.port, out.push_back(x);
    return out;
}

void Relay::accept(int listener, const Addr& to) {
    for (;;) {
        Fd c(accept4(listener, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
        if (!c) return;
        auto p = std::make_shared<Pipe>();
        p->fd[0] = std::move(c);
        p->to = to;
        p->next = targets(to, p->name);
        p->ownDns = to.port == 53 && to.scope() == Scope::Inside;
        pipes_.insert(p);
        loop_.watch(p->fd[0].get(), 0, [this, w = std::weak_ptr(p)](uint32_t e) {
            auto p = w.lock();
            if (!p) return;
            if ((e & EPOLLERR) || ((e & EPOLLHUP) && !p->connected)) return finish(p, true);
            pump(p);
        });
        dialNext(p);
    }
}

void Relay::dialNext(const std::shared_ptr<Pipe>& p) {
    if (p->fd[1]) loop_.drop(p->fd[1].get());
    p->fd[1].reset();
    while (!p->next.empty() && !p->fd[1]) {
        Addr t = p->next.front();
        p->next.erase(p->next.begin());
        p->fd[1] = dial(t, SOCK_STREAM);
        p->dialed = t;
        p->since = std::chrono::steady_clock::now();
        if (p->fd[1] && p->to.v6 && !t.v6 && !p->refused6 && p->to.port != 53 && !o_.connectTo.contains(p->name) && !(o_.nat64 && behindNat64(p->to)))
            run_.relayNotes.insert("This machine could not reach " + p->to.text() + " over IPv6, so the relay used the IPv4 address of " +
                                   p->name + ". That the server itself answers over IPv6 was not checked.");
    }
    if (!p->fd[1]) {
        run_.relayNotes.insert(p->to.scope() == Scope::Loopback
                                   ? "Port " + std::to_string(p->to.port) + " of this machine stopped answering during the run."
                                   : "The program used IPv6 for " + p->to.text() + ", but the relay could not reach it.");
        return finish(p, true);
    }
    loop_.watch(p->fd[1].get(), EPOLLOUT, [this, w = std::weak_ptr(p)](uint32_t) {
        auto p = w.lock();
        if (!p) return;
        if (!p->connected) {
            int err = 0;
            socklen_t n = sizeof err;
            getsockopt(p->fd[1].get(), SOL_SOCKET, SO_ERROR, &err, &n);
            if (err) {
                // Refused means that the server was reached. Any other error can
                // be the fault of this machine's own IPv6.
                p->refused6 |= err == ECONNREFUSED && p->dialed.v6;
                return dialNext(p);
            }
            p->connected = true;
            if (p->refused6 && !p->dialed.v6) run_.refused6.insert(p->to);
        }
        pump(p);
    });
}

void Relay::tick() {
    auto now = std::chrono::steady_clock::now();
    std::vector<std::shared_ptr<Pipe>> silent;
    for (auto& p : pipes_)
        if (!p->connected && !p->next.empty() && now - p->since > (p->ownDns ? kDnsPatience : kPatience)) silent.push_back(p);
    for (auto& p : silent) dialNext(p);
    // A resolver that says nothing must not keep the others from being asked. Systems
    // move on after five seconds, or after one if they are told to.
    for (auto& q : std::list(questions_)) {
        if (now - q->came > std::chrono::seconds(15)) forget(q);
        else if (now - q->asked >= std::chrono::seconds(1)) askNext(q);
    }
}

// A resolver that is asked over TCP and does not help. The next one gets the
// same questions.
void Relay::askElsewhere(const std::shared_ptr<Pipe>& p) {
    p->buf[0] = p->asked;
    p->buf[1].clear();
    p->tap.clear();
    p->connected = p->eof[1] = p->shut[1] = false;
    loop_.change(p->fd[0].get(), 0);
    dialNext(p);
}

void Relay::pump(const std::shared_ptr<Pipe>& p) {
    if (!p->connected) return refresh(p);
    for (int i = 0; i < 2; ++i) {
        char b[65536];
        while (!p->eof[i] && p->buf[i].size() < kMaxBuffer) {
            ssize_t n = recv(p->fd[i].get(), b, sizeof b, 0);
            if (n > 0) {
                const bool dns64 = i == 1 && o_.nat64 && p->ownDns;
                if (!dns64) p->buf[i].append(b, size_t(n));
                if (i == 0 && p->elsewhere()) {
                    p->asked.append(b, size_t(n));
                    if (p->asked.size() > kMaxBuffer) p->next.clear();  // no questions, so nobody else is asked
                }
                if (i == 1 && p->to.port == 53) {
                    p->tap.append(b, size_t(n));
                    // One piece can hold several answers.
                    while (p->tap.size() >= 2) {
                        auto* t = reinterpret_cast<const uint8_t*>(p->tap.data());
                        size_t want = size_t(t[0] << 8 | t[1]) + 2;
                        if (p->tap.size() < want) break;
                        learn({t + 2, want - 2});
                        if (p->elsewhere() && dns::unhelpful({t + 2, want - 2})) return askElsewhere(p);
                        p->helped = true;
                        if (dns64) {
                            std::vector<uint8_t> whole(t + 2, t + want);
                            if (p->made < 100 && !(whole.size() > 3 && whole[3] & 0x10) && dns::lacksAaaa(whole)) {
                                // Rare enough over TCP that everything can wait for it, but not
                                // for a name server that sends one after the other or stays silent.
                                auto a = dns::askRaw(o_.resolvers, dns::question(uint16_t(whole[0] << 8 | whole[1]), dns::parse(whole)->name, dns::kA));
                                auto made = a ? dns::dns64(*a, 65535) : std::vector<uint8_t>{};
                                p->made += a ? 1 : 100;
                                if (!made.empty()) learn(made), whole = std::move(made);
                            }
                            p->buf[1] += {char(whole.size() >> 8), char(whole.size())};
                            p->buf[1].append(whole.begin(), whole.end());
                        }
                        p->tap.erase(0, want);
                    }
                }
            } else if (i == 1 && p->elsewhere() && (n == 0 || (errno != EAGAIN && errno != EINTR))) {
                return askElsewhere(p);
            } else if (n == 0) {
                p->eof[i] = true;
            } else if (errno == EAGAIN || errno == EINTR) {
                break;
            } else {
                return finish(p, true);
            }
        }
        int o = 1 - i;
        if (i == 1 && p->elsewhere()) break;  // half an answer
        while (!p->buf[i].empty()) {
            ssize_t n = send(p->fd[o].get(), p->buf[i].data(), p->buf[i].size(), MSG_NOSIGNAL);
            if (n > 0) p->buf[i].erase(0, size_t(n));
            else if (n < 0 && errno != EAGAIN && errno != EINTR) return finish(p, true);
            else break;
        }
        if (p->eof[i] && p->buf[i].empty() && !p->shut[o]) {
            shutdown(p->fd[o].get(), SHUT_WR);
            p->shut[o] = true;
        }
    }
    if (p->shut[0] && p->shut[1]) return finish(p, false);
    refresh(p);
}

void Relay::refresh(const std::shared_ptr<Pipe>& p) {
    if (!p->connected) return;
    for (int i = 0; i < 2; ++i) {
        uint32_t e = 0;
        if (!p->eof[i] && p->buf[i].size() < kMaxBuffer) e |= EPOLLIN;
        if (!p->buf[1 - i].empty() && !(i == 0 && p->elsewhere())) e |= EPOLLOUT;
        loop_.change(p->fd[i].get(), e);
    }
}

void Relay::finish(const std::shared_ptr<Pipe>& keep, bool reset) {
    auto p = keep;  // the caller may hold a reference into pipes_
    for (auto& fd : p->fd) {
        if (!fd) continue;
        loop_.drop(fd.get());
        linger l{1, 0};
        if (reset) setsockopt(fd.get(), SOL_SOCKET, SO_LINGER, &l, sizeof l);
        fd.reset();
    }
    pipes_.erase(p);
}

}  // namespace six
