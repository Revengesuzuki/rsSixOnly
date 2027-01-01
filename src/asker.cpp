// SPDX-License-Identifier: GPL-3.0-or-later
#include "asker.hpp"

#include <netinet/in.h>
#include <sys/epoll.h>

#include <algorithm>

#include "same.hpp"

namespace six {
namespace {

using namespace std::chrono_literals;

constexpr size_t kMostPorts = 50;
constexpr int kLooks = 5;            // a port has to stay open that often, ten times a second
constexpr auto kGreeting = 500ms;    // servers that speak first do it by then
constexpr auto kPatience = 10s;      // for an answer
constexpr auto kPause = 1s;          // this much silence ends an answer that is not HTTP
constexpr auto kLongest = 10s;       // for an answer that goes on and on
constexpr auto kOtherPorts = 2s;     // for more ports to come up
constexpr auto kNoPort = 60s;        // for the first one
constexpr int kInside = 100;         // so many looks at a port on 127.0.0.1 alone are enough

}  // namespace

Asker::Asker(Loop& loop, Sandbox& box, const RunOptions& o, Run& run) : loop_(loop), box_(box), o_(o), run_(run) {
    for (auto& q : o_.ask) add(q);
}

Asker::~Asker() {
    if (fd_) loop_.drop(fd_.get());
}

void Asker::add(Question q) {
    Asked a;
    a.question = std::move(q);
    run_.asked.push_back(std::move(a));
}

void Asker::tick() {
    if (done_) return;
    const auto now = Clock::now();
    if (fd_) {
        if (!connected_) {
            if (now - since_ >= kPatience) end(Outcome::Silent);
        } else if (!sent_) {
            if (!text_.empty() && now - first_ >= kLongest) return end(Outcome::Data, true);
            if (!text_.empty() ? now - last_ >= kPause : now - since_ >= kGreeting) {
                if (!text_.empty()) return end(Outcome::Data);
                const std::string ask = request(run_.asked[at_].question);
                sent_ = true;
                // It fits into the buffer of a new connection. A server that has gone shows below.
                (void)!send(fd_.get(), ask.data(), ask.size(), MSG_NOSIGNAL);
                last_ = since_ = now;
            }
        } else if (text_.empty()) {
            if (now - since_ >= kPatience) end(Outcome::Silent);
        } else if (now - first_ >= kLongest) {
            end(Outcome::Data, true);
        } else if (now - last_ >= kPause && !text_.starts_with("HTTP/")) {
            // HTTP says where an answer ends, if only by closing the connection.
            end(Outcome::Data);
        }
        return;
    }
    if (o_.ask.empty())
        for (auto& [port, looks] : run_.reachable) {
            if (looks < kLooks || std::ranges::any_of(run_.asked, [&](auto& a) { return a.question.port == port; })) continue;
            if (run_.asked.size() == kMostPorts) {
                run_.blind.insert("The command opened more than " + std::to_string(kMostPorts) + " ports, the rest was not asked.");
                break;
            }
            add({"localhost", port, "/", false});
        }
    for (at_ = 0; at_ < run_.asked.size(); ++at_) {
        auto& a = run_.asked[at_];
        if (a.settled) continue;
        auto it = run_.reachable.find(a.question.port);
        if (it == run_.reachable.end() || it->second < kLooks) continue;
        a.begun = true;
        idle_ = now;
        return begin();
    }
    const bool all = !run_.asked.empty() && std::ranges::all_of(run_.asked, [](auto& a) { return a.settled; });
    done_ = all ? !o_.ask.empty() || now - idle_ >= kOtherPorts : now - idle_ >= kNoPort;
    auto inside = [&](uint16_t port) {
        auto it = run_.inside.find(port);
        return it != run_.inside.end() && it->second >= kInside && !run_.reachable.contains(port);
    };
    if (run_.asked.empty() && run_.reachable.empty()) done_ |= std::ranges::any_of(run_.inside, [&](auto& p) { return inside(p.first); });
    else if (!all && !run_.asked.empty()) done_ |= std::ranges::all_of(run_.asked, [&](auto& a) { return a.settled || inside(a.question.port); });
}

void Asker::begin() {
    auto& a = run_.asked[at_];
    const bool six = turn_ == 1 || turn_ == 2;
    if (!a.lost) a.six = six;
    text_.clear();
    connected_ = sent_ = false;
    since_ = last_ = Clock::now();
    fd_ = box_.askingSocket(six, a.question.port);
    if (!fd_) return end(Outcome::Refused);
    loop_.watch(fd_.get(), EPOLLOUT, [this](uint32_t) { ready(); });
}

void Asker::ready() {
    const auto now = Clock::now();
    if (!connected_) {
        int err = 0;
        socklen_t n = sizeof err;
        getsockopt(fd_.get(), SOL_SOCKET, SO_ERROR, &err, &n);
        // A server that hangs up at once can be quicker than this look.
        if (err) return end(err == ECONNRESET ? Outcome::Closed : Outcome::Refused);
        connected_ = true;
        since_ = now;
        return loop_.change(fd_.get(), EPOLLIN);
    }
    char b[65536];
    ssize_t n = recv(fd_.get(), b, sizeof b, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return;
    if (n > 0) {
        if (text_.empty()) first_ = now, run_.asked[at_].firstByte = std::chrono::duration<double>(now - since_).count();
        text_.append(b, size_t(n));
        last_ = now;
        if (text_.size() < kMostText && !(sent_ && complete(text_))) return;
        if (text_.size() >= kMostText) {
            text_.resize(kMostText);
            return end(Outcome::Data, true);
        }
    }
    end(text_.empty() ? Outcome::Closed : Outcome::Data);
}

void Asker::end(Outcome o, bool cut) {
    if (fd_) loop_.drop(fd_.get());
    fd_.reset();
    run_.asked[at_].lost = o != Outcome::Data;  // the first of several shows where the server died
    round_[size_t(turn_)] = {o, text_, o == Outcome::Data ? run_.asked[at_].firstByte : 0, cut};
    // Two long silences say as much as four.
    if (turn_ == 1 && o == Outcome::Silent && round_[0].outcome == Outcome::Silent) round_[2] = round_[3] = round_[1], turn_ = 3;
    if (++turn_ < 4) return begin();
    turn_ = 0;
    auto& a = run_.asked[at_];
    a.rounds.push_back(round_);
    // Only what comes back each time is a difference.
    a.settled = settled(a.rounds);
    idle_ = Clock::now();
}

}  // namespace six
