// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <span>
#include <set>
#include <vector>

#include "run.hpp"

namespace six {

// Small epoll wrapper: one callback for each descriptor.
class Loop {
public:
    Loop();
    void watch(int fd, uint32_t events, std::function<void(uint32_t)> f);
    void change(int fd, uint32_t events);
    void drop(int fd);
    void turn(int timeoutMs);
    bool quiet() const { return handled_ == 0; }

private:
    Fd ep_;
    // The number tells a descriptor from an earlier one with the same number,
    // for which events can still be waiting.
    struct Watch {
        uint32_t number;
        std::shared_ptr<std::function<void(uint32_t)>> f;
    };
    std::map<int, Watch> f_;
    uint32_t number_ = 0;
    int handled_ = 0;
};

// Stands in for the outside world. DNS questions go to the machine's own
// resolver and TCP connections are passed on from the machine's own network.
class Relay {
public:
    Relay(Loop& loop, Sandbox& box, const RunOptions& o, Run& run);
    ~Relay();
    void expect(Proto proto, const Addr& to);
    // Gives up on destinations that stay silent when there is another address to try.
    void tick();

private:
    struct Pipe;
    struct Question;
    void openDns(const Addr& at);
    void answerDns(int fd, const Addr& at);
    bool askNext(const std::shared_ptr<Question>& q);
    void forget(const std::shared_ptr<Question>& q);
    void failDns(const Question& q);
    bool makeAaaa(const std::shared_ptr<Question>& q, std::span<const uint8_t> answer);
    void accept(int listener, const Addr& to);
    std::vector<Addr> targets(const Addr& to, std::string& name);
    const std::vector<Addr>& ipv4Of(const std::string& name);
    void dialNext(const std::shared_ptr<Pipe>& p);
    void askElsewhere(const std::shared_ptr<Pipe>& p);
    void refresh(const std::shared_ptr<Pipe>& p);
    void pump(const std::shared_ptr<Pipe>& p);
    void finish(const std::shared_ptr<Pipe>& p, bool reset);
    void learn(std::span<const uint8_t> packet);

    Loop& loop_;
    Sandbox& box_;
    const RunOptions& o_;
    Run& run_;
    std::map<std::pair<Proto, Addr>, Fd> sockets_;
    std::list<std::shared_ptr<Question>> questions_;
    std::set<std::shared_ptr<Pipe>> pipes_;
    std::map<std::string, std::vector<Addr>> four_;
};

}  // namespace six
