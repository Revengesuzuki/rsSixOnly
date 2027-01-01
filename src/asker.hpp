// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "relay.hpp"

namespace six {

// Asks the servers of the command over IPv4 and IPv6, as another machine would.
class Asker {
public:
    Asker(Loop& loop, Sandbox& box, const RunOptions& o, Run& run);
    ~Asker();
    // Starts what can be started and gives up on what stays silent.
    void tick();
    // Whether everything has been asked, or nothing came up to ask.
    bool done() const { return done_; }

private:
    using Clock = std::chrono::steady_clock;
    void add(Question q);
    void begin();
    void ready();
    void end(Outcome o, bool cut = false);

    Loop& loop_;
    Sandbox& box_;
    const RunOptions& o_;
    Run& run_;
    size_t at_ = 0;      // the port that is asked
    int turn_ = 0;       // which of the four answers of a round
    Round round_;
    Fd fd_;
    bool connected_ = false, sent_ = false, done_ = false;
    std::string text_;
    Clock::time_point since_, first_, last_, idle_ = Clock::now();
};

}  // namespace six
