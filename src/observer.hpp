// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <functional>
#include <map>

#include "judge.hpp"

namespace six {

// Reads the network calls the kernel reports and lets every one of them continue.
// "python3 client.py", never the full command line: that may hold secrets.
std::string who(int pid, int tid = 0);

class Observer {
public:
    // onOutbound runs before the call continues, so the relay can get ready for it.
    Observer(int notifyFd, Run& run, std::function<void(Proto, const Addr&)> onOutbound)
        : fd_(notifyFd), run_(run), onOutbound_(std::move(onOutbound)) {}

    // Handles one call. Returns false when nothing is left to watch.
    bool step();

private:
    void look(int pid, int nr, const unsigned long long* args, unsigned arch);
    void record(Act act, int tid, int sock, const Addr& a);
    void count(Event e);
    void attempt(Attempt t);
    bool gone(int tid, int sock) const;

    int fd_;
    unsigned long long call_ = 0;  // the kernel's number for the call at hand
    Run& run_;
    std::function<void(Proto, const Addr&)> onOutbound_;
};

}  // namespace six
