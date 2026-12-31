// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <map>
#include <string>
#include <vector>

#include "judge.hpp"
#include "sandbox.hpp"

namespace six {

struct RunOptions {
    Sandbox::Options sandbox;
    std::vector<Addr> resolvers;             // the machine's own DNS servers, port 53
    std::map<std::string, Addr> connectTo;   // --connect-to NAME=ADDR:PORT
    bool nat64 = false;                      // DNS64 and a NAT64 gateway, only without IPv4
    bool same = false;                  // ask the servers of the command over both protocols
    std::vector<Question> ask;          // --ask, or else every port
    int stopAfter = 0;                       // --for, in seconds
};

Run runCommand(const RunOptions& o);

// For the signals that end programs. The first Ctrl-C ends one run of the
// command, a second one or any other signal ends everything.
void onSignal(int sig);
bool interrupted();

}  // namespace six
