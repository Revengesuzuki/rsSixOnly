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
    int stopAfter = 0;                       // --for, in seconds
};

Run runCommand(const RunOptions& o);

}  // namespace six
