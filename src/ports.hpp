// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <array>

#include "judge.hpp"
#include "util.hpp"

namespace six {

// The kernel's lists of sockets in the network of the command: /proc/net/tcp,
// tcp6, udp and udp6, opened there and readable from here.
using SocketTables = std::array<Fd, 4>;
inline constexpr const char* kTableNames[] = {"tcp", "tcp6", "udp", "udp6"};

// Looks once which ports are open and adds the answer to run.open. Also notes, with
// the time, where a connection over IPv6 still waits for an answer.
void lookAtPorts(const SocketTables& tables, Run& run, double now);

}  // namespace six
