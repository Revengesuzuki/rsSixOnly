// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/resource.h>
#include <sys/types.h>

#include <string>
#include <vector>

#include "addr.hpp"
#include "ports.hpp"
#include "util.hpp"

namespace six {

// Two network namespaces joined by a veth pair. The command runs in one of
// them. The other owns every address outside, and a helper process there
// creates listening sockets for the relay on request.
class Sandbox {
public:
    struct Options {
        std::vector<std::string> command;
        bool ipv4 = false;       // normal run: IPv4 works too
        bool loopback4 = true;   // keep 127.0.0.1
        bool lossy6 = false;     // IPv6 packets that leave the private link get lost
        bool spare4 = false;     // an IPv4 address that leads nowhere
        std::string resolvConf, nsswitch, hosts;  // files mounted over the system's own
        std::string folder;      // where they are, removed if rsSixOnly is killed
        std::vector<Addr> hostPorts;  // loopback addresses to listen on for the relay
    };

    explicit Sandbox(const Options& o);
    ~Sandbox();
    Sandbox(const Sandbox&) = delete;

    int notifyFd() const { return notify_.get(); }
    int control() const { return ctl_.get(); }
    // A socket in the outside namespace bound to a, listening if it is TCP.
    Fd outsideSocket(int type, const Addr& a);
    // A connection from another machine to a port of the command, on its way.
    Fd askingSocket(bool v6, uint16_t port);
    // Where the kernel lists the sockets of the command.
    const SocketTables& tables() const { return tables_; }
    // The listening sockets for hostPorts, in the namespace of the command.
    std::vector<std::pair<Addr, Fd>>& hostSockets() { return hostSockets_; }
    // Reads the exit message. Returns false if it was something else.
    bool readExit(int& code);
    // False if the command does not exist or may not be run.
    bool started() const { return started_; }
    void signalCommand(int sig);

private:
    Fd reply();
    void note(const struct Packet& p);
    Fd ctl_, notify_;
    std::vector<std::pair<Addr, Fd>> hostSockets_;
    SocketTables tables_;
    pid_t helper_ = -1;
    rlimit files_{};  // the limit that the command gets
    int exit_ = -1;
    bool started_ = true;
};

}  // namespace six
