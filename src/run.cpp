// SPDX-License-Identifier: GPL-3.0-or-later
#include "run.hpp"

#include <signal.h>
#include <sys/epoll.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <iostream>

#include "asker.hpp"
#include "observer.hpp"
#include "relay.hpp"

namespace six {
namespace {

volatile sig_atomic_t running = 0, ctrlC = 0, over = 0;

}  // namespace

void onSignal(int sig) {
    if (sig != SIGINT || ctrlC || !running) over = 1;
    else ctrlC = 1;
}

bool interrupted() { return over; }

// A server never ends, and a first look at this program is often one with a
// server that seems to hang.
static void explainWaiting(const Run& run) {
    static bool said = false;
    if (said || std::ranges::none_of(run.events, [](auto& p) {
            return (p.first.act == Act::Listen || p.first.act == Act::UdpBind) && p.first.addr.reachable();
        })) return;
    said = true;
    std::cerr << "rssixonly: the command opened a port and is still running. Ctrl-C ends this run. With --for 10, each run ends after 10 seconds.\n";
}

Run runCommand(const RunOptions& o) {
    using Clock = std::chrono::steady_clock;
    ctrlC = 0;
    running = 1;
    Run run;
    if (over) return run;
    Sandbox box(o.sandbox);
    const bool early = ctrlC;  // the command was not there yet
    Loop loop;
    Relay relay(loop, box, o, run);
    Observer observer(box.notifyFd(), run, [&](Proto p, const Addr& a) { relay.expect(p, a); });

    loop.watch(box.notifyFd(), EPOLLIN, [&](uint32_t e) {
        if (!(e & EPOLLIN) || !observer.step()) loop.drop(box.notifyFd());
    });
    std::optional<Asker> asker;
    if (o.same) asker.emplace(loop, box, o, run);
    int code = -1;
    loop.watch(box.control(), EPOLLIN, [&](uint32_t) { box.readExit(code); });

    run.began = Clock::now();
    auto start = run.began, looked = start, asked = start;
    int sent = 0;
    while (!box.readExit(code)) {
        loop.turn(100);
        auto now = Clock::now();
        if (now - looked >= std::chrono::milliseconds(100)) looked = now, lookAtPorts(box.tables(), run, run.now());
        relay.tick();
        if (asker && sent == 0 && !ctrlC) asker->tick();
        if (ctrlC && !run.stopped) {
            run.stopped = true, run.stoppedAt = run.now();
            if (early || !isatty(0)) box.signalCommand(SIGINT);  // a terminal has told the command already
        }
        if (o.stopAfter == 0 && !o.same && !ctrlC && now - start >= std::chrono::seconds(10)) explainWaiting(run);
        bool enough = over || (asker && asker->done()) || (o.stopAfter > 0 && now - start >= std::chrono::seconds(o.stopAfter));
        if (enough && sent == 0) {
            box.signalCommand(SIGTERM), sent = 1, asked = now;
            if (!run.stopped) run.stopped = true, run.stoppedAt = run.now();
        }
        if (sent == 1 && now - asked >= std::chrono::seconds(5)) box.signalCommand(SIGKILL), sent = 2;
    }
    running = 0;
    asker.reset();
    auto ended = Clock::now();
    if (ctrlC && !run.stopped) run.stopped = true, run.stoppedAt = run.now();
    loop.drop(box.control());
    // Let calls that are already on their way arrive.
    for (int i = 0; i < 50; ++i) {
        loop.turn(20);
        if (loop.quiet()) break;
    }
    loop.drop(box.notifyFd());
    run.exitCode = code;
    run.seconds = std::chrono::duration<double>(ended - start).count();
    run.started = box.started();
    return run;
}

}  // namespace six
