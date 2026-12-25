// SPDX-License-Identifier: GPL-3.0-or-later
#include "run.hpp"

#include <signal.h>
#include <sys/epoll.h>
#include <unistd.h>

#include <chrono>

#include "observer.hpp"
#include "relay.hpp"

namespace six {
namespace {

volatile sig_atomic_t ctrlC = 0, over = 0;

}  // namespace

void onSignal(int sig) {
    if (sig != SIGINT || ctrlC) over = 1;
    else ctrlC = 1;
}

bool interrupted() { return over; }

Run runCommand(const RunOptions& o) {
    using Clock = std::chrono::steady_clock;
    ctrlC = 0;
    Run run;
    Sandbox box(o.sandbox);
    Loop loop;
    Relay relay(loop, box, o, run);
    Observer observer(box.notifyFd(), run, [&](Proto p, const Addr& a) { relay.expect(p, a); });

    loop.watch(box.notifyFd(), EPOLLIN, [&](uint32_t e) {
        if (!(e & EPOLLIN) || !observer.step()) loop.drop(box.notifyFd());
    });
    int code = -1;
    loop.watch(box.control(), EPOLLIN, [&](uint32_t) { box.readExit(code); });

    auto start = Clock::now(), looked = start, asked = start;
    int sent = 0;
    while (!box.readExit(code)) {
        loop.turn(100);
        auto now = Clock::now();
        if (now - looked >= std::chrono::milliseconds(100)) looked = now, lookAtPorts(box.tables(), run);
        relay.tick();
        if (ctrlC && !run.stopped) {
            run.stopped = true;
            if (!isatty(0)) box.signalCommand(SIGINT);  // a terminal has told the command already
        }
        bool enough = over || (o.stopAfter > 0 && now - start >= std::chrono::seconds(o.stopAfter));
        if (enough && sent == 0) box.signalCommand(SIGTERM), sent = 1, asked = now, run.stopped = true;
        if (sent == 1 && now - asked >= std::chrono::seconds(5)) box.signalCommand(SIGKILL), sent = 2;
    }
    if (ctrlC) run.stopped = true;
    loop.drop(box.control());
    // Let calls that are already on their way arrive.
    for (int i = 0; i < 50; ++i) {
        loop.turn(20);
        if (loop.quiet()) break;
    }
    loop.drop(box.notifyFd());
    run.exitCode = code;
    run.started = box.started();
    return run;
}

}  // namespace six
