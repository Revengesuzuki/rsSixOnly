// SPDX-License-Identifier: GPL-3.0-or-later
#include "run.hpp"

#include <signal.h>
#include <sys/epoll.h>

#include <chrono>

#include "observer.hpp"
#include "relay.hpp"

namespace six {

Run runCommand(const RunOptions& o) {
    using Clock = std::chrono::steady_clock;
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

    auto start = Clock::now(), looked = start;
    int sent = 0;
    while (!box.readExit(code)) {
        loop.turn(100);
        if (auto now = Clock::now(); now - looked >= std::chrono::milliseconds(100)) looked = now, lookAtPorts(box.tables(), run);
        relay.tick();
        if (o.stopAfter > 0) {
            auto over = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - start).count() - o.stopAfter;
            if (over >= 0 && sent == 0) box.signalCommand(SIGTERM), sent = 1, run.stopped = true;
            if (over >= 5 && sent == 1) box.signalCommand(SIGKILL), sent = 2;
        }
    }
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
