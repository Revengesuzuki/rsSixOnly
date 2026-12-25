# Plan

Which of your program's connections die when IPv4 is gone?

A program can depend on IPv4 without anyone noticing, because every developer machine has it. rsSixOnly runs a command on a network that has only IPv6 and names each connection and server port that needed IPv4.

## Decisions

- **Any command, not only tests.** Most test suites talk to nothing but the machine they run on. The command can be a test suite, a script or the program itself.
- **127.0.0.1 stays.** A real IPv6-only machine still has it. `--no-loopback4` removes it.
- **Two runs.** The first has IPv4 and shows what the command does normally. A command that is already broken there is not blamed on IPv4.
- **The kernel is the witness.** Network calls are read through seccomp notifications, so programs that bypass the C library are covered too. No call is changed or blocked, except that `io_uring` is reported as unavailable.
- **Trying IPv4 as well is fine.** A connection counts only if the program did not try IPv6 for the same name. UDP `connect` calls that resolvers make to sort addresses do not count.
- **It says "IPv4 dependency", not "bug".** Some are documented defaults.
- **No answer is an answer.** If nothing left the machine, or part of the run could not be watched, the exit code is 2.

## What gets reported

| Finding | Evidence |
|---|---|
| IPv4 address used directly | no DNS answer contained the address |
| IPv6 address never looked up | only the A record was requested |
| IPv6 address known but not tried | the AAAA answer and the IPv4 address that was used |
| Listens on IPv4 only | the bound address, and no IPv6 listener on that port |
| Destination has no IPv6 address | the name has an A record and no AAAA record |

## Parts

| File | Job |
|---|---|
| `sandbox` | the two network namespaces and the seccomp filter |
| `netlink` | interfaces, addresses and routes |
| `observer` | turns kernel notifications into events |
| `relay` | answers DNS, passes TCP on to the real destination |
| `judge` | decides what counts, without touching the system |

## State on 25 December 2026

Working: both runs, the relay for TCP and DNS, all five findings, the action, unit and end-to-end tests. The end-to-end tests pass as root and as a normal user on Linux 6.8. On a GitHub runner without IPv6 of its own, a client reached a public site through the relay.

Next, in this order:

1. Reach services on the host's 127.0.0.1, for example a database that CI starts (`--host-port PORT`).
2. A machine-readable report (`--json FILE`) and a summary on the workflow page.
3. Measure false alarms on at least 20 projects. Run each program itself as well as its tests.
4. Pass UDP on, if the measurements show that it is missed.
5. arm64: build and run the tests once.
6. Releases with a static binary, so the action does not have to compile.

Known gaps:

- A program that connects to a literal 127.0.0.1 through `getaddrinfo` with `AI_ADDRCONFIG` fails without IPv4. The report then says that the failure is not explained.
- Only TCP and UDP sockets count.

## Working without an IPv6 kernel

The end-to-end tests skip themselves (exit 77) when the kernel has no IPv6. A small QEMU machine is enough: a distribution kernel, an initramfs with the 9p, overlay and veth modules, and the host's root mounted read-only under an overlay. Enter it with `switch_root`. After a plain `chroot` the kernel refuses user namespaces.

## Schedule

| Until | Work |
|---|---|
| 10 January 2027 | first working version: command line, tests, GitHub Action |
| 20 January 2027 | the list above |
| 23 January 2027 | fixes only, final version |

Not planned: Windows and macOS.
