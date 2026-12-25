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

## Schedule

| Until | Work |
|---|---|
| 10 January 2027 | first working version: command line, tests, GitHub Action |
| 20 January 2027 | false alarms measured on at least 20 projects, access to services on the host, a machine-readable report |
| 23 January 2027 | fixes only, final version |

Not planned: Windows, macOS, passing UDP on.
