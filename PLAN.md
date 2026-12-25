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
- **A port counts if it is the same in both runs.** A port that changes belongs to a test server, a check at startup or a UDP client.
- **Connecting a UDP socket is not traffic.** It counts if a packet arrived in one of the runs. Programs connect UDP sockets to find their own address.
- **Fixed addresses of both kinds are fine.** If a program uses a fixed IPv4 address and a fixed IPv6 address for the same port, it has a choice.
- **`--host-port` copies the machine.** The port appears on 127.0.0.1 and ::1 only where the machine itself answers, so a client falls back the way it would outside.
- **A refused IPv6 connection is a finding, a silent one is not.** If the server refuses IPv6 and accepts IPv4, the server was reached. Silence can be the fault of this machine's own IPv6, so the relay waits 4 seconds, takes the IPv4 address and says so.
- **Multicast and broadcast searches are only mentioned.** They become a finding when the command fails without IPv4 and nothing else explains it. A port opened on an IPv4 multicast address counts like any other port.
- **The command has a process group of its own unless it runs on a terminal.** Some commands end with `kill 0`, which used to take the report with it.
- **The terminal shows five findings of one kind for each program.** The JSON report has all of them.
- **UDP is not passed on.** In the measurements below no dependency was missed because of it.
- **The action compiles from `main` and downloads from a version tag.** The download is checked against `release.sha256`, and a failed check falls back to compiling.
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

## State on 25 December 2026, version 0.2.0

Working: both runs, the relay for TCP and DNS, all six findings, `--host-port`, `--json`, the workflow summary, the action, unit and end-to-end tests. The end-to-end tests pass on Linux 6.8 as root and as a normal user, on x86-64 and on an emulated arm64 machine, with the dynamic and the static program. As root they also use servers with real IPv6 addresses in a network of their own.

### Not tried: a machine with IPv6 internet access

No free way was found that needs no new account and no change to anyone's computer.

- GitHub's runners have no IPv6 route.
- Teredo tunnels were tried on a runner. Two public servers did not answer, one no longer exists. The fourth handed out an address, but all ten destinations stayed silent. Working relays for that traffic seem to be gone.
- Other tunnels need an account.

The attempt led to one fix. On a machine with a dead IPv6 route the relay waited until the kernel gave up, which takes about two minutes. Now it waits 4 seconds.

### Measurements

Both false alarms and misses were measured against a second answer that does not come from this program: the same command in a plain IPv6-only network namespace, where a server logs who arrives and `ss` lists the open ports.

| Round | What | How many | False alarms | Misses |
|---|---|---|---|---|
| 0.1.0 | Client programs and libraries | 102 | 0 | 4 |
| 0.1.0 | Servers with their usual settings | 88 | 4 | 1 |
| 0.1.0 | Test suites | 22 | 4 | not measured |
| 0.2.0 | Clients not used before | 94 | 0 | 0 |
| 0.2.0 | Servers not used before | 122 | 1 | 1 |
| 0.2.0 | Test suites not used before | 30 | 0 | 1 |

- The false alarms came from UDP sockets used to find the own address, fixed IPv4 addresses next to fixed IPv6 ones, listeners that exist only for a check at startup, random ports, addresses that cannot be bound, class E addresses and the broadcast address of the private link.
- The misses were UDP over a connected socket, a server that opens no port at all without IPv4, ports on multicast addresses and a test suite that needs IPv4 multicast.
- One server ended the whole process group and the report with it.
- All of these are fixed and have a test.
- 9 of the 122 servers did not start in the emulated machine, and neither did 2 from the first round. They say nothing. Nor do 8 of the 94 clients, which made no connection in this setup.
- Many test suites end with "could not check", because they talk only to 127.0.0.1.

Next, in this order:

1. Try the program on a machine with IPv6 internet access when one is at hand.
2. Try the release download in the action. That is possible only when the repository is public.
3. From 21 January on, audit and fix only.

Known gaps:

- A program that connects to a literal 127.0.0.1 through `getaddrinfo` with `AI_ADDRCONFIG` fails without IPv4. The report then says that the failure is not explained.
- Only TCP and UDP sockets count. Other packets, such as ping, get a note.

## Working without an IPv6 kernel

The end-to-end tests skip themselves (exit 77) when the kernel has no IPv6. A small QEMU machine is enough: a distribution kernel, an initramfs with the 9p, overlay and veth modules, and the host's root mounted read-only under an overlay. Enter it with `switch_root`. After a plain `chroot` the kernel refuses user namespaces.

## Making a release

1. Raise the version in `CMakeLists.txt`.
2. Build with `-DRSSIXONLY_STATIC=ON -DBUILD_TESTING=OFF -DCMAKE_CXX_FLAGS="-ffile-prefix-map=$PWD=."`, once for x86-64 and once with `aarch64-linux-gnu-g++` and `-DCMAKE_SYSTEM_NAME=Linux`. Strip both and name them `rssixonly-linux-x86_64` and `rssixonly-linux-aarch64`.
3. Run the end-to-end tests with these two files.
4. Write their SHA-256 sums to `release.sha256` and commit it.
5. Tag that commit `vX.Y.Z` and attach the two files to the release.

v0.1.0 and v0.2.0 were made this way on 25 December 2026 with GCC 13 on Ubuntu 24.04, as pre-releases.

## Schedule

| Until | Work |
|---|---|
| 10 January 2027 | first working version: command line, tests, GitHub Action |
| 20 January 2027 | the list above |
| 23 January 2027 | fixes only, final version |

Not planned: Windows and macOS.
