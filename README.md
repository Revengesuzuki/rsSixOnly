<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/banner-light.webp"><img width="100%" src="docs/images/art/banner-dark.webp" alt="rsSixOnly. Two dice that show a six on every side."></picture>

**Which of your program's connections die when IPv4 is gone?**

Your machine has IPv4 and so does your CI, so nothing tells you that a client asks only for IPv4 addresses or that a server listens on `0.0.0.0` alone. Someone on an IPv6-only network finds out instead. rsSixOnly is for people who write or run clients, servers and scripts on Linux and want to know that first.

Try it on a client that uses IPv4 only. This downloads one file into the current folder and installs nothing:

```sh
curl -fLO https://github.com/Revengesuzuki/rsSixOnly/releases/latest/download/rssixonly-linux-x86_64
chmod +x rssixonly-linux-x86_64
sudo ./rssixonly-linux-x86_64 -- curl -4 -sS -o /dev/null https://www.google.com/
```

It ends with the finding `IPv6 address never looked up: www.google.com:443 (tcp)`. `sudo` is only there to build the private network, and `curl` runs as you.

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/how-light.webp"><img width="100%" src="docs/images/art/how-dark.webp" alt="Three steps. Your program runs normally. Then it runs without IPv4. Connections that die are listed."></picture>

Once it is installed, put `rssixonly --` in front of a command of your own:

```console
$ rssixonly -- python3 client.py
rssixonly: normal run
rssixonly: run without IPv4
...
OSError: [Errno 101] Network is unreachable

IPv6 address never looked up: api.example.com:443 (tcp)
    python3.13 client.py
    Only the A record was requested. The name does have an AAAA record.
rssixonly: 1 IPv4 dependency
```

The command runs twice, first normally and then on a network that has only IPv6. It can be written in any language, and nothing has to be rebuilt. If it fails only without IPv4 and nothing shows why, it may run again to find the reason, for example with an IPv4 address that leads nowhere.

> Linux only, on x86-64 and arm64.

## Install

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/install-light.webp"><img align="right" width="110" src="docs/images/art/install-dark.webp" alt=""></picture>

Each [release](https://github.com/Revengesuzuki/rsSixOnly/releases) has a ready program that needs no libraries, one for x86-64 and one for arm64 (`aarch64`):

```sh
sudo install -m 755 rssixonly-linux-x86_64 /usr/local/bin/rssixonly
```

To build it yourself, you need CMake 3.20 and a C++20 compiler:

```sh
cmake -S . -B build
cmake --build build
sudo cmake --install build
```

It needs Linux 5.6 or newer. The tests pass on Fedora 32 (Linux 5.6) and 45, Debian 12 and 13, AlmaLinux 9 and Ubuntu 24.04, each with its own kernel, and on arm64 with Debian 13 in an emulator and Ubuntu 24.04 on real hardware. The program builds with GCC 11 or newer and with Clang 18.

Your own internet connection does not need IPv6, only the kernel does. A machine started with `ipv6.disable=1` cannot run it.

Ubuntu 24.04 and some other systems do not let normal users create a network. The program then ends with "could not check" and "Permission denied" or "Operation not permitted". Use `sudo -E /usr/bin/env "PATH=$PATH" /usr/local/bin/rssixonly -- command`. The command itself still runs as you.

## What to run

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/use-light.webp"><img align="right" width="110" src="docs/images/art/use-dark.webp" alt=""></picture>

Give it something that reaches out or that opens a port. The command is started directly, without a shell. For a pipe or several commands, use `sh -c`:

```sh
rssixonly -- sh -c './fetch.sh | ./parse'
```

A server does not end by itself. `--for 10` ends each run after ten seconds:

```sh
rssixonly --for 10 -- ./server --port 8080
```

Ctrl-C also works. The first one ends the current run of the command, and pressing it twice in the same run ends everything without a result.

A test suite that only talks to 127.0.0.1 ends with "could not check". IPv6-only machines have 127.0.0.1 too, so there was nothing to learn. If your program also has to work where 127.0.0.1 is missing, add `--no-loopback4`. Then connections to 127.0.0.1 and ports on it count as well, and ::1 is an answer:

```sh
rssixonly --no-loopback4 -- ./run-tests.sh
```

The command does not see services on your machine, such as a database. Let it reach one by its TCP port:

```sh
rssixonly --host-port 5432 -- ./run-tests.sh
```

`rssixonly --help` lists the other options.

## Networks with NAT64

Many IPv6-only networks, those of mobile operators among them, still lead to servers that have only IPv4. Their name server makes up an IPv6 address for such a name (DNS64), and a gateway passes the connection on (NAT64). A server without IPv6 is no problem there, but an address written into the program still is. `--nat64` tells the two apart:

```console
$ rssixonly --nat64 -- ./fetch.sh
...
IPv4 address used directly: 8.8.8.8:443 (tcp)
    curl
    No DNS answer in this run contained this address.
    With NAT64: a dependency there too.
Destination has no IPv6 address: old.example.com:443 (tcp)
    curl
    The name resolves to 198.51.100.8 and has no AAAA record.
    With NAT64: no dependency there. The program used 64:ff9b::c633:6408, an address of the gateway.
rssixonly: 2 IPv4 dependencies, 1 with NAT64
```

If the runs so far found something or gave no clear answer, the command runs once more, on a network of this kind. rsSixOnly builds the network itself, so you need neither a gateway nor IPv6 of your own. If this is the only kind of network you care about, use `--nat64-only`. The second run then takes place there, and the exit code speaks about it alone.

## Networks where IPv6 is broken

Sometimes a machine has IPv6, and the packets get lost on the way. A browser notices nothing, because it turns to IPv4 after a fraction of a second. Other programs wait for two minutes, or never try IPv4 at all. `--broken-ipv6` builds such a network and shows what yours does:

```console
$ rssixonly --broken-ipv6 -- python3 client.py
...
Goes back to IPv4 late: api.example.com:443 (tcp)
    python3.13 client.py
    It tried 2001:db8:5::7 and turned to IPv4 after 137 seconds.
note: The command itself ended as in the normal run.
note: The command took 137 seconds instead of 0.1 seconds.
rssixonly: 1 connection does not cope with lost IPv6 packets
```

The command runs normally and then where both protocols are there, but no IPv6 packet arrives anywhere. A wait of 10 seconds or longer is a finding, and so is a connection that never turns to IPv4. Shorter waits are in a note. This is a separate question, so the run without IPv4 is left out.

The second run takes up to three minutes, plus twice the time of the normal one. `--for 15` ends each run after 15 seconds, which is enough to find a wait of 10. Your own machine needs no IPv6 for this. The packets get lost only inside the network that rsSixOnly makes for the command.

## Servers that answer IPv6 differently

A server can have its port open over both protocols and still turn away people with an IPv6 address. The allowlist knows only IPv4, or the code cuts the address at the first colon. `--same-answers` starts your server, asks every TCP port that it opens over IPv4 and over IPv6, and compares the answers:

```console
$ rssixonly --same-answers -- python3 server.py
rssixonly: run in which the command is asked over IPv4 and IPv6

Answers differently over IPv6: port 8080 (tcp)
    python3.13 server.py, 3 times
    The answer begins with "HTTP/1.0 200 OK" over IPv4 and "HTTP/1.0 403 Forbidden" over IPv6.
rssixonly: 1 answer differs between IPv4 and IPv6
```

The questions come from two addresses that are reserved for examples, 198.51.100.66 and 2001:db8:51:100::66, so the server takes them for another machine on the internet. They stay inside the private network. The server has to listen on all addresses and stay in the foreground. It runs once and is ended when everything has been asked.

Each port gets a GET request for `/`, unless the server speaks first, as mail servers do. Then its greeting is compared. To ask for something else, name it, as often as you like:

```sh
rssixonly --ask http://localhost:8080/login --ask http://localhost:8080/api/me -- ./server
```

Every question is asked twice over each protocol. What also changes between two answers over the same protocol, such as a clock or a counter, does not count, and neither does the address of the asker in an answer, whole or shortened. A difference has to show in three rounds. It is not always a mistake: a server can greet people with IPv6 on purpose.

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/divider-light.webp"><img width="100%" src="docs/images/art/divider-dark.webp" alt=""></picture>

## Exit codes

| Code | Meaning |
|---|---|
| 0 | outside connections or open ports were seen, and none depends on IPv4 (with `--no-loopback4` those inside the machine count too) |
| 1 | at least one IPv4 dependency |
| 2 | could not check |

With `--broken-ipv6`, 0 means that no connection waited long, and 1 that at least one did or never went back to IPv4. With `--same-answers` or `--ask`, 0 means the same answers over both protocols, and 1 at least one that differs.

## Findings

| Finding | What happened | `kind` in JSON |
|---|---|---|
| IPv4 address used directly | No DNS answer contained the address. | `address-used-directly` |
| IPv6 address never looked up | The program asked DNS for the A record only. | `ipv6-never-looked-up` |
| IPv6 address known but not tried | DNS returned both, and only IPv4 was used. | `ipv6-not-tried` |
| Listens on IPv4 only | Nothing listened on the same port over IPv6, or IPv4 was open to every network and IPv6 only on a link-local address. | `listens-on-ipv4-only` |
| Name server asked over IPv4 only | The program ignored the name server with an IPv6 address. | `name-server-over-ipv4-only` |
| 127.0.0.1 used only with another IPv4 address | The program got to 127.0.0.1 again once the machine had any IPv4 address. With `AI_ADDRCONFIG`, glibc does not return 127.0.0.1 on a machine that has no other IPv4 address. | `loopback-needs-ipv4-address` |
| 127.0.0.1 needed | Only with `--no-loopback4`. The program used 127.0.0.1 and did not do the same over IPv6, or the command worked again once 127.0.0.1 was back. | `loopback-ipv4-needed` |
| IPv4 address of this machine needed | The command failed twice without any IPv4 address and worked with one that leads nowhere. Some programs look for an address of their own and accept only IPv4. | `own-ipv4-address-needed` |
| Destination has no IPv6 address | Not your code, but the connection still dies. | `destination-without-ipv6` |
| Destination refuses IPv6 | The server accepts connections over IPv4 only. Your machine needs IPv6 of its own to see this. | `destination-refuses-ipv6` |
| Never goes back to IPv4 | Only with `--broken-ipv6`. The program tried IPv6, got no answer and did not try IPv4. | `no-ipv4-fallback` |
| Goes back to IPv4 late | Only with `--broken-ipv6`. The program waited 10 seconds or longer before it tried IPv4. | `slow-ipv4-fallback` |
| Answers differently over IPv6 | Only with `--same-answers` or `--ask`. The outcome, the status, a header or the content differed each time. | `different-answer-over-ipv6` |

A program that tries IPv6 and also IPv4 is not reported, and neither is anything on 127.0.0.1, with the exceptions in the table. A finding is a dependency, which is not always a mistake: some libraries document IPv4 as their default. `--ignore NAME` hides a destination and `--ignore :PORT` a port.

With `--nat64`, the exit code still counts every finding, and each finding in the JSON report has a field `nat64`: `true` if it is a dependency on such a network too, `false` if not, and `null` if that run did not show it. With `--broken-ipv6`, the `result` in the report is `copes`, `does-not-cope` or `could-not-check`, and with `--same-answers` or `--ask` it is `same-answers`, `different-answers` or `could-not-check`.

`--json FILE` also writes the result to a file, with all findings. An older report is replaced. Any other file that is not empty stays as it is. The terminal shows the first five of one kind for each program.

## In a workflow

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/action-light.webp"><img align="right" width="110" src="docs/images/art/action-dark.webp" alt=""></picture>

```yaml
- uses: Revengesuzuki/rsSixOnly@v3.1.0
  with:
    run: ./run-client.sh
    options: --ignore github.com
```

The permission `contents: read` is enough. The action downloads the program of its release from GitHub, checks the SHA-256 sum and keeps it in the temporary folder of the runner. If that fails, or if you name a branch or a commit instead of a version, it compiles the program there. The step fails on exit codes 1 and 2. For a second question, such as `options: --broken-ipv6 --for 15`, add a second step. Findings appear as warnings and on the summary page of the workflow run.

## How often is it wrong

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/measured-light.webp"><img align="right" width="110" src="docs/images/art/measured-dark.webp" alt=""></picture>

The last broad measurement used 65 commands: servers, clients and libraries from Debian 13, picked by a sorted list. The right answers came from plain network namespaces and were written down before rsSixOnly saw the commands. It got 63 right and raised no false alarm. It missed one dependency, a UDP port whose number changes, and gave no answer for one command that never stops trying again. The code of version 0.4.11 gave the same 65 answers, measured before its last safety fixes. [PLAN.md](PLAN.md) has the rules and the earlier rounds.

`--nat64` was measured with 134 client commands from many languages. The right answers came from a real gateway and a real DNS64 name server and were written down first. 12 of the commands reached no server in this setup, not even with IPv4. The other 122 made 170 runs, some of them with other kinds of address. `--nat64` got 168 right and gave no answer for two, and `--nat64-only` got all 170 right.

`--broken-ipv6` was measured with the same 134 commands. The right answers came from the packets on a network whose router drops IPv6. 118 of the commands use TCP, and 57 of those do not cope: 28 wait for more than ten seconds, and 29 never try IPv4. rsSixOnly got 116 of the 118 right, raised no false alarm and gave no answer for two.

`--same-answers` was measured with 86 server commands, 29 of them with a restriction or a fault put in on purpose. The right answers came from curl and nc in plain network namespaces and were written down first. 68 commands gave a clear one there. rsSixOnly got 66 of those right, raised no false alarm, missed nothing and gave no answer for two. The other 18 did not start there or gave no usable answer.

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/divider-light.webp"><img width="100%" src="docs/images/art/divider-dark.webp" alt=""></picture>

## How it works

Both runs happen in a network of their own. The kernel reports each `connect`, `bind`, `listen` and `send` call to rsSixOnly and then carries it out as usual, so Go programs that bypass the C library are covered too.

DNS questions go to your own resolver. IPv6 connections are passed on to the real destination. If your machine has no IPv6, they go to the IPv4 address of the same name, and a note says that the server itself was not checked. rsSixOnly makes no connections of its own apart from DNS questions about the names that the command looked up. With `--same-answers` and `--ask` it also connects to your server, inside the private network.

Under sudo it runs `/usr/bin/id` and `/usr/bin/getent` to find out who you are. Besides those it starts only your command. The addresses, routes, firewall and other settings of the machine stay as they are.

## Limits

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/limits-light.webp"><img align="right" width="110" src="docs/images/art/limits-dark.webp" alt=""></picture>

- It has not been tried on a machine that has IPv6 internet access, only with IPv6 servers on the same machine.
- Nobody answers a program that searches the local network with multicast or broadcast, so the connection that would follow is not seen.
- A port whose number is different in each run is not counted, because test servers and UDP clients have such ports too. A service that tells others its number through a directory is missed this way.
- UDP packets are recorded but not passed on, so HTTP/3 and similar protocols get no answer. The dependency is still found.
- Ping and other packets without TCP or UDP count only when the command fails without IPv4. The private network answers a ping itself, whether the destination exists or not.
- The network of `--nat64` uses the prefix `64:ff9b::/96`, which RFC 6052 sets aside for this. Operators can choose another one. A phone, or a computer with 464XLAT, also gets an IPv4 address of its own there. This network does not have that.
- `--broken-ipv6` looks at TCP connections only. If a program has several connections to the same port of the same server at once and one of them hangs, the others can hide that.
- `--same-answers` does not speak TLS and sends nothing but GET requests over TCP, without a login. It reads up to 256 KB of an answer, for 10 seconds at most, and asks up to 50 ports. A port that never answers takes 20 seconds. It recognizes the address of the asker in an answer, also shortened or as a number, but not something computed from it, such as a hash. That counts as a difference.
- `io_uring` is reported to the command as unavailable. 32-bit programs are noticed but not checked.
- Names come from `/etc/hosts` and DNS. mDNS and other name services are off.
- If files from the first run stop the second, let the command clean up after itself.
- Only code that runs can be checked.
- If all processes of rsSixOnly are killed with SIGKILL at once, or the machine loses power, a small folder named `/tmp/rssixonly.` plus six random characters stays behind. It holds copies of the lists of hosts and name servers. Delete it by hand when no rsSixOnly is running.

## License

<picture><source media="(prefers-color-scheme: light)" srcset="docs/images/art/license-light.webp"><img align="right" width="110" src="docs/images/art/license-dark.webp" alt=""></picture>

GPL-3.0-or-later. Keep the [NOTICE](NOTICE) file with every copy.
