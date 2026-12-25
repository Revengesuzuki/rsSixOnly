# rsSixOnly

**Which of your program's connections die when IPv4 is gone?**

Your machine has IPv4, your CI has IPv4, and so nothing tells you that a client asks only for IPv4 addresses or that a server listens on `0.0.0.0` alone. Someone on an IPv6-only network finds out instead.

Put `rssixonly --` in front of a command:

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

It works on whatever the command starts, in any language, including Go programs that bypass the C library. Nothing has to be rebuilt.

> First version, still in development. Linux only, on x86-64 and arm64. The arm64 build has passed the tests in an emulator, not yet on real hardware. It does not run on Windows or macOS.

## Findings

- **IPv4 address used directly.** The program connected to an address that no DNS answer contained.
- **IPv6 address never looked up.** It asked DNS for the A record only.
- **IPv6 address known but not tried.** DNS returned both, and only IPv4 was used.
- **Listens on IPv4 only.** A port was open on IPv4 and nothing listened on the same port over IPv6. A port that differs between the two runs gets a note instead.
- **Destination has no IPv6 address.** Not your code, but the connection still dies. `--ignore NAME` hides it.
- **Destination refuses IPv6.** The name has an IPv6 address, but the server accepts connections over IPv4 only. Your machine needs IPv6 of its own for this one.

A program that tries IPv6 and also IPv4 is not reported. A UDP socket that is connected but never used is not reported either, because programs do that to find their own address. Nothing on 127.0.0.1 is reported. Multicast and broadcast searches on the local network get a note. A finding is a dependency, which is not always a mistake: some libraries document IPv4 as their default.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | connections to other machines or open ports were seen, and none depends on IPv4 |
| 1 | at least one IPv4 dependency |
| 2 | could not check |

Expect 2 from many test suites. If every test talks to 127.0.0.1, an IPv6-only network changes nothing and there is nothing to learn. Give it a command that reaches out, or start the program itself:

```sh
rssixonly --for 10 -- ./server --port 8080
```

`--for` stops the command after that many seconds. `rssixonly --help` lists the other options.

## Services on your own machine

The command has a 127.0.0.1 of its own, so it does not see the database that runs on yours. Name the port to let it through:

```sh
rssixonly --host-port 5432 -- ./run-tests.sh
```

The port appears on 127.0.0.1, on ::1 or on both, wherever your machine answers. Only TCP is passed on.

## Build

Each [release](https://github.com/Revengesuzuki/rsSixOnly/releases) has a ready program for x86-64 and arm64 that needs no libraries. Make it executable and run it.

To build it yourself, you need CMake 3.20, a C++20 compiler and Linux 5.6 or newer with IPv6 turned on. It has been tried on 6.8.

```sh
cmake -S . -B build
cmake --build build
sudo cmake --install build
```

Creating a network needs either unprivileged user namespaces or root. If the program says it is not permitted, use `sudo -E env "PATH=$PATH" rssixonly -- command`. The command itself still runs as you.

## In a workflow

```yaml
- uses: Revengesuzuki/rsSixOnly@main
  with:
    run: ./run-client.sh
    options: --ignore github.com
```

The step fails on exit codes 1 and 2. Findings appear as warnings and in a table on the summary page of the workflow run.

## JSON

`--json FILE` writes the result to a file as well. It holds every finding, while the terminal shows the first five of one kind for each program. It is also written when the check could not run.

```json
{
  "version": "0.2.0",
  "exit_code": 1,
  "result": "dependency",
  "findings": [
    {"kind": "ipv6-never-looked-up", "target": "api.example.com:443", "protocol": "tcp", "program": "python3.13 client.py", "count": 1,
     "evidence": "Only the A record was requested. The name does have an AAAA record."}
  ],
  "unchecked": [],
  "notes": [],
  "runs": {"normal": {"exit_code": 0, "stopped": false}, "without_ipv4": {"exit_code": 1, "stopped": false}}
}
```

The kinds are `address-used-directly`, `ipv6-never-looked-up`, `ipv6-not-tried`, `listens-on-ipv4-only`, `destination-without-ipv6` and `destination-refuses-ipv6`. `result` is `no-dependency`, `dependency` or `could-not-check`.

## How it works

The command runs twice in a network of its own. The first time that network has IPv4 and IPv6, the second time only IPv6 and 127.0.0.1. The kernel reports each `connect`, `bind`, `listen` and `send` call to rsSixOnly and then carries it out as usual.

DNS questions go to your own resolver. IPv6 connections are passed on to the real destination. If your machine has no IPv6, the relay uses the IPv4 address of the same name and says so, because then it has not checked that the server answers over IPv6.

## Limits

- It has not been tried on a machine that has IPv6 internet access. The relay was tested with IPv6 servers on the same machine.
- UDP packets are recorded but not passed on, so HTTP/3 and similar protocols get no answer. The dependency is still found.
- Names are looked up through `/etc/hosts` and DNS. mDNS and other name services are off.
- `io_uring` is reported as unavailable. 32-bit programs are noticed but not checked.
- Ping and other raw packets are noticed but not checked.
- The command runs twice. If the first run leaves files behind that stop the second, let the command clean up after itself.
- Only code that runs can be checked.

## License

GPL-3.0-or-later. Keep the [NOTICE](NOTICE) file with every copy.
