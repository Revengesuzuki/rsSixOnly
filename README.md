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

> First version, still in development. Linux only: x86-64 is tested, arm64 is written but untested. It does not run on Windows or macOS.

## Findings

- **IPv4 address used directly.** The program connected to an address that no DNS answer contained.
- **IPv6 address never looked up.** It asked DNS for the A record only.
- **IPv6 address known but not tried.** DNS returned both, and only IPv4 was used.
- **Listens on IPv4 only.** A port was open on IPv4 and nothing answered on the same port over IPv6.
- **Destination has no IPv6 address.** Not your code, but the connection still dies. `--ignore NAME` hides it.

A program that tries IPv6 and also IPv4 is not reported. Neither is anything on 127.0.0.1. A finding is a dependency, which is not always a mistake: some libraries document IPv4 as their default.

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

## Build

You need CMake 3.20, a C++20 compiler and Linux 5.6 or newer with IPv6 turned on. It has been tried on 6.8.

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

The step fails on exit codes 1 and 2.

## How it works

The command runs twice in a network of its own. The first time that network has IPv4 and IPv6, the second time only IPv6 and 127.0.0.1. The kernel reports each `connect`, `bind`, `listen` and `send` call to rsSixOnly and then carries it out as usual.

DNS questions go to your own resolver. IPv6 connections are passed on to the real destination. If your machine has no IPv6, the relay uses the IPv4 address of the same name and says so, because then it has not checked that the server answers over IPv6.

## Limits

- Services on your machine's own 127.0.0.1, such as a local database, are not reachable from the command.
- UDP packets are recorded but not passed on, so HTTP/3 and similar protocols get no answer.
- Names are looked up through `/etc/hosts` and DNS. mDNS and other name services are off.
- `io_uring` is reported as unavailable. 32-bit programs are noticed but not checked.
- Only code that runs can be checked.

## License

GPL-3.0-or-later. Keep the [NOTICE](NOTICE) file with every copy.
