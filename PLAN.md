# Plan

Which of your program's connections die when IPv4 is gone?

A program can depend on IPv4 without anyone noticing, because every developer machine has it. rsSixOnly runs a command on a network that has only IPv6 and names each connection and server port that needed IPv4.

## Decisions

- **Any command, not only tests.** Most test suites talk to nothing but the machine they run on. The command can be a test suite, a script or the program itself.
- **127.0.0.1 stays.** A real IPv6-only machine still has it. `--no-loopback4` removes it, and then its use counts.
- **Two runs at least.** The first has IPv4 and shows what the command does normally. A command that is already broken there is not blamed on IPv4.
- **Another run only after a failure that nothing explains.** With `AI_ADDRCONFIG`, glibc does not return 127.0.0.1 when the machine has no other IPv4 address, and no system call shows that. This run has an IPv4 address that leads nowhere. If the command works again and uses 127.0.0.1 again, that was the reason. If it works and does not, one more run without IPv4 rules out chance, and the missing address is the finding.
- **Ctrl-C ends one run of the command.** That is how people stop a server. A second one in the same run, or any other signal that ends programs, ends everything. The command gets five seconds, and what it started is cleaned up. While no command is running, the first Ctrl-C ends everything.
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
- **A port counts as open over IPv6 only if it stays open.** Some servers open it for a moment to see whether it is free, and then serve IPv4 alone. The kernel's list of sockets is read ten times a second.
- **The normal run has two name servers, one for each protocol.** The IPv6 one comes first. A program that asks only the other one depends on IPv4. The run without IPv4 has the IPv6 one alone, as an IPv6-only network does. With `--once` there is no normal run, so both are there.
- **The private link uses 2001:db8 addresses.** With fd00 addresses the C library sorted IPv4 first, so the normal run used IPv4 where a real network with both would use IPv6.
- **The resolvers of the machine are asked in turn.** The next one gets the question after a second of silence, or at once after SERVFAIL, NOTIMP, REFUSED or an empty answer from a server that does not look names up for others. Over TCP it is the same. The one that answered last is asked first.
- **127.0.1.1 stays the address of the machine's own name** if `/etc/hosts` says so. Debian and Ubuntu do.
- **Ping and other raw packets count only when the command fails without them**, like multicast.
- **TCP to 255.255.255.255 is a finding.** `inet_addr` returns that address when it is given an IPv6 one.
- **UDP is not passed on.** In the measurements below no dependency was missed because of it.
- **The action compiles from `main` and downloads from a version tag.** The download is checked against `release.sha256`, and a failed check falls back to compiling.
- **The private link has a broadcast address**, as real networks do. Programs ask the machine for it and search there.
- **A port on a broadcast address counts**, like one on a multicast address.
- **A search that nobody answers is no clear answer**, not even over IPv6. The interesting part, the connection to what was found, never happens here.
- **A link-local address is not enough next to 0.0.0.0.** Other networks reach such a server over IPv4 and not over IPv6, so it is a finding. A server that chose one IPv4 address of the machine, as servers for the local network do, gets a note instead.
- **A command that only asks the name server gets "could not check".** The reason is below, under "Tried for 0.4.2".
- **NAT64 is a run of its own, on request.** It answers another question than the run without IPv4, and most people need only one of the two. It is left out if the runs before found nothing, because what works without any IPv4 works with a gateway as well.
- **A finding counts with NAT64 if the same place comes up again in that run**, whatever the kind. A program that uses only the first address fails for a name without an AAAA record in both networks, for two different reasons, and the report gives both.
- **The gateway drops private addresses**, as RFC 6052 demands for its prefix. The blocks for examples pass, because the tests need them and no real network has them.
- **`--broken-ipv6` is a question of its own.** Its two runs are the normal one and one where IPv6 is there but its packets get lost. The run without IPv4 is left out, because a program can be good at one and bad at the other, and an exit code can speak about only one of the two.
- **The packets get lost one step away from the program**, in the outer network namespace of rsSixOnly. A route that throws them away inside the namespace of the command would answer `connect` with an error at once, and that is the harmless case. The name servers still answer over IPv6, so the lookup is not what takes the time.
- **Waiting 10 seconds is a finding.** RFC 8305 recommends 250 milliseconds, but many programs try the next address after a timeout of 3 or 5 seconds that somebody chose. The limit is there for those that leave it to the system, which takes about two minutes. Shorter waits are in a note, with their length.
- **A connection given up within two seconds is no finding if the command works.** The next attempt may take that long by RFC 8305, and the program may have ended for another reason.
- **A name without an IPv4 address is not the fault of the program.** There is nothing to go back to.
- **`--same-answers` is a question of its own**, like `--broken-ipv6`, and for the same reason.
- **An answer that does not end is read for 10 seconds from its first byte**, or up to 256 KB. Only what all four answers have is compared then, because an address of another length moves the place where the reading stops.
- **Silence over both protocols is enough.** A port that says nothing is asked twice, which takes 20 seconds, and not 24 times.
- **HTTP says where an answer ends**, if only by closing the connection. A pause ends an answer only if it is something else.
- **Shortened addresses are recognized by how they look.** They begin with 198.51.100 or 2001:db8, which no real network has. Asking from two addresses of each kind would also unmask hashes, but then an allowlist with a single address would look like chance.
- **No answer is an answer.** If nothing left the machine, or part of the run could not be watched, the exit code is 2.

## What gets reported

| Finding | Evidence |
|---|---|
| IPv4 address used directly | no DNS answer contained the address |
| IPv6 address never looked up | only the A record was requested |
| IPv6 address known but not tried | the AAAA answer and the IPv4 address that was used |
| Listens on IPv4 only | the bound address, and no IPv6 listener on that port |
| Name server asked over IPv4 only | questions to the IPv4 name server and none to the IPv6 one |
| 127.0.0.1 used only with another IPv4 address | used in the normal run and the third one, not in the second |
| 127.0.0.1 needed | with `--no-loopback4`: used and not replaced by ::1, or the command works again with it |
| IPv4 address of this machine needed | fails in both runs without an address, works in the normal run and the one with an address that leads nowhere |
| Destination refuses IPv6 | the server refused IPv6 and accepted IPv4 |
| Destination has no IPv6 address | the name has an A record and no AAAA record |
| Never goes back to IPv4 | with `--broken-ipv6`: a TCP attempt over IPv6 and none over IPv4 after it |
| Goes back to IPv4 late | with `--broken-ipv6`: 10 seconds or more between the two |
| Answers differently over IPv6 | with `--same-answers`: the same difference in three rounds of four answers |

## Parts

| File | Job |
|---|---|
| `sandbox` | the two network namespaces and the seccomp filter |
| `netlink` | interfaces, addresses and routes |
| `observer` | turns kernel notifications into events |
| `ports` | reads which ports are open |
| `relay` | answers DNS, passes TCP on to the real destination |
| `judge` | decides what counts, without touching the system |
| `asker` | asks the servers of the command over both protocols |
| `same` | compares the answers, without touching the system |

## State on 1 January 2027, version 3.1.0

Working: all runs, the relay for TCP and DNS, all thirteen findings, `--nat64`, `--broken-ipv6`, `--same-answers`, `--ask`, `--host-port`, `--json`, the workflow summary, the action, unit and end-to-end tests. The end-to-end tests pass on the kernels listed under "Tried for 3.1.0" and on arm64, both on real machines of GitHub and in an emulator, as root and as a normal user, with the dynamic and the static program. As root they also use servers with real IPv6 addresses in a network of their own.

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
| 0.3.0 | Clients not used before | 205 | 0 | 4 |
| 0.3.0 | Servers not used before | 181 | 0 | 1 |
| 0.3.0 | Test suites not used before | 43 | 0 | 0 |
| 0.4.0 | Clients and libraries not used before | 62 | 0 | 0 |
| 0.4.0 | Servers not used before | 32 | 1 | 0 |
| 0.4.2 | Servers not used before, most of them for the local network | 48 | 0 | 0 |
| 0.4.2 | Clients not used before, most of them for the local network | 15 | 0 | 1 |
| 0.4.3 | Servers with link-local addresses, some of them used before | 57 | 2 | 0 |
| 0.4.4 | Commands that use 127.0.0.1, with `--no-loopback4` | 76 | 0 | 0, but 51 without an answer |
| 0.4.5 | New commands with `--no-loopback4` | 129 | 0 | 1, and 2 without an answer |
| 0.4.5 | New servers for other machines | 47 | 0 | 0, but 1 without an answer |
| 0.4.6 | Servers, clients and libraries from a sorted list | 65 | 0 | 1, and 1 without an answer |
| 1.0.0 | Clients with `--nat64`, 170 runs | 122 | 0 | 0, but 2 without an answer |
| 2.0.0 | Clients with `--broken-ipv6` | 118 | 0 | 0, but 2 without an answer |
| 3.0.0 | Servers with `--same-answers` | 68 | 0 | 0, but 2 without an answer |

The numbers show what the round found before its fixes. The third round started with the program as it was in 0.2.0. The test suites, and commands that had to be corrected first, ran with later builds.

- The false alarms came from UDP sockets used to find the own address, fixed IPv4 addresses next to fixed IPv6 ones, listeners that exist only for a check at startup, random ports, addresses that cannot be bound, class E addresses and the broadcast address of the private link.
- The misses were UDP over a connected socket, a server that opens no port at all without IPv4, ports on multicast addresses and a test suite that needs IPv4 multicast.
- The misses of the third round were a program that failed on its own host name before it got to IPv4, one that read an IPv6 address as 255.255.255.255, one that sends raw packets, one that knows only name servers with an IPv4 address, and a server that opens its port over IPv6 for a moment.
- The third round also turned up a false alarm, with a command written for it: the first run used IPv4 by preference and left a file behind, and the second run had nothing left to do.
- One server ended the whole process group and the report with it.
- All of these are fixed and have a test.
- 9 of the 122 servers did not start in the emulated machine, and neither did 2 from the first round. They say nothing. Nor do 8 of the 94 clients, which made no connection in this setup.
- In the third round 10 clients made no connection, and 24 servers did not start or opened a port on 127.0.0.1 only.
- After the fixes, all 205 clients, the 157 servers that had started and the 16 servers that the second round had left out were run again with 0.3.0. Nothing new came up.

#### Fourth round: the rules, written before the measurement

Selection:

- The packages come from Ubuntu 24.04. Programs: the sections net, web, mail and comm, without documentation, data, plugins and libraries. That is 2953 packages. Libraries: Python, Ruby, Node and Perl packages with the word "client" in the description. That is 364.
- Every package whose name came up in the work on an earlier round is out: 526 programs and 73 libraries.
- The rest is sorted by the SHA-256 of the package name and taken from the top, until there are 40 clients, 40 servers and 30 libraries.
- A package is skipped if it opens no connection and no port, or needs a display, special hardware, an account, a cluster, a database server or a kernel module.

Measurement:

- The program is the released file of version 0.4.0. The first answer to a working command counts.
- The answer to compare with comes from plain network namespaces, one with IPv4 and IPv6 and one with IPv6 only. A server outside logs who arrives over which protocol, and connections from outside show which ports can be reached.
- A command that does not work in the plain network with both protocols is corrected or left out. Nobody looks at the answer of rsSixOnly for that. The number left out is reported.

What counts:

- False alarm: rsSixOnly reports a dependency, and the plain IPv6-only network has the same connection or the same port over IPv6.
- Miss: rsSixOnly reports no dependency, and the plain IPv6-only network does not have it.
- No answer: rsSixOnly says "could not check" about a command that works in the plain network. These are counted on their own.

The goal is no false alarm, at most one miss in 50 commands and no answer for at most one in 20.

#### Fourth round: the result

112 commands were written, 42 instead of 40 for the clients. 18 of them did not work in the plain network and were left out, after up to two corrections: 7 clients, 3 libraries and 8 servers. That leaves 94.

| Answer | Commands |
|---|---|
| Right | 88 |
| False alarm | 1 |
| Miss | 0 |
| No answer | 5 |

Two of the three goals were missed: there was a false alarm, and 5 of 94 is a little more than one in 20.

- The false alarm was a server for the local network. It opens its port on the link-local address only, and rsSixOnly did not count that address. Fixed in 0.4.1 with a test, and the same server was run again.
- Three commands without an answer ask nothing but the name server. A failed lookup looks the same, so the answer stays "could not check". The text said that no connection was opened, which was wrong. It now names the name server.
- One command without an answer used an address from a block for documentation, which the test network has and real networks do not.
- For the last one the test server cut the connection during the run without IPv4. The same command got the right answer in a second try.
- One server was right only at second sight: the port that was compared is open over IPv6, but rsSixOnly had named another one, and that one is on IPv4 multicast only.

#### Fifth round: the rules, written before the measurement

The fourth round led to a new rule for link-local addresses, and only 18 servers had been tried with it. This round is mostly about programs for the local network: servers and clients that search or answer with multicast or broadcast, network games, clusters, sound over the network, DHCP, TFTP and PTP.

Selection:

- The packages come from Ubuntu 24.04, from all sections except net, web, mail and comm, which the fourth round used up in part. Names that came up in an earlier round are out, as far as the notes of those rounds show.
- Two lists, each sorted by the SHA-256 of the package name: 280 packages whose description has a word such as multicast, UPnP, DHCP, multiplayer or cluster, and 1390 others that mention a server or daemon. The first list is read to the end. From the second come the first 190 after libraries and language modules are taken out.
- A package is skipped if it opens no connection and no port, or needs a display, special hardware, an account or a kernel module.

Measurement:

- The program is the released file of version 0.4.2. The first answer to a working command counts.
- The right answer of every command is written down before rsSixOnly sees the command. It comes from plain network namespaces, one with IPv4 and IPv6 and one with IPv6 only. Two machines look at the server: one on the same link and one behind a router. The packets that leave the server are recorded.
- A command that does not work in the plain network with both protocols is corrected or left out, and the number left out is reported.

The right answer:

- Dependency: over IPv4 a port can be reached, or a connection is made, and in the IPv6-only network not. A server on 0.0.0.0 that only its own link can reach over IPv6 belongs here too.
- Note: the program chose one IPv4 address of the machine and a link-local IPv6 address, or it searches over IPv4 multicast or broadcast only and does not fail without it. The report has to mention it.
- No dependency: everything else.

False alarm, miss and no answer mean the same as in the fourth round. A note that is missing counts as a miss. The goal is the same: no false alarm, at most one miss in 50 commands and no answer for at most one in 20.

#### Fifth round: the result

79 commands were written. 16 of them were left out after up to two corrections: most did not work in the plain network, two need hardware, one opened its port on 127.0.0.1 only and one opened none of its own. That leaves 63, and 49 of those come from the first list.

| Answer | Commands |
|---|---|
| Right | 61 |
| False alarm | 0 |
| Miss | 1 |
| No answer | 1 |

All goals were met.

- Three of the answers written down beforehand were wrong. The lab looked at the open ports at the end, and three clients had closed theirs by then: an mDNS client on port 5353, a DHCP client on port 68 and a PTP client on ports 319 and 320. rsSixOnly reported these ports. The lab was changed to look while the command runs, and the short commands were recorded again. The ports are there, over IPv4 only, so the table counts the three as right. With the first record they would be false alarms.
- The miss was a search for measuring instruments. It asks the machine for its broadcast address. The private link had none, so the program got the address of the machine itself, and the report did not mention the search. The answer was "could not check".
- The command without an answer searches with IPv6 multicast only. The answer stays "could not check", but the text said that no connection was opened beyond this machine. Now it says what happened.
- A test for the new broadcast address showed that a port on that address alone would have been missed. Such ports now count.
- The rule for link-local addresses never came up. No program in this round opens a port over IPv6 on a link-local address alone.

All of this is fixed in 0.4.3 and has a test. All 63 commands were run again with it: 62 right, and the IPv6 search without an answer.

#### Sixth round: servers on link-local addresses

The rule for link-local addresses never came up in the fifth round, so this one looks for it. The rules for the right answer are the same as in the fifth round.

- The programs come from Debian 13 and run on its own kernel. They were picked by hand: servers that can be told which address or interface to use, and servers for DHCP, routing and media in the local network. Which ones an earlier round had used was not recorded, so some may repeat.
- 60 commands were written. Three were left out: two could not be installed next to the others, one did not start in the plain network.
- The right answers were written down from the plain networks before rsSixOnly saw the commands. It was version 0.4.3, built from the source on Debian 13.

| Kind of command | Commands |
|---|---|
| IPv4 on every address, IPv6 on the link-local one only | 26 |
| Link-local address only, or next to 127.0.0.1 | 9 |
| One chosen IPv4 address, IPv6 on the link-local one only | 2 |
| Everything else, for example "use this interface" | 20 |

| Answer | Commands |
|---|---|
| Right | 54 |
| False alarm | 2 |
| Miss | 0 |
| No answer | 1 |

The goal of no false alarm was missed. All 26 dependencies of the first kind were found, so the rule itself works with real programs. The three wrong ones had other reasons:

- One server holds a UDP port on 127.0.0.1 and then asks for the same port on every address. The kernel refuses that, but rsSixOnly sees the call and not its result. It now looks at the list of sockets for this case.
- Two commands use the same small web server. It asks DNS for the name of its link-local address before it listens. The resolver of that machine gave no answer to such a question within 15 seconds, so the port was not open when the run ended. rsSixOnly now answers questions about link-local addresses and the private link itself, as RFC 6303 asks resolvers to do.
- One of these two takes the first address of the machine, which is a link-local one without IPv4. The report did not say so. Now it does, and it is a finding if the program was on 0.0.0.0 in the normal run.

All 57 commands were run again with the fixed program: 57 right. These are the commands that led to the fixes, so this shows that they work and says nothing about new programs.

Known limit: a server that opens every IPv4 address of the machine one by one looks like a server with one chosen address. It gets the note, not a finding.

#### Seventh round: `--no-loopback4`, the rules and the right answers, written before the measurement

No round has measured this option. It takes away 127.0.0.1 in the second run, so it answers the question for a machine without any IPv4 address.

- The programs come from Debian 13 and run on its own kernel. They were picked by hand and may have been used in earlier rounds, but never with this option. 30 commands start a server that keeps running, and 50 do something and end, most of them with a server and a client on the same machine.
- The first answer comes from plain network namespaces: one with IPv4, IPv6 and both loopback addresses, and one with IPv6 and ::1 only. `ss` lists the ports that are open.
- 4 of the 80 were left out, one before it ran and three because they did not work with IPv4 either, after one correction. That leaves 76.
- The program is version 0.4.4. The first answer to a command counts.
- The names stay out of this file. The SHA-256 of the full list with commands and answers is `ec014f5e6f0680092c64ea94e88d126a9617f4a12a71548e264058de3dac4564`.

The right answer:

- Dependency: the command works in the first network and fails in the second, or it opens a port in the first that cannot be reached in the second over ::1 or another IPv6 address.
- No dependency: everything else, also if the command uses ::1 only. With this option that is what it was asked about.

False alarm, miss and no answer mean the same as before. The goal is the same as well: no false alarm, at most one miss in 50 commands and no answer for at most one in 20.

| Commands | What they do | Right answer |
|---|---|---|
| s02, s07, s08, s11, s13, s15, s19, s20, s22 to s25, s28 | servers that open their port on 127.0.0.1 only, by default or because they are told to | dependency |
| s01, s03, s06, s14, s18 | servers told to use 127.0.0.1 and ::1, which stop when one of them is missing | dependency |
| s16 | a server with one port on 0.0.0.0 only | dependency |
| s21 | a web server on all addresses with a control port on 127.0.0.1 | dependency |
| s04, s05, s17, s26, s27 | servers on 127.0.0.1 and ::1 that go on with one of them | no dependency |
| s09, s10, s12 | servers on localhost that take ::1 | no dependency |
| s30 | a server on all addresses | no dependency |
| c01, c05, c09, c34 | clients that connect to 127.0.0.1 | dependency |
| c02, c10, c14, c38, c43, c45 | clients that connect to localhost, where the client or its server knows IPv4 only | dependency |
| c17, c27, c31, c35, c48 | small programs that listen on 127.0.0.1 and connect to it, or do so inside a library | dependency |
| c18 to c24 | test suites of a language's own network modules | dependency |
| c03, c04, c06 to c08, c12, c13, c15, c16, c32, c33, c37, c40, c41, c44, c47, c49, c50 | clients that connect to localhost, and servers that have IPv6 as well | no dependency |
| c25, c26, c28 to c30, c36, c42 | small programs that listen on localhost and connect to it | no dependency |

That makes 42 with a dependency and 34 without.

#### Seventh round: the result

| Answer of 0.4.4 | Commands |
|---|---|
| Right | 25 |
| False alarm | 0 |
| Miss | 0 |
| No answer | 51 |

The option was close to useless. 0.4.4 took 127.0.0.1 away but never looked at what the command did there:

- When a command failed, the report said that nothing was seen that explains it, although the connection to 127.0.0.1 was in the record. That was 31 commands.
- When a command went on with ::1, the report said that it "only talked to this machine itself, which works without IPv4 as well", or that it opened nothing beyond this machine. With this option that is the question, not the answer. That was 18 commands.
- Two test suites hang without 127.0.0.1 and ran into the time limit of the measurement.

Two misses came up outside the table, each shown by a test that failed first:

- A client that knows 127.0.0.1 only, in a command that ends without an error, passed as fine.
- A server that opens one port over IPv4 only when the machine has an IPv4 address, and another port in any case, passed as fine. This happens without the option too. One program in the table does it. Its answer was right only because of a second dependency.

What 0.4.5 does:

- Connections to 127.0.0.1 and ports on it count with `--no-loopback4`, unless the program does the same over IPv6. A connection to a port where nobody ever answered does not count.
- If the command fails and nothing explains it, it runs once more with 127.0.0.1. If it works then, 127.0.0.1 was the reason, and the report names the programs that used it.
- A TCP port that a program opened by number in the normal run and never tried to open without IPv4 is a finding. It does not count if the command ended differently, if the port was open for less than two seconds of a run that was stopped, or if the program opened another number instead.

The 76 commands were run again with 0.4.5: 75 right, one without an answer. That one is a database that was still setting itself up when the nine seconds were over. With 20 seconds the answer is right. As before, this shows that the fixes work and says nothing about new programs.

As a check for false alarms from the new rules, 0.4.5 also ran the 76 commands without the option and the 57 commands of the sixth round. There was no false alarm. In the first set 11 commands got a finding, and every one is in the plain networks: a port on 0.0.0.0 alone, a failure without IPv4, or an address on the internet. The second set got the 57 right answers again; one server had been removed by another package in between and was put back for that.

#### Eighth round: new programs for `--no-loopback4` and for the port that disappears, the rules and the right answers, written before the measurement

The seventh round led to the rules of 0.4.5, so its second result proves little. This round uses programs that had no part in it. It has two halves:

- With `--no-loopback4`: 72 commands that start a server and 58 that do something and end.
- Without the option: 48 commands that start a server for other machines, many of them with several ports. They test the rule for a TCP port that a program opens in the normal run and never tries to open without IPv4.

How:

- The programs come from Debian 13 and run on its own kernel. They were picked by hand. None of them is in the list of the seventh round. Programming languages appear again, with other libraries. Some of the servers of the second half may have been used in the first six rounds.
- The right answers come from plain network namespaces. All of them have IPv6 and ::1. The normal one also has IPv4 and 127.0.0.1. For the first half the other one has no IPv4 address at all, for the second half it has 127.0.0.1. Each open port gets a connection over each address.
- 32 commands had to be corrected, up to three times, because they did not work with IPv4. Two were left out after that. That leaves 129 with the option and 47 without.
- The program is version 0.4.5 as released. The first answer to a command counts. Servers get 15 seconds in each run.
- The SHA-256 of the full list with commands and answers is `564a10c902c3b89d179f5de52368eac5e4a2e8482336406337488755bb4d149e`.

What is a dependency, a false alarm, a miss or no answer, and the goal, are as in the seventh round. A UDP port counts as reachable if it is open on an address of that protocol. As in the fifth round, a note is enough if a program opens a port on one IPv4 address of the machine that it chose (r25).

| Commands | What they do | Right answer |
|---|---|---|
| p01, p06, p09, p10, p18, p21, p23, p24, p26 to p28, p34, p37, p38, p47, p50 to p52, p55, p56, p59, p60, p67, p68, p70 | servers on 127.0.0.1 only, by default or because they are told to | dependency |
| p03, p11, p12, p25, p36, p39, p41, p57, p58, p65, p69 | servers on localhost that take 127.0.0.1 | dependency |
| p04, p05, p08, p13 to p16, p20, p42, p45, p48, p61, p63, p64, p66 | servers on 127.0.0.1 and ::1 that stop or open nothing when one of them is missing | dependency |
| p31, p46 | servers with several ports, some on 127.0.0.1 only | dependency |
| p49 | a server with a TCP port on both and a UDP port on 0.0.0.0 | dependency |
| p02, p07, p17, p19, p22, p29, p30, p32, p33, p35, p40, p43, p44, p53, p54, p62, p71, p72 | servers on localhost or on both addresses that go on with ::1 | no dependency |
| q02, q09, q11, q13, q16, q36, q55 | clients that connect to 127.0.0.1 | dependency |
| q20, q43 to q46, q53, q54, q58 | clients that connect to localhost, where the client or its server knows IPv4 only | dependency |
| q23, q25 to q27, q29, q30, q32, q34, q35, q37, q39, q40 | small programs and test helpers that listen on IPv4 and connect to it | dependency |
| q21, q22, q49 | test suites of network libraries | dependency |
| q50, q51 | the same | no dependency |
| q01, q03 to q08, q10, q12, q14, q15, q17 to q19, q47, q48, q56 | clients that connect to localhost, and servers that have IPv6 as well | no dependency |
| q24, q28, q31, q33, q38, q41, q42, q57 | small programs that listen on localhost and connect to it | no dependency |
| r11, r23, r32, r34 | servers with a TCP port on 0.0.0.0 only | dependency |
| r05, r43 | servers that stop without IPv4 | dependency |
| r16, r25, r39, r40 | servers with a UDP port on IPv4 only | dependency |
| r01 to r04, r06 to r10, r12 to r15, r17 to r22, r24, r26 to r31, r33, r35 to r38, r42, r44 to r48 | servers that can be reached over both | no dependency |

That makes 84 with a dependency and 45 without in the first half, 10 and 37 in the second.

#### Eighth round: the result

| Answer of 0.4.5 | With the option | Without |
|---|---|---|
| Right | 126 | 46 |
| False alarm | 0 | 0 |
| Miss | 1 | 0 |
| No answer | 2 | 1 |

All goals were met.

- The miss is p63. This server gives up when 127.0.0.1 is missing, and it ends with exit code 0. 0.4.5 took that for a command that worked.
- The server without an answer is r05. It looks for an IPv4 address of its own and ends with an error if there is none. 0.4.5 saw that it works again with an address that leads nowhere, and still said "could not check".
- The other two without an answer are q50 and q51. These test suites use no network that rsSixOnly can see. The answer stays "could not check".
- For three commands that needed the run with 127.0.0.1, an extra line in the report named a UDP connection that only sorts addresses.

The rule for a port that disappears never fired in this round, because no program does what it is for. It gave no false alarm either. The danger is a server that opens a port late, when the run is stopped before that. So 12 of the servers without the option ran with the fixed program for 3, 4, 5, 6, 7, 8, 10 and 12 seconds instead of 15. In 96 answers there was no false alarm. 63 were right, and 33 said "could not check", because a port was not open in time.

What 0.4.6 does:

- A server that is still running when the normal run is stopped, and ends by itself in less than half that time without IPv4, has failed, whatever its exit code says.
- If a command fails without IPv4 and works with an address that leads nowhere, it runs once more without IPv4. If it fails again, the missing address is a finding.
- The UDP connections that sort addresses are named only if there is nothing else.

Each of these has a test that failed before. The 176 commands were run again: 174 right, and the two test suites without an answer. The run was made with a build from before the change to the UDP lines. The 19 commands that make the extra runs were repeated with the released file.

#### Ninth round: programs taken from a sorted list, the rules, written before the first run

The programs of the seventh and eighth round were picked by hand. This time a list decides, as in the fourth round.

Selection:

- The packages come from Debian 13, from what `apt-cache dumpavail` prints. Three lists: 374 with the word server, daemon or proxy in the short description, 209 with client, downloader, scanner, checker, tester, query or fetch, both from the sections net, web, mail and comm, and 474 Python, Perl, Ruby and JavaScript packages with client or server.
- Packages for documentation, data, development and plugins are out. So is every package of the seventh and eighth round, with all that share the first part of its name. What the first six rounds used is not known by name any more, so some may repeat.
- Each list is sorted by the SHA-256 of the package name and read from the top until there are 30 servers, 20 clients and 15 libraries, or 150 names have been read.
- A package is skipped if it opens no connection and no port, or needs a display, special hardware, an account, a cluster, a database server, a kernel module or a domain of its own. A package that only belongs to one that was taken is skipped too.
- One command for each package. Nobody looks at the answer of rsSixOnly before the right answers are written down.
- The SHA-256 of the three lists: `7bb86d9fa511508fa436a8846c21218708ea7cba9bb4fbac73f0490e556fb305` (servers), `74d430797f38e21e35e019c31285a9a21adb0e822326250ba82a6a8e1f1a2e4c` (clients), `6b240e08bbe0444ffa45bf711e54596d040bfb26ab72d1122ac3c7df96ea98dd` (libraries).

Measurement:

- The right answers come from plain network namespaces. The machine under test has IPv4 and IPv6 in one and only IPv6 and 127.0.0.1 in the other. A second machine next to it has a name server and servers that answer over both, logs who arrives and tries the ports that the first one opens.
- rsSixOnly runs in the network with both, so its relay reaches these servers over real IPv6. A server that opens ports on 127.0.0.1 or ::1 only is measured with `--no-loopback4`, and its right answer comes from a network without 127.0.0.1.
- A command that does not work with both protocols is corrected, at most two times, or left out. The number left out is reported.
- The program is version 0.4.6 as released. The first answer to a command counts. Servers get 15 seconds in each run.

What is a dependency, a false alarm, a miss or no answer is as in the eighth round. The goal is the same: no false alarm, at most one miss in 50 commands and no answer for at most one in 20.

#### Ninth round: the right answers, written before rsSixOnly saw the commands

- The lists were read down to number 63 (servers), 90 (clients) and 44 (libraries). 70 commands were written. Five were left out: two servers and three clients that did not start or made no connection, after up to two corrections. A few needed a third one, because a measurement had disturbed another. That leaves 30 servers, 20 clients and 15 libraries.
- s24 is a client that the word "server" put into the first list. s17 and s28 open their ports on 127.0.0.1 or ::1 only and are measured with `--no-loopback4`.
- The SHA-256 of the commands and answers is `ff85ce3fe556c1e59ecafa9a5f9671cf2a22f9beae379a07c0d0ddfc1f2eac3c`.

| Commands | What they do | Right answer |
|---|---|---|
| s01, s09, s10, s12, s15, s18, s20, s22, s25, s31, s32, l06, l07, l09 | servers with a TCP port on 0.0.0.0 only, by default or because they are told to | dependency |
| s08, s23 | servers with a UDP port on 0.0.0.0 only | dependency |
| s16 | a server with a UDP port on 0.0.0.0 that gets a new number each time, and a directory of ports over both | dependency |
| s17, s28 | servers on 127.0.0.1, one of them on ::1 as well, that stop without 127.0.0.1 | dependency |
| s02, s05 to s07, s11, s13, s14, s21, s26, s27, s29, s30, l15 | servers that can be reached over both | no dependency |
| s04, l08 | servers that open their port over IPv4 if there is IPv4 and over IPv6 if not | no dependency |
| c05, c13 | scanners that are given an IPv4 address | dependency |
| c03, c08 to c11, c14, c16, l04, l05, l13 | clients that look up a name and know IPv4 only | dependency |
| s24, c01, c02, c06, c07, c12, c15, c17, c18, c20, c22, c23, l01 to l03, l10 to l12, l14 | clients that reach the same name over IPv6 | no dependency |

That makes 31 with a dependency and 34 without.

#### Ninth round: the result

| Answer of 0.4.6 | Commands |
|---|---|
| Right | 63 |
| False alarm | 0 |
| Miss | 1 |
| No answer | 1 |

All goals were met.

- The miss is s16. It serves over UDP on a port without a fixed number and tells a directory which one it got. rsSixOnly does not count ports that change. A client that sends UDP looks the same, so this stays and is in the README.
- The command without an answer is c10. Without IPv4 it tries again every ten seconds for ever, and the time limit of the measurement ended it after five minutes.
- One finding had the wrong name. Two names had the same address, and the report took the first one of the alphabet. 0.4.7 lists the others as well.

The 65 commands were run again with the released file of 0.4.7. The answers were the same.

On 27 December they ran once more, on a machine set up from scratch, with 0.4.7, 0.4.8 and 0.4.9. All three gave the same answers: 63 right, s16 missed, c10 without an answer. Between 0.4.7 and 0.4.8 the report changed for one command. c13 is a scanner with threads, and 0.4.8 listed one of its connections under a process number, because it can look at a program whose first thread has ended but could not read its name. 0.4.9 reads the name.

#### Tenth round: name servers that are silent, refuse or are slow, the rules and the right answers, written before the measurement

0.4.9 changed how the resolvers of the machine are asked. The test for it uses a program written for that purpose. This round uses real ones: 21 commands, each on 20 machines that differ in `/etc/resolv.conf` only.

- The commands use 15 implementations of a DNS client: the C library of most distributions, a small one for static programs, those of Go, Node.js, Python, Perl, Ruby and Erlang, and seven tools and libraries for asynchronous lookups. Each command looks up one name and connects to its port 80. n02, n03, n07 and n14 know IPv4 only. They were picked by hand, and some have been used in earlier rounds.
- The right answers come from plain network namespaces, one with IPv4 and IPv6 and one with IPv6 and 127.0.0.1. Every command ran twice in both on each of the 20 machines. Three commands were corrected before that, because they read their own output wrongly.
- With a name server that answers, the 17 other commands work without IPv4 and these four do not. That is the right answer on all machines. What a sick name server does to a program is no IPv4 dependency.
- If a command does not work with both protocols on a machine, "could not check" is right as well. That is so for 66 of the 420 combinations. Six more worked once and failed once, because the program picks a name server at random or waits just long enough. For them both answers are right too.
- rsSixOnly runs on the machine with both protocols, on Linux 6.18. The program is version 0.4.9. The first answer counts. Before this was written it had seen one command on the machine with one good name server, to try the setup.
- The SHA-256 of commands, machines and answers, one file after the other, is `077fb2bcfc29441a78862a521f02f9111e735fd57b13811f54cc970ddf4119ec`.

The goal: no false alarm, no miss, and "could not check" only where it is right.

| Machine | Name servers, in this order | Commands that fail there with both protocols |
|---|---|---|
| r00 | one that answers | none |
| r01 | silent, good | none, n19 sometimes |
| r02 | refuses, good | n06, n07, n11, n13, n14, n17, n20, n15 sometimes |
| r03 | SERVFAIL, good | the same, and n19 sometimes |
| r04 | answers after 3 seconds, good | none |
| r05 | answers after 3 seconds | n09, n19 |
| r06 | answers after 7 seconds, good | none |
| r07 | answers after 7 seconds | n04 to n07, n09, n13 to n16, n19, n20 |
| r08 | silent, SERVFAIL, good | n06, n07, n11, n13, n14, n17, n20 |
| r09 | closed port, good | none |
| r10 | an address without a machine, good | none |
| r11 | an empty answer, good | n06 to n11, n13 to n15, n17 to n20 |
| r12 | answers the A question and is silent about AAAA, good | none |
| r13 | answers the A question and says SERVFAIL about AAAA, good | n06, n11, n13, n17, n20 |
| r14 | silent, good, with `options timeout:1 attempts:1` | none |
| r15 | silent, good, with `options rotate` | none, n19 sometimes |
| r16 | refuses, good, with `options use-vc` (DNS over TCP) | n01 to n03, n06, n07, n11 to n14, n17, n20 |
| r17 | silent, good, with `options use-vc` | none |
| r18 | good, on a link-local address (`fe80::53%eth0`) | n16, n18, n19 |
| r19 | silent, good, both on IPv4 addresses | none, n19 sometimes |

#### Tenth round: the result

The first run does not count. The bridge of the lab changed its hardware address whenever a machine came or went, and a few packets in a hundred were lost. With that repaired, the right answers were measured again, still in plain namespaces, and rsSixOnly ran again. By then it had seen the commands once. The new right answers differ from the table above in 12 combinations, all of them about whether a command works there at all: n06 and n07 work on r07, n19 works on r01, r03, r15 and r19, n15 works sometimes on r08, r11, r13 and r16 and always on r02, and n04 works sometimes on r11. That leaves 63 combinations that fail and 6 that vary. The SHA-256 is now `f4095247d58e13fab7d45529f048e7b1dd0126ec1d56874f7e25509d9cf3f51f`.

| Machine with both protocols | 0.4.9 | with the fixes below |
|---|---|---|
| Right | 374 | 420 |
| False alarm | 18 | 0 |
| Miss | 0 | 0 |
| No answer although the command works there | 28 | 0 |

0.4.9 did what it was changed for. Over UDP, a name server that is silent, refuses, says SERVFAIL, has a closed port or does not exist cost no answer to 20 of the 21 commands. The rest led to five fixes:

- **One name server without IPv4.** All 18 false alarms are n21, also on the machine with one good name server. The run without IPv4 had a second name server with an IPv4 address, which nothing could reach, and the library of n21 gave up because of it. An IPv6-only network has no such server, so the run without IPv4 no longer has one either. That a program asks nobody else shows in the normal run now. With slow servers the useless second one also cost so much time that n01, n12 and n18 failed.
- **Link-local name servers.** `nameserver fe80::1%eth0` in `/etc/resolv.conf` was skipped, and no command got an answer on such a machine (r18). Routers announce their own name server that way.
- **Empty answers.** Systems go on to the next name server after an empty answer from one that does not look names up for others. The relay passed it on (r11).
- **Refusals over TCP.** The next name server was asked only if the question came over UDP (r16).
- **Silence over TCP** costs one second instead of four, as over UDP.

The fixes were made after looking at the wrong answers, so the second column shows that they work and is no new measurement. Each of the first four has a test that fails with 0.4.9.

The commands then ran once more on machines without IPv6, where the relay takes the IPv4 address of the same name. One answer was missing: n08 on r05, with a name server that takes 3 seconds. The relay asked for the IPv4 address itself, gave up too early and held up everything else meanwhile. It now takes the address that the program has already asked for, asks once for each name otherwise, and waits up to 5 seconds if nobody is faster. After that all 420 were right on both kinds of machine.

#### Eleventh round: NAT64 and DNS64, the rules, written before the measurement

What the network of `--nat64` does was taken from three documents:

- RFC 6147 (DNS64): an AAAA record is made up from the A record if the name has none of its own, also after errors other than "no such name". Answers that hold only `::ffff:0:0/96` addresses count as empty. Aliases stay in the answer. The time to live is the shorter one of the A record and ten minutes, because the SOA record is not looked at. A question with the CD bit gets the plain answer.
- RFC 6052: the prefix is `64:ff9b::/96`, and a gateway passes nothing on to private addresses behind it.
- RFC 7050: `ipv4only.arpa` has 192.0.0.170 and 192.0.0.171, and AAAA records made from them. Programs learn the prefix that way.

The second answer comes from a network without any part of rsSixOnly: a namespace that has only IPv6, a BIND name server with `dns64`, and the gateway tayga between it and a server with one IPv4 and one IPv6 address. The server writes down who arrives.

- Which commands: 134 client commands of Ubuntu 24.04 packages, some of them short scripts, in alphabetical order, written down before the first run. They were chosen by hand from the clients that take a host name, so that many languages and libraries are among them.
- Each runs with a name that has only an IPv4 address. Every fifth one also runs with a name that has both and with the IPv4 address itself.
- First each command runs on a network with IPv4 and IPv6. If nothing arrives at the server there, the command says nothing and is left out.
- The right answer is whether anything arrives through the gateway or over IPv6 on the real network. This is written to a file before rsSixOnly runs.
- A finding with "a dependency there too" is a false alarm if something arrived, and one with "no dependency there" is a miss if nothing did. "Unknown" and "could not check" count as no answer. With `--nat64-only`, exit code 0 means that it arrives, and 1 that it does not.

#### Eleventh round: the result

186 runs of 134 commands. 16 of them, from 12 commands, brought nothing to the server on the network with both protocols: 6 because a library did not work in the test machine, the others because of their settings or the command itself. They were left out as the rules say.

| | `--nat64` | `--nat64-only` |
|---|---|---|
| right | 168 | 170 |
| false alarm | 0 | 0 |
| miss | 0 | 0 |
| no answer | 2 | 0 |

- 96 commands reach the server that has only IPv4 through the gateway, and 26 do not. Those 26 take only the first address, ask for the A record alone or open an IPv4 socket.
- One command without an answer checks a port with packets of its own. It failed without IPv4, no finding said why, and a note said that it works with NAT64. The other one opens a second connection after an answer that the server of the test does not give, so the run with NAT64 did not show that one.
- The commands ran on Linux 6.18. Nothing was measured on the network of an operator.

#### Twelfth round: `--broken-ipv6`, the rules, written before the measurement

RFC 6556 describes such a test for one application in a laboratory: drop the IPv6 packets on the way and take the time until the application is connected. RFC 8305 says how long a program should wait before it tries the next address: 250 milliseconds are recommended, and two seconds are the most.

- Which commands: the 134 of the eleventh round, with the Python that the libraries of Ubuntu are made for, each with a name that has one IPv4 and one IPv6 address.
- The right answer comes from a network without any part of rsSixOnly. A namespace with both protocols is joined to the server by a router, and the router drops all IPv6 packets to the server without an answer. A program that reads the packets on that link writes down when a TCP connection attempt leaves over IPv6 and when one leaves over IPv4. Each command gets 200 seconds.
- For each port, the wait lasts from the first IPv6 attempt to the next IPv4 attempt. "Late" is a wait of 10 seconds or longer, "never" is an IPv6 attempt with no IPv4 attempt after it, and everything else copes. The worst port counts. This is written to a file before rsSixOnly runs.
- A command that sends no TCP packet there says nothing about waiting. It is counted apart, and the only right answer is "could not check".
- Exit code 1 for a command that copes is a false alarm, and 0 for one that is late or never goes back is a miss. Exit code 2 is no answer. The wait in the report must not differ from the one on the wire by more than a second.

#### Twelfth round: the result

| | commands | right | false alarm | miss | no answer |
|---|---|---|---|---|---|
| cope with the loss | 61 | 60 | 0 | 0 | 1 |
| go back to IPv4 late | 28 | 28 | 0 | 0 | 0 |
| never go back | 29 | 28 | 0 | 0 | 1 |
| send no TCP packet | 16 | 16 | 0 | 0 | 0 |

- So 57 of the 118 commands with TCP do not cope. Most of the late ones leave the waiting to the system. Some of the 29 have a timeout of their own, given on the command line, and end with an error after it without having tried IPv4.
- One command without an answer never ends in this setup, not even in the normal run. The other one tries two ports at the same time and gives up on the second as soon as the first one works.
- The rule about one second could not be kept. The kernel itself gives up after 133 to 138 seconds, different each time, and 16 of the late waits differed from the one on the wire by more than a second, by four at most. All shorter waits were within a second.
- At first the second answer had one more command that never goes back. The script had sorted two packets of the same millisecond the wrong way round. The list of packets shows that the command copes. This was corrected after rsSixOnly had given its answer.
- The commands ran on Linux 6.18 in a network of namespaces, not on a real network with broken IPv6.

#### Thirteenth round: `--same-answers`, the design and the rules, written before the code and the measurement

A server can have its port open over both protocols and still treat people with an IPv6 address differently: an allowlist that knows IPv4 only, an address cut at the first colon, a column that is too short for it. None of the runs so far shows that, because rsSixOnly never asked the server anything.

Why this one of the three candidates: passing on UDP would help clients with HTTP/3, but they fall back to TCP, and no miss of the measurements came from it. Naming the line that makes a call needs debug information and works differently for each language. This one finds faults that the program cannot see today.

What the option does:

- The command runs once, on a network with IPv4 and IPv6. Each TCP port that other machines can reach is asked from another machine, over both. The address of that machine is 198.51.100.66 or 2001:db8:51:100::66. Both are reserved for examples, so a server that sorts addresses into public and private ones finds them in the same class.
- If the server speaks first, its greeting is the answer. Otherwise it gets a GET request for `/` with the name localhost. `--ask URL` asks for something else.
- The order is IPv4, IPv6, IPv6, IPv4. A counter, a clock, a limit on requests and several workers in turn all change the two IPv4 answers too, and what differs between answers over the same protocol does not count. A difference between the protocols has to show in three such rounds. (Since the measurement: a round without a clear result is repeated, up to six in all.)
- The address and the port of the asking machine may appear in an answer. They are taken out before the comparison, together with the length and the ETag of the content.
- Differences are looked for in the outcome (an answer, silence, a closed or a refused connection), the first line, the names and values of the headers and the content.
- The command is ended when everything has been asked.
- Exit code 1 for a difference, 0 if at least one port gave the same answers, 2 if no port could be compared or one that was given with `--ask` could not.

The measurement:

- Servers of Ubuntu 24.04 and of PyPI and npm, among them web servers, frameworks, databases, mail and file servers, and small scripts with a fault or a restriction put in on purpose. The list is written down before the first run.
- The right answer comes from a network without any part of rsSixOnly: a namespace for the server and one for a client, with the same two addresses. curl, or nc for servers that speak first, asks ten times over each protocol, taking turns. The right answer is "different" if a status, a header name or a line is in all ten answers over one protocol and in none over the other, after the addresses are taken out by hand. It is written to a file before rsSixOnly runs.
- Exit code 1 for a server with the same answers is a false alarm, 0 for one with different answers a miss, 2 no answer. A server that answers neither way there has "could not check" as its right answer.
- The goal is no false alarm and no miss. Whatever comes out is written down.

#### Thirteenth round: the result

86 commands, 29 of them with a restriction or a fault that depends on the address. The list has the SHA-256 86c924db65e1b5ac… and the right answers 48f7cbe4088e7b87…, both written before rsSixOnly saw a command. The machine was an emulated one with Linux 6.17.

| Right answer | Commands | Right | False alarm | Miss | No answer |
|---|---|---|---|---|---|
| the same answers | 47 | 46 | 0 | 0 | 1 |
| different answers | 21 | 20 | 0 | 0 | 1 |
| none in the test network | 18 | 10 | 3 | 5 | 0 |

- The last row says more about the test than about rsSixOnly. Most of these servers were not installed, were set up wrongly or needed longer than the test waited, and one sent something that curl does not take. 12 of them were corrected and ran again with new right answers and the fixes below, with 2 new ones and 3 from the points below. Of these 17, 13 were right, one differs on purpose (the next point), and 3 still had no right answer. For one of the 3, a look at the open ports confirmed the finding. The other two did not start in the test network.
- One right answer hides a mistake of the rules. A limit on requests tells everybody when it ends, and that is another second for each address. By the rules that is a difference, and rsSixOnly reported it. Nobody would call it a fault. Times that are less than an hour apart and headers about limits no longer count.
- One command without an answer was missing on the machine. The other one refuses the connection before it has read the request, and now and then its answer got lost. A round without a clear result is repeated now, up to six in all, and a difference has to show in three.
- What the 21 do differently: an allowlist that knows IPv4 only (12), an address taken apart at the dots (5), a column or a check for IPv4 addresses (2), the limit above (1), and one that writes the address in a way that rsSixOnly did not know (1). It knows that one now.

Not tried: servers that speak TLS, which are not asked, and anything with an account or a request other than GET.

#### Reading the source again for 0.4.10

Each of these was tried on a running system before and after the change.

- `options no-aaaa` in `/etc/resolv.conf` keeps the C library from asking for IPv6 addresses. The run kept that option, so a program without fault was reported. It is left out now.
- On a machine started with `ipv6.disable_ipv6=1` every new network has IPv6 switched off, and the answer was "could not check". The private network switches it on for itself.
- With a full `/tmp` the lists of name servers and hosts were empty, and nobody noticed. The program ends with a message now.
- `--ignore` and `--connect-to` compared names letter by letter, so `Example.com` never matched.
- Of the packets that a program hands over in one `sendmmsg` call, only the first 64 were looked at. The kernel takes up to 1024.

#### Audit for 0.4.11

The first round read the source, the action and the workflow again and tried 124 cases that could do damage. The program had the address and undefined behaviour sanitizers on and ran on Linux 6.18, as root and as a normal user.

- Empty, binary and huge `/etc/resolv.conf`, `/etc/hosts` and `/etc/nsswitch.conf`, up to 5 MB.
- A name server that sends rubbish, cut or repeated answers, or nothing.
- Wrong, empty and very long options, and `--json` on a directory, a link, a script and `/dev/full`.
- Commands that leave 200 processes behind, end their own process group, close all descriptors, print 50 MB, ask 10,000 questions, pass bad pointers to the kernel, unmount files or take the network apart.
- rsSixOnly itself ended by a signal at a random moment.

After each case the addresses, routes, network settings, mounts, processes, the files in `/tmp` and a folder with files of a user had to be the same as before. They were, except that one folder of rsSixOnly stays in `/tmp` after SIGKILL, which was known. A separate program gave the parsers, the judge and the reports 60,000 rounds of random input. What the round found:

- `--json ./build.sh` emptied the script. A file that is not empty and not an older report is refused now.
- Under sudo, `--json` changed the owner of a file that was there before.
- With 16,000 names the judge took 37 seconds, because it went through all connections for each one. It looks them up by address now and takes 0.05 seconds. On a million random runs the old and the new code gave the same report.
- The event loop could hand an event of a closed descriptor to a new one with the same number. A connection then counted as established too early, and the relay did not try the next address. A unit test shows it.
- Only the first line of the action's `options` was read.
- Name servers did not count towards the limit of 1024 relayed addresses.

After the fixes two more rounds found nothing.

- The second one repeated the 124 cases with the fixes, and the end-to-end tests on Linux 6.18.
- The third one repeated them with other random values and gave the parsers, the judge and the reports 200,000 more rounds of random input. The 65 commands of the ninth round ran again, and all reports were the same as with 0.4.10. Every command of the README ran on Debian 13 with a small name server and web server in place of the internet, from the build with CMake to `--json`. The steps of the action ran with a good, a damaged, a shortened and a missing download, and it compiled the program each time the file was not the right one. The systems below were part of this round too.

In the first two rounds a test program reported a leak of its own, which has nothing to do with rsSixOnly. In the first round the build with sanitizers crashed inside the sanitizer's own memory functions when 10,000 questions met a silent name server. The normal build did not, and with a smaller reserve for the sanitizer neither did the other. The cause was most likely the user-mode kernel, which allows a limited number of memory areas.

#### Small changes to the code, to see whether a test notices

A script made one small change at a time: a comparison turned round, a number raised by one, a statement left out. The changed program then had to pass the tests.

| Part | Changes tried | Noticed at first | Noticed now |
|---|---|---|---|
| Addresses, DNS, judge, report (unit tests) | 890 | 569 | in the next row |
| The same and the list of ports (unit tests) | 942 | not counted | 767 |
| Relay, run, options, sandbox, netlink, observer (end-to-end tests, one change in four) | 240 | 138 | 195 |
| The same, all changes, with the code of 0.4.8 | 1224 | see below | 774 |

Changes that do not compile are not in the table. Many of the unnoticed ones make no difference that a test could see, for example a time limit of 21 instead of 20, or a check that another one repeats. The unnoticed changes and reading the source led to these new tests: large transfers, a program with a name server of its own, the resolver of the system, the report in a file, the summary of a workflow, wrong options, the change of user under sudo, calls of 32-bit programs, binding to one address, how programs are named, the kernel's lists of sockets, `--ignore`, and leftovers in `/tmp`. Two of them failed, and 0.4.7 fixes that:

- A program that looks for its own IPv4 address with `ioctl` got "could not check". The extra run took place only after a netlink question.
- With `--no-loopback4` and `--ignore :PORT`, a command that failed because of that port was reported as "127.0.0.1 needed" all the same.

For 0.4.8 every change in the second half of the table was tried, not one in four. The tests of 0.4.7 noticed 377 of 676 that were picked at random. That is less than the 195 of 240 above. Why was not looked into; the script was written anew and may choose other places. Nearly half of the changes that go unnoticed raise a number, for example the size of a buffer. New tests cover what the others showed:

- `sendmsg` and `sendmmsg`, a connection from a second thread, a UDP server on IPv4 only, a unix socket, a server that cuts the connection, and names from `/etc/hosts` and from a search domain
- a command that ignores SIGTERM, Ctrl-C on a real terminal, the hint after ten seconds, and what goes on running after SIGKILL
- a sandbox that cannot be set up, a system where users may not create a network, a resolver that is not there, the group of a normal user, and the processor time of a quiet connection

One of these tests failed on Linux 5.6. A call on a socket that could not be inspected was left out without a word, because old kernels have another number for one of the calls. 0.4.8 uses the old number, which new kernels still take.

The test with a server that does not answer now and then found one that did. The kernel had not yet added the route when the test filled the queue of that server. The test waits for it now.

For 0.4.9 the 243 unnoticed changes that do more than raise a number were read one by one. Most of them make no difference to an answer: a message about an error that nobody can cause in a test, a step that another one repeats, time that is waited longer or shorter, or code for old kernels and 32-bit programs that the tests reach on other systems only. Two led to wrong answers, and each has a test that failed before:

- With several name servers in `/etc/resolv.conf` and a silent first one, the program that was run gave up before rsSixOnly asked the second. The command seemed to fail only without IPv4. The same happened if the first one refused the question.
- A program that looks up the machine's own name over IPv4 only got "could not check" if that name does not lead to a 127 address. The extra run gave the machine an IPv4 address but did not give it to the name.

New tests also cover a server that closes the connection while the program still sends, more than 1024 addresses, a command that needs a moment to clean up after SIGTERM, one that is told to ignore Ctrl-C, a reader of the output that goes away, and the options at the end of the command line.

### The README, tried again for 0.4.8

Every command in it was run on Debian 13, with a small name server and web server in place of the internet. The output matches the example. The action was not part of this; the CI runs it.

- Ctrl-C did nothing if it came while the network for the command was being built. A server then ran on, and the next Ctrl-C ended everything without a result. A test on a terminal showed it. After the fix, Ctrl-C at 80 different moments in the first 160 milliseconds ended the run each time.
- A test suite that needs a database on the machine got an answer that did not say how to let it in. Now a note names `--host-port`.
- With `--ignore`, the report said that no IPv4 use was seen that explains the failure, although it had just left one out. Now it says that this may be the reason.

### Tried for 3.1.0

- The whole source was read once. Each fault in the CHANGELOG that a test can show has one.
- The end-to-end tests ran with the released file on Fedora 32 and 45, Debian 12 and 13, AlmaLinux 9 and Ubuntu 24.04, and on Debian 13 for arm64 in an emulator, as a normal user, under sudo and as root, except that Ubuntu lets no normal user create a network. All cases passed but one: on the emulated arm64 processor a test that expects waits of 0.1 and 0.3 seconds measured up to 0.1 seconds more in two of three runs. The same case passes on real arm64 hardware in the CI.
- 61 cases with servers that have bad manners came out clean with the sanitizers on. The comparison of answers took 800,000 random inputs.
- On Ubuntu 24.04 the whole machine was compared before and after twelve runs and 20 signals. Nothing was left or changed, and after SIGKILL the folder in `/tmp` was gone as well.
- The reports of 216 commands were compared with those of 2.0.0, without `--same-answers`. All had the same findings. Four differed in all repetitions, in a time by 0.1 seconds or in the exit code that the command itself gave.

### Tried for 3.0.0

- The end-to-end tests ran with the released file on Fedora 32 and 45, Debian 12 and 13, AlmaLinux 9 and Ubuntu 24.04, each with its own kernel, and on Debian 13 for arm64 in an emulator. Each time as a normal user, under sudo and as root, except that Ubuntu lets no normal user create a network. All cases passed, apart from two.
  - One case, the machine's own name known with IPv4 only, failed at first in five of the images, and on arm64. Their name was `localhost`, so there was nothing to test. With a name all 210 cases passed under sudo on Fedora 45, Debian 12 and 13 and AlmaLinux 9. It was not repeated on Fedora 32 and arm64.
  - On arm64 one case of `--broken-ipv6` measured 0.4 seconds where the test allows 0.3, twice, while other emulated machines took the processor. It passed in the third run. The CI runs the same case on real arm64 hardware, and it passed there.
- The test programs were static ones, built on Ubuntu 24.04, and not compiled on each system as before.
- The 86 commands of the thirteenth round ran again with the released file. Each web server with a restriction on purpose that answered was found, and no web server without one was reported. The right answers were not measured again.
- Found and fixed before the release: an answer that never ends held the program up forever. An answer over 256 KB that repeats the address of the asker looked different. An address in two pieces of a chunked answer was not recognized. Servers that speak TLS, servers that answer with an error each time and servers that go to the background get a message of their own.
- 56 servers with bad manners and 49 runs with rubbish, many connections and signals came out clean with the sanitizers on, before the messages about TLS and errors were added. All end-to-end cases of that time did too. The comparison of answers took 1.2 million random inputs.
- On Ubuntu 24.04 the whole machine was compared before and after nine runs, six of them with the new options. Only the files of the command and the report were new. rsSixOnly was ended with a signal 20 times while it asked. No process, network or changed setting stayed. After SIGKILL the folder in `/tmp` that the README names stays, as with 2.0.0.
- The reports were compared with those of 2.0.0 for a part of the old end-to-end cases. None differed more than two runs of the same version do, but the comparison did not finish, so how many there were is not known.

### Tried for 2.0.0

- The end-to-end tests with the released file passed on Fedora 32 and 45, Debian 12 and 13, AlmaLinux 9 and Ubuntu 24.04, on Debian 13 for arm64 in an emulator, and on Linux 6.18. Each time as a normal user, under sudo and as root, except that Ubuntu lets no normal user create a network and that sudo was not tried on Linux 6.18. The machine with Fedora 45 did not finish starting twice, before any test ran. It started with another processor setting of the emulator.
- 1.0.0 and 2.0.0 ran the 186 commands of the eleventh round without the new option. 184 reports were the same. The other two commands were repeated three times with each version. One of them keeps a list of names between runs, and its first report differed from the later ones with 1.0.0 alone. The other one sent 3 packets instead of 4 before it was stopped, and in the repetition 4 with both.
- Two rounds of the audit, 194 cases each with the sanitizers on, came out clean. New are 3000 connections, a program that calls `connect` in a loop, broken name servers and rubbish over UDP, all with lost IPv6 packets.
- The comparison of attempts, the list of sockets and the parser took 40,000 random runs and 800,000 damaged packets.
- The whole machine was compared before and after 21 runs on Ubuntu 24.04, most of them with `--broken-ipv6`, among them the action. Only the files that the command wrote and the report were new, and both belonged to the caller. rsSixOnly still starts nothing but `id`, `getent` and the command.
- 32 times the program was ended with a signal during the run with lost packets. No process, network or changed setting stayed.
- Not tried: a real network with broken IPv6, a machine with IPv6 internet access, and the released arm64 file on a real arm64 machine.

### Programs that do the same, looked for before 3.0.0

Four searches on 31 December 2026. Two public web services ask a website over IPv4 and IPv6 and compare what comes back, and two research projects did so with lists of popular websites. All of them need a server with a public name. A draft of the IETF about testing applications for IPv6 (draft-ietf-v6ops-ipv6-app-testing) says that programs which handle addresses as data have to be tested, for example their allowlists, and names no tool that asks a server both ways. No program was found that does it for a command on one's own machine, so there may be one.

### Programs that do the same, looked for before 2.0.0

There are a web page and a laboratory setup that measure how browsers and a few known clients turn to IPv4, and RFC 6556 describes the test. No program was found that runs any command on such a network and names the connection and the program. Two searches on 31 December 2026, so there may be one.

### Tried for 1.0.0

- The end-to-end tests with the released file passed on Fedora 32 and 45, Debian 12 and 13, AlmaLinux 9 and Ubuntu 24.04 (there under sudo and as root only), on Debian 13 for arm64 in an emulator, and on Linux 6.18 (there as root and as a normal user, not under sudo). Each time as a normal user, under sudo and as root, except where noted.
- 0.4.11 and 1.0.0 ran the 186 commands of the eleventh round without the new options. 185 reports were the same. The other command keeps a list of names between runs, and with 0.4.11 alone its first and second report differed in the same way.
- Two rounds of the audit, 168 cases each with the sanitizers on, came out clean. New are name servers that send rubbish to the DNS64 part, rubbish from the program over UDP and TCP, and 1500 random addresses behind the gateway.
- The DNS parser and the comparison of the two verdicts took 1.6 million damaged packets and 80,000 random runs.
- The whole machine was compared before and after 21 runs on Ubuntu 24.04, among them the action with both options. Only the files that the command wrote and the report were new, and both belonged to the caller. rsSixOnly still starts nothing but `id`, `getent` and the command.
- 32 times the program was ended with a signal during the run with NAT64. No process, network or changed setting stayed.
- Reading the code again before the release: a name server that is asked over TCP and answers one question after the other could have held rsSixOnly up for a long time. The number of such questions has a limit now.

### Tried for 0.4.11

The end-to-end tests ran with the release files on seven systems, each with its own kernel in an emulated machine: as a normal user, under sudo and as root. All of them passed.

| System | Kernel |
|---|---|
| Fedora 45, SELinux enforcing | 7.2.11 |
| Debian 13 | 6.12.122 |
| Debian 13, arm64 file on an emulated processor | 6.12.122 |
| Ubuntu 24.04, not as a normal user, because it does not allow that | 6.8.0-155 |
| Debian 12 | 6.1.0-59 |
| AlmaLinux 9.9, SELinux enforcing | 5.14.0-741 |
| Fedora 32, SELinux enforcing | 5.6.6 |

Addresses, routes, settings, mounts and the files in `/tmp` were the same before and after the tests on every one of them, apart from the time that is left for the addresses of the router.

The CI also runs on arm64 now, on a machine of GitHub with a real processor (Linux 7.0). The program was compiled there, all tests passed, and the action checked a client on the internet and downloaded the arm64 file of 0.4.10. The step with a database runs on x86-64 only.

### What runs as root, tried for 0.4.11

What runs as root was listed from the source. The program starts `/usr/bin/id` and `/usr/bin/getent` through `/bin/sh`, all with whole paths, and builds the network with system calls alone. The command itself runs as the caller. The action adds `sudo` and `env`.

On Ubuntu 24.04 and AlmaLinux 9.9 a folder held harmless files with the names of 72 system programs, and broken libraries. It was put in the search path in seven ways, with and without `secure_path` in the settings of sudo. Each file noted who ran it.

- The program ran none of them as root. That was also so with ten settings of the environment that change how a shell or the C library starts, and with shell functions of the same names.
- The action and the sudo command in the README ran one of them, `env`, as root, but only without `secure_path`. Both use whole paths now, and the CI tests the action that way.
- The first try on Ubuntu noticed nothing, because the kernel did not let root write to the log in `/tmp`. The test now has a control that has to be noticed.

### Last test for damage, 0.4.11

On Ubuntu 24.04 the whole machine was compared before and after each run: the list, owner, rights, times and content of the files of a project with its `.git`, of the home and temporary folders and of `/etc`, and the addresses, routes, rules, firewall, network settings, namespaces, mounts and processes.

- Tried: the action, sudo, a user who may not create a network, a command that writes a file, `--json` on a new file, a file of the project, links that lead outside, a dead link and a pipe, a read-only project, and one without the right to write. Only the file of the command and the report were new, and both belonged to the caller.
- rsSixOnly was ended with Ctrl-C, SIGTERM, SIGHUP and SIGKILL at seven moments between 0.02 and 4 seconds, as root and as a normal user, 56 times, on Linux 6.18. No process, network or changed setting stayed. After SIGKILL the folder in `/tmp` that the README names can stay. A first try on Ubuntu looked as if Ctrl-C left a process behind. The script had started rsSixOnly with Ctrl-C switched off, which it respects, and had then killed it together with its helper.
- Names with a line break or `::error::` and `##[error]` came into the report as they were, and GitHub would have read them as commands. A unit test showed it. They are made harmless now, also in the JSON report.
- One program can no longer fill the memory. With questions of 60 KB to a silent name server the peak went from 218 MB to 63 MB. Addresses, names and questions have limits.
- The 124 cases of the audit above ran again with the sanitizers on, and nothing came up.
- The programs and connections were followed with `strace`. As root it started `id`, `getent` and the command, and all connections went to the server of the test, for the command. DNS questions go to the resolver of the machine.

### The README, checked again for 0.4.11

The options, exit codes, names of findings, numbers and pictures were compared with the program one by one. One sentence was wrong: `--json` does write to an empty file that is no report. The commands at the top of the README run in the workflow of rsSixOnly-example. The program was also built once more with GCC 11 and 12, without warnings.

rsSixOnly was ended with SIGKILL as root and as a normal user. Each time one folder stayed in `/tmp` and no process. Deleting the folder did no harm to the next run.

### Tried for 0.4.10

The end-to-end tests ran with the release files on the same seven systems as for 0.4.9, each with its own kernel in an emulated machine: as a normal user (not on Ubuntu 24.04, which does not allow that), under sudo and as root. All of them passed. They also passed on Linux 6.18 with the address and undefined behaviour sanitizers on, and the program builds without warnings with GCC 13 and Clang 18.

One test failed on Ubuntu by chance. It pressed Ctrl-C once more while the last message was being printed, and a terminal then drops what it has not shown yet. The test presses it at the start of each run only.

The CI passed as well, with the steps that use the action on the internet. After the release the CI also ran the action as `Revengesuzuki/rsSixOnly@v0.4.10`. It downloaded the program from the release instead of compiling it, and the run passed.

### Tried for 0.4.9

The end-to-end tests ran with the release files, as a normal user, under sudo and as root. The images are the cloud images of the distributions, in an emulated machine.

| System | Kernel | Normal user | sudo | root |
|---|---|---|---|---|
| Fedora 45, SELinux enforcing | 7.2.11 | passed | passed | passed |
| Debian 13 | 6.12.122 | passed | passed | passed |
| Debian 13, arm64 file on an emulated processor | 6.12.122 | passed | passed | passed |
| Ubuntu 24.04 | 6.8.0-155 | not allowed there | passed | passed |
| Debian 12 | 6.1.0-59 | passed | passed | passed |
| AlmaLinux 9.9, SELinux enforcing | 5.14.0-741 | passed | passed | passed |
| Fedora 32, SELinux enforcing | 5.6.6 | passed | passed | passed |

On 31 December they ran with the released file of 0.4.10, because its run without IPv4 has other name servers, and with the code of 0.4.11 before its last safety fixes. Again 63 were right, s16 was missed and c10 had no answer.

The CI has not run for 0.4.9. Its build and its tests passed on Ubuntu 24.04 in an emulated machine, from the source, and a database on that machine was reachable with `--host-port`. The steps that use the action on the internet are missing.

### Tried for 0.4.8

The end-to-end tests ran with the release files, as a normal user, under sudo and as root. The images are the cloud images of the distributions, in an emulated machine.

| System | Kernel | Normal user | sudo | root |
|---|---|---|---|---|
| Fedora 45, SELinux enforcing | 7.2.11 | passed | passed | passed |
| Debian 13 | 6.12.122 | passed | passed | passed |
| Debian 13, arm64 file on an emulated processor | 6.12.122 | passed | passed | passed |
| Ubuntu 24.04 | 6.8.0-155 | not allowed there | passed | passed |
| Debian 12 | 6.1.0-59 | passed | passed | passed |
| AlmaLinux 9.9, SELinux enforcing | 5.14.0-741 | passed | passed | passed |
| Fedora 32, SELinux enforcing | 5.6.6 | passed | passed | passed |

### Tried for 0.4.7

The end-to-end tests ran with the release files, as a normal user, under sudo and as root. The images are the cloud images of the distributions, in an emulated machine.

| System | Kernel | Normal user | sudo | root |
|---|---|---|---|---|
| Fedora 45, SELinux enforcing | 7.2.11 | passed | passed | passed |
| Debian 13 | 6.12.122 | passed | passed | passed |
| Debian 13, arm64 file on an emulated processor | 6.12.122 | passed | passed | passed |
| Ubuntu 24.04 | 6.8.0-155 | not allowed there | passed | passed |
| Debian 12 | 6.1.0-59 | passed | passed | passed |
| AlmaLinux 9.9, SELinux enforcing | 5.14.0-741 | passed | passed | passed |
| Fedora 32, SELinux enforcing | 5.6.6 | passed | passed | passed |

### Tried for 0.4.6

The end-to-end tests ran with the release files, as a normal user, under sudo and as root. The images are the cloud images of the distributions, in an emulated machine.

| System | Kernel | Normal user | sudo | root |
|---|---|---|---|---|
| Fedora 45, SELinux enforcing | 7.2.11 | passed | passed | passed |
| Debian 13 | 6.12.122 | passed | passed | passed |
| Debian 13, arm64 file on an emulated processor | 6.12.122 | passed | passed | passed |
| Ubuntu 24.04 | 6.8.0-155 | not allowed there | passed | passed |
| Debian 12 | 6.1.0-59 | passed | passed | passed |
| AlmaLinux 9.9, SELinux enforcing | 5.14.0-741 | passed | passed | passed |
| Fedora 32, SELinux enforcing | 5.6.6 | passed | passed | passed |

### Tried for 0.4.5

The end-to-end tests ran with the released files, as a normal user, under sudo and as root. They passed on Fedora 45 (Linux 7.2.11), Debian 13 (6.12.122) and Fedora 32 (5.6.6), and the arm64 file passed on Debian 13 on an emulated processor. Debian 12 (6.1.0-59), AlmaLinux 9.9 (5.14.0-741) and Ubuntu 24.04 (6.8.0-155) followed later with the x86-64 file and passed as well. Ubuntu does not allow it for a normal user, so there it passed under sudo and as root.

### Tried for 0.4.4

**Other kernels and systems.** The images are the cloud images of the distributions, in an emulated machine. The end-to-end tests ran as a normal user, under sudo and as root.

| System | Kernel | Normal user | sudo | root |
|---|---|---|---|---|
| Fedora 45, SELinux enforcing | 7.2.11 | passed | passed | passed |
| Debian 13 | 6.12.122 | passed | passed | passed |
| Debian 13, arm64 file on an emulated processor | 6.12.122 | passed | passed | passed |
| Debian 12 | 6.1.0-59 | passed | passed | passed |
| AlmaLinux 9.9, SELinux enforcing | 5.14.0-741 | passed | passed | passed |
| Fedora 32, SELinux enforcing | 5.6.6 | passed | passed | passed |
| Ubuntu 24.04 | 6.8.0-155 | not allowed there | passed | passed |

The table is for the released files. The source builds without warnings on Debian 13 (GCC 14) and Fedora 45 (GCC 16) with their own packages, and on Ubuntu 24.04 with GCC 11, 12 and 13 and Clang 18.

What came up:

- `ping` failed in the normal run for everybody but root. Fedora, AlmaLinux and Debian 13 let every user ping, with a setting that a new network does not have. rsSixOnly now copies it, and the one for low ports.
- With `net.ipv6.conf.all.disable_ipv6=1` on the machine the program works. With `ipv6.disable=1` at boot it cannot, and the message now says so.
- GCC 12 printed three warnings about correct code. They are off for GCC 12 and older.

**The README and the messages, read as if for the first time.**

- A wrong option printed 30 lines of help, and the reason was above them. Now it is the reason and two lines.
- `--for 5m` meant five seconds, and `--host-port http` complained about an address. Both now say what is wrong.
- The advice to use sudo now contains the whole command, because plain `sudo` does not find a program in the user's own directories. It no longer appears when sudo would not help.
- A server without `--for` looked as if the program hangs. After ten seconds a line explains it.
- The README now says how to install the ready program, how to use a pipe, on which systems the program was tried, and that the private network answers pings itself.

### Tried for 0.4.3

**Linux 5.6.** The release text of 0.4.2 first said that its x86-64 file had passed the end-to-end tests on Linux 5.6. That was wrong: the run had not finished. It hangs on a kernel built without `CONFIG_PROC_CHILDREN`, because rsSixOnly could not find the processes that the command had left behind, and they went on running. 0.4.3 looks through `/proc` on such a kernel. The end-to-end tests pass there now, as root and as a normal user.

### Tried for 0.4.2

**Link-local addresses.** 0.4.1 counted them so that a server for the local network is no false alarm. That opened a gap: a server on 0.0.0.0 whose only IPv6 address is link-local passed as fine. A test showed it, and 0.4.2 reports it. 22 commands with 18 real servers got the same answer from 0.4.1 and 0.4.2. One of them is an NTP server that opens its port on every address, the link-local one included. A WS-Discovery server, which serves the local network only, now gets the note.

**A link-local address that comes late.** In 1 of 40 runs in the emulated machine the command started before the kernel had added the link-local address. In two other cases, where the wait was measured, it took a second, and the route for multicast was missing until then too. rsSixOnly now waits for the address, and the two ends of the private link have different numbers, which spares the kernel's one-second delay. After that the address was there in 40 of 40 runs.

**Commands that only ask the name server.** `dig`, `host` and `nslookup` need nothing else, so a clear answer looks possible. But the following commands get the same report as `dig NAME`, byte for byte in the JSON file, and end with exit code 0 in both runs:

| Command | Truth |
|---|---|
| `curl -4 URL \|\| true`, for a name that has only an AAAA record | depends on IPv4 |
| a small client written for this, which looks up the A record only and connects when it has something to send, while it has nothing | depends on IPv4 |
| `curl URL \|\| true`, for a name that does not exist | not known |

"No IPv4 dependency" would be wrong for the first two, so the answer stays.

### Claims in the README, checked for 0.4.1

The end-to-end tests pass on Linux 5.6, the oldest version that the README names. The program builds with CMake 3.20.2 and Clang 18, and the unit tests pass. `io_uring` is reported as unavailable, a 32-bit program is noticed, the command runs as the caller under sudo, and the advice to use sudo appears when user namespaces are not allowed. These were checked by hand. One error message named Linux 5.5 instead of 5.6.

Not tried: a machine with IPv6 internet access, real arm64 hardware, and the download of a release in the action.

26 of the 43 test suites in the third round ended with "could not check":

| Reason | Suites |
|---|---|
| talks only to 127.0.0.1 or ::1 | 16 |
| uses no network, or imitates it | 6 |
| listens on ports that change, or fails for reasons of its own | 4 |

The report now says which of these it was. None of them hides a dependency: the same suites did no worse in a plain IPv6-only network.

### Error paths, tried for 0.4.0

The version before was run against broken name servers, many connections and signals. These problems came up, and all of them are fixed and have a test unless it says otherwise:

- Ctrl-C did nothing, because the command inherited the setting to ignore it.
- After SIGTERM or SIGKILL, processes that the command had started went on running. SIGTERM also left temporary files and no JSON report. After SIGKILL one temporary directory still stays behind. What stays behind was checked by hand.
- 600 connections at the same time ran into the limit of open files, and some of them were cut.
- Two DNS answers that arrived in one piece over TCP counted as one. That gave a wrong finding.
- A shortened DNS answer and SERVFAIL were both reported as "has no AAAA record".
- A command that ended by itself with IPv4 and had to be stopped without it could pass as fine.
- A program killed in the middle of a call, or a call with a number that is no socket, turned the answer into "could not check".
- With a silent name server the report could take minutes after the last run. Now it stops asking after 20 seconds. This was checked by hand.

The DNS parser took three million damaged packets with the address and undefined behaviour sanitizers on, and the end-to-end tests passed with them too.

40 commands that connect to a server on 127.0.0.1 were compared with a plain IPv6-only network. 8 of them did not work in this setup even with IPv4. Of the other 32, 5 fail without IPv4, and rsSixOnly named the same 5.

Next, in this order:

1. Try the program on a machine with IPv6 internet access when one is at hand.
2. Version 3.0.0, candidate: ask a running server from an IPv4 and an IPv6 address and report answers that differ. First find out whether a program does this already.

Other candidates: passing UDP on, so that HTTP/3 works in the run, and naming the line of the program that made the call.

Known gaps:

- With `--broken-ipv6`, the attempts of one program to reach one port of one name are looked at together. If it has several connections there at the same time, and only one of them hangs, the IPv4 attempts of the others can hide that. The note about the time that the command took still shows it.
- `--broken-ipv6` looks at TCP only. UDP over IPv6 gets lost as well, but no wait is reported for it. It also loses all packets from the first one on. A connection that opens and then stops, as with a wrong packet size on the way, is not tried.
- 127.0.0.1 through `AI_ADDRCONFIG` is reported only if the command fails because of it.
- If the first thread of a program has ended and the others go on, their sockets cannot be inspected before Linux 6.9. The answer is then "could not check".
- Ping and other packets without TCP or UDP get a note, unless the command fails without them.
- A port whose number changes is not counted, also if others find it through a directory.
- The rule for a port that disappears has met one real program so far, the one that led to it.
- A server that gives up without IPv4 with exit code 0, but not before half the time of the normal run, passes as fine.
- A test suite with a flaky test can look as if it failed because of IPv4. The answer is then "could not check".

## Working without an IPv6 kernel

The end-to-end tests skip themselves (exit 77) when the kernel has no IPv6. A small QEMU machine is enough: a distribution kernel, an initramfs with the 9p, overlay and veth modules, and the host's root mounted read-only under an overlay. Enter it with `switch_root`. After a plain `chroot` the kernel refuses user namespaces.

A user-mode Linux kernel (`make ARCH=um`) also works and runs large programs several times faster. It needs `HOST_FP_SIZE` raised in `arch/x86/um/user-offsets.c` on processors with AMX, stops at the host's limit of open files, and now and then hangs. Restart it after some ten programs. The last test before a release belongs in QEMU.

Cloud images of the distributions work as well and bring their own kernel, compiler and security settings. A seed image with an ssh key is all they need. Two machines with 1800 MB each fit into 8 GB, three do not.

## Making a release

1. Raise the version in `CMakeLists.txt`.
2. Build with `-DRSSIXONLY_STATIC=ON -DBUILD_TESTING=OFF -DCMAKE_CXX_FLAGS="-ffile-prefix-map=$PWD=."`, once for x86-64 and once with `aarch64-linux-gnu-g++` and `-DCMAKE_SYSTEM_NAME=Linux`. Strip both and name them `rssixonly-linux-x86_64` and `rssixonly-linux-aarch64`.
3. Run the end-to-end tests with these two files.
4. Write their SHA-256 sums to `release.sha256` and commit it.
5. Tag that commit `vX.Y.Z` and attach the two files to the release.
6. Raise the version of the released action in `.github/workflows/ci.yml`.

v0.1.0 to v3.1.0 were made this way from 25 December 2026 to 1 January 2027 with GCC 13 on Ubuntu 24.04.

## Schedule

A main version (1.0.0, 2.0.0, 3.0.0) comes out only with a large new feature that a user notices. Fixes, audits and texts get a small number.

| Until | Work |
|---|---|
| 31 December 2026 | everything up to 0.4.11: command line, tests, GitHub Action, measurements, fixes |
| 31 December 2026 | 1.0.0: networks with NAT64 and DNS64 |
| 31 December 2026 | 2.0.0: networks where IPv6 is broken |
| 1 January 2027 | 3.0.0: servers that answer IPv6 differently |
| 1 January 2027 | 3.1.0: fixes only |

### Left as it is

3.1.0 is meant to be the last version with work on purpose. What is known and stays is in the README under "Limits". These are wishes and no faults: asking servers that speak TLS, other requests than GET, and passing UDP on.

Not planned: Windows and macOS.
