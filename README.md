# Two loaders through one open door: kwagent and td-agent

*Phoenix A honeypot project · all dates UTC*

**In short.** An open Docker management port is an old and common way into a Linux server; over about
seven weeks at least a dozen kinds of malware reached my honeypots through it. What is newer is who else
gets looked for on the same visit. About one in six of the sources that sent Docker container requests
also checked for exposed AI services. This report describes two tools that arrived over Docker. kwagent,
new to me, is a loader whose source checked for an Ollama server seconds before using Docker, and which
installs a proxy node, an agent that scans the internet for SSH, Docker, Ollama and developer tools, a rootkit and a
Monero miner, then collects credentials: cloud, AI-service, code-hosting and chat keys, and database connection
strings. td-agent is a
remote-access tool I have written about before, and it is the contrast: it came through the same door,
and none of its Docker sources checked my sensors for AI services. Huntback reports its
operators going after open AI workflow tools elsewhere. I found no link between the
two. They share a door, Cloudflare in front of their servers, and more than one way to earn from a
single machine.

## How common this door is

Delivery over an open Docker API is old and common, and these two are not special in using it. Over
about seven weeks my sensors recorded about 3,560 container-create requests from 363 source addresses. By my own classification at least a dozen distinct malware families or operations arrived that way,
among them worms, miners, proxy installers and remote-access tools. That is a lower bound, counted by
operation and not by re-examining every file. The weekly numbers rise over the period, but my sensor
coverage grew over the same weeks, so I do not claim the activity is increasing.

One narrower figure is worth more: 62 of the 363 sources also tried the Ollama port at some point.
Container hosts and AI services are being looked for together.

## kwagent

### How it arrived

On 18 December 2026, at around 03:00 UTC, the address `23.254.137.4` (a rented server at a
US hosting company) made one 14-second visit to one of my sensors. In that time it sent four requests
to the Ollama API on port 11434, six to the Docker API on port 2375, and a few to web ports. Ollama
is software for running language models locally. The Ollama requests only looked: the front page, the
list of installed models (`/api/tags`), the model list in the OpenAI-compatible form (`/v1/models`), and
a path that a Vite development server would answer. Nothing asked a model to do anything. This
reads as a check for exposed AI and developer services. About eight seconds later one of the Docker
requests created a container whose command named the download host described below.

The script did not run on the sensor. I obtained the script and two of the files it names for
analysis and did not execute them. What follows is read
from those files and from running them in a closed lab.

### What the script does

The script is 578 lines of shell. Line references below are to that file. Its comments are in idiomatic Chinese,
including slang for a long-held compromised machine (老肉鸡) and a note about moving such machines to a
new wallet. Neither Go program contains any Chinese text. That describes whoever wrote the script, not
necessarily whoever runs it, and not a nationality.

It picks a build for the machine's processor: x86-64, 64-bit ARM, three older ARM types, and MIPS in
both byte orders (L20-28). Everything goes into one hidden directory, `/var/lib/.kw` (L2).

It then works in this order: proxy node (L441), agent (L468), rootkit (L521), miner (L535, L563), and
last the two collection routines, started in the background (L567-568).

| Part | What it is | Dropped as | Held by me? |
| :-- | :-- | :-- | :-- |
| Proxy node (`pws`) | Go. Opens a WebSocket to the control host. By its symbol names, a SOCKS proxy | `.p2` | yes, x86-64 build |
| `kwagent` | Go. Scans the internet at large for SSH, Docker, Ollama and developer and data tools, and asks the cloud metadata service for credentials. By its symbol names, also logs in over SSH to spread and runs commands sent by its server | `.a` | yes, x86-64 build |
| Rootkit | A preload library registered in `/etc/ld.so.preload`. Installed only on x86-64 with glibc 2.34 or later, running as root (L496-521) | | yes, fetched 21 December, not run |
| Miner | Monero: XMRig 6.27.0. Started under a name that imitates a kernel worker thread. Skipped on the oldest ARM type and on MIPS (L33). Its settings can be changed when the wallet or pool changes (L523-524) | `.k` | yes, fetched 21 December, not run |
| Collection | Two routines, `loot_scan` (L204-248) and `harvest2` (L249-319) | part of the script | yes |

**Collection.** The two routines read SSH keys, credential files for AWS, Kubernetes, Docker, Google
Cloud and git, and bash and zsh history (L209-217, L275-282). `harvest2` also queries the cloud metadata
service at `169.254.169.254` (L263-273) and searches for secrets by pattern, in one expression with nine alternatives
(L302): AWS access key IDs (written literally as `AKIA[0-9A-Z]{16}`), keys beginning `sk-` (the form used
by several language-model services), Google API keys (`AIza`), GitHub tokens (`ghp_`), Slack tokens
(`xox`), and connection strings for PostgreSQL, MongoDB, Redis and MySQL. The search runs over `/root`,
`/home`, `/opt`, `/srv`, `/var/www` and `/app`, and skips system and package configuration directories
(L293): it is aimed at secrets belonging to users and applications. Both routines encode what they find in base64 and send it by HTTP POST (L243, L306).

Collection runs last, after everything is installed. It is still the part with the longest reach: the
keys it takes work from anywhere, long after the machine is cleaned.

**Staying.** The script keeps a lock file so only one copy runs (L66-81), checks in with its server
(L173-203), and restarts its parts if they stop (L321-356). It persists three ways: a file in
`/etc/cron.d`, a crontab entry, and a systemd unit, `systemd-journald-flush.service`, whose name imitates a genuine
journal service (L357-430). It also pins its control host's name to two fixed addresses in `/etc/hosts` (L6-9).

**Privilege.** Near its end the script downloads and runs, once, a separate script for kernel privilege
escalation (L570-577). The loader itself contains no exploit. I fetched that script on 21 December and
did not run it. It is about a kilobyte long and makes three checks, all read from the script, none seen
running.

- For CVE-2026-143532, if Python is present, it downloads a helper (`/klpe143532.py`) from the control
  host, saves it as `.kl143.py`, and runs it with a local port number between 19080 and 20079. I do not
  hold that helper. It runs downloaded code, so this is more than a version check; whether the code only
  tests for the flaw or tries to use it, I do not know. The port it is given is an arbitrary local one,
  which suggests a test, not an attack on a running service.
- Two further checks only compare the kernel's version string. One matches a single Ubuntu kernel build;
  the other matches every kernel from version 4 to 7, so it tells the operator almost nothing. The
  script's variable names tie these to the two other CVE numbers in the loader's comment. Nothing else
  does, so I do not name them.

The script then sends one request to the control host's `/hit` path, marked `who=klpe`, carrying the
machine's address, kernel version, processor type and user ID with the three results.

[CVE-2026-143532](https://www.cve.org/CVERecord?id=CVE-2026-143532) is a real Linux kernel flaw, published on
7 December 2026: an unprivileged user can bind and listen on a TCP port that another user's program is
already listening on. Red Hat scores it 7.8. That is taking over a port, not becoming root, so the
loader's own label for this step fits it loosely.

**The two programs.** The script starts the proxy program in node mode against a WebSocket address on
the control host (L318), and starts the agent beside it. What each was seen to do is in the next
section.

**Miner and rootkit.** Neither came with the original capture. I fetched both from the control host on
21 December (see *Contacts I made*) and ran neither. The miner is XMRig 6.27.0, a widely used open-source Monero miner, with no pool or wallet built in:
the loader supplies them. In the lab runs below, which
came first, the script asked for both and received dummies.

**The rootkit as served cannot work.** The script installs the rootkit only on x86-64 machines, and it
downloads the library from one fixed path with nothing to say which processor it wants. The file at
that path on 21 December was built for 64-bit ARM. An ARM library cannot be loaded into x86-64
programs: the system loader reports the error and carries on. So on the only machines where the script
installs it, the hook is written and hides nothing (this follows from the file's type and the script's condition;
I did not run it). Whether an x86-64 build was served at other times, I do not know.

**What the rootkit would hide.** This is read from the library, not seen running. It was
compiled from a file named `hide.c` with an Ubuntu 24.04 build of GCC 13.3.0, and its symbols are left
in. It
replaces four standard functions that programs use to list directories (`opendir`, `readdir`,
`readdir64`, `closedir`) and filters what they return for five places: `/proc`, `/etc/cron.d`,
`/etc/systemd/system`, `/etc/init.d` and `/etc/profile.d`. In `/proc` it reads each process's command
line and hides the process if the line contains one of seven strings: `/.kw`, `kworker/u8:2`,
`[kworker/2:1]`, `-mode node`, `workers.dev`, `systemd-journal` or `systemd-tmp`. Those are the install
directory, the two disguise names, the proxy's arguments and the persistence names. `systemd-tmp` is a
name I have not seen this loader use. On a 64-bit ARM machine, `ps`, `top` and `ls` would not show the
malware's processes or its startup files.

**Still being built.** On 21 December the control host was up and serving. The proxy program and the
agent it served were different builds from the ones I captured on 18 December, with different sizes and
hashes. The agent's version string encodes a build time of 20 December 2026, 15:30 UTC, and its archive
carries the same time. Everything in this report about what the two programs do comes from the
18 December builds.

**Seen by others.** The proxy program, decompressed, was submitted to VirusTotal on 17 December 2026, a
day before it reached my sensor; 1 of about 64 engines flagged it, under a generic name. The script
appeared on MalwareBazaar later on 18 December, after my capture, labelled as a coin miner.
Neither submission was mine. The decompressed agent was on neither service when checked on 19 December.

### What it did in a closed lab

I ran the script twice in an isolated lab, as root on an x86-64 machine. The lab had no path to the
internet: its gateway forwards nothing and the lab network has no uplink. Connections were
redirected to a stand-in server or dropped. I checked before and after each run that nothing left the lab. In the first run the stand-in
answered every download with an empty or dummy file. In the second it served my own captured copies of
the proxy program and the agent, so those two started; the miner, the rootkit library and the privilege
script were still dummies.

**The script** (both runs)

- **It does not depend on DNS.** It wrote the control host's name into `/etc/hosts` with two Cloudflare
  addresses and connected to one of them directly. The capture holds no DNS query for the control host.
  Blocking the name at a resolver would not stop it.
- **Downloads.** It asked the control host, over HTTP and HTTPS, for the proxy program, the agent, the
  miner, a short version string for the agent (`/av/x64`; the script re-downloads the agent when it
  changes), the rootkit library (`/hide.so`), a privilege script (`/klpe.sh`), and `/ip`. Several paths
  carry a token (`/x/<token>/a/x64`, `/x/<token>/k/x64`, `/r/<token>`). The script makes the token up at
  random on each machine (it differed between my two runs), so it is not an indicator.
- **Rootkit hook.** It wrote `/etc/ld.so.preload` pointing at `/lib/libhide.so`.
- **Persistence, all three.** A root crontab entry that every three minutes downloads `/r/<token>` from
  the control host and pipes it into a shell; a file `/etc/cron.d/systemd-journal`; and
  `systemd-journald-flush.service`, enabled. A clean-up that misses any one of these leaves a way back in.
- **Check-in.** An HTTPS GET to `/hit` on the control host, carrying encoded details of the machine.
- **Watchdog.** A process running from `/var/lib/.kw/.w`.

**The proxy program** (second run)

- It ran under the process name `[kworker/2:1]`, given to it by the script.
- It opened a WebSocket to `/pnode` on the control host, started in node mode with a token and a node
  identifier. With no real server behind the stand-in, no proxy traffic followed. That it serves as a
  SOCKS proxy is still read from the names inside it.

**The agent** (second run)

- It ran under the process name `kworker/u8:2`.
- **It scans, fast and wide.** In about two and a half minutes of capture it sent connection attempts
  to 24,316 different addresses, about 158 a second, on 14 ports each. The addresses were spread evenly
  over the whole public internet, not gathered in cloud providers' ranges. It also tried to download the
  published address-range lists of Amazon, DigitalOcean and Google, which the lab did not supply; what
  it does with those lists when it gets them I did not see.
- **What it looks for.** On each address it tried the same 14 ports: 22, 80, 443, 2375 (the
  Docker API), 11434 (Ollama), 8088, 8188, 8265, 8500, 8501, 8888, 9000, 9200 and 9771. Several are the defaults of developer and data tools: Jupyter
  (8888), the Ray dashboard (8265), Hadoop YARN (8088), Consul (8500), Elasticsearch (9200), and 8188,
  the default of the ComfyUI image-generation server (the mapping of ports to products is my reading of the port numbers). For 8501,
  9000 and 9771 I name no product: nothing in the lab listened there, so no request content was seen.
- **What it asks.** Where a web port answered, it requested `/`, `/config`, `/v1/models` (the model list
  of an OpenAI-compatible service), `/@vite/client` (a Vite development server), `/api/kernelspecs`
  (Jupyter) and a Synology NAS information page, with the user agent `Mozilla/5.0`. The stand-in
  listened only on ports 80 and 443, so what it would send to the Docker or Ollama ports was not seen.
- **Compare the visitor.** The address that came to my sensor tried the Docker and Ollama ports and
  asked for `/`, `/v1/models` and `/@vite/client`. That matches this agent's scan. The visitor may have
  been a machine running this agent, or another tool with the same probe list; I cannot tell which.
- **Port 22.** It sent a connection attempt to port 22 on every address. The lab dropped them all, so
  none completed and the run could not show what the agent does when an SSH server answers. That it logs
  in and copies itself is still read from the names inside it.
- **Cloud credentials.** Both the script and the agent asked the metadata address `169.254.169.254` for
  credentials. The script's collection routine used the paths of AWS (including the token request of
  the newer AWS scheme), Google Cloud and Azure. The agent added Alibaba Cloud and DigitalOcean.

**Collection** (second run)

In the second run the script reached its last step and both collection routines ran. On my clean lab
machine the pattern search matched only text inside installed software, about 9 KB, and no real
secrets. The script encoded that and posted it to `/loot/` paths on the control host, which in the lab
was the stand-in. In the first run the routines left no trace. They ran only in the run where the real
programs started; I have not traced why.

**What did not run in either run**

- The miner. I fetched it later and did not run it.
- The rootkit library. The dummy failed to load, so the hook pointed at nothing. I fetched the real one
  later and did not run it; what it hides is not known.
- The privilege script. I fetched the real one later and did not run it.
- Anything the control server would order. The agent received no commands and the proxy carried no
  traffic, because no real server was present.

### Infrastructure

- Download and control host: `edge-static-9f3a.edge-sync-7k3a.workers.dev`, a Cloudflare Workers address. It served the script and both programs, and the script names a WebSocket path on it for the proxy node. The script also carries two fallback addresses for it;
  both belong to Cloudflare and are shared by many unrelated sites, so they are not indicators and I do
  not list them. Where the operator's own server is, I do not know. The host was answering on 21 December 2026.
- A hardcoded address, `135.126.199.3`. The script defines it and never uses it (L13). The block
  it sits in was registered to a US hosting company on 3 December 2026.
- The script carries tokens that look specific to this build, so they will not identify the next one.
- The source address `23.254.137.4` appears nowhere in the script.

## td-agent, in brief

td-agent is a remote-access implant written in Rust, first captured on 15 November 2026 and described in
full in [my earlier report](https://github.com/its-pickle-rickk/td-agent). The points that
matter here:

- **Delivery.** From 26 November its loaders reached my sensors as Docker API requests. A deployment
  tagged `dk812`, seen from 11 December, creates a privileged container, mounts the host's filesystem and
  pipes a script from a Cloudflare storage bucket into a shell.
- **What it is.** An interactive tool: remote shell, file transfer, port listeners, and tunnelling over
  four transports. It is not a DDoS bot. I have not seen it collect credentials on its own, scan, or
  spread.
- **Hiding.** Its control channel is standard TLS 1.3, behind Cloudflare in the campaign I could check,
  and one build carries a Cloudflare Workers bootstrap address.
- **Mining.** One Linux build and the Windows build carry settings for relaying mining-pool traffic for a
  miner delivered separately. I have not seen either relay anything.
- **Persistence.** The loader drops a hidden file, `.td-agent`, and adds a cron job that restarts it.
- **Other ways in.** [Huntback's report](https://huntback.io/blog/dadian1000-mass-exploitation-quota-honeypot-filter)
  on an exposed operator directory describes 85 exploit kits, mostly for management pages that
  ask for no login: Flowise, Langflow, Ray and Jupyter among them, and the Docker API. That is their
  finding, not mine.
- **Who.** It is a kit. All builds I hold were compiled under one macOS account name, which other
  researchers have also reported; that points to one builder, not necessarily one party deploying.
  The developer's working language is Chinese.

## Side by side

| | kwagent | td-agent |
| :-- | :-- | :-- |
| Way in | Open Docker API (2375) | Open Docker API (2375) from 26 November; the first campaign came through a web exploit |
| AI-service check | Ollama and OpenAI-compatible model lists, same visit, seconds before Docker | None by any of its three Docker sources on my sensors. Huntback reports its operators' exploit set covers open management pages of AI and data tools |
| First stage | Shell script run in a new container | Shell script piped into a shell in a privileged container |
| Main program | Go; script selects among seven processor types | Rust, several processor types |
| Server hiding | Cloudflare Workers address | Cloudflare proxy, storage bucket and Workers address |
| Credential collection | Yes: file and pattern search by script, seen running; metadata-service requests for five cloud providers | Not seen |
| Proxy or tunnel | Separate proxy node; seen connecting to its server; proxying itself not seen | Tunnelling built into the implant |
| Scanning and spreading | Scanned 24,316 addresses in the lab on 14 ports: SSH, web, Docker, Ollama and developer tools; SSH login and self-copy inferred | Not seen |
| Mining | XMRig 6.27.0, no wallet built in; fetched, not run | Pool relay settings in two builds, never seen active |
| Hiding on the host | Preload rootkit that hides its processes and startup files from directory listings; the library served is for the wrong processor and cannot load on x86-64; miner named like a kernel thread; service named like the system journal | Hidden dotfile; code suggests it idles under analysis |
| Persistence | Cron (two ways) and a systemd unit | Cron watchdog from the loader |
| Privilege escalation | Downloads a script that runs a further downloaded helper against one kernel flaw and reports the result; script fetched, not run; helper not held | Not seen |
| Operator control | Commands over HTTP | Interactive, over its own protocol inside TLS |
| Developer language | Chinese comments in the script | Chinese messages in the implant |

## Similar, not the same

I compared addresses, domains, tokens and file hashes across kwagent and every td-agent campaign and
found nothing in common. Both use Cloudflare Workers addresses, under different account names,
which costs nothing to arrange either way.

The design differs as well. td-agent is one program that gives a person hands-on access to a machine and
leaves the money-making to whatever that person does next. kwagent is a bundle that needs no person: it
installs, scans and collects by itself, in a fixed order.

What the two share is common to many operations. An open Docker port is a well-known target, Cloudflare
is free, and Chinese is a widely spoken language. None of it ties the two together, and none of it rules
out a link either. The supportable statement is that I found no evidence of one, not that the two are
different actors.

## Why the class matters

- **The way in needs no exploit.** An unauthenticated Docker API lets anyone start a container with the
  host's disk mounted. Nothing is being bypassed.
- **One foothold, several uses.** Both carry more than one way to profit from a machine. kwagent collects
  credentials, so the damage can reach cloud accounts well beyond the host that was entered.
- **AI and developer tooling is in scope.** kwagent's agent, run in the lab, scanned for Docker and
  Ollama on the same addresses as Jupyter, Ray and ComfyUI's default port, and asked web servers for an
  OpenAI-style model list. Its script searches for `sk-` keys. About one in six of the
  sources that sent Docker container requests to my sensors also tried the Ollama port. td-agent's
  Docker sources were not among them; its operators are reported by Huntback to go after
  open AI workflow and notebook tools as a way in.
- **It is fast.** One machine running the agent tried about 24,000 addresses in two and a half minutes
  in the lab. An exposed port will be found.
- **Blocking by address does not work.** Both keep their servers behind Cloudflare.

## Detection and hunting

*Detection rules are not included yet; see the appendix. Guidance that does not depend on them:*

- **Exposure.** Find any host answering on TCP 2375 without TLS client authentication, and any Ollama
  instance on 11434 reachable from outside. Close them; this removes the way in for both families.
- **Docker events.** Container-create requests from outside addresses that set `Privileged` or bind-mount
  the host root; containers whose command downloads a script and pipes it into a shell.
- **Files.** A directory `/var/lib/.kw` holding files named `.p2`, `.a`, `.k` or `.w`; a hidden `.td-agent` file started with a lone `--bypass` argument.
- **Hidden from listings.** On 64-bit ARM, where the rootkit can load, compare what `ls` and `ps` show
  with a tool that does not use the system's directory functions (a statically linked shell, or reading
  the disk from outside the machine). A file named `.kl143.py` in the install directory is the
  privilege helper.
- **Preload.** Any entry in `/etc/ld.so.preload` that you did not put there; here it named
  `/lib/libhide.so`. With the library as served, x86-64 machines also show a loader warning that
  the object cannot be preloaded each time a program starts.
- **Persistence.** A unit named `systemd-journald-flush.service` with the description `systemd-journal`
  (script L382-397; seen enabled in the lab). The genuine unit is `systemd-journal-flush.service`: no `d`. Also a file
  `/etc/cron.d/systemd-journal`, and a root crontab line that pipes a download into a shell every three
  minutes.
- **Process names.** The script starts each program under a name that looks like a kernel thread. For
  the miner it picks from
  `[kworker/0:1]`, `[kworker/u8:2]`, `[ksoftirqd/0]`, `[kworker/1:2]`, `[migration/0]`, `[rcu_sched]` (script L110-116); the
  proxy runs as `[kworker/2:1]` and the agent as `kworker/u8:2`. Real kernel threads have no executable and an empty
  command line: a process with one of these names whose `/proc/<pid>/exe` points at a file is not one.
- **Process behaviour.** A shell process reading `169.254.169.254` and then walking the filesystem with a
  search for `AKIA[0-9A-Z]{16}` or `sk-`.
- **User agents.** In the lab the script's downloads used `curl/8.14.1` and `Wget/1.25.0` (these follow
  whatever is installed on the machine), the agent's own calls `Go-http-client/1.1`, and its scan probes
  a bare `Mozilla/5.0`. None is distinctive alone.
- **Network.** Outbound connections from container hosts to `*.workers.dev` and `*.r2.dev` addresses that
  no deployed application uses. These are legitimate services, so this is a lead, not an alert.
- **If found.** Treat every credential reachable from the host as taken: cloud keys, SSH keys, registry
  logins, cluster configuration, API keys, GitHub and Slack tokens, and database passwords held in
  connection strings. Rotate them; do not stop at removing the files.

## Appendix

### Indicators

For td-agent, see the table and rules in the published report; they are not repeated here.

kwagent:

| Indicator | What it is |
| :-- | :-- |
| `23.254.137.4` | Source of the Docker and Ollama requests, 18 December 2026 |
| `edge-static-9f3a.edge-sync-7k3a.workers.dev` | Served the script and both programs |
| `135.126.199.3` | Defined in the script and never used; not a control address |
| `f16f287a31fc059e7746a552614cbb8524330ba5b4d62d4f3a0fb167654779d2` | The install script |
| `b46a2e505014a357c322af1ea23acaf75f2e115a79154df0bdac0dcabfa53a47` | Proxy node, x86-64, as served (gzip) |
| `bec2c3bbcd6e22c32324f9a880b6d03803fb28304d67b9aedac9131d90bc10ab` | Agent, x86-64, as served (gzip) |
| `de8605e6ddec373e372b65f10f155c587324bd80f666da639c678e59a80be191` | Proxy node after decompression (ELF, 5,660,856 bytes) |
| `a1c34df83711c432ab7af086393a1896c5796c7b0a8959eddbdc83c1e41b812a` | Agent after decompression (ELF, 6,500,504 bytes) |
| `46diR3BvfgwerKSKtwBsQASFctpVV6ZZGFCDw4huMWDcQGfAzxwcyXDXF1SpUKYMMg1sLnYAhGj4dVmNk2uBc9fNTWKKfYZ` | Monero wallet the miner pays into (script L11) |
| `wss://edge-static-9f3a.edge-sync-7k3a.workers.dev/pnode` | WebSocket address given to the proxy node (script L318) |
| `a9a462b44308afd66d5b84dc21f13b41b7e9aa5817146418db71ed056f237bca` | Proxy node as served on 21 December (gzip, 2,148,922 bytes) |
| `529a73bf3003bb6e1809049adcba84825f3727460e9628c832d0910456d10f5b` | The same, decompressed (ELF, 5,013,656 bytes) |
| `2054f8c7f1fe10704e70317a824067b97bfc7fef133d07757c7e67c3d5cfed17` | Agent as served on 21 December (gzip, 3,113,693 bytes) |
| `39fa62d141b5b6431c1744e0c499a2178a18fa51cd1f73c929d323a0f94c84fa` | The same, decompressed (ELF, 7,459,000 bytes) |
| `671d95ae694060415c1f0c873eb679ec956e7d36b0ed074bab0bf5354695147d` | Miner as served on 21 December (gzip, 3,916,368 bytes; stored name `xmrig`) |
| `d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c` | The same, decompressed (9,934,136 bytes) |
| `9b4c87ac7f8860a236af36f0d56ddea8642ee6f6a15f78dfe8411384a79ac8b1` | Rootkit library `/hide.so` (ELF, 64-bit ARM, 70,688 bytes) |
| `8cb78a174416d68cdc52b842b1c03603b8c0c0726db257d56c33984684678b88` | Privilege script `/klpe.sh` (1,009 bytes) |

**Rules.** YARA rules for the script and for the two Go programs are drafted and have not yet been
run against the files. I will add them to this report once they have been.

### Contacts I made

The original capture included the script and the two programs, downloaded from the control host
on 18 December. On 21 December I deliberately requested more from the same host: its front page, the
proxy node's WebSocket path, the proxy program, the rootkit library, the privilege script, the agent's
version string, and the agent and the miner. The last two paths require a token; I used a random
throwaway value that identifies no machine. No request carried a host name, address or any detail of a
machine. I did not call the check-in path or the path the cron job fetches, and I sent the host nothing
else. Nothing fetched was run outside the isolated lab, and the files fetched on 21 December were not
run at all. The request to the WebSocket path was a plain web request, which the host refused; no
session was opened.

### What this rests on, and what it does not

- What the script does is read from the script and was watched in two runs in a closed lab with a
  stand-in server. The proxy program and the agent ran in the second. With no real server, I saw only
  what they do unprompted: the agent's SSH logins, its handling of commands and the proxy's relaying are
  inferred from names inside the programs, which I did not disassemble.
- The miner, the rootkit library and the privilege-escalation script were fetched and never run. What
  is said of them is from reading the files, not from a run. The helper the privilege script downloads
  was not fetched.
- The hardcoded address is defined in the script and never used.
- The comparison with td-agent is a search for shared indicators. Finding none does not prove two
  operators.
- I do not claim a rising trend. My counts are not adjusted for the growth of my own sensor coverage.
