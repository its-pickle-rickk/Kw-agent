# kwagent: a Docker-delivered bundle that scans for AI and developer services

*Phoenix A honeypot project · all dates UTC*

**In short.** kwagent is a bundle of Linux malware that reached one of my honeypots through an open
Docker management port on 18 December 2026. Its source checked for an Ollama server seconds before
using Docker. A shell script installs a proxy node, an agent that scans the internet for SSH, Docker,
Ollama and developer tools, a rootkit and a Monero miner, and then collects credentials: cloud,
AI-service, code-hosting and chat keys, and database connection strings. The operator was still
rebuilding it three days later. As served when I fetched it, the rootkit library was built for the
wrong processor and cannot load on the machines the script installs it on.

**A note on the name.** In this report *kwagent* means the whole bundle. Its main Go program I call
*the agent*. The name is the author's: the agent's source module is called `kwagent`. The title
describes what I saw it do. Its function names, covered below, reach further: storage boxes, network
gear, business software and trading systems.

## How common this door is

Delivery over an open Docker API is old and common, and kwagent is not special in using it. Over
about seven weeks my sensors recorded about 3,560 container-create requests from 363 source addresses. By my own classification at least a dozen distinct malware families or operations arrived that way,
among them worms, miners, proxy installers and remote-access tools; one is
[td-agent](https://github.com/its-pickle-rickk/td-agent), which I have described separately. That is a
lower bound, counted by operation and not by re-examining every file. The weekly numbers rise over the period, but my sensor
coverage grew over the same weeks, so I do not claim the activity is increasing.

Do the sources that deliver over Docker also look for AI services? Some do, but no more than other
sources interested in Docker. Of the 363 sources that sent a container-create request, 61 touched the
Ollama port at some point in those seven weeks: 31 within ten minutes of a Docker request, and 18 in
the ten minutes before creating a container, as the kwagent source did. Against that, 15% of all
sources that touched the Docker port for any reason also touched the Ollama port (436 of 2,914), and
3% of all sources on any port did (2,510 of 85,148). So a source interested in Docker is about five
times likelier than average to try Ollama as well, whether or not it delivers anything. That describes
the port lists these scanners carry, not a distinct group of actors. I have not checked that every
sensor offered the Ollama port for the whole period.

## How it arrived

On 18 December 2026, at around 03:00 UTC, the address `23.254.137.4` (a rented server at a
US hosting company) made one 14-second visit to one of my sensors. In that time it sent four requests
to the Ollama API on port 11434, six to the Docker API on port 2375, and a few to web ports. Ollama
is software for running language models locally. The Ollama requests only looked: the front page, the
list of installed models (`/api/tags`), the model list in the OpenAI-compatible form (`/v1/models`), and
a path that a Vite development server would answer. Nothing asked a model to do anything. This
reads as a check for exposed AI and developer services. About eight seconds later one of the Docker requests created a container whose command named the download host described below.

The six Docker requests ran in a fixed order: a ping, a version query, a pull of the `alpine:latest` image, the creation of a container named `sys` followed by eight hexadecimal characters, a start, and a read-back of the container's state. None carried an API version in its path, which the Docker command-line tool and its libraries always send, so this was a hand-written client. All six carried the user agent `Python-urllib/3.12`, as did the two model-list requests. The front-page and Vite requests said `Mozilla/5.0` but had the same headers in the same order as the rest (`Accept-Encoding: identity`, `Host`, `User-Agent`, `Connection: close`), so they came from the same Python client with the name changed.

The script did not run on the sensor. I obtained the script and two of the files it names. What follows
is read from those files and from running them later in a closed lab, described below.

## What the script does

The script is 578 lines of shell. Line references below are to that file. Its comments are in idiomatic Chinese,
including slang for a long-held compromised machine (老肉鸡) and a note about moving such machines to a
new wallet. Neither Go program contains any Chinese text. That describes whoever wrote the script, not
necessarily whoever runs it, and not a nationality.

It picks a build for the machine's processor: x86-64, 64-bit ARM, three older ARM types, and MIPS in
both byte orders (L20-28). Everything goes into one hidden directory, `/var/lib/.kw` (L2). It also asks whether the machine has an
NVIDIA graphics card (`nvidia-smi`): in a routine that describes the card (`gpu_info`, L162-164), whose
result goes out with the check-in (L182); in the inventory it takes of the machine (L232); and just
before the miner starts (L544). A routine named `gpu_flags` (L91) supplies options to the miner's
launcher (L103), and the agent has a function named `gpuInfo`. So the script detects the card, reports
it to the operator, and turns on the miner's graphics-card options. `gpu_flags` produces the command-line flags `--cuda` and
`--opencl` (L93-94), which go onto the miner's command line (L126-130). A block just before the miner
starts uses the same two flags (L542-543) and also has the two names in quotes, as a configuration
file would write them (L546-549).
The miner I fetched cannot act on them. It is a statically linked build, and it contains none of
XMRig's OpenCL or CUDA option names and none of the library names those backends load, so it was built
without either. The script also downloads no graphics-card plugin. So mining on the card looks
intended, and with this miner it would not happen. What the miner does with flags it was not built to
know, I did not test: it may ignore them, or it may refuse to start. If it refuses, the script has a
second fault of the rootkit's kind, and on a machine with an NVIDIA card nothing would be mined at all.

It then works in this order: proxy node (L441), agent (L468), rootkit (L521), miner (L535, L563), and
last the two collection routines, started in the background (L567-568).

| Part | What it is | Dropped as | Held by me? |
| :-- | :-- | :-- | :-- |
| Proxy node (`pws`) | Go. Opens a WebSocket to the control host. By its symbol names, a SOCKS proxy | `.p2` | yes, x86-64 build |
| The agent | Go. Scans the internet at large for SSH, Docker, Ollama and developer and data tools, and asks the cloud metadata service for credentials. By its symbol names, also logs in over SSH to spread and takes commands from its server | `.a` | yes, x86-64 build |
| Rootkit | A preload library registered in `/etc/ld.so.preload`. Installed only on x86-64 with glibc 2.34 or later, running as root (L496-521) | | yes, fetched 21 December, not run |
| Miner | Monero: XMRig 6.27.0. Started under a name that imitates a kernel worker thread. Skipped on the oldest ARM type and on MIPS (L33). Its settings can be changed when the wallet or pool changes (L523-524) | `.k` | yes, fetched 21 December, not run |
| Collection | Two routines, `loot_scan` (L204-246) and `harvest2` (L249-309) | part of the script | yes |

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
(L173-203), and restarts its parts if they stop (the embedded watchdog script, from L312). It persists three ways: a file in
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
  the other matches every kernel from version 4 to 7. The script's variable names tie these to the two
  other CVE numbers in the loader's comment. Nothing else does, so I do not name them. The broad check
  is worth a second look, though: CVE-2026-143532 affects kernels from 4.11 onward, which is nearly the
  same range. It may be a crude "possibly vulnerable" test for that flaw filed under another label,
  or a mislabel. I cannot tell which from the script.

The script then sends one request to the control host's `/hit` path, marked `who=klpe`, carrying the
machine's address, kernel version, processor type and user ID with the three results.

[CVE-2026-143532](https://www.cve.org/CVERecord?id=CVE-2026-143532) is a real Linux kernel flaw, published on
7 December 2026: an unprivileged user can bind and listen on a TCP port that another user's program is
already listening on. It affects kernels from 4.11 until the fixed releases of December 2026. The
CVE record, issued by the Linux kernel project, scores it 7.8; [Red Hat](https://access.redhat.com/security/cve/CVE-2026-143532)
lists the same score and rates it Important. I read both on 21 December 2026; Red Hat's rating was
reported lower in the first days. That is taking over a port, not becoming root, so the loader's own
label for this step fits it loosely. One public tracker lists two public exploits for it, so working
code is within an operator's reach. That makes an exploit attempt by the helper plausible; it does not
tell me what the helper does.

**The two programs.** The script starts the proxy program in node mode against a WebSocket address on
the control host (launcher defined at L145-161, called at L441), and starts the agent beside it
(L134-144, called at L468). The loader also writes out a second, smaller script, its watchdog, which
carries its own copy of the proxy's address (L318) and restarts the proxy and the agent if they stop. What each was seen to do is in the next
section.

**Miner and rootkit.** Neither came with the original capture. I fetched both from the control host on
21 December (see *Contacts I made*) and ran neither. The miner is XMRig 6.27.0, a widely used open-source Monero miner, with no pool or wallet built in:
the loader supplies them. The pool it names is `gulf.moneroocean.stream:443` (L554), a large public
Monero pool. In the lab runs below, which
came first, the script asked for both and received dummies.

**The rootkit as served cannot work.** The script installs the rootkit only on x86-64 machines, and it
downloads the library from one fixed path with nothing to say which processor it wants. The file at
that path on 21 December was built for 64-bit ARM. An ARM library cannot be loaded into x86-64
programs: the system loader reports the error and carries on. So on the only machines where the script
installs it, the hook is written and hides nothing (this follows from the file's type and the script's condition;
I did not run it). Whether an x86-64 build was served at other times, I do not know.

**What the rootkit would hide.** This is read from the library, not seen running. It was
compiled from a file named `hide.c` with an Ubuntu 24.04 build of GCC 13.3.0, and its symbols are left
in. So it was built either on an ARM machine running Ubuntu 24.04 or with that system's
cross-compiler; the file does not say which. It
replaces four standard functions that programs use to list directories (`opendir`, `readdir`,
`readdir64`, `closedir`) and filters what they return for five places: `/proc`, `/etc/cron.d`,
`/etc/systemd/system`, `/etc/init.d` and `/etc/profile.d`. In `/proc` it reads each process's command
line and hides the process if the line contains one of seven strings: `/.kw`, `kworker/u8:2`,
`[kworker/2:1]`, `-mode node`, `workers.dev`, `systemd-journal` or `systemd-tmp`. Those are the install
directory, the two disguise names, the proxy's arguments and the persistence names. `systemd-tmp` is a
name I have not seen this loader use. On a 64-bit ARM machine, `ps`, `top` and `ls` would not show the
malware's processes or its startup files. This script never installs it on such a machine.

**Still being built.** On 21 December the control host was up and serving. The proxy program and the
agent it served were different builds from the ones I captured on 18 December, with different sizes and
hashes. The agent's version string encodes a build time of 20 December 2026, 15:30 UTC, and its archive
carries the same time. What I watched the two programs do in the lab was the 18 December builds. The function names discussed
below were read from both builds of the agent.

**Seen by others.** The proxy program, decompressed, was submitted to VirusTotal on 17 December 2026, a
day before it reached my sensor; 1 of about 64 engines flagged it, under a generic name. The script
appeared on MalwareBazaar later on 18 December, after my capture, labelled as a coin miner.
Neither submission was mine. The decompressed agent was on neither service when checked on 19 December.

## What it did in a closed lab

I ran the script twice in an isolated lab, as root on an x86-64 machine. The lab had no path to the
internet: its gateway forwards nothing and the lab network has no uplink. Connections were
redirected to a stand-in server or dropped. I checked before and after each run that nothing left the lab. In the first run the stand-in
answered every download with an empty or dummy file. In the second it served my own captured copies of
the proxy program and the agent, so those two started; the miner, the rootkit library and the privilege
script were still dummies.

**The script** (both runs)

- **It does not depend on DNS.** It wrote the control host's name into `/etc/hosts` with two Cloudflare
  addresses and connected to one of them directly. The capture holds no DNS query for the control host.
  Blocking the name at a resolver would not stop it, and DNS logs would show nothing. The name is
  still on the wire: in the TLS handshake (SNI) of its HTTPS connections and in the Host header of its
  plain HTTP downloads.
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
- **It scans the whole internet at random.** In about two and a half minutes of capture it sent connection attempts
  to 24,316 different addresses, about 158 a second, on 14 ports each. The addresses were spread evenly
  over the whole public internet, not gathered in cloud providers' ranges. It also tried to download the
  published address-range lists of Amazon, DigitalOcean and Google, which the lab did not supply; what
  it does with those lists when it gets them I did not see.
- **What it looks for.** On each address it tried the same 14 ports: 22, 80, 443, 2375 (the
  Docker API), 11434 (Ollama), 8088, 8188, 8265, 8500, 8501, 8888, 9000, 9200 and 9771. Several are the defaults of developer and data tools: Jupyter
  (8888), the Ray dashboard (8265), Hadoop YARN (8088), Consul (8500), Elasticsearch (9200), and 8188,
  the default of the ComfyUI image-generation server (the mapping of ports to products is my reading of the port numbers). Port 9000 is the
  default of the Portainer container manager, and the agent has a function named for Portainer. For 8501
  and 9771 I name no product. Nothing in the lab listened on these three, so no request content was seen.
- **What it asks.** Where a web port answered, it requested `/`, `/config`, `/v1/models` (the model list
  of an OpenAI-compatible service), `/@vite/client` (a Vite development server), `/api/kernelspecs`
  (Jupyter) and a Synology NAS information page, with the user agent `Mozilla/5.0`. The stand-in
  listened only on ports 80 and 443, so what it would send to the Docker or Ollama ports was not seen.
- **Compare the visitor.** The address that came to my sensor overlaps with this scan. It tried the
  Docker and Ollama ports and asked a web port for `/`, `/v1/models` and `/@vite/client`, as the agent
  does. One difference argues against it being a machine running the build I ran: it tried port
  8443, which is not in the agent's set of 14. Two other differences are weaker. It was not seen trying SSH, which
  the agent tries on every address, but a probe that never completed might not show. And it asked the
  web port for three paths where the agent asked the lab's stand-in for six, which may reflect how the
  two servers answered and not a different tool. What it asked the Ollama port cannot be compared: the
  lab did not listen there. The strongest evidence is the client itself. Every request in the visit came from one Python HTTP client, and the agent is a Go program whose own calls in the lab identified themselves as Go. So the visit was almost certainly made by a separate tool written in Python, not by the agent. Whether that tool belongs to the same operator, I cannot say from the requests; it delivered this operator's script.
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
  later and did not run it; what it would hide is described above from the file.
- The privilege script. I fetched the real one later and did not run it.
- Anything the control server would order. The agent received no commands and the proxy carried no
  traffic, because no real server was present. The one command channel I did see set up is the cron
  job: every three minutes it runs whatever the control host returns at `/r/<token>`.

## What the agent's function names say

The agent is a Go program whose function names can be recovered. Names are not behaviour: a function
can be unfinished, unused or misnamed, and I did not disassemble the program. I hold two builds: the 18 December one, which ran in the lab, and the 21 December one, which I fetched.
The earlier build's main package has 109 functions; the later has all of those and 15 more. Nothing
was removed. So the list below describes the build I watched, except where marked *new*, and the
changes show what the operator worked on in those three days. Both are one source file; the later was
also moved to a newer Go version. By name:

- **Thirteen exploits.** Functions named `exploit…` for Docker, SSH, Redis, Jupyter, Langflow, LiteLLM,
  ActiveMQ, Hadoop YARN, Confluence, Next.js, NetScaler, Jenkins and PHP-CGI. A function named for
  Docker fits the way kwagent reached my sensor; whether the visitor was running this agent is not
  settled (see *Compare the visitor* above). I did not see the agent use the function: nothing in the lab
  listened on the Docker port. The lab run showed a request for a
  Jupyter path, which is consistent with the Jupyter function; I did not trace which function sent it.
- **Twenty probes, then twenty-five.** Functions named `probe…` for AI services (OpenAI-style APIs, Gradio, Ray, and
  one named simply AI); for storage boxes and network gear (Synology, QNAP, TerraMaster, D-Link, "other
  NAS", Cisco); for Kubelet, Portainer, Elasticsearch, Memcached, etcd, Consul and TeamCity; and for web
  software (Drupal, IIS, generic web). *New* in the later build: probes for Ethereum-compatible
  blockchain nodes, the Freqtrade trading bot and a "trading panel", which together are the largest
  addition, and two more for web software. Going by the names, the newest work is aimed at cryptocurrency and
  trading systems. The Synology probe is by far the largest
  function in the program. The lab run showed the Synology and OpenAI-style requests; the rest
  are names only.
- **SSH.** `loadSSHDict`, `sshExecCmd` and `exploitSSH`. Two further names tie library calls to
  `sshExecCmd`: the Go compiler names a small helper after both the function it sits in and the library
  routine it comes from, and the program has `main.sshExecCmd.Password.func1` and
  `main.sshExecCmd.InsecureIgnoreHostKey.func2`. So that function logs in with a password and accepts any host key.
  That reading comes from the names alone. Together they describe a password list tried against SSH
  servers, then a command run on success.
- **Cloud metadata.** `fetchMetadata` is one of the larger functions, in line with the requests for
  five providers' credentials seen in the lab.
- **Target choice.** `loadCloudRanges`, `cloudRandomIP`, `randomIP` and `pickIP`: it can draw targets
  from cloud providers' ranges or at random. In the lab, where the range lists could not be downloaded,
  it scanned at random.
- **Inside the network it lands on.** `localSubnetTargets`, `intraScan`, `intraProbe` and `loadK8sPods`:
  it appears built to scan the local network and the pods of a Kubernetes cluster as well as the
  internet.
- **Honeypot avoidance.** `looksHoneypot`, `markLocalHP` and `isLocalHP` are in both builds;
  `sshBannerBad`, which by its name judges SSH banners, is *new*. The later build
  also contains the names of three public honeypot projects (`cowrie`, `kippo`, `opencanary`), SSH
  banner fragments, and a command that lists the directories those projects install into. So it tries
  to recognise well-known honeypot software and to remember what it has flagged. How the checks decide,
  I have not read.
- **Relay.** `startRelay`. By the same naming rule, `main.startRelay.NewSingleHostReverseProxy.func3`
  shows it calls Go's reverse-proxy routine: it appears able to forward web traffic.
- **Tasks from the server.** `dispatch`, `respCmd` and `reportEv` in both builds; `fetchTasks` and
  `statsLoop` are *new*.
- **The fifteen additions, counted.** Nine functions: the five new probes, `sshBannerBad`, `fetchTasks`,
  `statsLoop` and one named `nodePipeline`. The other six are helpers the compiler generates for those
  nine.

## Infrastructure

- Download and control host: `edge-static-9f3a.edge-sync-7k3a.workers.dev`, a Cloudflare Workers address. It served the script and both programs, and the script names a WebSocket path on it for the proxy node. The script also carries two fallback addresses for it;
  both belong to Cloudflare and are shared by many unrelated sites, so they are not indicators and I do
  not list them. Where the operator's own server is, I do not know. The host was answering on 21 December 2026.
- A hardcoded address, `135.126.199.3`. The script defines it and never uses it (L13). The block
  it sits in was registered to a US hosting company on 3 December 2026.
- Two kinds of token should not be confused. The token in the download paths is made up at random on
  each machine. Separately, the script carries fixed values set in its first lines: the wallet (L11), a key it
  sends with its check-ins and uploads and uses when starting the miner (L12), and the token it passes
  to the proxy node (L14, used in the proxy's start and restart routines). The last two look specific to
  this build and will not identify the next one.
- The source address `23.254.137.4` appears nowhere in the script.

## Why it matters

- **The way in seen here needs no exploit.** An unauthenticated Docker API lets anyone start a container with the
  host's disk mounted. Nothing is being bypassed.
- **The damage outlives the host.** kwagent collects credentials, so the loss can reach cloud accounts,
  code repositories, chat workspaces and databases well beyond the machine that was entered.
- **AI and developer tooling is in scope.** The agent, run in the lab, scanned for Docker and Ollama on
  the same addresses as Jupyter, Ray and ComfyUI's default port, and asked web servers for an
  OpenAI-style model list. The script searches for `sk-` keys.
- **Scanning is random and steady, not exhaustive.** One machine running the agent tried about 158
  addresses a second in the lab. At that rate a single machine would need about nine months to try
  every public IPv4 address once. How quickly an exposed port is found depends on how many machines run
  the agent, which I do not know.
- **DNS blocking and address blocking do not work.** The script pins the control host in the hosts
  file, so nothing is asked of DNS, and the addresses are Cloudflare's, shared with many unrelated
  sites. A proxy or firewall that reads the TLS server name or the HTTP Host header can still block or
  log it.

## Detection and hunting

*Detection rules are not included yet; see the appendix. Guidance that does not depend on them:*

- **Exposure.** Find any host answering on TCP 2375 without TLS client authentication, and any Ollama
  instance on 11434 reachable from outside. Close them; this removes the way in.
- **Docker events.** Container-create requests from outside addresses that set `Privileged` or bind-mount the host root; containers whose command downloads a script and pipes it into a shell. For this delivery tool in particular: requests to `/_ping`, `/version`, `/images/create?fromImage=alpine:latest` and `/containers/create` with no API version in the path, a container name of `sys` plus eight hexadecimal characters, and the user agent `Python-urllib/3.12` with `Accept-Encoding: identity` and `Connection: close`.
- **Files.** A directory `/var/lib/.kw` holding files named `.p2`, `.a`, `.k`, `.w` or `.kl143.py`.
- **Preload.** Any entry in `/etc/ld.so.preload` that you did not put there; here it named
  `/lib/libhide.so`. With the library as served, an infected x86-64 machine prints a loader warning
  that the object cannot be preloaded each time a program starts. That warning is the most visible
  sign this loader leaves.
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
- **Network.** Outbound connections from container hosts whose TLS server name or HTTP Host header
  is a `*.workers.dev` name that no deployed application uses. Look in proxy or TLS logs; DNS logs
  will not show it. This is a legitimate service, so it is a lead, not an alert.
- **If found.** Treat every credential reachable from the host as taken: cloud keys, SSH keys, registry
  logins, cluster configuration, API keys, GitHub and Slack tokens, and database passwords held in
  connection strings. Rotate them; do not stop at removing the files.

## Appendix

### Indicators

| Indicator | What it is |
| :-- | :-- |
| `23.254.137.4` | Source of the Docker and Ollama requests, 18 December 2026 |
| `edge-static-9f3a.edge-sync-7k3a.workers.dev` | Served the script and both programs |
| `135.126.199.3` | Defined in the script and never used; not a control address |
| `gulf.moneroocean.stream:443` | Mining pool named in the script (L554); a public pool used by many unrelated miners |
| `f16f287a31fc059e7746a552614cbb8524330ba5b4d62d4f3a0fb167654779d2` | The install script |
| `b46a2e505014a357c322af1ea23acaf75f2e115a79154df0bdac0dcabfa53a47` | Proxy node, x86-64, as served (gzip) |
| `bec2c3bbcd6e22c32324f9a880b6d03803fb28304d67b9aedac9131d90bc10ab` | Agent, x86-64, as served (gzip) |
| `de8605e6ddec373e372b65f10f155c587324bd80f666da639c678e59a80be191` | Proxy node after decompression (ELF, 5,660,856 bytes) |
| `a1c34df83711c432ab7af086393a1896c5796c7b0a8959eddbdc83c1e41b812a` | Agent after decompression (ELF, 6,500,504 bytes) |
| `46diR3BvfgwerKSKtwBsQASFctpVV6ZZGFCDw4huMWDcQGfAzxwcyXDXF1SpUKYMMg1sLnYAhGj4dVmNk2uBc9fNTWKKfYZ` | Monero wallet the miner pays into (script L11) |
| `wss://edge-static-9f3a.edge-sync-7k3a.workers.dev/pnode` | WebSocket address given to the proxy node (launcher L145-161; watchdog copy L318) |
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
- I do not claim a rising trend in Docker delivery. My counts are not adjusted for the growth of my own
  sensor coverage.

### Changes since first publication

- The first version of this report, published 21 December 2026 under the title "Two loaders through one
  open door: kwagent and td-agent", set kwagent beside td-agent. I found no link between the two, and
  the comparison rested on too little to carry, so it is removed. td-agent has its own report.
- The first version said 62 of the 363 Docker sources also tried the Ollama port. The correct figure is
  61. The first version also gave that figure without a base
  rate. The base rate is now given, and it shows the pairing is not special to delivering sources.
- A hunting suggestion for 64-bit ARM machines is removed: this loader never installs its rootkit there.
- "It is fast" is replaced by the scan rate and what it implies.
- Added in the second version: the mining pool, the graphics-card checks, and the section on the
  agent's function names.
- Third version: corrects a sentence that said everything about the two programs came
  from the 18 December builds; narrows "blocking by name does not work" to DNS blocking, since the name
  is still visible in TLS and HTTP; moves Jupyter from the probes to the exploits, where its function
  is named; states the basis for two readings of function names; says what the graphics-card checks
  are for as far as I know; corrects line references for the collection routine and the proxy's start. The second version said the visitor's requests matched
  the agent's scan and that this made it more likely the visitor ran the agent. Checked port by port,
  they do not match, and the text now says so.
- Fourth version: weakens the third version's "probably not" about the visitor. One difference, port
  8443, which is outside the agent's set, is solid; the others are weak, and one I had listed was no evidence at
  all, since the lab never listened on the Ollama port. Replaces "the card is used for mining" with what the
  script shows: it detects the card, reports it and switches on the miner's graphics-card options; I
  did not see mining on a card. Gives the full symbol names behind two readings, and says the Jupyter request is
  consistent with the Jupyter function, not traced to it.
- Fifth version: says whose score 7.8 is and when I read it; notes that the flaw affects kernels from
  4.11, close to the range of one of the script's version checks; notes that public exploits for it
  are reported; and corrects the fourth version's statement that the miner's OpenCL backend is built
  in. The miner served is a static build without it, so the graphics-card options do nothing.
- Sixth version: the fifth said the graphics-card options "are ignored". I did not run the miner, so
  that was an inference. The script passes them as command-line flags, and a miner built without those
  backends may ignore them or may refuse to start; the text now says so.
- Seventh version: adds the visitor's Docker requests and user agents. They show the visit came from a
  Python client, which settles more than the earlier port comparison did: the delivery was almost
  certainly made by a separate tool, not by the Go agent.
