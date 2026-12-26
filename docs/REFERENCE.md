# OnionLab

Isolated, loopback-only private Tor lab (never touches public Tor).

- `partA_chutney/` - real Tor via Chutney (network, onion_service, obfs4, dns_leak, scripts)
- `partB_onionsim/` - OnionSim, a custom Python simulator
  - `onionsim/` cells, crypto, directory, hsdir, relay, exit_relay, webserver, onion_service, client
  - `tests/` run with `cd partB_onionsim && python -m pytest`
  - `dashboard/` live dashboard; `attacker/` capture + correlation + scoring; `wireshark/` ONIONSIM dissector;
    `scripts/` run_all, run_experiment, benchmark, netem_profiles

Run a node, from `partB_onionsim/`: `python -m onionsim.directory --key-file auth.key`,
`python -m onionsim.hsdir`, `python -m onionsim.webserver`, `python -m onionsim.relay --id R1`,
`python -m onionsim.exit_relay --id Exit1 [--evil-exit]`, `python -m onionsim.onion_service ...`,
`python -m onionsim.client --mode ordinary --once ...`

## Phase 5 (shaping, attacker, scripts) - Linux/WSL2, run from `partB_onionsim/`

    pip install -r requirements.txt
    python scripts/run_all.py --clients 10 --tmux [--evil-exit] [--spy] [--shaping "pad=0.5,cover=50,delay=100"]
    sudo python scripts/run_experiment.py --exp all --resume      # Exp 1-5 + latency, plots -> analysis/
    sudo python scripts/run_experiment.py --exp 2 3 --quick       # smoke run
    python scripts/benchmark.py --repeats 20                      # Direct / 3-hop / 6-hop / Defence-On
    python -m attacker.capture live --duration 60 --out cap.json.gz   # (root) points A + B, shared clock
    python -m attacker.score cap.json.gz --truth run/truth/clients.jsonl --n-clients 10 --out analysis/attacker_results.json

Shaping is off unless `ONIONSIM_SHAPING` is set; `run_all` also exposes `run/shaping.cfg`, re-read live by every
client circuit and exit (e.g. `echo "pad=1,cover=100,delay=100" > run/shaping.cfg`).
Wireshark: copy `wireshark/onionsim.lua` to the Wireshark plugins folder (decodes TCP 8001-8010).
Experiment 4 needs `--plain-pcap` / `--obfs4-pcap` captured in Part A (classic pcap, not pcapng).

## War Room (eleven labs) - one command, from `partB_onionsim/`

    pip install -r requirements.txt
    python3 scripts/demo.py              # network + evil exit + War Room, auto-plays the narrated story
    python3 scripts/demo.py --socks      # + SOCKS5 front door on 127.0.4.2:9050
    # open http://127.0.4.1:8080/lab  INSIDE the machine/VM that runs it (127.x is local)

| # | Lab | Tor gap it answers | Where |
|---|-----|--------------------|-------|
| F1 | Guard Monte Carlo | long-term profiling | `attacker/guardsim.py`, client `--guard-mode sticky --guard-file` |
| F2 | Website-fingerprinting lab | traffic shape leaks the page | `attacker/fingerprint.py` (model + `--live` real cells) |
| F3 | Flood vs Proof-of-Work | hidden-service DoS | `onionsim/pow.py` (queue model + real hashcash) |
| F4 | Live packet journey | layered encryption, visibly | `/api/peel` + `lab.js` |
| F5 | Human-mistake scene | plaintext HTTP through evil exit | live: Exit1 `--evil-exit` log |
| F6 | Cinematic demo | presenting | `/lab?cinematic=1` |
| P1 | End-to-end timing | burst correlation | `/api/correlate`, sticky guards, shaping |
| P2 | Evil exit | HTTP rewriting | `onionsim/badexit.py`, `--https-only`, `ONIONSIM_BADEXIT_FILE` |
| P3 | Human error | creds / real IP in requests | `onionsim/opsec.py`, `--opsec warn|block` |
| P4 | Apps outside Tor | proxy bypass, fingerprinting | `onionsim/socks.py`, `--uniform-headers`, `/whoami` |
| P5 | Website fingerprinting | see F2 | bucket / constant-rate defences, with cost |

Client flags: `--guard-mode {sticky,random} --guard-file F --https-only --opsec {off,warn,block} --uniform-headers`.
SOCKS: `curl --socks5-hostname 127.0.4.2:9050 http://127.0.2.1:9001/whoami` (the server sees the exit, not you; use
`--noproxy ''` if your shell exports `no_proxy` for 127.0.0.0/8). Per-username circuits: `--proxy-user alice:x`.
Bad-exit scan: `python -m onionsim.badexit --authority-key-file run/authority.key --out run/badexits.json --dashboard`.

Honesty notes: the guard simulation and the fingerprinting traces are *models* (labelled in the UI); the human-mistake,
leak and bad-exit labs run against the real OnionSim network. Padding and random delay do **not** stop website
fingerprinting; only heavy constant-rate tunnels do, at several times the bandwidth. Tests: `python -m pytest`
(live tests auto-skip unless the network is running; set `ONIONSIM_RUN_DIR` if you used `--run-dir`).

Variable path length: `--hops 3..6|random` on `onionsim.client`, `onionsim.socks`, `run_all.py` and `demo.py`
(circuit = guard + N-2 random distinct middles + exit; `random` re-rolls the length for every circuit). The packet
journey in the War Room animates 3-6 real layers.


## Anime themes, measured attacks, Red-Team Arena, report
- War Room themes (picker top-right, or `/lab?theme=sky|sakura|pastel|neon|blaze|kitsune`).
- Measured (not modelled) attacks: War Room "measure" buttons, or `partB_onionsim/attacker/realtime.py` (needs root, `--clients N`). Results in `analysis/measured_*.json`. Padding/delay do **not** stop fingerprinting in these runs.
- Card 12 Red-Team Arena: buy relays under a budget; defender picks guard policy / hops / HTTPS. Path selection is real, users are simulated; the correlation-success knob is an assumption.
- `python3 scripts/report.py` builds `analysis/OnionLab_Report.pdf` (MEASURED vs MODEL labelled). Part A is reported only if `analysis/partA.json` exists (not measured so far).

- Card 13 **Packet Walk**: see every relay of every layer as a mesh and let the dice auto-select one relay per layer (or click relays yourself, or pick one of five self-tested circuits, 3-6 hops), send text / upload a file / download a file, and push the packet relay by relay yourself. A built-in Wireshark pane (packet list, protocol tree, hex dump with field highlighting) captures at any node or link; tick "I am inside this node" to see what that node can decrypt (digest check, RelCmd, destination at the exit). Frames use real onion-layer crypto; RTT/bandwidth of the candidate paths are a model.


## Reality mode (everything measured on running processes)

Start the realistic network (needs ~2 GB RAM for 40 processes):

```bash
cd partB_onionsim
sudo python3 scripts/demo.py --realistic --clients 8      # starts the onion service too; or: sudo python3 scripts/run_all.py --realistic --clients 8
```

| What | How it is real |
|---|---|
| Network | 30 relays + 6 exits (`--relays/--exits`, up to 60 + 12), each its own process with persistent keys (R9+ on 127.0.5.x, Exit3+ on 127.0.6.x) |
| Path selection | Tor-like: bandwidth-weighted, Guard flag, sticky guard with fallback when the guard is unreachable |
| Links | `--geo on`: every socket write is delayed by country-to-country latency with jitter and limited by the sender's bandwidth (`onionsim/linkem.py`, `onionsim/topology.py`) |
| Churn | `--churn 60`: a relay dies and comes back (same identity) every minute; clients must rebuild circuits (`run/churn.jsonl`) |
| Key log | relays write their hop keys to `run/keylog.jsonl` (like SSLKEYLOGFILE) so captures can be decrypted; disable with `--no-keylog` |
| Packet Walk (card 13) | a real circuit over the path you pick, captured on `lo`, every cell decrypted as the receiving relay did; `.pcap` export opens in Wireshark with `wireshark/onionsim.lua` (run Wireshark as a normal user: Lua is disabled for root) |
| Arena + guards (cards 2, 12) | network "LIVE": 2-25 real users build real circuits for N days; the attacker's view comes from the compromised relays' own records; correlation success = our measured timing attack |
| Timing attack (card 3) | AF_PACKET capture, interleaved repeated rounds, 95% Wilson intervals |
| Fingerprinting (card 10) | 40 multi-resource sites loaded like a browser; closed world + open world (TPR/FPR) per defence |
| Part A vs B (card 14) | `sudo -E CHUTNEY_PATH=~/chutney bash ../partA_chutney/scripts/run_compare.sh`: real Tor (Chutney, 12 nodes) and OnionSim measured by the same SOCKS client on the same sites |
| Onion flood vs PoW (card 4) | "Flood the live onion service" (or `sudo python3 -m attacker.hsflood --run-dir run`): bots send valid INTRODUCE1 cells over real intro circuits, 3 honest users open the `.onion`; the service has a bounded effort-ordered queue and raises its suggested PoW effort under pressure (`run/pow.cfg`, stats in `run/onion_stats.json`); solving bots get one CPU core each |
| Report | `python3 scripts/report.py` → `analysis/OnionLab_Report.pdf`, every figure labelled MEASURED or MODEL |

Chutney on Python 3.13+: `partA_chutney/compat/cgitb.py` and `pip install pyasyncore pyasynchat` (run_compare.sh does both);
listeners are bound to 127.0.0.1 explicitly so it also works without IPv6.
