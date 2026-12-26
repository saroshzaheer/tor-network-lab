# Tor Network Lab (OnionLab)

A private Tor-style network that runs entirely on one machine, built to show where onion routing protects you, where it does not, and what each defence costs.

*Computer Networks course project.*

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20WSL2-lightgrey)
![Scope](https://img.shields.io/badge/network-loopback%20only-success)

![War Room dashboard](docs/images/war-room.png)

> **Loopback only.** Everything binds to `127.0.0.0/8` and nothing connects to the public Tor network. The attack modules work against this lab's own simulated relays and exist for teaching and research.

## What is inside

| Part | What it is |
|---|---|
| **A: `partA_chutney/`** | A real, private Tor network built with [Chutney](https://gitlab.torproject.org/tpo/core/chutney): onion service with client authorization, obfs4 bridge, DNS-leak demo |
| **B: `partB_onionsim/`** | **OnionSim**, a Tor-like network written from scratch in Python: 512-byte cells, layered encryption, directory authority, HSDir, relays, exits and onion services, each running as its own process |

On top of OnionSim there is a browser dashboard, the **War Room**, with 14 interactive labs.

## Highlights

- **Variable-length circuits** of 3 to 6 hops, with bandwidth-weighted path selection and sticky guards
- **Packet Walk**: build a real circuit, capture it on `lo`, decrypt it hop by hop and export a `.pcap` (Wireshark dissector included)
- **Timing correlation and website fingerprinting**, measured on captured traffic
- **Onion-service flood vs proof-of-work**, with an effort level that adapts under load
- **Evil-exit scanner** and an opsec firewall that catches credentials sent over plain HTTP
- **Red-Team Arena**: an attacker buys relays on a budget while the defender chooses the guard policy
- **Realistic mode**: 30 relays + 6 exits with country-to-country latency, bandwidth limits and relay churn

![Packet journey: every relay removes one layer](docs/images/packet-journey.png)

![Packet Walk: a captured circuit, decrypted hop by hop](docs/images/packet-walk.png)

## Quick start

Needs Linux or WSL2 and Python 3.10+. Live packet capture needs root.

```bash
git clone https://github.com/saroshzaheer/tor-network-lab.git
cd tor-network-lab/partB_onionsim
pip install -r requirements.txt
sudo python3 scripts/demo.py --no-browser
```

Then open <http://127.0.4.1:8080/lab> in a browser on the same machine. If `sudo` cannot find the packages, run it with your virtual environment's Python.

Realistic network (about 2 GB of RAM):

```bash
sudo python3 scripts/demo.py --realistic --clients 8
```

Tests:

```bash
python3 -m pytest
```

Tests that need a running network skip themselves when it is not up.

## Measured results

From the runs saved in [`partB_onionsim/analysis/`](partB_onionsim/analysis), with emulated link delays on.

**Timing correlation** (6 clients, random guess = 17%)

| Defence | Attacker's top-1 accuracy | 95% interval | Extra bandwidth |
|---|---|---|---|
| None | 53% | 45–61% | 0% |
| 50% padding + 100 ms delay | 47% | 38–56% | +46% |
| 100% padding + cover + 300 ms delay | 52% | 42–62% | +122% |

**Onion-service flood** (3 honest users)

| Scenario | Successful connections |
|---|---|
| No attack | 26 / 26 |
| Flood, proof-of-work off | 4 / 10 |
| Flood, proof-of-work on, bots do not solve | 18 / 20 |
| Flood, proof-of-work on, bots solve | 11 / 14 |

In these runs, padding and delay raised the cost without clearly lowering timing-attack accuracy, while proof-of-work kept most honest users connected.

Full write-up: [OnionLab_Report.pdf](partB_onionsim/analysis/OnionLab_Report.pdf)

## Limitations

- OnionSim is a teaching implementation, not Tor. Do not use it for real anonymity.
- Everything runs on one machine, and link delay is emulated.
- Site and user counts are small, so treat the figures as lab results. The dashboard and report label each figure as measured or modelled.

## Project layout

```text
partA_chutney/     real Tor test network (Chutney), onion service, obfs4, DNS-leak demo
partB_onionsim/
  onionsim/        cells, crypto, directory, relays, exits, client, onion service
  attacker/        capture, correlation, fingerprinting, flood, guard simulation
  dashboard/       War Room web interface
  scripts/         demo, experiments, benchmark, report builder
  tests/           pytest suite
  wireshark/       Lua dissector for OnionSim cells
  analysis/        saved measurements and PDF report
docs/REFERENCE.md  every command, flag and lab in detail
```
