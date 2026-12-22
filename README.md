# Automated Digital Twin Generation for Attack Simulation and Defence Validation in Small Enterprise Networks

A browser-based digital twin of a small office network. The twin is generated automatically from a network
description (or an nmap scan), shown as an interactive 3D cutaway office, and used to
replay simulated cyber attacks against the defences you choose, so you can see which controls stop what before
anything happens on a real network.

![Simulator after a ransomware run with no defences](docs/screenshot.png)

> **Simulation only.** Malware is described as behaviour (stages, MITRE ATT&CK techniques, signatures).
> No malicious code is included or executed. If you drop a real file onto the page, only its name, size,
> file type, entropy and SHA-256 hash are read, and it is modelled as an unknown sample.

## Features

- **3D office twin**: a six-desk studio (two facing rows of three), server rack with firewall, switch, server and NAS,
  printer, Wi-Fi access point and IP camera. Modelled procedurally in Blender (`blender/build_office.py`) and exported
  to glTF. Orbit, zoom, hover and click any device to inspect it; double-click to fly to it.
- **Automatic twin generation**: `config/network.json` (or your own file, or an nmap XML scan) becomes a twin with
  subnets/VLANs, DHCP addresses, MAC addresses, services, topology links, internet exposure and the known weaknesses
  of each device (from an illustrative CVE catalogue).
- **Defences**: 17 built-in controls (perimeter NGFW, host firewall, VLAN segmentation, IDS, IPS, antivirus, EDR,
  application allow-listing, patching, least privilege, MFA, account lockout, email gateway, user training, DNS filtering,
  backups, SIEM/SOC) with presets, tunable parameters and per-device targeting.
- **Your own firewalls, IDS, IPS and endpoint agents**: write rules (action, protocol, ports, source, destination,
  behaviour, signature, confidence, response). They are evaluated before the built-in controls.
- **Attacks**: six built-in profiles (human-operated ransomware, SMB worm, phishing RAT, RDP brute force,
  insider exfiltration, IoT botnet). Upload your own JSON/YAML profile, edit one in the page, or drop any file
  to get an unknown-sample profile built from its metadata.
- **Step-by-step playback**: attack traffic flies between devices; devices turn red (compromised), orange (detected),
  green (blocked) or violet (isolated), and their labels and monitors show the state. Play, pause, step, scrub, change speed.
- **Results**: resilience score and grade, devices compromised/encrypted, data stolen, time to detect and contain,
  kill-chain outcome per stage, which control stopped what, MITRE ATT&CK coverage, and prioritised recommendations
  that can be switched on with one click. Results are marked out of date as soon as the setup changes. Monte Carlo validation (300 runs) and a comparison against every preset. Download the
  report as Markdown or JSON.
- Everything you change is saved in your browser (localStorage).

## Run it on Windows

1. Install **Node.js 22 LTS** (or 20.19+) from <https://nodejs.org> with the default options.
2. Get the code, either:
   - **Download ZIP**: on the GitHub page click **Code → Download ZIP**, then right-click the ZIP → **Extract All**, or
   - **git**: `git clone https://github.com/FqpF-c/Automated-Digital-Twin-Generation-for-Attack-Simulation.git`
3. Open the folder and double-click **`start.bat`**. The first run installs the dependencies, then your browser opens
   at <http://localhost:5173>.

Or from a terminal (PowerShell or Command Prompt) inside the folder:

```bat
npm install
npm run dev
```

Stop the server with `Ctrl+C`. macOS and Linux use the same two commands.

Other commands:

| Command | What it does |
|---|---|
| `npm test` | Runs the automated tests (twin generation and simulation engine) |
| `npm run build` then `npm run preview` | Production build in `dist/` and a local preview of it |
| `npm run simulate -- --preset recommended --runs 300` | Runs a simulation from the command line and prints the report |
| `npm run experiments` | Reruns the preset, ablation, sensitivity and scaling experiments and writes `experiments/` (about 12 s) |
| `npm run import-nmap -- scan.xml > config/my-office.json` | Converts an nmap XML scan into a twin config |

If PowerShell refuses to run `npm` ("running scripts is disabled"), use Command Prompt, or run
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

## Using the simulator

1. **Network**: see the generated network and click a device to inspect it. *Import nmap scan*, *Load config* and
   *Edit config* generate a different twin.
2. **Defences**: pick a preset (None, Typical, Recommended, Hardened), then switch controls on or off, open one to tune
   it, or limit host controls to chosen devices (also possible from a device's card).
3. **Custom rules**: add a firewall, IDS, IPS or endpoint agent and write its rules.
4. **Attack**: choose a profile or drop a file, optionally choose the first device hit and a random seed, then
   **Run simulation** in the top bar. **Repeat 300 times** measures how reliable the setup is and **Compare presets**
   shows how much each preset helps.
5. **Results** and **Event log**: read what happened, turn on the suggested controls, then run again.

Keyboard: `Space` play/pause, `→` step, `R` reset camera, `Esc` close the device card.

## Writing your own controls

Custom controls can be built in the page or imported as JSON (an object or a list):

```json
{
  "name": "Branch firewall",
  "kind": "firewall",
  "enabled": true,
  "placement": "internal",
  "defaultAction": "allow",
  "rules": [
    { "action": "allow", "proto": "tcp", "ports": "445", "src": "subnet:USERS", "dst": "SRV-01" },
    { "action": "deny",  "proto": "tcp", "ports": "135-139,445,3389", "src": "subnet:USERS", "dst": "subnet:USERS" }
  ]
}
```

- `kind`: `firewall`, `ids` (alerts), `ips` (blocks) or `endpoint` (runs on hosts).
- `placement`: `perimeter` (internet edge), `internal` (between internal devices) or `host` (with `targets`).
- Firewall rules: first match wins, otherwise `defaultAction`. Fields: `action`, `direction` (`inbound`/`outbound`/`any`),
  `proto`, `ports`, `src`, `dst`.
- IDS/IPS rules: `name`, `behaviour` (`scan`, `exploit`, `lateral`, `bruteforce`, `c2`, `exfiltration`, `ddos`, `any`),
  optional `technique` (ATT&CK id prefix), `ports`, `signature` (text matched against the profile's signatures/IOCs),
  `confidence` (0 to 1).
- Endpoint rules: `behaviour` (`execute`, `credential_access`, `persistence`, `privilege_escalation`, `encryption`,
  `collection`, `any`), `response` (`alert`, `block`, `isolate`), `confidence`, optional `technique`/`signature`.
  An empty `targets` list means every endpoint.
- Selectors: `any`, `INTERNET`, a device id (`SRV-01`), `type:workstation`, `subnet:USERS`.

## Writing your own attack profile

Profiles are JSON or YAML files describing behaviour only. See `profiles/` for complete examples.

```yaml
id: my-ransomware
name: Ransomware via exposed RDP
family: ransomware
objective: encrypt          # encrypt | exfiltrate | disrupt | access
evasion: 0.4                # 0..1, how well it avoids signature detection
stealth: 0.4                # 0..1, how quiet it is on the network
signatures: [ "my-locker", "vssadmin delete shadows" ]
stages:
  - { action: brute_force, technique: T1110.001, name: Guess RDP passwords, port: 3389, targets: exposed }
  - { action: execute, technique: T1059.001, name: PowerShell loader }
  - { action: credential_access, technique: T1003.001, name: Dump LSASS, requiresAdmin: true }
  - { action: lateral_movement, technique: T1021.002, name: Spread over SMB, port: 445, targets: endpoints, waves: 2 }
  - { action: inhibit_recovery, technique: T1490, name: Delete backups }
  - { action: impact, technique: T1486, name: Encrypt files, effect: encrypt }
```

Stage actions: `phishing`, `exploit_public`, `brute_force`, `removable_media`, `valid_account` (initial access), then
`execute`, `persistence`, `privilege_escalation`, `defense_evasion`, `discovery`, `credential_access`, `lateral_movement`,
`c2`, `collection`, `exfiltration`, `inhibit_recovery`, `impact` (`encrypt`, `wipe`, `ddos`, `account`).
Profiles that carry `payload`, `code` or `shellcode` fields are rejected.

## Describing your own network

`config/network.json` lists `subnets` (id, name, cidr, vlan), `perimeter.portForwards` and `devices`
(id, name, type, os, subnet, optional ip, user, admin, criticality 1 to 5, data, services). Device types:
`workstation`, `laptop`, `server`, `nas`, `firewall`, `switch`, `printer`, `camera`, `ap`, `iot`.
Devices without an IP get a DHCP-style address. Devices are placed in the 3D office by id (`WS-01`…`WS-06`,
`SRV-01`, `NAS-01`, `FW-01`, `SW-01`, `PRN-01`, `CAM-01`, `AP-01`), then by type; extra devices are still simulated.

To build a config from a real network you own: `nmap -sV -O -oX scan.xml 192.168.1.0/24`, then use
**Import nmap scan** in the Network tab or `npm run import-nmap`. Only scan networks you are allowed to test.

## Reproducing the experiments

`npm run experiments` runs every preset against every profile with 1000 seeds each, adds and removes each control in
turn, shifts the evasion and stealth parameters, and times the engine on larger networks. Add `-- --runs 200` for a
quicker pass. Everything except the timings is deterministic.

## Rebuilding the 3D model (optional)

The ready-made model is in `public/models/office.glb`. To change it, edit `blender/build_office.py` and run it with
Blender 4.2 or newer (built with Blender 5.3; `blender --background --python blender/build_office.py -- --out public/models/office.glb`, or
`npm run model` if `blender` is on your PATH). Add `--render docs/blender-render.png` for a Cycles preview. Device
objects are named `DEV_<id>`, monitors `SCREEN_<id>` and status lights `LED_<id>_<n>`; the web app finds them by name.

## Architecture

```
config/network.json ─► src/twin/generator.js ─► twin (devices, subnets, links, weaknesses)
                                                    │
profiles/*.json|yaml ─► src/sim/profiles.js ─┐      ▼
defences + custom rules (src/sim/defences.js)┴► src/sim/engine.js ─► events + result ─► src/sim/report.js
                                                    │                                   (score, metrics, advice)
                                                    ▼
             src/scene/office.js (Three.js, office.glb)  ◄── src/main.js + src/ui/* (panels, playback)
```

- `src/twin`: twin generation, nmap import, vulnerability catalogue.
- `src/sim`: seeded discrete-event attack engine. Each connection passes custom firewalls, perimeter firewall/NAT,
  segmentation, host firewall, custom IDS/IPS, then IPS and IDS; each host action passes allow-listing, antivirus,
  custom endpoint agents and EDR. Detections are turned into containment when SIEM/EDR response is enabled.
  Techniques are mapped to MITRE ATT&CK.
- `src/scene`: loads the Blender model, maps `DEV_*` objects to twin devices, animates status, links and traffic.
- `src/ui`: panels, report view and helpers. `tests/`: Node test runner suites.

The vulnerability data, probabilities and timings are illustrative values chosen for teaching and comparison, not
measurements of real products.
