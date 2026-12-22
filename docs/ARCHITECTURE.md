# Architecture notes

## 1. Twin generation (`src/twin/generator.js`)
Input: a network description (`config/network.json`) or an nmap XML scan (`src/twin/nmap.js`).
Steps: validate ids and subnets, assign DHCP-style addresses (from .101 upwards) and deterministic MACs, attach
VLANs, match each device's OS and services against `vulnCatalog.js`, build the topology (internet → edge firewall →
core switch → devices, wireless devices via the access point) and list internet-exposed services from port forwards.

## 2. Defence model (`src/sim/defences.js`)
State per built-in control: `{ enabled, targets: 'all' | [deviceIds], params }`. Network controls apply everywhere;
host controls apply to the chosen devices of eligible types. Custom controls are user objects with rules.

## 3. Attack engine (`src/sim/engine.js`)
A seeded (mulberry32) discrete-event simulation. A profile is a list of stages; each stage acts from the attacker's
current footholds. Connection attempts go through: custom firewalls → perimeter firewall / NAT / egress policy →
VLAN segmentation → host firewall → is the port listening → custom IDS/IPS → built-in IPS → built-in IDS.
Host actions go through: application allow-listing → antivirus → custom endpoint agents → EDR. Detections become
containment after the SIEM response time (or immediately with EDR auto-isolate). Credentials (none / user / domain)
unlock lateral movement. Every step is emitted as an event with time, technique, source, destination, outcome and
the control responsible, which drives both the 3D playback and the report.

`monteCarlo()` re-runs the scenario with different seeds to estimate attacker success, detection rate and the
probability each device is compromised.

## 4. Report (`src/sim/report.js`)
Loss-based score: each device's criticality weighted by compromise, encryption (reduced if recoverable from
backups) and data theft; reaching the attacker's objective multiplies the score by 0.6. Grades A to F.
Recommendations are derived from what succeeded and which controls were missing, each with an "apply" payload.

## 5. Visualisation (`src/scene/office.js`)
Three.js renderer with ACES tone mapping, soft shadows and a room environment map. Status colours live in `src/ui/theme.js` and are shared by the scene, the
panels and the CSS. The Blender model's
`DEV_<id>` objects are mapped to twin devices; status is shown by emissive tint, floating markers, LED colour and a
canvas texture on each monitor. Packets travel along Bézier arcs between device anchors.
