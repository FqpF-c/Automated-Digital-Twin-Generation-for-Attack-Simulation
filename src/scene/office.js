// 3D view of the digital twin: loads the Blender-built office (public/models/office.glb),
// maps its DEV_<id> nodes to twin devices and visualises device state, network links and
// attack traffic.
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { GLTFLoader } from 'three/addons/loaders/GLTFLoader.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import { EffectComposer } from 'three/addons/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/addons/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/addons/postprocessing/UnrealBloomPass.js';
import { OutputPass } from 'three/addons/postprocessing/OutputPass.js';

export const STATUS_COLORS = {
  clean: '#5eead4',
  delivered: '#facc15',
  compromised: '#ef4444',
  detected: '#f59e0b',
  contained: '#38bdf8',
  blocked: '#22c55e',
  encrypted: '#b91c1c',
  impacted: '#fb7185',
  unmapped: '#64748b',
};

export const STATUS_LABEL = {
  clean: 'Online',
  delivered: 'Payload delivered',
  compromised: 'Compromised',
  detected: 'Compromised, detected',
  contained: 'Isolated',
  blocked: 'Attack blocked',
  encrypted: 'Files encrypted',
  impacted: 'Data accessed',
};

const SLOT_TYPES = {
  workstation: ['WS-01', 'WS-02', 'WS-03', 'WS-04', 'WS-05', 'WS-06'],
  laptop: ['WS-01', 'WS-02', 'WS-03', 'WS-04', 'WS-05', 'WS-06'],
  server: ['SRV-01'], nas: ['NAS-01'], firewall: ['FW-01'], switch: ['SW-01'], printer: ['PRN-01'], camera: ['CAM-01'], ap: ['AP-01'], iot: ['CAM-01', 'PRN-01'],
};

/** Map twin devices onto the model's device slots (same id first, then by type). */
export function assignSlots(twin, slotIds) {
  const free = new Set(slotIds);
  const map = {};
  for (const d of twin.devices) {
    const want = d.sceneSlot || d.id;
    if (free.has(want)) { map[d.id] = want; free.delete(want); }
  }
  for (const d of twin.devices) {
    if (map[d.id]) continue;
    const slot = (SLOT_TYPES[d.type] || []).find((s) => free.has(s));
    if (slot) { map[d.id] = slot; free.delete(slot); }
  }
  return map;
}

export class OfficeScene {
  constructor(canvas, { onSelect, onHover } = {}) {
    this.canvas = canvas;
    this.onSelect = onSelect;
    this.onHover = onHover;
    this.slots = {}; // slotId -> { node, meshes, materials, screen, anchor, marker }
    this.deviceToSlot = {};
    this.slotToDevice = {};
    this.state = {};
    this.packets = [];
    this.bursts = [];
    this.leds = [];
    this.links = new THREE.Group();
    this.clock = new THREE.Clock();
    this.selected = null;
    this.hovered = null;
    this.camTween = null;
    this.init();
  }

  init() {
    const r = new THREE.WebGLRenderer({ canvas: this.canvas, antialias: true, powerPreference: 'high-performance' });
    r.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    r.setClearColor(0x000000, 1);
    r.outputColorSpace = THREE.SRGBColorSpace;
    r.toneMapping = THREE.ACESFilmicToneMapping;
    r.toneMappingExposure = 1.05;
    r.shadowMap.enabled = true;
    r.shadowMap.type = THREE.PCFShadowMap;
    this.renderer = r;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x000000);
    this.scene = scene;
    const pmrem = new THREE.PMREMGenerator(r);
    scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environmentIntensity = 0.35;

    this.camera = new THREE.PerspectiveCamera(30, 1, 0.1, 200);
    this.homePos = new THREE.Vector3(13.6, 11.9, 13.6);
    this.homeTarget = new THREE.Vector3(0.0, 0.6, 0.2);
    this.camera.position.copy(this.homePos);

    const c = new OrbitControls(this.camera, this.canvas);
    c.target.copy(this.homeTarget);
    c.enableDamping = true;
    c.dampingFactor = 0.08;
    c.minDistance = 5;
    c.maxDistance = 40;
    c.maxPolarAngle = Math.PI * 0.46;
    c.screenSpacePanning = true;
    c.addEventListener('start', () => { this.camTween = null; });
    this.controls = c;

    // warm interior lighting, a daylight key through the window and a soft fill
    scene.add(new THREE.HemisphereLight(0xfff2dc, 0x2a2018, 1.3));
    const sun = new THREE.DirectionalLight(0xffe6c4, 2.4);
    sun.position.set(6, 12, -10);
    sun.target.position.set(0, 0, 0);
    sun.castShadow = true;
    sun.shadow.mapSize.set(2048, 2048);
    Object.assign(sun.shadow.camera, { left: -9, right: 9, top: 9, bottom: -9, near: 1, far: 40 });
    sun.shadow.bias = -0.0004;
    sun.shadow.normalBias = 0.02;
    scene.add(sun, sun.target);
    const fill = new THREE.DirectionalLight(0xdfe8ff, 0.7);
    fill.position.set(10, 8, 12);
    scene.add(fill);
    const lamp = new THREE.PointLight(0xffc98a, 6, 7, 1.6);
    lamp.position.set(-4.45, 1.6, 3.45);
    scene.add(lamp);
    const windowGlow = new THREE.PointLight(0xfff0d8, 8, 9, 1.4);
    windowGlow.position.set(2.6, 1.9, -3.2);
    scene.add(windowGlow);

    this.links.visible = true;
    scene.add(this.links);

    this.composer = new EffectComposer(r);
    this.composer.addPass(new RenderPass(scene, this.camera));
    this.bloom = new UnrealBloomPass(new THREE.Vector2(1, 1), 0.32, 0.25, 2.4);
    this.composer.addPass(this.bloom);
    this.composer.addPass(new OutputPass());

    this.raycaster = new THREE.Raycaster();
    this.pointer = new THREE.Vector2();
    this.canvas.addEventListener('pointermove', (e) => this.handlePointer(e, false));
    this.canvas.addEventListener('click', (e) => this.handlePointer(e, true));
    this.canvas.addEventListener('dblclick', () => { if (this.hovered) this.focusDevice(this.slotToDevice[this.hovered]); });
    window.addEventListener('resize', () => this.resize());
    this.resize();
    this.renderer.setAnimationLoop(() => this.frame());
  }

  async load(url) {
    const gltf = await new GLTFLoader().loadAsync(url);
    const root = gltf.scene;
    root.traverse((o) => {
      if (!o.isMesh) return;
      const n = o.name.toLowerCase();
      o.receiveShadow = true;
      o.castShadow = !/floor|rug|slab|wall|window|cap_|edge_|skirting|curtain/.test(n);
      if (o.material?.emissive && o.material.emissiveIntensity > 0 && o.material.emissive.getHex() !== 0) {
        o.castShadow = false;
      }
    });
    this.scene.add(root);
    this.root = root;
    root.updateMatrixWorld(true);

    const internet = new THREE.Group();
    internet.position.set(-2.5, 5.6, -6.2);
    const globe = new THREE.Mesh(new THREE.IcosahedronGeometry(0.45, 1), new THREE.MeshBasicMaterial({ color: 0x60a5fa, wireframe: true, transparent: true, opacity: 0.75 }));
    internet.add(globe);
    this.internetGlobe = globe;
    this.scene.add(internet);
    this.internetAnchor = internet.position.clone();

    root.traverse((o) => {
      if (!o.name.startsWith('DEV_')) return;
      const slot = o.name.slice(4);
      const meshes = [];
      o.traverse((m) => {
        if (!m.isMesh) return;
        m.material = m.material.clone();
        m.userData.baseEmissive = m.material.emissive ? m.material.emissive.clone() : null;
        m.userData.baseEmissiveIntensity = m.material.emissiveIntensity ?? 0;
        m.userData.slot = slot;
        meshes.push(m);
        if (m.name.startsWith('LED_')) this.leds.push({ mesh: m, phase: Math.random() * 10, speed: 2 + Math.random() * 6 });
      });
      const box = new THREE.Box3().setFromObject(o);
      const top = new THREE.Vector3((box.min.x + box.max.x) / 2, box.max.y, (box.min.z + box.max.z) / 2);
      const center = box.getCenter(new THREE.Vector3());
      const screenMesh = meshes.find((m) => m.name.startsWith('SCREEN_'));
      let screen = null;
      if (screenMesh) screen = this.makeScreen(screenMesh, slot);
      const marker = this.makeMarker();
      const rackIdx = ['FW-01', 'SW-01', 'SRV-01', 'NAS-01'].indexOf(slot);
      const inRack = rackIdx >= 0;
      if (inRack) {
        // rack units: markers float in a column in front of the rack
        marker.position.set(center.x + 0.15, 2.6 - rackIdx * 0.42, box.max.z + 0.45);
      } else marker.position.copy(top).add(new THREE.Vector3(0, 0.45, 0));
      marker.userData.baseY = marker.position.y;
      marker.userData.slot = slot;
      this.scene.add(marker);
      this.slots[slot] = { node: o, meshes, screen, anchor: inRack ? new THREE.Vector3(center.x, center.y, box.max.z + 0.05) : center, marker, box };
    });
    this.dimLights = root.getObjectByName('Hex_Light_0');
  }

  slotIds() {
    return Object.keys(this.slots);
  }

  makeScreen(mesh, slot) {
    const canvas = document.createElement('canvas');
    canvas.width = 512;
    canvas.height = 300;
    const tex = new THREE.CanvasTexture(canvas);
    tex.flipY = false;
    tex.colorSpace = THREE.SRGBColorSpace;
    tex.anisotropy = 4;
    mesh.material = new THREE.MeshBasicMaterial({ map: tex, toneMapped: false });
    mesh.userData.slot = slot;
    return { canvas, ctx: canvas.getContext('2d'), tex, mesh };
  }

  drawScreen(slot) {
    const s = this.slots[slot];
    if (!s?.screen) return;
    const { ctx, canvas, tex } = s.screen;
    const devId = this.slotToDevice[slot];
    const st = devId ? this.visualStatus(devId) : 'unmapped';
    const dev = devId ? this.devices?.[devId] : null;
    const W = canvas.width;
    const H = canvas.height;
    const bg = {
      clean: ['#0b2440', '#123d63'], delivered: ['#3b2f06', '#57440b'], compromised: ['#3a0909', '#6b0f0f'], detected: ['#3d2504', '#6b4108'],
      contained: ['#062538', '#0b3d5c'], blocked: ['#062a17', '#0b4a29'], encrypted: ['#1a0000', '#4a0000'], impacted: ['#3a0a18', '#5a1024'], unmapped: ['#111', '#222'],
    }[st] || ['#111', '#222'];
    const g = ctx.createLinearGradient(0, 0, W, H);
    g.addColorStop(0, bg[0]);
    g.addColorStop(1, bg[1]);
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, W, H);
    ctx.fillStyle = 'rgba(255,255,255,0.08)';
    ctx.fillRect(0, 0, W, 34);
    ctx.fillStyle = '#e2e8f0';
    ctx.font = '600 20px system-ui, sans-serif';
    ctx.fillText(devId || 'unused', 14, 24);
    ctx.font = '16px system-ui, sans-serif';
    ctx.fillStyle = '#94a3b8';
    ctx.textAlign = 'right';
    ctx.fillText(dev?.ip || '', W - 14, 24);
    ctx.textAlign = 'center';
    const color = STATUS_COLORS[st] || '#fff';
    const label = {
      clean: 'Online', delivered: 'Suspicious file opened', compromised: 'COMPROMISED', detected: 'THREAT DETECTED', contained: 'ISOLATED',
      blocked: 'THREAT BLOCKED', encrypted: 'FILES ENCRYPTED', impacted: 'DATA ACCESSED', unmapped: 'Not in twin',
    }[st];
    if (st === 'clean') {
      // tiny fake desktop
      for (let i = 0; i < 4; i++) {
        ctx.fillStyle = 'rgba(148,197,255,0.25)';
        ctx.fillRect(22, 56 + i * 52, 40, 34);
      }
      ctx.fillStyle = 'rgba(255,255,255,0.1)';
      ctx.fillRect(110, 70, 340, 170);
      ctx.fillStyle = '#5eead4';
      ctx.font = '600 26px system-ui, sans-serif';
      ctx.fillText(dev?.user ? dev.user.split(' ')[0] : 'Online', 280, 160);
    } else {
      ctx.fillStyle = color;
      ctx.font = '800 40px system-ui, sans-serif';
      ctx.fillText(label, W / 2, H / 2 + 10);
      ctx.font = '18px system-ui, sans-serif';
      ctx.fillStyle = '#e5e7eb';
      const sub = { encrypted: 'Your files have been encrypted (simulated)', contained: 'Network access cut by defences', blocked: 'Security control stopped the attack', detected: 'Alert raised by security tooling' }[st];
      if (sub) ctx.fillText(sub, W / 2, H / 2 + 48);
    }
    ctx.textAlign = 'left';
    tex.needsUpdate = true;
  }

  makeMarker() {
    const g = new THREE.Group();
    const gem = new THREE.Mesh(new THREE.OctahedronGeometry(0.11, 0), new THREE.MeshBasicMaterial({ color: STATUS_COLORS.clean, toneMapped: false, transparent: true, opacity: 0.9 }));
    const ring = new THREE.Mesh(new THREE.RingGeometry(0.16, 0.2, 32), new THREE.MeshBasicMaterial({ color: STATUS_COLORS.clean, side: THREE.DoubleSide, toneMapped: false, transparent: true, opacity: 0.55 }));
    ring.rotation.x = -Math.PI / 2;
    ring.position.y = -0.12;
    g.add(gem, ring);
    g.userData.gem = gem;
    g.userData.ring = ring;
    return g;
  }

  /** Bind a twin to the model. Returns the device->slot map. */
  setTwin(twin) {
    this.twin = twin;
    this.devices = Object.fromEntries(twin.devices.map((d) => [d.id, d]));
    this.deviceToSlot = assignSlots(twin, this.slotIds());
    this.slotToDevice = Object.fromEntries(Object.entries(this.deviceToSlot).map(([d, s]) => [s, d]));
    this.resetStates();
    this.buildLinks();
    return this.deviceToSlot;
  }

  resetStates() {
    this.state = {};
    for (const d of this.twin?.devices || []) this.state[d.id] = { status: 'clean', detected: false, encrypted: false, exfiltrated: false, share: false };
    this.packets.forEach((p) => this.scene.remove(p.mesh));
    this.packets = [];
    this.refreshAll();
  }

  visualStatus(id) {
    const s = this.state[id];
    if (!s) return 'clean';
    if (s.status === 'contained') return 'contained';
    if (s.encrypted) return 'encrypted';
    if (s.status === 'compromised') return s.detected ? 'detected' : 'compromised';
    if (s.status === 'delivered') return s.detected ? 'detected' : 'delivered';
    if (s.exfiltrated || s.share) return 'impacted';
    if (s.status === 'blocked') return 'blocked';
    return 'clean';
  }

  applyEffect(eff) {
    const s = this.state[eff.device];
    if (!s) return;
    if (eff.status) {
      const rank = { clean: 0, blocked: 1, delivered: 2, compromised: 3, contained: 4 };
      if (eff.status === 'contained' || (rank[eff.status] ?? 0) >= (rank[s.status] ?? 0)) s.status = eff.status;
    }
    if (eff.flag === 'detected') s.detected = true;
    if (eff.flag === 'encrypted') s.encrypted = true;
    if (eff.flag === 'exfiltrated') s.exfiltrated = true;
    if (eff.flag === 'share') s.share = true;
    this.refresh(eff.device);
  }

  refreshAll() {
    for (const slot of this.slotIds()) {
      const id = this.slotToDevice[slot];
      if (id) this.refresh(id);
      else this.paintSlot(slot, 'unmapped');
    }
  }

  refresh(id) {
    const slot = this.deviceToSlot[id];
    if (!slot) return;
    this.paintSlot(slot, this.visualStatus(id));
  }

  paintSlot(slot, status) {
    const s = this.slots[slot];
    if (!s) return;
    const color = new THREE.Color(STATUS_COLORS[status] || '#ffffff');
    s.status = status;
    s.marker.visible = status !== 'unmapped';
    s.marker.userData.gem.material.color.copy(color);
    s.marker.userData.ring.material.color.copy(color);
    s.marker.userData.pulse = !['clean', 'unmapped'].includes(status);
    const tint = ['clean', 'unmapped'].includes(status) ? 0 : status === 'blocked' ? 0.18 : 0.35;
    for (const m of s.meshes) {
      if (m === s.screen?.mesh || m.name.startsWith('LED_') || !m.material.emissive) continue;
      if (tint) {
        m.material.emissive.copy(color);
        m.material.emissiveIntensity = tint;
      } else {
        m.material.emissive.copy(m.userData.baseEmissive || new THREE.Color(0));
        m.material.emissiveIntensity = m.userData.baseEmissiveIntensity;
      }
    }
    if (status === 'unmapped') for (const m of s.meshes) if (m.material.color && !m.name.startsWith('LED_')) m.material.transparent = false;
    this.drawScreen(slot);
    if (this.selected === slot) this.highlight(slot, true);
  }

  anchorOf(id) {
    if (id === this.twin?.internet?.id || id === 'INTERNET') return this.internetAnchor;
    const slot = this.deviceToSlot[id];
    return slot ? this.slots[slot].anchor : null;
  }

  curve(a, b) {
    const mid = a.clone().lerp(b, 0.5);
    mid.y = Math.max(a.y, b.y) + 0.9 + a.distanceTo(b) * 0.12;
    return new THREE.QuadraticBezierCurve3(a.clone(), mid, b.clone());
  }

  buildLinks() {
    this.links.clear();
    if (!this.twin) return;
    const kindColor = { wan: 0x60a5fa, trunk: 0x22d3ee, ethernet: 0x2dd4bf, wifi: 0xa78bfa };
    for (const l of this.twin.links) {
      const a = this.anchorOf(l.a === 'EDGE' ? this.twin.edgeId : l.a);
      const b = this.anchorOf(l.b === 'EDGE' ? this.twin.edgeId : l.b);
      if (!a || !b) continue;
      const pts = this.curve(a, b).getPoints(32);
      const geo = new THREE.BufferGeometry().setFromPoints(pts);
      const mat = new THREE.LineDashedMaterial({ color: kindColor[l.kind] || 0x2dd4bf, dashSize: 0.12, gapSize: 0.08, transparent: true, opacity: 0.45, toneMapped: false });
      const line = new THREE.Line(geo, mat);
      line.computeLineDistances();
      this.links.add(line);
    }
  }

  setLinksVisible(v) {
    this.links.visible = v;
  }

  setBloom(v) {
    this.bloom.enabled = v;
  }

  /** Animate a packet between two endpoints. outcome: success | blocked | detected | failed */
  sendPacket(src, dst, outcome, speed = 1) {
    const a = this.anchorOf(src);
    const b = this.anchorOf(dst);
    if (!a || !b || a.equals(b)) return;
    const color = { success: 0xef4444, blocked: 0x22c55e, failed: 0x94a3b8, detected: 0xf59e0b }[outcome] || 0xffffff;
    const mesh = new THREE.Mesh(new THREE.SphereGeometry(0.07, 12, 8), new THREE.MeshBasicMaterial({ color, toneMapped: false }));
    const trail = new THREE.Mesh(new THREE.SphereGeometry(0.16, 12, 8), new THREE.MeshBasicMaterial({ color, transparent: true, opacity: 0.25, toneMapped: false }));
    mesh.add(trail);
    this.scene.add(mesh);
    this.packets.push({ mesh, curve: this.curve(a, b), t: 0, stopAt: outcome === 'blocked' || outcome === 'failed' ? 0.62 : 1, speed: 0.9 * speed, outcome, color });
  }

  burst(pos, color) {
    const ring = new THREE.Mesh(new THREE.RingGeometry(0.1, 0.14, 32), new THREE.MeshBasicMaterial({ color, side: THREE.DoubleSide, transparent: true, opacity: 0.9, toneMapped: false }));
    ring.position.copy(pos);
    ring.lookAt(this.camera.position);
    this.scene.add(ring);
    this.bursts.push({ mesh: ring, t: 0 });
  }

  pulseDevice(id, color = '#ffffff') {
    const a = this.anchorOf(id);
    if (a) this.burst(a.clone().add(new THREE.Vector3(0, 0.3, 0)), new THREE.Color(color));
  }

  handlePointer(e, isClick) {
    const rect = this.canvas.getBoundingClientRect();
    this.pointer.set(((e.clientX - rect.left) / rect.width) * 2 - 1, -((e.clientY - rect.top) / rect.height) * 2 + 1);
    this.raycaster.setFromCamera(this.pointer, this.camera);
    const targets = [];
    for (const s of Object.values(this.slots)) targets.push(...s.meshes, s.marker.userData.gem);
    const hit = this.raycaster.intersectObjects(targets, false)[0];
    let slot = null;
    if (hit) {
      let o = hit.object;
      while (o && !o.userData.slot && o.parent) o = o.parent;
      slot = o?.userData.slot || null;
    }
    if (slot && !this.slotToDevice[slot]) slot = null;
    if (!isClick) {
      if (slot !== this.hovered) {
        if (this.hovered && this.hovered !== this.selected) this.highlight(this.hovered, false);
        this.hovered = slot;
        if (slot && slot !== this.selected) this.highlight(slot, true, 0.18);
        this.canvas.style.cursor = slot ? 'pointer' : 'grab';
      }
      this.onHover?.(slot ? this.slotToDevice[slot] : null, e.clientX, e.clientY);
      return;
    }
    this.select(slot ? this.slotToDevice[slot] : null);
    this.onSelect?.(slot ? this.slotToDevice[slot] : null);
  }

  select(id) {
    const slot = id ? this.deviceToSlot[id] : null;
    if (this.selected && this.selected !== slot) this.highlight(this.selected, false);
    this.selected = slot;
    if (slot) this.highlight(slot, true);
  }

  highlight(slot, on, amount = 0.3) {
    const s = this.slots[slot];
    if (!s) return;
    s.marker.scale.setScalar(on ? 1.5 : 1);
    if (!on) {
      this.paintSlot(slot, s.status || 'clean');
      return;
    }
    if (s.status && !['clean', 'unmapped'].includes(s.status)) return;
    for (const m of s.meshes) {
      if (m === s.screen?.mesh || m.name.startsWith('LED_') || !m.material.emissive) continue;
      m.material.emissive.set(0x5eead4);
      m.material.emissiveIntensity = amount;
    }
  }

  focusDevice(id) {
    const slot = this.deviceToSlot[id];
    if (!slot) return;
    const target = this.slots[slot].anchor.clone();
    const dir = this.camera.position.clone().sub(this.controls.target).normalize();
    this.camTween = { target, pos: target.clone().add(dir.multiplyScalar(10)), k: 0 };
  }

  resetView() {
    this.camTween = { target: this.homeTarget.clone(), pos: this.homePos.clone(), k: 0 };
  }

  resize() {
    const w = this.canvas.clientWidth || window.innerWidth;
    const h = this.canvas.clientHeight || window.innerHeight;
    this.renderer.setSize(w, h, false);
    this.composer.setSize(w, h);
    this.camera.aspect = w / h;
    // keep the whole office in frame on narrow screens
    this.camera.fov = w / h < 1 ? 42 : 30;
    this.camera.updateProjectionMatrix();
  }

  frame() {
    const dt = Math.min(this.clock.getDelta(), 0.05);
    const t = this.clock.elapsedTime;
    if (this.camTween) {
      const k = 1 - Math.pow(0.002, dt);
      this.controls.target.lerp(this.camTween.target, k);
      this.camera.position.lerp(this.camTween.pos, k);
      if (this.camera.position.distanceTo(this.camTween.pos) < 0.02) this.camTween = null;
    }
    this.controls.update();
    for (const s of Object.values(this.slots)) {
      const m = s.marker;
      m.position.y = m.userData.baseY + Math.sin(t * 2 + m.position.x) * 0.05;
      m.userData.gem.rotation.y += dt * 1.2;
      const pulse = m.userData.pulse ? 1 + Math.sin(t * 6) * 0.25 : 1;
      m.userData.ring.scale.setScalar(pulse);
    }
    for (const l of this.leds) {
      const on = Math.sin(t * l.speed + l.phase) > -0.3;
      l.mesh.material.emissiveIntensity = on ? 6 : 0.6;
    }
    if (this.internetGlobe) this.internetGlobe.rotation.y += dt * 0.4;
    for (let i = this.packets.length - 1; i >= 0; i--) {
      const p = this.packets[i];
      p.t = Math.min(p.stopAt, p.t + dt * p.speed);
      p.mesh.position.copy(p.curve.getPoint(p.t));
      if (p.t >= p.stopAt) {
        this.burst(p.mesh.position.clone(), new THREE.Color(p.color));
        this.scene.remove(p.mesh);
        this.packets.splice(i, 1);
      }
    }
    for (let i = this.bursts.length - 1; i >= 0; i--) {
      const b = this.bursts[i];
      b.t += dt * 1.6;
      b.mesh.scale.setScalar(1 + b.t * 5);
      b.mesh.material.opacity = Math.max(0, 0.9 - b.t);
      b.mesh.lookAt(this.camera.position);
      if (b.t > 0.9) {
        this.scene.remove(b.mesh);
        this.bursts.splice(i, 1);
      }
    }
    this.composer.render();
  }

  /** Screen position of a device (for floating labels). */
  screenPos(id) {
    const a = this.anchorOf(id);
    if (!a) return null;
    const v = a.clone().project(this.camera);
    const rect = this.canvas.getBoundingClientRect();
    return { x: rect.left + ((v.x + 1) / 2) * rect.width, y: rect.top + ((1 - v.y) / 2) * rect.height, visible: v.z < 1 };
  }
}
