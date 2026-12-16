"""
Procedural Blender model of the small-enterprise office used by the digital twin.

Run headless with Blender (any 4.2+ / 5.x build):

    blender --background --python blender/build_office.py -- --out public/models/office.glb

or with the `bpy` Python module:

    python blender/build_office.py --out public/models/office.glb [--render preview.png]

Every networked device is an empty named ``DEV_<device-id>`` whose children are the
device's meshes. The web app matches those names against the twin config
(config/network.json), so keep the IDs in sync when adding devices.
Workstation screens are named ``SCREEN_<device-id>`` (they get a live canvas
texture in the browser) and status LEDs are named ``LED_<device-id>_<n>``.
"""

import argparse
import math
import os
import random
import sys

import bpy  # noqa: E402  (bpy must be imported before bmesh when run as a module)
import bmesh
from mathutils import Matrix, Vector

random.seed(7)

# --------------------------------------------------------------------------- utils


def parse_args():
    argv = sys.argv
    argv = argv[argv.index("--") + 1:] if "--" in argv else argv[1:]
    p = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    p.add_argument("--out", default=os.path.join(here, "..", "public", "models", "office.glb"))
    p.add_argument("--render", default=None, help="optional PNG preview path (Cycles)")
    p.add_argument("--samples", type=int, default=48)
    return p.parse_args(argv)


def srgb(h):
    h = h.lstrip("#")
    out = []
    for i in (0, 2, 4):
        c = int(h[i:i + 2], 16) / 255.0
        out.append(c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4)
    return out


MATS = {}


def mat(name, color, rough=0.6, metal=0.0, emit=None, strength=1.0):
    if name in MATS:
        return MATS[name]
    m = bpy.data.materials.new(name)
    try:
        m.use_nodes = True
    except Exception:
        pass
    bsdf = next(n for n in m.node_tree.nodes if n.type == "BSDF_PRINCIPLED")
    bsdf.inputs["Base Color"].default_value = (*srgb(color), 1.0)
    bsdf.inputs["Roughness"].default_value = rough
    bsdf.inputs["Metallic"].default_value = metal
    if emit:
        key = "Emission Color" if "Emission Color" in bsdf.inputs else "Emission"
        bsdf.inputs[key].default_value = (*srgb(emit), 1.0)
        bsdf.inputs["Emission Strength"].default_value = strength
    m.diffuse_color = (*srgb(color), 1.0)
    MATS[name] = m
    return m


def link(ob):
    bpy.context.scene.collection.objects.link(ob)
    return ob


def empty(name, loc=(0, 0, 0), rotz=0.0, parent=None):
    ob = bpy.data.objects.new(name, None)
    ob.empty_display_size = 0.2
    ob.location = loc
    ob.rotation_euler = (0, 0, rotz)
    if parent:
        ob.parent = parent
    return link(ob)


def finish(name, bm, materials, parent=None, smooth=False, bevel=0.0):
    me = bpy.data.meshes.new(name)
    if smooth:
        for f in bm.faces:
            f.smooth = True
    bm.to_mesh(me)
    bm.free()
    for m in materials if isinstance(materials, (list, tuple)) else [materials]:
        me.materials.append(m)
    ob = link(bpy.data.objects.new(name, me))
    if parent:
        ob.parent = parent
    if bevel > 0:
        mod = ob.modifiers.new("bevel", "BEVEL")
        mod.width = bevel
        mod.segments = 2
        mod.limit_method = "ANGLE"
    return ob


def box(name, size, loc, material, bevel=0.0, parent=None, rot=(0, 0, 0)):
    """Axis aligned box; loc is the centre of the bottom face."""
    sx, sy, sz = size
    bm = bmesh.new()
    bmesh.ops.create_cube(bm, size=1.0)
    bmesh.ops.scale(bm, vec=(sx, sy, sz), verts=bm.verts)
    bmesh.ops.translate(bm, vec=(0, 0, sz / 2), verts=bm.verts)
    ob = finish(name, bm, material, parent, bevel=bevel)
    ob.location = loc
    ob.rotation_euler = rot
    return ob


def cyl(name, r, h, loc, material, seg=24, parent=None, rot=(0, 0, 0), r2=None, bevel=0.0):
    bm = bmesh.new()
    bmesh.ops.create_cone(bm, cap_ends=True, segments=seg, radius1=r,
                          radius2=r if r2 is None else r2, depth=h)
    bmesh.ops.translate(bm, vec=(0, 0, h / 2), verts=bm.verts)
    ob = finish(name, bm, material, parent, smooth=seg > 8, bevel=bevel)
    ob.location = loc
    ob.rotation_euler = rot
    return ob


def sphere(name, r, loc, material, scale=(1, 1, 1), parent=None, rot=(0, 0, 0), seg=12):
    bm = bmesh.new()
    bmesh.ops.create_uvsphere(bm, u_segments=seg, v_segments=max(6, seg // 2), radius=r)
    bmesh.ops.scale(bm, vec=scale, verts=bm.verts)
    ob = finish(name, bm, material, parent, smooth=True)
    ob.location = loc
    ob.rotation_euler = rot
    return ob


def plane_uv(name, w, h, loc, material, parent=None, rot=(0, 0, 0)):
    """Vertical plane facing -Y in local space with 0..1 UVs (for live textures)."""
    bm = bmesh.new()
    uv = bm.loops.layers.uv.new("UVMap")
    v = [bm.verts.new(p) for p in ((-w / 2, 0, 0), (w / 2, 0, 0), (w / 2, 0, h), (-w / 2, 0, h))]
    f = bm.faces.new(v)
    for loop, co in zip(f.loops, ((0, 0), (1, 0), (1, 1), (0, 1))):
        loop[uv].uv = co
    f.normal_update()
    if f.normal.y > 0:
        f.normal_flip()
    ob = finish(name, bm, material, parent)
    ob.location = loc
    ob.rotation_euler = rot
    return ob


# --------------------------------------------------------------------------- palette

M = {}


def palette():
    M["wall_back"] = mat("Wall_Back", "#efe2c4", 0.9)
    M["wall_left"] = mat("Wall_Left", "#e7c98f", 0.9)
    M["trim"] = mat("Trim_White", "#f4f1ea", 0.5)
    M["slab"] = mat("Slab", "#3a2f27", 0.8)
    M["slab_edge"] = mat("Slab_Edge", "#d9cdb6", 0.7)
    M["woods"] = [mat(f"Floor_Wood_{i}", c, 0.55) for i, c in
                  enumerate(["#a8754a", "#b07c4d", "#a06e45", "#b8875a"])]
    M["desk_top"] = mat("Desk_Top_Oak", "#d6b38a", 0.45)
    M["metal_white"] = mat("Metal_White", "#e9e9e6", 0.35, 0.3)
    M["metal_dark"] = mat("Metal_Dark", "#2a2d31", 0.4, 0.6)
    M["plastic_dark"] = mat("Plastic_Dark", "#1d1f22", 0.5)
    M["plastic_grey"] = mat("Plastic_Grey", "#6b6f75", 0.5)
    M["plastic_white"] = mat("Plastic_White", "#f2f2ef", 0.45)
    M["fabric_chair"] = mat("Fabric_Chair", "#4a4f57", 0.95)
    M["fabric_panel"] = mat("Fabric_Divider", "#8fa3a0", 0.95)
    M["screen"] = mat("Screen", "#0e1a2b", 0.2, emit="#1d3a5f", strength=1.2)
    M["rug"] = mat("Rug", "#c9c2b4", 1.0)
    M["glass_window"] = mat("Window_Light", "#fff6df", 0.1, emit="#fff1d0", strength=2.6)
    M["curtain"] = mat("Curtain", "#f3ead7", 0.95)
    M["pot"] = mat("Pot_Ceramic", "#ece7de", 0.4)
    M["pot_terra"] = mat("Pot_Terracotta", "#b9673e", 0.7)
    M["soil"] = mat("Soil", "#3b2a1e", 1.0)
    M["leaf"] = mat("Leaf", "#3f7d3a", 0.6)
    M["leaf2"] = mat("Leaf_Light", "#5e9b45", 0.6)
    M["lamp_glow"] = mat("Lamp_Glow", "#fff3d6", 0.3, emit="#ffd9a0", strength=4.0)
    M["hex_glow"] = mat("Hex_Glow", "#ffffff", 0.3, emit="#fff4e0", strength=3.0)
    M["wood_dark"] = mat("Wood_Dark", "#7a5233", 0.6)
    M["led_green"] = mat("LED_Green", "#38ff7a", 0.3, emit="#38ff7a", strength=6.0)
    M["led_blue"] = mat("LED_Blue", "#4fb4ff", 0.3, emit="#4fb4ff", strength=6.0)
    M["led_amber"] = mat("LED_Amber", "#ffb341", 0.3, emit="#ffb341", strength=6.0)
    M["firewall_accent"] = mat("Firewall_Accent", "#d9482b", 0.4)
    M["whiteboard"] = mat("Whiteboard", "#fbfbf8", 0.2)
    M["alu"] = mat("Aluminium", "#b8bcc2", 0.3, 0.8)
    M["marker_blue"] = mat("Marker_Blue", "#2b6cd4", 0.6)
    M["marker_red"] = mat("Marker_Red", "#d4422b", 0.6)
    M["marker_green"] = mat("Marker_Green", "#2f9e57", 0.6)
    M["paper"] = mat("Paper", "#fafaf7", 0.9)
    M["water"] = mat("Water_Bottle", "#8fc7ec", 0.1)
    M["books"] = [mat(f"Book_{i}", c, 0.7) for i, c in enumerate(
        ["#c0533b", "#2f5d8a", "#e0b84a", "#3d7a5a", "#7b4d8f", "#e6e0d2", "#29313a"])]
    M["mug"] = mat("Mug", "#e65f3c", 0.4)


# --------------------------------------------------------------------------- room

ROOM_X = (-5.0, 5.0)
ROOM_Y = (-4.0, 4.0)
WALL_H = 3.1
WALL_T = 0.2


def build_room():
    root = empty("Room")
    x0, x1 = ROOM_X
    y0, y1 = ROOM_Y
    # base slab with a light edge, like an architectural cut-away model
    box("Slab", (x1 - x0 + 0.5, y1 - y0 + 0.5, 0.32), ((x0 + x1) / 2 - 0.05, (y0 + y1) / 2 + 0.05, -0.34),
        M["slab"], parent=root)
    box("Slab_Edge", (x1 - x0 + 0.56, y1 - y0 + 0.56, 0.04), ((x0 + x1) / 2 - 0.05, (y0 + y1) / 2 + 0.05, -0.04),
        M["slab_edge"], parent=root)

    # wooden floor planks, all in a single mesh with four wood tones
    bm = bmesh.new()
    plank_w = 0.25
    y = y0
    row = 0
    while y < y1 - 1e-6:
        w = min(plank_w, y1 - y)
        x = x0 - random.uniform(0, 1.6) if row % 2 else x0
        x = max(x, x0)
        while x < x1 - 1e-6:
            length = min(random.uniform(1.3, 2.6), x1 - x)
            res = bmesh.ops.create_cube(bm, size=1.0,
                                        matrix=Matrix.Translation((x + length / 2, y + w / 2, 0.015)) @
                                        Matrix.Diagonal((length - 0.006, w - 0.006, 0.03, 1)))
            mi = random.randrange(4)
            for f in {f for v in res["verts"] for f in v.link_faces}:
                f.material_index = mi
            x += length
        y += w
        row += 1
    finish("Floor_Planks", bm, M["woods"], parent=root, bevel=0.004)

    # walls (back = +Y, left = -X); cut-away on the front and right like the reference
    box("Wall_Back", (x1 - x0 + WALL_T, WALL_T, WALL_H), ((x0 + x1) / 2 - WALL_T / 2, y1 + WALL_T / 2, 0),
        M["wall_back"], parent=root)
    box("Wall_Left", (WALL_T, y1 - y0, WALL_H), (x0 - WALL_T / 2, (y0 + y1) / 2, 0), M["wall_left"], parent=root)
    # top caps and front edge trims
    box("Cap_Back", (x1 - x0 + WALL_T + 0.04, WALL_T + 0.04, 0.06),
        ((x0 + x1) / 2 - WALL_T / 2, y1 + WALL_T / 2, WALL_H), M["trim"], parent=root)
    box("Cap_Left", (WALL_T + 0.04, y1 - y0 + 0.04, 0.06), (x0 - WALL_T / 2, (y0 + y1) / 2, WALL_H),
        M["trim"], parent=root)
    box("Edge_Back", (0.06, WALL_T + 0.04, WALL_H), (x1 + 0.03, y1 + WALL_T / 2, 0), M["trim"], parent=root)
    box("Edge_Left", (WALL_T + 0.04, 0.06, WALL_H), (x0 - WALL_T / 2, y0 - 0.03, 0), M["trim"], parent=root)
    # skirting boards
    box("Skirting_Back", (x1 - x0, 0.03, 0.1), ((x0 + x1) / 2, y1 - 0.015, 0.03), M["trim"], parent=root)
    box("Skirting_Left", (0.03, y1 - y0, 0.1), (x0 + 0.015, (y0 + y1) / 2, 0.03), M["trim"], parent=root)

    # window on the back wall with glowing daylight and sheer curtains
    wx0, wx1, wz0, wz1 = 1.0, 4.2, 0.85, 2.7
    box("Window_Glass", (wx1 - wx0, 0.02, wz1 - wz0), ((wx0 + wx1) / 2, y1 - 0.005, wz0), M["glass_window"],
        parent=root)
    for i in range(5):
        xm = wx0 + i * (wx1 - wx0) / 4
        box(f"Window_Mullion_{i}", (0.06, 0.08, wz1 - wz0), (xm, y1 - 0.04, wz0), M["trim"], parent=root)
    box("Window_Sill", (wx1 - wx0 + 0.3, 0.22, 0.05), ((wx0 + wx1) / 2, y1 - 0.11, wz0 - 0.05), M["trim"], parent=root)
    box("Window_Head", (wx1 - wx0 + 0.1, 0.08, 0.06), ((wx0 + wx1) / 2, y1 - 0.04, wz1), M["trim"], parent=root)
    for side, xc in (("L", wx0 - 0.05), ("R", wx1 + 0.05)):
        for k in range(5):
            box(f"Curtain_{side}_{k}", (0.12, 0.05, 2.75), (xc + (k - 2) * 0.1, y1 - 0.2 - (k % 2) * 0.04, 0.1),
                M["curtain"], bevel=0.02, parent=root)
    box("Curtain_Rail", (wx1 - wx0 + 1.4, 0.04, 0.04), ((wx0 + wx1) / 2, y1 - 0.2, 2.86), M["metal_dark"], parent=root)

    # hexagon light panels on the left wall (nod to the reference)
    hexes = [(0, 0), (0.3, 0.17), (0, 0.35), (0.3, 0.52), (0.6, 0.35)]
    for i, (dy, dz) in enumerate(hexes):
        cyl(f"Hex_Light_{i}", 0.17, 0.04, (x0 + 0.0, -2.2 + dy, 2.0 + dz), M["hex_glow"], seg=6, parent=root,
            rot=(0, math.pi / 2, 0))

    # rug under the desk island
    box("Rug", (6.2, 4.0, 0.015), (0.5, -0.3, 0.03), M["rug"], bevel=0.005, parent=root)
    return root


# --------------------------------------------------------------------------- furniture

def office_chair(name, loc, rotz):
    g = empty(name, loc, rotz)
    cyl(f"{name}_Gas", 0.03, 0.32, (0, 0, 0.1), M["metal_dark"], seg=12, parent=g)
    for i in range(5):
        a = i * 2 * math.pi / 5
        box(f"{name}_Leg{i}", (0.3, 0.05, 0.035), (0.15 * math.cos(a), 0.15 * math.sin(a), 0.07),
            M["plastic_dark"], parent=g, rot=(0, 0, a))
        sphere(f"{name}_Wheel{i}", 0.035, (0.29 * math.cos(a), 0.29 * math.sin(a), 0.035), M["plastic_dark"],
               parent=g, seg=8)
    box(f"{name}_Seat", (0.52, 0.5, 0.09), (0, 0, 0.42), M["fabric_chair"], bevel=0.035, parent=g)
    # backrest on the -Y side of the chair (chair faces +Y)
    box(f"{name}_BackFrame", (0.06, 0.04, 0.32), (0, -0.25, 0.45), M["plastic_dark"], parent=g)
    box(f"{name}_Back", (0.48, 0.07, 0.55), (0, -0.28, 0.62), M["fabric_chair"], bevel=0.035, parent=g,
        rot=(-0.12, 0, 0))
    for s in (-1, 1):
        box(f"{name}_ArmPost{s}", (0.04, 0.04, 0.2), (s * 0.27, -0.02, 0.5), M["plastic_dark"], parent=g)
        box(f"{name}_ArmPad{s}", (0.07, 0.28, 0.035), (s * 0.27, 0.0, 0.7), M["plastic_dark"], bevel=0.012, parent=g)
    return g


def plant(name, loc, height=1.0, pot_r=0.2, terra=False, bushy=False):
    g = empty(name, loc)
    pot_m = M["pot_terra"] if terra else M["pot"]
    ph = pot_r * 1.4
    cyl(f"{name}_Pot", pot_r, ph, (0, 0, 0), pot_m, seg=20, parent=g, r2=pot_r * 1.15)
    cyl(f"{name}_Soil", pot_r * 1.05, 0.02, (0, 0, ph - 0.03), M["soil"], seg=20, parent=g)
    n = 9 if bushy else 7
    for i in range(n):
        a = random.uniform(0, 2 * math.pi)
        hh = random.uniform(0.45, 1.0) * height
        stem_tilt = random.uniform(0.15, 0.45)
        cyl(f"{name}_Stem{i}", 0.008, hh * 0.85, (0, 0, ph - 0.02), M["leaf"], seg=5, parent=g,
            rot=(stem_tilt * math.cos(a + math.pi / 2), stem_tilt * math.sin(a + math.pi / 2) * -1, 0))
        reach = math.sin(stem_tilt) * hh * 0.85
        sphere(f"{name}_Leaf{i}", 0.5, (reach * math.cos(a) * 1.0, reach * math.sin(a), ph + hh * 0.8),
               M["leaf2"] if i % 3 == 0 else M["leaf"], scale=(0.34 * height, 0.16 * height, 0.03),
               parent=g, rot=(random.uniform(-0.6, 0.6), random.uniform(-0.5, 0.5), a), seg=10)
    return g


def small_plant(name, loc, parent=None):
    g = empty(name, loc, parent=parent)
    cyl(f"{name}_Pot", 0.06, 0.09, (0, 0, 0), M["pot_terra"], seg=12, parent=g)
    for i in range(5):
        a = i * 2 * math.pi / 5
        sphere(f"{name}_Leaf{i}", 0.06, (0.04 * math.cos(a), 0.04 * math.sin(a), 0.13), M["leaf"],
               scale=(1.2, 0.6, 0.5), parent=g, rot=(0, 0.4, a), seg=8)
    return g


def desk(name, loc, rotz):
    """Bench desk 1.4 x 0.8; the user sits on local -Y."""
    g = empty(name, loc, rotz)
    box(f"{name}_Top", (1.4, 0.8, 0.035), (0, 0, 0.72), M["desk_top"], bevel=0.008, parent=g)
    for s in (-1, 1):
        box(f"{name}_LegL{s}", (0.05, 0.7, 0.04), (s * 0.64, 0, 0.0), M["metal_white"], parent=g)
        box(f"{name}_Leg{s}", (0.05, 0.05, 0.68), (s * 0.64, 0, 0.04), M["metal_white"], parent=g)
        box(f"{name}_LegT{s}", (0.05, 0.7, 0.03), (s * 0.64, 0, 0.69), M["metal_white"], parent=g)
    box(f"{name}_Beam", (1.24, 0.04, 0.05), (0, 0.15, 0.62), M["metal_white"], parent=g)
    # small drawer pedestal on the right
    box(f"{name}_Pedestal", (0.4, 0.5, 0.55), (0.42, 0.05, 0.02), M["plastic_white"], bevel=0.01, parent=g)
    for k in range(3):
        box(f"{name}_Drawer{k}", (0.36, 0.01, 0.16), (0.42, -0.205, 0.05 + k * 0.175), M["metal_white"],
            bevel=0.004, parent=g)
        box(f"{name}_Handle{k}", (0.12, 0.015, 0.015), (0.42, -0.215, 0.18 + k * 0.175), M["metal_dark"], parent=g)
    return g


def workstation(dev_id, loc, rotz, idx):
    """PC + monitor + peripherals, grouped under DEV_<id> so the web app can pick it."""
    g = empty(f"DEV_{dev_id}", loc, rotz)
    # monitor (faces local -Y, towards the chair)
    box(f"{dev_id}_MonitorBase", (0.24, 0.17, 0.015), (0, 0.17, 0.755), M["plastic_dark"], bevel=0.005, parent=g)
    box(f"{dev_id}_MonitorNeck", (0.05, 0.03, 0.24), (0, 0.2, 0.765), M["plastic_dark"], parent=g)
    box(f"{dev_id}_MonitorBody", (0.66, 0.035, 0.4), (0, 0.18, 0.88), M["plastic_dark"], bevel=0.006, parent=g)
    plane_uv(f"SCREEN_{dev_id}", 0.62, 0.36, (0, 0.161, 0.9), M["screen"], parent=g)
    # keyboard / mouse / mug
    box(f"{dev_id}_Keyboard", (0.42, 0.14, 0.018), (-0.03, -0.12, 0.755), M["plastic_white"], bevel=0.004, parent=g)
    box(f"{dev_id}_Mouse", (0.06, 0.1, 0.02), (0.27, -0.12, 0.755), M["plastic_white"], bevel=0.008, parent=g)
    box(f"{dev_id}_Mousepad", (0.22, 0.2, 0.004), (0.27, -0.12, 0.755), M["plastic_grey"], parent=g)
    if idx % 2 == 0:
        cyl(f"{dev_id}_Mug", 0.04, 0.09, (-0.45, -0.05, 0.755), M["mug"], seg=14, parent=g)
    else:
        small_plant(f"{dev_id}_DeskPlant", (-0.5, 0.15, 0.755), parent=g)
    # tower under the desk on the left
    box(f"{dev_id}_Tower", (0.2, 0.45, 0.45), (-0.45, 0.1, 0.03), M["plastic_dark"], bevel=0.01, parent=g)
    box(f"{dev_id}_TowerFront", (0.18, 0.005, 0.42), (-0.45, -0.127, 0.045), M["plastic_grey"], parent=g)
    box(f"LED_{dev_id}_0", (0.015, 0.006, 0.015), (-0.4, -0.132, 0.42), M["led_blue"], parent=g)
    return g


def server_rack():
    rx, ry = -4.35, 3.45
    g = empty("Rack", (rx, ry, 0))
    w, d, h = 0.7, 0.8, 2.05
    box("Rack_Back", (w, 0.03, h), (0, d / 2 - 0.015, 0), M["metal_dark"], parent=g)
    for s in (-1, 1):
        box(f"Rack_Side{s}", (0.03, d, h), (s * (w / 2 - 0.015), 0, 0), M["metal_dark"], parent=g)
        box(f"Rack_Rail{s}", (0.04, 0.03, h - 0.1), (s * (w / 2 - 0.06), -d / 2 + 0.05, 0.05), M["alu"], parent=g)
    box("Rack_Top", (w, d, 0.04), (0, 0, h - 0.04), M["metal_dark"], parent=g)
    box("Rack_Bottom", (w, d, 0.06), (0, 0, 0), M["metal_dark"], parent=g)
    for s in (-1, 1):
        cyl(f"Rack_Foot{s}a", 0.03, 0.04, (s * 0.28, 0.32, -0.02), M["plastic_dark"], seg=8, parent=g)
        cyl(f"Rack_Foot{s}b", 0.03, 0.04, (s * 0.28, -0.32, -0.02), M["plastic_dark"], seg=8, parent=g)
    iw = w - 0.14
    front = -d / 2 + 0.06

    def unit(dev_id, z, u, body_mat, leds, accent=None):
        dg = empty(f"DEV_{dev_id}", (rx, ry, 0))
        hh = 0.0445 * u
        box(f"{dev_id}_Chassis", (iw, d - 0.15, hh - 0.006), (0, 0, z), body_mat, bevel=0.003, parent=dg)
        box(f"{dev_id}_Face", (iw, 0.01, hh - 0.006), (0, front - 0.005, z), M["plastic_dark"], parent=dg)
        if accent:
            box(f"{dev_id}_Accent", (0.08, 0.012, hh - 0.012), (-iw / 2 + 0.06, front - 0.01, z + 0.003), accent,
                parent=dg)
        for i, (lm, xoff) in enumerate(leds):
            box(f"LED_{dev_id}_{i}", (0.014, 0.008, 0.01), (xoff, front - 0.012, z + hh / 2 - 0.005), lm,
                parent=dg)
        return dg

    z = 1.82
    unit("FW-01", z, 1, M["metal_dark"], [(M["led_green"], 0.18), (M["led_amber"], 0.21), (M["led_green"], 0.24)],
         accent=M["firewall_accent"])
    # patch panel (not a device)
    box("Patch_Panel", (iw, 0.06, 0.04), (0, front + 0.02, 1.74), M["plastic_dark"], parent=g)
    for i in range(12):
        box(f"Patch_Port{i}", (0.02, 0.01, 0.015), (-0.2 + i * 0.036, front - 0.012, 1.752), M["plastic_grey"],
            parent=g)
    leds = [(M["led_green"] if i % 3 else M["led_amber"], -0.2 + i * 0.028) for i in range(16)]
    unit("SW-01", 1.64, 1, M["metal_dark"], leds)
    unit("SRV-01", 1.25, 4, M["alu"], [(M["led_blue"], 0.2), (M["led_green"], 0.23)])
    nas = unit("NAS-01", 0.95, 3, M["metal_dark"], [(M["led_green"], 0.22)])
    for i in range(4):
        box(f"NAS-01_Bay{i}", (0.08, 0.012, 0.1), (-0.2 + i * 0.1, front - 0.012, 0.965), M["plastic_grey"],
            parent=nas)
    # UPS at the bottom (not a networked device)
    box("UPS", (iw, d - 0.15, 0.25), (0, 0, 0.1), M["plastic_dark"], bevel=0.004, parent=g)
    box("UPS_Panel", (0.12, 0.01, 0.06), (0.1, front - 0.005, 0.25), M["led_blue"], parent=g)
    return g


def printer_station():
    cx, cy = -4.55, -1.4
    box("Printer_Cabinet", (0.7, 1.2, 0.72), (cx, cy, 0.0), M["plastic_white"], bevel=0.01)
    box("Printer_Cabinet_Top", (0.74, 1.24, 0.03), (cx, cy, 0.72), M["desk_top"], bevel=0.006)
    for k in range(2):
        box(f"Printer_Cabinet_Door{k}", (0.01, 0.56, 0.62), (cx + 0.355, cy - 0.29 + k * 0.58, 0.05), M["metal_white"],
            bevel=0.003)
    g = empty("DEV_PRN-01", (cx, cy, 0.75))
    box("PRN-01_Body", (0.5, 0.55, 0.32), (0, 0, 0), M["plastic_white"], bevel=0.02, parent=g)
    box("PRN-01_Top", (0.46, 0.5, 0.03), (0, 0.0, 0.32), M["plastic_grey"], bevel=0.008, parent=g)
    box("PRN-01_Tray", (0.05, 0.34, 0.12), (0.27, 0, 0.06), M["plastic_grey"], parent=g)
    box("PRN-01_Paper", (0.22, 0.32, 0.01), (0.2, 0, 0.33), M["paper"], parent=g, rot=(0, -0.25, 0))
    box("PRN-01_Panel", (0.02, 0.14, 0.06), (0.25, -0.18, 0.22), M["plastic_dark"], parent=g)
    box("LED_PRN-01_0", (0.01, 0.02, 0.02), (0.262, -0.12, 0.26), M["led_green"], parent=g)
    return g


def bookshelf():
    g = empty("Bookshelf", (-4.8, 1.6, 0), 0)
    w, d, h = 0.36, 1.2, 1.9
    for s in (-1, 1):
        box(f"Shelf_Side{s}", (w, 0.035, h), (0, s * (d / 2 - 0.0175), 0), M["wood_dark"], parent=g)
    box("Shelf_Back", (0.02, d, h), (-w / 2 + 0.01, 0, 0), M["wood_dark"], parent=g)
    for k in range(5):
        zz = 0.04 + k * 0.45
        box(f"Shelf_Board{k}", (w, d - 0.07, 0.03), (0, 0, zz), M["wood_dark"], parent=g)
        if k == 4:
            continue
        yy = -d / 2 + 0.08
        while yy < d / 2 - 0.1:
            bw = random.uniform(0.03, 0.06)
            bh = random.uniform(0.24, 0.36)
            if random.random() < 0.12:
                yy += 0.08
                continue
            tilt = 0.25 if random.random() < 0.08 else 0.0
            box(f"Book_{k}_{int(yy * 1000)}", (random.uniform(0.2, 0.26), bw, bh), (0.0, yy + bw / 2, zz + 0.03),
                random.choice(M["books"]), bevel=0.003, parent=g, rot=(tilt, 0, 0))
            yy += bw + 0.004
    small_plant("Shelf_Plant", (0, 0.3, h + 0.0), parent=g)
    box("Shelf_Box", (0.25, 0.3, 0.15), (0, -0.3, h), M["books"][5], bevel=0.01, parent=g)
    return g


def whiteboard():
    g = empty("Whiteboard", (-1.9, 3.98, 1.05))
    box("WB_Frame", (2.2, 0.03, 1.15), (0, 0, 0), M["alu"], bevel=0.008, parent=g)
    box("WB_Board", (2.12, 0.02, 1.07), (0, -0.012, 0.04), M["whiteboard"], parent=g)
    box("WB_Tray", (1.2, 0.07, 0.025), (0, -0.04, -0.01), M["alu"], parent=g)
    # hand drawn network diagram: firewall -> switch -> clients
    y = -0.024
    box("WB_FW", (0.34, 0.004, 0.16), (0, y, 0.86), M["marker_red"], parent=g)
    box("WB_Line0", (0.012, 0.004, 0.14), (0, y, 0.72), M["marker_blue"], parent=g)
    box("WB_SW", (0.42, 0.004, 0.12), (0, y, 0.6), M["marker_blue"], parent=g)
    for i in range(6):
        xx = -0.75 + i * 0.3
        box(f"WB_PC{i}", (0.16, 0.004, 0.1), (xx, y, 0.22), M["marker_green"], parent=g)
        ln = math.hypot(xx, 0.28)
        box(f"WB_L{i}", (0.01, 0.004, ln), (xx / 2, y, 0.32), M["marker_blue"], parent=g,
            rot=(0, -math.atan2(xx, 0.28), 0))
    for k, m in enumerate((M["marker_blue"], M["marker_red"], M["marker_green"])):
        cyl(f"WB_Marker{k}", 0.011, 0.13, (0.3 + k * 0.05, -0.05, 0.01), m, seg=8, parent=g, rot=(0, math.pi / 2, 0))
    return g


def clock():
    g = empty("Clock", (0.2, 3.99, 2.45))
    cyl("Clock_Rim", 0.2, 0.04, (0, 0, 0), M["plastic_dark"], seg=32, parent=g, rot=(math.pi / 2, 0, 0))
    cyl("Clock_Face", 0.18, 0.045, (0, -0.002, 0), M["whiteboard"], seg=32, parent=g, rot=(math.pi / 2, 0, 0))
    box("Clock_H", (0.012, 0.01, 0.1), (0, -0.05, 0), M["plastic_dark"], parent=g, rot=(0, 0.7, 0))
    box("Clock_M", (0.008, 0.01, 0.14), (0, -0.052, 0), M["plastic_dark"], parent=g, rot=(0, -1.9, 0))
    return g


def floor_lamp(name, loc):
    g = empty(name, loc)
    for i in range(3):
        a = i * 2 * math.pi / 3
        box(f"{name}_Leg{i}", (0.03, 0.03, 1.4), (0.18 * math.cos(a), 0.18 * math.sin(a), 0), M["wood_dark"],
            parent=g, rot=(0.14 * math.sin(a), -0.14 * math.cos(a), 0))
    cyl(f"{name}_Shade", 0.26, 0.36, (0, 0, 1.38), M["lamp_glow"], seg=28, parent=g, r2=0.22)
    return g


def water_cooler():
    g = empty("WaterCooler", (4.55, 3.5, 0))
    box("Cooler_Body", (0.36, 0.36, 1.0), (0, 0, 0), M["plastic_white"], bevel=0.02, parent=g)
    box("Cooler_Tap", (0.08, 0.04, 0.05), (0, -0.2, 0.75), M["led_blue"], parent=g)
    cyl("Cooler_Bottle", 0.15, 0.45, (0, 0, 1.0), M["water"], seg=20, parent=g, r2=0.12)
    return g


def network_extras():
    # Wi-Fi access point mounted high on the back wall
    g = empty("DEV_AP-01", (-1.9, 3.97, 2.62))
    cyl("AP-01_Body", 0.14, 0.04, (0, 0, 0), M["plastic_white"], seg=28, parent=g, rot=(math.pi / 2, 0, 0))
    cyl("LED_AP-01_0", 0.02, 0.046, (0, -0.002, 0), M["led_blue"], seg=12, parent=g, rot=(math.pi / 2, 0, 0))
    # IP camera in the corner, looking into the room
    c = empty("DEV_CAM-01", (-4.85, -3.75, 2.7), rotz=math.radians(-45))
    box("CAM-01_Mount", (0.05, 0.05, 0.16), (0, 0, -0.08), M["plastic_white"], parent=c)
    box("CAM-01_Body", (0.1, 0.22, 0.1), (0, 0.08, -0.15), M["plastic_white"], bevel=0.02, parent=c,
        rot=(-0.35, 0, 0))
    cyl("CAM-01_Lens", 0.03, 0.03, (0, 0.2, -0.19), M["plastic_dark"], seg=12, parent=c, rot=(math.pi / 2 - 0.35, 0, 0))
    box("LED_CAM-01_0", (0.012, 0.012, 0.012), (0.03, 0.19, -0.16), M["led_green"], parent=c)
    # cable tray behind the desks down from the rack (decor)
    box("Cable_Tray", (0.12, 0.06, 2.7), (-4.0, 3.95, 0.1), M["plastic_white"], parent=None)


# --------------------------------------------------------------------------- layout

ISLAND = (0.5, -0.3)  # centre of the six-desk island
DESK_XS = (-1.0, 0.5, 2.0)


def build_office():
    cx, cy = ISLAND
    # privacy divider between the two facing rows
    box("Divider", (4.4, 0.04, 0.38), (cx, cy, 0.755), M["fabric_panel"], bevel=0.01)
    box("Divider_Rail", (4.42, 0.05, 0.02), (cx, cy, 1.135), M["metal_white"])
    idx = 0
    # north row WS-01..03: users sit on the north side facing south (rot 180)
    for i, x in enumerate(DESK_XS):
        idx += 1
        loc = (x, cy + 0.42, 0.0)
        desk(f"Desk_{idx}", loc, math.pi)
        workstation(f"WS-0{idx}", loc, math.pi, idx)
        office_chair(f"Chair_{idx}", (x + random.uniform(-0.08, 0.08), cy + 1.35, 0), math.pi + random.uniform(-0.25, 0.25))
    # south row WS-04..06 facing north
    for i, x in enumerate(DESK_XS):
        idx += 1
        loc = (x, cy - 0.42, 0.0)
        desk(f"Desk_{idx}", loc, 0.0)
        workstation(f"WS-0{idx}", loc, 0.0, idx)
        office_chair(f"Chair_{idx}", (x + random.uniform(-0.08, 0.08), cy - 1.35, 0), random.uniform(-0.25, 0.25))

    server_rack()
    printer_station()
    bookshelf()
    whiteboard()
    clock()
    water_cooler()
    network_extras()
    floor_lamp("FloorLamp", (-4.45, -3.45, 0))
    plant("Plant_BigCorner", (4.45, -3.45, 0), height=1.5, pot_r=0.26, bushy=True)
    plant("Plant_Back", (-3.35, 3.55, 0), height=1.25, pot_r=0.22, terra=True)
    plant("Plant_Window", (4.5, 2.6, 0), height=1.1, pot_r=0.2)
    plant("Plant_Left", (-4.55, -0.35, 0), height=0.9, pot_r=0.18, terra=True)
    # small sofa-ish meeting stools near the window
    for i, (x, y) in enumerate(((2.6, 2.8), (3.3, 2.6))):
        cyl(f"Pouf_{i}", 0.24, 0.42, (x, y, 0), M["fabric_panel"] if i else M["fabric_chair"], seg=24, bevel=0.03)
    cyl("CoffeeTable_Top", 0.38, 0.04, (2.85, 2.05, 0.45), M["desk_top"], seg=32, bevel=0.01)
    cyl("CoffeeTable_Leg", 0.04, 0.45, (2.85, 2.05, 0.0), M["metal_white"], seg=12)
    cyl("CoffeeTable_Base", 0.22, 0.02, (2.85, 2.05, 0.0), M["metal_white"], seg=24)


# --------------------------------------------------------------------------- preview / export

def preview(path, samples):
    scn = bpy.context.scene
    scn.render.engine = "CYCLES"
    scn.cycles.samples = samples
    try:
        scn.cycles.use_denoising = True
    except Exception:
        pass
    scn.render.resolution_x, scn.render.resolution_y = 1280, 960
    scn.render.film_transparent = False
    world = bpy.data.worlds.new("World")
    scn.world = world
    world.use_nodes = True
    bg = world.node_tree.nodes.get("Background")
    bg.inputs[0].default_value = (0.0, 0.0, 0.0, 1)
    cam_data = bpy.data.cameras.new("PreviewCam")
    cam_data.type = "ORTHO"
    cam_data.ortho_scale = 14.5
    cam = link(bpy.data.objects.new("PreviewCam", cam_data))
    cam.location = (13, -13, 11.5)
    d = Vector((0.2, 0.0, 0.9)) - cam.location
    cam.rotation_euler = d.to_track_quat("-Z", "Y").to_euler()
    scn.camera = cam
    sun = bpy.data.lights.new("Sun", "SUN")
    sun.energy = 2.2
    sun.color = (1.0, 0.93, 0.82)
    so = link(bpy.data.objects.new("Sun", sun))
    so.rotation_euler = (math.radians(50), math.radians(12), math.radians(-35))
    area = bpy.data.lights.new("Fill", "AREA")
    area.energy = 1800
    area.size = 6
    ao = link(bpy.data.objects.new("Fill", area))
    ao.location = (2, -2, 7)
    win = bpy.data.lights.new("WindowLight", "AREA")
    win.energy = 500
    win.size = 3
    win.color = (1.0, 0.92, 0.8)
    wo = link(bpy.data.objects.new("WindowLight", win))
    wo.location = (2.6, 3.6, 1.8)
    wo.rotation_euler = (math.radians(90), 0, 0)
    scn.render.filepath = path
    bpy.ops.render.render(write_still=True)


def main():
    args = parse_args()
    if hasattr(bpy.ops.wm, "read_factory_settings"):
        bpy.ops.wm.read_factory_settings(use_empty=True)
    palette()
    build_room()
    build_office()
    out = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    bpy.ops.export_scene.gltf(filepath=out, export_format="GLB", export_apply=True, export_yup=True,
                              export_lights=False, export_cameras=False, export_extras=False)
    print(f"[office] exported {out} ({os.path.getsize(out) / 1024:.0f} KB)")
    if args.render:
        preview(os.path.abspath(args.render), args.samples)
        print(f"[office] preview rendered to {args.render}")


if __name__ == "__main__":
    main()
