#!/usr/bin/env python3
"""Generates a crisp macOS squircle NetPrism AppIcon.icns using only Python stdlib + iconutil."""
import math
import os
import shutil
import struct
import subprocess
import zlib


def png_bytes(width, height, rgba_bytes):
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)
        raw.extend(rgba_bytes[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")


def write_png(path, width, height, rgba_bytes):
    with open(path, "wb") as f:
        f.write(png_bytes(width, height, rgba_bytes))


def render_icon(size):
    buf = bytearray(size * size * 4)
    half = size / 2.0
    pad = size * 0.08
    sq = size - 2 * pad
    rad = sq * 0.225

    for y in range(size):
        ny = (y + 0.5) / size
        for x in range(size):
            nx = (x + 0.5) / size
            # Rounded-rect SDF for macOS squircle
            dx = max(abs(x + 0.5 - half) - (sq / 2.0 - rad), 0.0)
            dy = max(abs(y + 0.5 - half) - (sq / 2.0 - rad), 0.0)
            dist = math.hypot(dx, dy) - rad
            if dist > 1.0:
                continue
            alpha = max(0.0, min(1.0, 0.5 - dist))

            # Obsidian gradient background with soft top-left blue glow
            r = 14 + 14 * (1.0 - ny)
            g = 18 + 24 * (1.0 - ny)
            b = 28 + 44 * (1.0 - ny)
            glow = math.exp(-((nx - 0.34) ** 2 + (ny - 0.26) ** 2) * 5.8)
            r += 16 * glow
            g += 72 * glow
            b += 145 * glow

            # Subtle inner border highlight
            if -1.6 < dist < 0.0:
                r += 32
                g += 52
                b += 86

            # Luminous prism triangle emblem in center
            px_c = nx - 0.5
            py_c = ny - 0.52
            # Top vertex (0, -0.25), bottom-left (-0.23, 0.17), bottom-right (0.23, 0.17)
            tri_top = (0.0, -0.25)
            tri_l = (-0.23, 0.17)
            tri_r = (0.23, 0.17)

            def seg_dist(px_, py_, ax, ay, bx, by):
                vx, vy = bx - ax, by - ay
                wx, wy = px_ - ax, py_ - ay
                t = max(0.0, min(1.0, (wx * vx + wy * vy) / (vx * vx + vy * vy)))
                return math.hypot(px_ - (ax + t * vx), py_ - (ay + t * vy))

            d_edge = min(
                seg_dist(px_c, py_c, *tri_top, *tri_l),
                seg_dist(px_c, py_c, *tri_l, *tri_r),
                seg_dist(px_c, py_c, *tri_r, *tri_top),
            )
            # Inner refraction rays
            d_ray1 = seg_dist(px_c, py_c, -0.34, 0.02, -0.09, -0.02)
            d_ray2 = seg_dist(px_c, py_c, 0.09, -0.02, 0.34, -0.10)
            d_ray3 = seg_dist(px_c, py_c, 0.11, 0.02, 0.34, 0.06)

            edge_w = 0.024
            if d_edge < edge_w * 2.4:
                k = max(0.0, 1.0 - d_edge / (edge_w * 2.4))
                r += 48 * k
                g += 165 * k
                b += 255 * k
            if d_edge < edge_w:
                k = max(0.0, 1.0 - d_edge / edge_w)
                r = r * (1 - k) + 125 * k
                g = g * (1 - k) + 215 * k
                b = b * (1 - k) + 255 * k

            # Incoming ray (white/blue)
            if d_ray1 < 0.015:
                k = 1.0 - d_ray1 / 0.015
                r = r * (1 - k) + 210 * k
                g = g * (1 - k) + 235 * k
                b = b * (1 - k) + 255 * k
            # Outgoing split rays (cyan + green)
            if d_ray2 < 0.014:
                k = 1.0 - d_ray2 / 0.014
                r = r * (1 - k) + 60 * k
                g = g * (1 - k) + 195 * k
                b = b * (1 - k) + 255 * k
            if d_ray3 < 0.014:
                k = 1.0 - d_ray3 / 0.014
                r = r * (1 - k) + 52 * k
                g = g * (1 - k) + 211 * k
                b = b * (1 - k) + 153 * k

            idx = (y * size + x) * 4
            buf[idx] = int(max(0, min(255, r)))
            buf[idx + 1] = int(max(0, min(255, g)))
            buf[idx + 2] = int(max(0, min(255, b)))
            buf[idx + 3] = int(max(0, min(255, alpha * 255)))
    return buf


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assets = os.path.join(root, "assets")
    os.makedirs(assets, exist_ok=True)
    iconset = os.path.join(assets, "AppIcon.iconset")
    if os.path.exists(iconset):
        shutil.rmtree(iconset)
    os.makedirs(iconset)

    # Write native Apple PNG-based ICNS container directly (Finder/Dock compatible).
    icns_types = [
        (b"icp4", 16),
        (b"icp5", 32),
        (b"icp6", 64),
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
        (b"ic10", 1024),
        (b"ic11", 32),
        (b"ic12", 64),
        (b"ic13", 256),
        (b"ic14", 512),
    ]
    cache = {}
    body = bytearray()
    for ostype, sz in icns_types:
        if sz not in cache:
            cache[sz] = png_bytes(sz, sz, render_icon(sz))
        data = cache[sz]
        body.extend(ostype)
        body.extend(struct.pack(">I", 8 + len(data)))
        body.extend(data)

    icns_path = os.path.join(assets, "AppIcon.icns")
    with open(icns_path, "wb") as f:
        f.write(b"icns")
        f.write(struct.pack(">I", 8 + len(body)))
        f.write(body)
    shutil.rmtree(iconset, ignore_errors=True)
    print(f"Generated {icns_path} ({8 + len(body)} bytes)")


if __name__ == "__main__":
    main()
