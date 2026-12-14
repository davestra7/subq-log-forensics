#!/usr/bin/env python3
"""Render a demo clip (MP4) of a forensics run from a report JSON.

No live terminal recording: frames are drawn with PIL and stitched with ffmpeg,
so the demo is reproducible from committed artifacts.

Numbers (file count, token estimate, citation counts, timeline events, root
cause) come from the report. The explanatory text is fixed prose; where it
names the example incident it says so ("example: disk exhaustion").

Only verified citations are shown: an event whose `evidence_verified` is false
is rendered as unverified, never with its model-cited line.

    python3 render_demo.py bench/ff-2M-s2.json demo/demo.mp4
"""
import json
import os
import subprocess
import sys
import tempfile
import textwrap

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 720
BG = (13, 15, 18)
FG = (220, 224, 228)
DIM = (130, 138, 148)
GREEN = (80, 200, 120)
RED = (235, 90, 90)
YELLOW = (230, 190, 80)
CYAN = (90, 190, 220)
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
REPO = "github.com/davestra7/subq-log-forensics"


def font(size, bold=False):
    return ImageFont.truetype(MONO_B if bold else MONO, size)


F_BODY, F_SMALL, F_HERO = font(16), font(13), font(34, True)


def frame():
    img = Image.new("RGB", (W, H), BG)
    return img, ImageDraw.Draw(img)


def wrap(d, text, x, y, width_chars, f, color, max_lines=None):
    lines = textwrap.wrap(text, width_chars) or [""]
    if max_lines:
        lines = lines[:max_lines]
    for ln in lines:
        d.text((x, y), ln, font=f, fill=color)
        y += f.size + 6
    return y


def chrome(d, title):
    d.rectangle([0, 0, W, 44], fill=(24, 27, 32))
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([16 + i * 26, 16, 30 + i * 26, 30], fill=c)
    d.text((W // 2 - d.textlength(title, font=F_SMALL) // 2, 15), title, font=F_SMALL, fill=DIM)
    d.line([0, 44, W, 44], fill=(40, 44, 50))


def read_time(text, floor=3.0, cap=9.0):
    """How long a viewer needs to read a frame: ~15 chars/s, capped to keep
    the whole clip inside X's 2:20 video limit."""
    return min(cap, max(floor, len(text) / 15))


def wrap_frame(title, lines):
    img, d = frame()
    chrome(d, title)
    y = 70
    cut = False
    for text, color, f in lines:
        if text == "":
            y += 10
            continue
        y = wrap(d, text, 36, y, 118, f, color)
        y += 6
        if y > H - 30:
            cut = True
            break
    if cut:
        d.text((36, H - 28), "…", font=F_BODY, fill=DIM)
    return img


def main():
    report_path, out_path = sys.argv[1], sys.argv[2]
    r = json.load(open(report_path))
    tmp = tempfile.mkdtemp(prefix="demo_")
    frames = []

    def add(img, seconds):
        p = os.path.join(tmp, f"f{len(frames):04d}.png")
        img.save(p)
        frames.extend([p] * int(seconds * 10))  # 10 fps

    tl = r.get("timeline", [])
    ok = sum(1 for e in tl if e.get("evidence_verified"))
    meta = r.get("meta", {})
    files, tokens = meta.get("files"), meta.get("tokens")

    # 1: the strongest result first, big
    img, d = frame()
    chrome(d, "log-forensics  ·  one request, no RAG")
    d.text((36, 170), f"{tokens:,} tokens" if tokens else "whole incident", font=F_HERO, fill=FG)
    d.text((36, 230), "-> full root-cause chain", font=F_HERO, fill=GREEN)
    d.text((36, 290), f"-> {ok}/{len(tl)} citations verified", font=F_HERO,
           fill=GREEN if ok == len(tl) else YELLOW)
    d.text((36, 380), f"{files} log files, one SubQ Savant request" if files
           else "one SubQ Savant request", font=F_BODY, fill=DIM)
    d.text((36, 640), REPO, font=F_BODY, fill=CYAN)
    add(img, 4)

    # 2: the problem
    add(wrap_frame("the problem", [
        ("During an incident the logs are spread across many services:", FG, F_BODY),
        ("app, database, proxy, orchestrator, each in its own file.", FG, F_BODY),
        ("", FG, F_BODY),
        ("The root cause usually lives in a DIFFERENT service from where", FG, F_BODY),
        ("the symptoms surface (a full disk in postgres shows up as 502s", FG, F_BODY),
        ("in nginx).", FG, F_BODY),
        ("", FG, F_BODY),
        ("A short-context model with retrieval sees one file at a time", DIM, F_BODY),
        ("and guesses. This tool gives the model the WHOLE incident at once,", DIM, F_BODY),
        ("so it can follow the chain across files.", DIM, F_BODY),
    ]), 6)

    # 3: the request -- the command is the documented example invocation
    add(wrap_frame("input (example invocation)", [
        ("$ python3 forensics.py corpus2 --out report.json", GREEN, F_BODY),
        ("", FG, F_BODY),
        (f"{files} file(s), ~{tokens:,} tokens" if files and tokens
         else "every log file of the incident", FG, F_BODY),
        (f"one streaming request to {meta.get('model') or 'subq-savant-1.4'}  ·  no chunking  ·  no RAG",
         DIM, F_BODY),
        ("", FG, F_BODY),
        ("corpus = every log line of the incident, unabridged,", DIM, F_BODY),
        ("with per-file markers so every citation is resolvable", DIM, F_BODY),
        ("", FG, F_BODY),
        ("the model must return STRICT JSON:", DIM, F_BODY),
        ("  root_cause, timeline[{ts,event,quote,evidence}], suspects, confidence", CYAN, F_BODY),
    ]), 5)

    # 4: root cause (its citations were remapped by verify())
    conf = r.get("confidence", "?")
    root = r.get("root_cause", "")
    add(wrap_frame("root cause", [
        (f"confidence: {conf}", YELLOW if conf != "high" else GREEN, F_BODY),
        ("", FG, F_BODY),
        (root, FG, F_BODY),
    ]), read_time(root) + 3)

    # 5-..: timeline, first 6 of N, labelled honestly, verified citations only
    for i, ev in enumerate(tl[:6]):
        quoted = ev.get("quote") or ev.get("event", "")
        lines = [
            (ev.get("ts", ""), CYAN, F_BODY),
            ("", FG, F_BODY),
            (ev.get("event", ""), FG, F_BODY),
            ("", FG, F_BODY),
            ("> " + quoted, DIM, F_SMALL),
            ("", FG, F_BODY),
        ]
        if ev.get("evidence_verified"):
            lines.append((f"evidence: {ev.get('evidence')}  (verified by quote)", GREEN, F_SMALL))
        else:
            lines.append(("evidence: unverified, quote not found in corpus", RED, F_SMALL))
        text = " ".join(t for t, _, _ in lines)
        add(wrap_frame(f"timeline {i + 1}/{len(tl)}  (showing first {min(6, len(tl))})", lines),
            read_time(text))

    # last: provenance + summary + call to action
    prov = [(f"{ok}/{len(tl)} timeline citations verified against the corpus",
             GREEN if ok == len(tl) else YELLOW, F_BODY),
            ("", FG, F_BODY),
            ("verify() re-locates each verbatim quote in the original files,", DIM, F_BODY),
            ("because the model's line numbers drift on huge inputs.", DIM, F_BODY),
            ("", FG, F_BODY)]
    if meta.get("corpus"):
        prov += [(f"bench provenance: {meta['corpus']}", CYAN, F_SMALL),
                 (meta.get("note", ""), CYAN, F_SMALL),
                 ("", FG, F_BODY)]
    prov += [(f"try it without a key:  python3 forensics.py demo/logs --mock", GREEN, F_BODY),
             (REPO, CYAN, F_BODY)]
    add(wrap_frame("result", prov), 8)

    # stitch: one entry per frame at 10 fps
    lst = os.path.join(tmp, "list.txt")
    with open(lst, "w") as fh:
        for p in frames:
            fh.write(f"file '{p}'\nduration 0.1\n")
        fh.write(f"file '{frames[-1]}'\n")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0",
                    "-i", lst, "-fps_mode", "vfr", "-pix_fmt", "yuv420p", out_path], check=True)
    print(f"{out_path}  ({len(frames) // 10}s, {len(frames)} frames)")


if __name__ == "__main__":
    main()
