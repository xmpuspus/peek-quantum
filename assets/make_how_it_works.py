"""Draw how-it-works.png from two real connections to gitlab.com.

    uv run --with pillow python -m assets.make_how_it_works

It runs Python in two container images, catches the first message of each, and shows it to the server.
Each byte in the picture comes from those four messages. Needs docker and a Mac.
"""

import socket
import subprocess

from PIL import Image, ImageDraw, ImageFont

from tests.helpers import ROOT, read_exactly, read_hello

HOST = "gitlab.com"
CALL = f"import urllib.request as r; r.urlopen('https://{HOST}/', timeout=5)"
ROWS = [("python:3.12-slim-bookworm", "Python 3.12 on Debian 12"), ("python:3.12-slim-trixie", "Python 3.12 on Debian 13")]
NAMES = {
    0x11EC: "X25519MLKEM768",
    0x1D: "X25519",
    0x17: "P-256",
    0x18: "P-384",
    0x19: "P-521",
    0x1E: "X448",
}

PAPER, INK, BLUE, TAN = "#F6F0E4", "#14263D", "#5B7A99", "#C9A877"
GOOD, BAD, FAINT, CARD = "#3F7D58", "#B4532A", "#A09D92", "#FCF9F2"
W, H, S = 1200, 650, 2
SANS, MONO = "/System/Library/Fonts/Avenir Next.ttc", "/System/Library/Fonts/SFNSMono.ttf"


def font(size, bold=False, mono=False):
    if mono:
        return ImageFont.truetype(MONO, size * S)
    return ImageFont.truetype(SANS, size * S, index=0 if bold else 5)


def capture(image):
    """The first message of Python in this image, and the first answer of the real server to it."""
    with socket.create_server(("127.0.0.1", 0)) as door:
        door.settimeout(60)
        proxy = f"HTTPS_PROXY=http://host.docker.internal:{door.getsockname()[1]}"
        words = ["docker", "run", "--rm", "--init", "-e", proxy, image, "python", "-c", CALL]
        program = subprocess.Popen(words, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        line, _ = door.accept()
        line.settimeout(20)
        asked = b""
        while not asked.endswith(b"\r\n\r\n"):
            asked += read_exactly(line, 1)
        line.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
        hello, groups = read_hello(line)
        line.close()
        program.wait(30)
    with socket.create_connection((HOST, 443), 10) as server:
        server.sendall(hello)
        head = read_exactly(server, 5)
        answer = head + read_exactly(server, int.from_bytes(head[3:], "big"))
    return hello, groups, answer


def find(message, groups):
    """Where the list of locks starts."""
    wanted = b"".join(g.to_bytes(2, "big") for g in groups)
    return message.index(len(wanted).to_bytes(2, "big") + wanted) + 2


def picked(answer):
    """Walk through the answer to the field with the pick."""
    p = 5 + 4 + 34
    p += 1 + answer[p] + 3 + 2
    while p < len(answer):
        kind, n = int.from_bytes(answer[p : p + 2], "big"), int.from_bytes(answer[p + 2 : p + 4], "big")
        if kind == 51:
            return p + 4, int.from_bytes(answer[p + 4 : p + 6], "big")
        p += 4 + n
    raise SystemExit("the server did not show its pick")


def draw():
    page = Image.new("RGB", (W * S, H * S), PAPER)
    d = ImageDraw.Draw(page)

    def text(x, y, words, size, color=INK, anchor="la", **style):
        d.text((x * S, y * S), words, font=font(size, **style), fill=color, anchor=anchor)

    def box(x, y, w, h, fill=None, line=None, r=10):
        d.rounded_rectangle((x * S, y * S, (x + w) * S, (y + h) * S), r * S, fill=fill, outline=line, width=2 * S)

    def tint(new):
        return GOOD if new else TAN

    def on(tone):
        return "#FFFFFF" if tone == GOOD else INK

    def hexes(x, y, data, marks, across):
        """Bytes in lines. A mark is (start, length, color)."""
        for i, b in enumerate(data):
            color, back = FAINT, None
            for start, n, tone in marks:
                if start <= i < start + n:
                    color, back = on(tone), tone
            cx, cy = x + (i % across) * 25, y + (i // across) * 25
            if back:
                d.rectangle(((cx - 3) * S, (cy - 2) * S, (cx + 22) * S, (cy + 20) * S), fill=back)
            text(cx, cy, f"{b:02x}", 14, color, mono=True)

    text(60, 38, "The first two messages show the lock", 34, bold=True)
    text(60, 92, "The program lists the locks that it can use.", 19, BLUE)
    text(690, 92, f"The server picks one. This is {HOST}.", 19, BLUE)

    for row, (image, label) in enumerate(ROWS):
        hello, groups, answer = capture(image)
        new = 0x11EC in groups
        y = 136 + row * 252
        text(60, y, label, 22, bold=True)

        # Left: the part of the message around the list, and what the bytes mean.
        box(60, y + 38, 590, 180, CARD, FAINT)
        place = find(hello, groups)
        start = place - 40
        marks = [(40 + 2 * i, 2, tint(NAMES.get(g, "").endswith("768"))) for i, g in enumerate(groups)]
        hexes(84, y + 58, hello[start : start + 22 * 4], marks, 22)
        x = 81
        for g in [g for g in groups if g in NAMES]:
            w = 18 + 9 * len(NAMES[g])
            tone = tint(NAMES[g].endswith("768"))
            box(x, y + 170, w, 32, tone, r=6)
            text(x + w / 2, y + 186, NAMES[g], 14, on(tone), "mm", mono=True)
            x += w + 7
        text(x + 4, y + 186, f"+ {len([g for g in groups if g not in NAMES])} older ones", 15, BLUE, "lm")

        # Right: the end of the answer, and the word that peek.sh prints.
        box(690, y + 38, 290, 180, CARD, FAINT)
        at, lock = picked(answer)
        first = max(0, at - 24)
        hexes(712, y + 58, answer[first : first + 40], [(at - first, 2, tint(lock == 0x11EC))], 10)
        w = 18 + 9 * len(NAMES[lock])
        box(709, y + 170, w, 32, tint(lock == 0x11EC), r=6)
        text(709 + w / 2, y + 186, NAMES[lock], 14, on(tint(lock == 0x11EC)), "mm", mono=True)

        text(1070, y + 118, "GOOD" if lock == 0x11EC else "BAD", 44, GOOD if lock == 0x11EC else BAD, "mm", bold=True)
        text(1070, y + 156, "the new lock" if lock == 0x11EC else "an old lock", 18, BLUE, "mm")
        assert new == (lock == 0x11EC)
    page.resize((W, H), Image.LANCZOS).save(ROOT / "assets/how-it-works.png", optimize=True)


if __name__ == "__main__":
    draw()
