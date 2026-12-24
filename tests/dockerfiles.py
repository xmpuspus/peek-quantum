"""Does "fix" read a Dockerfile as Docker does? If not, it could miss an old image and say GOOD.

This makes random Dockerfiles with scripts, quotes and long steps. For each one that Docker accepts, "fix" must see the same images.
Then it must change the lines of those images, and no other line. It needs Docker, but it does not download an image.

    python3 -m tests.dockerfiles [HOW_MANY] [SEED]
"""

import concurrent.futures
import json
import pathlib
import random
import re
import subprocess
import sys
import tempfile

from tests.helpers import PEEK

# The script without its last line, and with a made-up answer for each image: "trixie" is new, and all others are old.
SCRIPT = PEEK.read_text().removesuffix('main "$@"\n') + (
    "export LC_ALL=C; old_tools_in() { case $1 in *trixie) ;; *) printf 'git ';; esac; }; all_tools() { echo 'git '; }; "
    "tmp=$PWD/tmp; mkdir tmp; images_in Dockerfile; echo ----; check_fix Dockerfile"
)
WORDS = ["echo", "a", "<<A", "<<-B", '<<"A"', "<<'B'", '<<-"A"', "3<<A", "a<<A", "1<<B", "$((1<<A))", "$((1 << 2))", "<<<A", "<<", "<<-"]
WORDS += ["<< A", "<<  'B'", "<< A", "<<- A", "4<< B", "a<< A", "<< -A"]
WORDS += ['"x <<A"', "'y <<B'", "'\\'", '"\\""', "\\<<A", '\\"', "\\'", '"\\\\"', ">/x", "\t", "${V:-x}", "$V", "#", "&&", ";", "'a b'<<A"]
SPACES = [" ", " ", " ", " ", "  ", "\t", " \\\n", " \\\n  ", "\\\n", " \\\n# note\n", " \\\n\n", " \\  \n"]


def dockerfile(rng):
    count = iter(range(1, 99))

    def base():
        name = f" AS s{next(count)}" if rng.random() < 0.5 else ""
        return rng.choice(["", "", " ", "\t"]) + rng.choice(["FROM", "from"]) + f" img:{rng.randint(1, 3)}-bookworm{name}"

    lines = [base().strip()]
    for _ in range(rng.randint(2, 6)):
        kind = rng.random()
        if kind < 0.35:
            lines.append(base())
        elif kind < 0.42:
            lines.append(rng.choice(["# RUN <<A", "", "  ", "  # FROM x \\", "ARG V=1", "WORKDIR /x"]))
        elif kind < 0.55:
            ends = rng.choice([["A"], ["A", "B"], ["-B"]])
            lines.append(rng.choice(["COPY", "ADD", "ONBUILD COPY", "copy"]) + "".join(f" <<{end}" for end in ends) + " /x/")
            for end in ends:
                lines += [rng.choice([base(), "RUN <<Z", "x \\", "# A", "\tA "]) for _ in range(rng.randint(0, 2))]
                lines.append(("\t" if end[0] == "-" else "") + end.strip("-"))
        else:
            step = rng.choice(["RUN", "RUN", "RUN", "run", "  RUN", "ONBUILD RUN", "CMD", "LABEL a=b"])
            lines.append(
                step
                + "".join(rng.choice(SPACES) + rng.choice(WORDS) for _ in range(rng.randint(1, 5)))
                + rng.choice(["", "", "", " \\\\", "\\\\ "])
            )
            for _ in range(rng.choice([0, 0, 1, 1, 2])):
                lines += [base()] if rng.random() < 0.5 else []
                lines.append(rng.choice(["A", "B", "\tA", "\tB", "A", "B"]))
    text = "\n".join(lines) + "\n"
    return text.replace("\n", "\r\n") if rng.random() < 0.15 else text


def docker_sees(folder):
    call = ["docker", "buildx", "build", "--call=targets,format=json", "."]
    done = subprocess.run(call, cwd=folder, capture_output=True, text=True, check=False, timeout=60)
    if done.returncode == 0:
        return [stage["base"] for stage in json.loads(done.stdout)["targets"]]
    return None


def compare(seed):
    text = dockerfile(random.Random(seed))
    with tempfile.TemporaryDirectory() as folder:
        file = pathlib.Path(folder, "Dockerfile")
        file.write_bytes(text.encode())
        real = docker_sees(folder)
        if real is None:
            return None
        done = subprocess.run(["sh", "-c", SCRIPT], cwd=folder, capture_output=True, text=True, check=False, timeout=60)
        if "STOP: I cannot read" in done.stdout:  # this is right only if the last step goes on after its last line
            return "" if re.search(r"[^\\]\\[ \t]*\r?\n(\s*(#.*)?\n)*$", text) else f"{seed}: the script does not read this file\n{text!r}"
        ours = {line.split()[0] for line in done.stdout.split("----")[0].splitlines()}
        if ours != set(real):
            return f"{seed}: Docker sees {sorted(set(real))}, and the script sees {sorted(ours)}\n{text!r}"
        new = pathlib.Path(folder, "tmp/new").read_bytes()
        file.write_bytes(new)
        changed = sum(a != b for a, b in zip(text.split("\n"), new.decode().split("\n"), strict=True))
        if docker_sees(folder) != [name.replace("bookworm", "trixie") for name in real] or changed != len(real):
            return f"{seed}: the script changed the wrong lines\n{text!r}\n{done.stdout}"
    return ""


if __name__ == "__main__":
    many, seed = (int(word) for word in (*sys.argv[1:], *("200", "1")[len(sys.argv) - 1 :]))
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(compare, [f"{seed}-{n}" for n in range(many)]))
    accepted = [result for result in results if result is not None]
    wrong = [result for result in accepted if result]
    print(*wrong[:5], sep="\n\n")
    print(f"Docker accepted {len(accepted)} of {many} files. The script was wrong on {len(wrong)} of them.")
    sys.exit(bool(wrong) or len(accepted) < many / 20)
