"""The terminal commands for CTF puzzles."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import CtfError
from .solver import DEFAULT_SECONDS, Found, Result, solve


def as_dict(result: Result) -> dict:
    """The result without the unpacked files' contents."""

    def each(found: list[Found]) -> list[dict]:
        return [{"text": f.text, "steps": f.steps} for f in found]

    return {
        "flags": each(result.flags),
        "possible": each(result.possible),
        "leads": each(result.leads),
        "files": [
            {"name": f.name, "kind": f.kind, "size": f.size, "steps": f.steps} for f in result.files
        ],
        "notes": result.notes,
        "tried": result.tried,
        "seconds": result.seconds,
    }


def _read(args: argparse.Namespace) -> bytes:
    if (args.file is None) == (args.text is None):
        raise CtfError("Give either a FILE or --text. Use - as the file to read what you pipe in.")
    if args.text is not None:
        return args.text.encode("utf-8", "surrogateescape")
    if args.file == "-":
        return sys.stdin.buffer.read()
    path = Path(args.file)
    if not path.is_file():
        raise CtfError(f"There is no file {path}. To solve text, use --text.")
    return path.read_bytes()


def _save(result: Result, folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for number, file in enumerate(result.files, 1):
        # Names come from the challenge. They have no folders left, and the number keeps
        # two files with one name apart.
        path = folder / f"{number:03}-{file.name}"
        try:
            with path.open("xb") as out:
                out.write(file.data)
        except FileExistsError:
            raise CtfError(f"{path} already exists. Choose an empty folder.") from None
    print(f"Saved {len(result.files)} unpacked files to {folder}")


def solve_command(_db: object, args: argparse.Namespace) -> None:
    from ..cli import _printable

    result = solve(_read(args), args.flag, args.key, args.time, args.all)
    if args.json:
        print(json.dumps(as_dict(result)))
    else:
        _show(result, _printable)
        if args.save:
            _save(result, Path(args.save))
    if not result.flags:
        raise SystemExit(1)


def _show(result: Result, clean) -> None:
    def show(found: Found) -> None:
        print(clean(found.text))
        print(clean(f"  How: {' > '.join(found.steps) or 'it was in plain sight'}"))

    if not result.flags:
        print("No flag found.")
    for found in result.flags:
        show(found)
    for title, group in (("Possible flags:", result.possible), ("Readable text:", result.leads)):
        if group:
            print(f"\n{title}")
        for found in group:
            show(found)
    if result.files:
        print("\nFiles inside:")
    for file in result.files:
        print(clean(f"  {file.name}  {file.kind}, {file.size:,} bytes"))
    if result.notes:
        print()
    for note in result.notes:
        print(clean(f"Note: {note}"))


def add_commands(commands) -> None:
    ctf = commands.add_parser("ctf", help="solve CTF puzzles")
    actions = ctf.add_subparsers(dest="action", required=True, metavar="ACTION")
    one = actions.add_parser("solve", help="peel off encodings and nested files to find the flag")
    one.add_argument("file", nargs="?", metavar="FILE", help="the challenge file, or - for input")
    one.add_argument("--text", help="solve this text and not a file")
    one.add_argument("--flag", default="", metavar="FORMAT", help="such as picoCTF{...}")
    one.add_argument(
        "--key", action="append", default=[], help="a key or password that may be needed"
    )
    one.add_argument("--time", type=float, default=DEFAULT_SECONDS, help="seconds before it stops")
    one.add_argument("--all", action="store_true", help="keep looking after the first flag")
    one.add_argument("--save", metavar="FOLDER", help="save the files found inside")
    one.add_argument("--json", action="store_true", help="print the result as JSON")
    one.set_defaults(run=solve_command)
