"""Solves CTF puzzles made of layers: encodings, simple ciphers and files inside files.

Everything happens in memory. Nothing found inside a challenge is run or sent anywhere.

To add a tool, write a generator that takes an Item and the Hunt and yields a Move for each
thing the item could turn into, mark it with @tool, and import its module in solver.py.
"""

from .core import CtfError, Move, tool
from .solver import Result, solve

__all__ = ["CtfError", "Move", "Result", "solve", "tool"]
