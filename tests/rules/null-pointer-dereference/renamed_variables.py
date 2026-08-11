"""Synthetic renamed fixtures for null-pointer-dereference. Never execute."""
import re


def alpha(container, marker):
    zig = container.one_or_none(marker)
    return zig.owner


def bravo(chunk):
    zag = re.search(r"\d+", chunk)
    return zag.group(0)


def charlie(box):
    zip_ = box.get("port")
    return zip_ + 1


def delta(box, marker):
    zap = box.get(marker)
    return zap()


def echo(box):
    zoo = box.get("tags")
    total = 0
    for entry in zoo:
        total += 1
    return total


def foxtrot(box):
    zed = box.get("first")
    return zed[0]
