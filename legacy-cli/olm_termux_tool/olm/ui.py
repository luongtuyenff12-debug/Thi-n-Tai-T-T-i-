# -*- coding: utf-8 -*-
"""Giao diện dòng lệnh (ANSI màu, chạy tốt trên Termux)."""

import os
import getpass
import sys

_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()

_CODES = {
    "reset": "0", "bold": "1", "dim": "2",
    "red": "31", "green": "32", "yellow": "33", "blue": "34",
    "magenta": "35", "cyan": "36", "gray": "90", "white": "97",
}


def c(text: str, color: str = "white", bold: bool = False):
    if _NO_COLOR:
        return text
    prefix = "\033[" + _CODES.get(color, "0") + (";1" if bold else "") + "m"
    return prefix + text + "\033[0m"


def title(text):
    print("\n" + c("═" * 56, "cyan"))
    print(c("  " + text, "cyan", bold=True))
    print(c("═" * 56, "cyan"))


def ok(msg):
    print(c("✔ ", "green", bold=True) + msg)


def err(msg):
    print(c("✘ ", "red", bold=True) + msg)


def warn(msg):
    print(c("⚠ ", "yellow", bold=True) + msg)


def info(msg):
    print(c("• ", "blue") + msg)


def ask(prompt: str, default: str = ""):
    suffix = f" [{default}]" if default else ""
    value = input(c(prompt + suffix + ": ", "white")).strip()
    return value or default


def ask_password(prompt: str = "Mật khẩu"):
    return getpass.getpass(c(prompt + ": ", "white"))


def pause():
    input(c("\nNhấn Enter để quay lại menu...", "gray"))


def menu(options):
    """options: list (label). Trả về chỉ số chọn (0-based); -1 nếu thoát."""
    print()
    for i, label in enumerate(options, 1):
        print(c(f"  {i:>2}. ", "cyan", bold=True) + label)
    print(c("  0. ", "red", bold=True) + "Thoát")
    while True:
        choice = input(c("\nChọn chức năng: ", "yellow")).strip()
        if choice == "0":
            return -1
        if choice.isdigit() and 1 <= int(choice) <= len(options):
            return int(choice) - 1
        err("Lựa chọn không hợp lệ.")
