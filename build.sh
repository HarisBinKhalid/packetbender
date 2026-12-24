#!/usr/bin/env bash
# Build a standalone PacketBender executable - no Python install, venv
# activation, or terminal needed to run the result.
#
# Output: dist/packetbender (run it directly, e.g. double-click in a
# file manager or `./dist/packetbender` from a terminal).
#
# The build itself still needs Python + a venv (one-time setup for
# whoever is building it); this script creates one if missing.
# Tools run as `python -m ...` because the scripts in .venv/bin stop working
# if this folder is renamed.
# Windows counterpart: build.ps1 - keep both in sync when changing.
set -euo pipefail
cd "$(dirname "$0")"

# Not just "does .venv exist" - a .venv carried over from a Windows
# checkout (Scripts/ instead of bin/) would exist as a directory but have
# no bin/python, silently breaking every step below.
if [ ! -x .venv/bin/python ]; then
    echo "Creating build virtual environment..."
    python3 -m venv .venv
fi

.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -q -r requirements.txt
.venv/bin/python -m pip install -q pyinstaller

.venv/bin/python -m PyInstaller packetbender.spec --noconfirm

# Linux executables can't contain an icon, so register one with the desktop.
QT_QPA_PLATFORM=offscreen dist/packetbender --install

echo
echo "Build complete: dist/packetbender"
