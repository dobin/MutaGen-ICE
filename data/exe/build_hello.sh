#!/bin/sh
# Cross-compile the small PE used by the Merlin remote_program_execution scenario.
set -eu
cd "$(dirname "$0")"
cc="${CC:-x86_64-w64-mingw32-gcc}"
"$cc" -O2 -Wall -Wextra -o hello.exe hello.c
