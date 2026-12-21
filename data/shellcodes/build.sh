#!/bin/sh
# Assemble the Windows x64 test shellcodes into raw position-independent binaries.
set -eu
cd "$(dirname "$0")"
nasm="${NASM:-nasm}"
for name in print_message create_temp_file exit_error; do
    "$nasm" -f bin -o "$name.bin" "$name.asm"
done
