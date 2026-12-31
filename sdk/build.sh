#!/bin/sh
# sh sdk/build.sh NAME VERSION SOURCE OUTPUT
set -eu
sdk=$(dirname "$0")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gcc -m64 -Os -Wall -Wextra -Werror -ffreestanding -fpie -fno-stack-protector \
    -mno-red-zone -mgeneral-regs-only -I"$sdk" -c "$3" -o "$tmp/app.o"
ld -n -nostdlib -s -T "$sdk/app.ld" "$tmp/app.o" -o "$tmp/app.elf"
python3 "$sdk/compact.py" "$tmp/app.elf"
python3 "$sdk/../dpm.py" pack "$1" "$2" "$tmp/app.elf" "$4" --desktop
