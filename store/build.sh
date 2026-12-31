#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for app in upper reverse count; do
  symbol=$(printf %s "$app" | tr '[:lower:]' '[:upper:]')
  gcc -m64 -Os -ffreestanding -fpie -fno-stack-protector -mno-red-zone -mgeneral-regs-only -D"$symbol" -c apps.c -o "$tmp/app.o"
  ld -nostdlib -s -T app.ld "$tmp/app.o" -o "$tmp/$app.elf"
  python3 ../dpm.py pack "$app" 1 "$tmp/$app.elf" "$app-1.dapp" --input
done
