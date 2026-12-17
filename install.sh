#!/bin/bash
# 安装到当前用户自己的 bin 目录。保留指向其他程序的链接。
set -euo pipefail
cd "$(dirname "$0")"
root="$(pwd -P)"
entry="$HOME/bin/diskscan"
release="$root/dist/diskscan"
if [[ -L "$entry" ]]; then
    old="$(readlink "$entry")"
    if [[ "$old" != "$release" ]]; then
        printf '不替换未知链接 %s -> %s\n' "$entry" "$old" >&2
        exit 1
    fi
elif [[ -e "$entry" ]]; then
    printf '已有其他程序 %s，保留原文件。\n' "$entry" >&2
    exit 1
fi
if [[ -L dist || -L "$release" || -d "$release" ]]; then
    printf '发布目录或二进制路径异常。\n' >&2
    exit 1
fi
cargo build --locked --release --target-dir "$root/target" "$@"
mkdir -p "$HOME/bin" dist
stage="$(mktemp -d "$root/dist/.stage.XXXXXXXX")"
install -m 755 "$root/target/release/diskscan" "$stage/diskscan"
"$stage/diskscan" --version
mv -f "$stage/diskscan" "$release"
rmdir "$stage"
if [[ ! -L "$entry" ]] || [[ "$(readlink "$entry")" != "$release" ]]; then
    links="$(mktemp -d "$HOME/bin/.diskscan.XXXXXXXX")"
    ln -s "$release" "$links/diskscan"
    mv -fh "$links/diskscan" "$entry"
    rmdir "$links"
fi
printf '已安装 %s -> %s\n' "$entry" "$release"
"$entry" --version
