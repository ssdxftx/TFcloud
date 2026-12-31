#!/bin/sh
# 以 root 启动时先修正数据卷属主，再降权运行，兼容 bind mount 与 named volume。
set -e
DATA_DIR="${TF_DATA_DIR:-/data}"
case "$DATA_DIR" in
  ""|"/"|"/."|"/..")
    echo "TF_DATA_DIR is invalid: $DATA_DIR" >&2
    exit 1
    ;;
esac
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$DATA_DIR" "$DATA_DIR/uploads"
  chown -R tfcloud:tfcloud "$DATA_DIR"
  exec su-exec tfcloud "$@"
fi
exec "$@"
