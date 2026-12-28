#!/bin/sh
# Prints a .env file with fresh random secrets.
set -eu
umask 077
random() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }
while IFS= read -r line; do
  case "$line" in
    AQS_MASTER_KEY=) echo "$line$(random 32)" ;;
    S3_ACCESS_KEY=) echo "$line$(random 10)" ;;
    *=) echo "$line$(random 24)" ;;
    *) echo "$line" ;;
  esac
done < "$(dirname "$0")/../.env.example"
