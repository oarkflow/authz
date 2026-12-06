#!/bin/sh
# a process plugin: reads the request on stdin, answers on stdout
input=$(cat)
case "$input" in
  *'tier "gold"'*) printf 'status "pass"\ndetail "gold tier"\n' ;;
  *'crash "yes"'*) echo "something broke" >&2; exit 3 ;;
  *'sleep "yes"'*) sleep 5; printf 'status "pass"\n' ;;
  *) printf 'status "fail"\ndetail "not gold"\nhint "upgrade"\n' ;;
esac
