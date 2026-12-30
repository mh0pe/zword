#!/bin/bash
set -e
. ./env.sh
gcc -Wall -O2 smoke.c -Lbuild -lzxvk -o build/smoke
export XERMU_PUSHER=cpu XERMU_VK_STATE_SLOTS=1
timeout 150 build/smoke
