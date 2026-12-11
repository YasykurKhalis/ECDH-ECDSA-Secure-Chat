#!/usr/bin/env bash
# Jalankan relay + User1 + User2 sekaligus. Argumen tambahan diteruskan ke relay,
# misalnya:  ./run_demo.sh --mitm resign
cd "$(dirname "$0")" || exit 1
PY=python3
[ -x .venv/bin/python ] && PY=.venv/bin/python

$PY keygen.py user1 user2
trap 'kill $(jobs -p) 2>/dev/null' EXIT
$PY relay.py --port 9000 "$@" &
$PY client.py --name user1 --port 8001 &
$PY client.py --name user2 --port 8002 &

echo
echo "Buka tiga tab browser:"
echo "  User1     : http://localhost:8001"
echo "  User2     : http://localhost:8002"
echo "  Dashboard : http://localhost:9000"
echo "Tekan Ctrl+C untuk menghentikan semuanya."
wait
