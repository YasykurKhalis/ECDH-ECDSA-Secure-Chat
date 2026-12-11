@echo off
rem Jalankan relay + User1 + User2, masing-masing di jendela sendiri.
rem Argumen tambahan diteruskan ke relay, misalnya:  run_demo.bat --mitm resign
cd /d "%~dp0"
set PY=python
if exist .venv\Scripts\python.exe set PY=.venv\Scripts\python.exe

%PY% keygen.py user1 user2
start "relay" %PY% relay.py --port 9000 %*
start "user1" %PY% client.py --name user1 --port 8001
start "user2" %PY% client.py --name user2 --port 8002

echo.
echo Buka tiga tab browser:
echo   User1     : http://localhost:8001
echo   User2     : http://localhost:8002
echo   Dashboard : http://localhost:9000
echo Tutup ketiga jendela untuk menghentikan semuanya.
