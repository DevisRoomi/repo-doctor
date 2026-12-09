@echo off
title Repo Doctor - Master Admin Dashboard
cd /d "%~dp0"
echo.
echo  Menyalakan Repo Doctor Master Admin Dashboard (Session-Protected)...
echo  Browser akan terbuka otomatis dengan token sesi lokal.
echo  Tutup jendela ini (atau tekan Ctrl+C) saat selesai agar 0%% RAM terpakai.
echo.
python audit.py serve --port 8765 --open
pause
