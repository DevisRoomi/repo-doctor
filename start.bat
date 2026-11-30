@echo off
title Repo Doctor - Master Admin Dashboard
cd /d "%~dp0"
echo.
echo  Menyalakan Repo Doctor Master Admin Dashboard...
echo  Browser akan terbuka otomatis di http://127.0.0.1:8765
echo  Tutup jendela ini (atau tekan Ctrl+C) saat selesai agar 0%% RAM terpakai.
echo.
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://127.0.0.1:8765"
python audit.py serve --port 8765
pause
