@echo off
rem Lista as raids dos ultimos 7 dias a partir dos logs do proprio jogo (servidor, rtt e perda medidos pelo jogo).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tarkov-netmon.ps1" -Historico %*
pause
