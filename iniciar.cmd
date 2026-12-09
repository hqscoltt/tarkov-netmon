@echo off
rem Inicia o monitor em prioridade baixa, numa janela propria.
start "Tarkov NetMon" /belownormal powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tarkov-netmon.ps1" %*
