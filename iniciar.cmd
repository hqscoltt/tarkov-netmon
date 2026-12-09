@echo off
rem Inicia o monitor COMO ADMINISTRADOR (para o w32tm /resync funcionar direto), em prioridade baixa.
rem Se ainda nao estiver elevado, pede o UAC uma vez e se reabre elevado.
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
start "Tarkov NetMon" /belownormal powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tarkov-netmon.ps1" %*
