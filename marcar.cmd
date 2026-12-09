@echo off
rem Abre a janela de marcar travamento (use "marcar.cmd -Agora" para gravar direto, sem janela).
start "" /belownormal powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0marcar.ps1" %*
