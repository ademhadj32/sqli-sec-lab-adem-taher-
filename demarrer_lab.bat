@echo off
cd /d "%~dp0"

where php >nul 2>nul
if errorlevel 1 (
    echo [ERREUR] PHP 8+ introuvable dans le PATH.
    echo Installez PHP 8 ou utilisez Docker : docker compose up -d --build
    pause
    exit /b 1
)

echo ==================================================
echo   SQLi SEC LAB - Demarrage local (SQLite)
echo   URL : http://127.0.0.1:8000
echo   Arret : Ctrl+C dans cette fenetre
echo ==================================================

start "" http://127.0.0.1:8000
php -c php.ini -S 127.0.0.1:8000 -t public
