@echo off
title Boveda - Instalando...

echo.
echo  ============================================
echo   Boveda - Gestor de contrasenas
echo   Compilando la app, espera un momento...
echo  ============================================
echo.

python --version >nul 2>&1
if errorlevel 1 (
    echo  ERROR: Python no encontrado.
    echo  Descargalo en: https://www.python.org/downloads/
    echo  Al instalarlo marca: Add Python to PATH
    echo.
    pause
    exit /b 1
)

echo  [1/3] Python OK. Instalando dependencias...
python -m pip install pyinstaller cryptography --quiet
if errorlevel 1 (
    echo  ERROR: Fallo al instalar dependencias.
    pause
    exit /b 1
)

echo  [2/3] Compilando Boveda.exe ...
python -m PyInstaller --onefile --windowed --name "Boveda" boveda.py
if errorlevel 1 (
    echo  ERROR: Fallo al compilar.
    pause
    exit /b 1
)

echo  [3/3] Listo!
copy /Y dist\Boveda.exe Boveda.exe >nul

echo.
echo  ============================================
echo   Boveda.exe creado en esta carpeta.
echo   Puedes moverlo al escritorio o donde quieras.
echo  ============================================
echo.
pause
