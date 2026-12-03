@echo off
rem ---------------------------------------------------------------------------
rem  QR Code-Based Secret Sharing - Windows launcher
rem
rem    run.bat              menu: demo / web UI / tests
rem    run.bat demo [args]  5-participant demo on localhost (args go to demo.py,
rem                         e.g.  run.bat demo --t 2 --n 4 --no-mdns)
rem    run.bat ui [args]    Streamlit dealer / participant / collector screens
rem                         (args go to streamlit run)
rem    run.bat test [args]  pytest (args go to pytest, e.g.  run.bat test -k qr)
rem    run.bat setup        (re)install the requirements into .venv
rem
rem  The first run creates .venv and installs requirements.txt. It reinstalls
rem  whenever requirements.txt changes.
rem ---------------------------------------------------------------------------
setlocal EnableExtensions
cd /d "%~dp0"

set "VENV_PY=.venv\Scripts\python.exe"
set "STAMP=.venv\requirements.installed"

rem Split "run.bat <command> <args...>" into CMD and ARGS.
set "CMD=%~1"
set "ARGS="
:collect_args
shift
if "%~1"=="" goto :args_done
set ARGS=%ARGS% %1
goto :collect_args
:args_done

if /i "%CMD%"=="help" goto :usage
if /i "%CMD%"=="-h"   goto :usage
if /i "%CMD%"=="/?"   goto :usage

set "KNOWN="
for %%C in (setup demo ui test) do if /i "%CMD%"=="%%C" set "KNOWN=1"
if not "%CMD%"=="" if not defined KNOWN (
    echo Unknown command: %CMD%
    call :usage
    exit /b 1
)

rem "setup" forces a reinstall: forget the stamp, and ensure_env installs again.
if /i "%CMD%"=="setup" if exist "%STAMP%" del "%STAMP%"
call :ensure_env || goto :failed

if /i "%CMD%"=="setup" (
    echo Requirements are installed.
    exit /b 0
)
if /i "%CMD%"=="demo" goto :demo
if /i "%CMD%"=="ui"   goto :ui
if /i "%CMD%"=="test" goto :test

rem ---- interactive menu (double-click) --------------------------------------
:menu
echo.
echo   QR Code-Based Secret Sharing
echo   ----------------------------
echo   1  Demo: 5 participants on this computer, with attack attempts
echo   2  Web UI: dealer, participant and collector screens
echo   3  Run the test suite
echo   4  Exit
echo.
choice /c 1234 /n /m "Choose 1-4: "
rem 255 = error / no input, 0 = Ctrl+C: leave instead of looping.
if errorlevel 255 exit /b 1
if errorlevel 4 exit /b 0
if errorlevel 3 ( call :run_tests & pause & goto :menu )
if errorlevel 2 ( call :run_ui & goto :menu )
if errorlevel 1 ( call :run_demo & pause & goto :menu )
exit /b 0

:demo
call :run_demo
exit /b %ERRORLEVEL%
:ui
call :run_ui
exit /b %ERRORLEVEL%
:test
call :run_tests
exit /b %ERRORLEVEL%

rem ---- actions ---------------------------------------------------------------
:run_demo
echo.
"%VENV_PY%" demo.py %ARGS%
exit /b %ERRORLEVEL%

:run_ui
rem Pick the first port from 8501 that nothing answers on. Streamlit's own check
rem only tries to bind 127.0.0.1, which Windows allows even when another app
rem already listens on 0.0.0.0 with that port; the UI would then hide that app.
set "UI_PORT=8501"
for /f "usebackq delims=" %%P in (`.venv\Scripts\python.exe -c "import socket as S;f=lambda p:(lambda s:(s.settimeout(0.3),s.connect_ex(('127.0.0.1',p)),s.close())[1])(S.socket());print(next(p for p in range(8501,8600) if f(p)))"`) do set "UI_PORT=%%P"
echo.
echo Starting the web UI at http://127.0.0.1:%UI_PORT%
echo It opens in your browser. Press Ctrl+C in this window to stop it.
echo.
"%VENV_PY%" -m streamlit run secret_sharing\ui.py --server.port %UI_PORT% %ARGS%
exit /b %ERRORLEVEL%

:run_tests
echo.
"%VENV_PY%" -m pytest %ARGS%
exit /b %ERRORLEVEL%

rem ---- environment -----------------------------------------------------------
:ensure_env
if exist "%VENV_PY%" goto :check_requirements
echo Creating the virtual environment in .venv ...
set "BASE_PY="
where py >nul 2>&1 && set "BASE_PY=py -3"
if not defined BASE_PY where python >nul 2>&1 && set "BASE_PY=python"
if not defined BASE_PY (
    echo Python was not found. Install Python 3.10 or newer from https://www.python.org/downloads/
    exit /b 1
)
%BASE_PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 (
    echo This project needs Python 3.10 or newer. Found:
    %BASE_PY% --version
    exit /b 1
)
%BASE_PY% -m venv .venv || exit /b 1
:check_requirements
if not exist "%STAMP%" goto :install_requirements
fc /b requirements.txt "%STAMP%" >nul 2>&1 || goto :install_requirements
exit /b 0

:install_requirements
echo Installing requirements.txt into .venv (the first time can take a few minutes) ...
"%VENV_PY%" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 (
    echo pip could not install the requirements. Check your internet connection and try again.
    exit /b 1
)
copy /y requirements.txt "%STAMP%" >nul
exit /b 0

:usage
echo.
echo Usage: run.bat [demo ^| ui ^| test ^| setup] [extra arguments]
echo   (no command)  show a menu
echo   demo          5-participant demo on localhost; extra args go to demo.py
echo   ui            web UI in your browser; extra args go to streamlit
echo   test          run the tests; extra args go to pytest
echo   setup         (re)install requirements into .venv
exit /b 0

:failed
echo.
echo Setup failed, see the message above.
if "%CMD%"=="" pause
exit /b 1
