@echo off
setlocal
title SecureCrypt - build and install on iPhone
set "DISTRO=Ubuntu-24.04"
if /i "%~1"=="attach" goto :attach
if /i "%~1"=="restore" goto :restore

where usbipd >nul 2>&1
if errorlevel 1 echo usbipd not found. Run:  winget install usbipd& goto :end

echo [1/4] Starting %DISTRO%
start "WSL keep-alive" /min wsl -d %DISTRO% -- sleep 7200
timeout /t 3 /nobreak >nul

echo [2/4] Connecting the iPhone (accept the admin prompt)
powershell -NoProfile -Command "$p = Start-Process -FilePath '%~f0' -ArgumentList 'attach' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
if errorlevel 1 echo iPhone was not attached. Stopping.& goto :end

echo [3/4] Starting usbmuxd
wsl -d %DISTRO% -u root -- sh -c "pgrep -x usbmuxd >/dev/null || usbmuxd"

echo [4/4] Copying the project, opening VS Code, building and installing
wsl -d %DISTRO% --cd "%~dp0." -- bash -lic "bash ./ios/tools/wsl_run.sh"
goto :end

rem ================= runs elevated
:attach
call :find
if not defined BUSID echo No iPhone found. Plug it in, unlock it, tap Trust.& goto :attach_fail
echo iPhone found on busid %BUSID%
call :is_attached && exit /b 0

rem Release the iPhone from Apple programs FIRST, so the first attach works
net stop "Apple Mobile Device Service" >nul 2>&1
for %%p in (iTunes.exe AppleDevices.exe AppleMobileDeviceProcess.exe AppleMobileDeviceService.exe iTunesHelper.exe iCloudPhotos.exe PhoneExperienceHost.exe Photos.exe) do taskkill /f /im %%p >nul 2>&1
timeout /t 2 /nobreak >nul
call :force
call :try && exit /b 0

usbipd detach --busid %BUSID% >nul 2>&1
timeout /t 2 /nobreak >nul
call :try && exit /b 0

echo Unplug the iPhone, plug it again, unlock it, then press a key
pause >nul
timeout /t 4 /nobreak >nul
call :find
if not defined BUSID goto :attach_fail
call :force
call :try && exit /b 0

:attach_fail
echo FAILED. Current state:
usbipd list
pause
exit /b 1

rem ================= "RUN_IPHONE.bat restore" gives the iPhone back to Windows
:restore
net session >nul 2>&1
if errorlevel 1 powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'restore' -Verb RunAs"& exit /b
usbipd detach --all >nul 2>&1
usbipd unbind --all
net start "Apple Mobile Device Service" >nul 2>&1
echo Done. Unplug and plug the iPhone again.
goto :end

:end
echo.
pause
exit /b

rem ================= helpers
:find
set "BUSID="
for /f "tokens=1" %%a in ('usbipd list ^| findstr /r /i /c:"^[0-9]*-[0-9]* *05ac:"') do set "BUSID=%%a"
exit /b

:is_attached
usbipd list | findstr /r /c:"^%BUSID%  " | findstr /c:"Attached" >nul
exit /b %errorlevel%

:try
usbipd attach --wsl --busid %BUSID%
timeout /t 4 /nobreak >nul
call :is_attached
exit /b %errorlevel%

:force
usbipd unbind --busid %BUSID% >nul 2>&1
usbipd bind --force --busid %BUSID%
timeout /t 2 /nobreak >nul
exit /b
