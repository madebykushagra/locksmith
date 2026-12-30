@echo off
cd /d "%~dp0"
py -3.11 -m pip install winfspy cryptography pystray pillow pyinstaller || goto fail
if exist dist\Locksmith.exe del dist\Locksmith.exe
py -3.11 -m PyInstaller --clean --noupx --noconfirm --onefile --noconsole --name Locksmith --icon locksmith.ico --collect-all winfspy --hidden-import pystray._win32 locksmith.py || goto fail
for %%A in (dist\Locksmith.exe) do if %%~zA LSS 5000000 goto broken
if not exist D:\stuff\Locksmith mkdir D:\stuff\Locksmith
copy /y dist\Locksmith.exe D:\stuff\Locksmith\ || goto fail
echo Done: D:\stuff\Locksmith\Locksmith.exe
pause
exit /b
:broken
echo The exe is incomplete. Screenshot this window and check Windows Security, Protection history.
pause
exit /b
:fail
echo Something failed. Screenshot this window.
pause
