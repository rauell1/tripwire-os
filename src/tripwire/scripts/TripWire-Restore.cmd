@echo off
rem TripWire OS - put this PC back the way it was.
rem Double-click this file. Windows asks for permission, then a window lists
rem every setting TripWire changed and puts each one back. Files are never touched.
setlocal
set "HERE=%~dp0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @('-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File','%HERE%restore-windows.ps1','-RemoveTask')"
endlocal
