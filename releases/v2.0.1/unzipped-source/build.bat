@echo off
rem Rebuilds TheoSecurity.exe with the compiler that ships with Windows. Nothing to install.
cd /d "%~dp0"
if not exist dist mkdir dist
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe /optimize+ /out:dist\TheoSecurity.exe /win32icon:shield.ico /win32manifest:app.manifest /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Web.Extensions.dll src\*.cs
pause
