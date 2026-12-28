#!/bin/sh
# Builds the app, its checksum file and both installers into dist/.
# Needs: mcs, makensis, x86_64-w64-mingw32-windres.
set -e
x86_64-w64-mingw32-windres -O res app.rc dist/app.res
A=/usr/lib/mono/4.8-api   # Windows .NET Framework definitions, NOT Mono's own libraries
mcs -nologo -nostdlib -noconfig -target:winexe -optimize+ -platform:anycpu -out:dist/TheoSecurity.exe -win32res:dist/app.res \
    -r:$A/mscorlib.dll -r:$A/System.dll -r:$A/System.Core.dll -r:$A/System.Windows.Forms.dll \
    -r:$A/System.Drawing.dll -r:$A/System.Web.Extensions.dll src/*.cs
rm dist/app.res
# CODE SIGNING HOOK: sign dist/TheoSecurity.exe here, before the checksum is taken.
(cd dist && sha256sum TheoSecurity.exe > TheoSecurity.exe.sha256)
makensis -V2 installer.nsi
makensis -V2 websetup.nsi
