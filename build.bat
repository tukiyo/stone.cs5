@echo off
setlocal

set CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe

if not exist "%CSC%" (
    echo ERROR: csc.exe not found under %SystemRoot%\Microsoft.NET\
    exit /b 1
)

echo Building stone.exe using "%CSC%" ...
"%CSC%" /nologo /codepage:65001 /optimize+ /platform:anycpu /target:exe ^
    /win32manifest:app.manifest /out:stone.exe %* ^
    /r:System.dll ^
    /r:System.Core.dll ^
    /r:System.ServiceProcess.dll ^
    AssemblyInfo.cs Types.cs Logger.cs Acl.cs EscapeAndBase64.cs TlsSupport.cs Config.cs ^
    HealthAndLB.cs Server.cs TcpRelay.cs UdpRelay.cs HttpProxy.cs Commands.cs ^
    WindowsService.cs Program.cs

if errorlevel 1 (
    echo Build FAILED.
    exit /b 1
)

echo Build SUCCEEDED: stone.exe
endlocal
