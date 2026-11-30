@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
set B=%~dp0bhusign.exe
set LOG=%~dp0windows_run.log
set W=%~dp0demo_run
if exist "%W%" rmdir /s /q "%W%"
mkdir "%W%"

> "%LOG%" echo BhuSign-PQ native Windows run %DATE% %TIME%
>> "%LOG%" ver
>> "%LOG%" echo.
>> "%LOG%" echo ===== TEST SUITE =====
"%~dp0test_all.exe" >> "%LOG%" 2>&1
>> "%LOG%" echo test exit code: !ERRORLEVEL!

cd /d "%W%"
>> "%LOG%" echo.
>> "%LOG%" echo == 1. Key generation
"%B%" keygen keys >> "%LOG%" 2>&1
copy /y keys\state state.backup > nul
> recA.txt echo Parcel 4417, Hobli Ramanagara, owner: Ravi Kumar
> recF.txt echo Parcel 4417, Hobli Ramanagara, owner: Mallory

>> "%LOG%" echo.
>> "%LOG%" echo == 2. Honest owner signs with rollback protection
"%B%" sign keys anchor recA.txt sigA.bin >> "%LOG%" 2>&1
"%B%" verify keys\public.key recA.txt sigA.bin >> "%LOG%" 2>&1

>> "%LOG%" echo.
>> "%LOG%" echo == 3. Attacker restores an old backup of the state
copy /y state.backup keys\state > nul

>> "%LOG%" echo.
>> "%LOG%" echo == 4. Protected signer
"%B%" sign keys anchor recF.txt sigF.bin >> "%LOG%" 2>&1
>> "%LOG%" echo signer exit code: !ERRORLEVEL!

>> "%LOG%" echo.
>> "%LOG%" echo == 5. Naive signer signs 8 records on leaf 0
set ARGS=recA.txt sigA.bin
for /l %%i in (1,1,8) do (
    > r%%i.txt echo Parcel 4417, Hobli Ramanagara, transfer %%i to Mallory
    copy /y state.backup keys\state > nul
    "%B%" sign-naive keys r%%i.txt s%%i.bin > nul 2>&1
    set ARGS=!ARGS! r%%i.txt s%%i.bin
)

>> "%LOG%" echo.
>> "%LOG%" echo == 6. Verifier-side audit
"%B%" audit ledger.txt recA.txt sigA.bin >> "%LOG%" 2>&1
"%B%" audit ledger.txt r1.txt s1.bin >> "%LOG%" 2>&1
>> "%LOG%" echo audit exit code: !ERRORLEVEL!

>> "%LOG%" echo.
>> "%LOG%" echo == 7. Forgery
"%B%" forge keys\public.key recF.txt forged.sig 500000000 !ARGS! >> "%LOG%" 2>&1

>> "%LOG%" echo.
>> "%LOG%" echo == 8. Official verifier on the forged signature
"%B%" verify keys\public.key recF.txt forged.sig >> "%LOG%" 2>&1
>> "%LOG%" echo.
>> "%LOG%" echo DONE
type "%LOG%"
pause
