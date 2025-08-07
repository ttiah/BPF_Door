@echo off
REM BPF Door 점검 실행 스크립트 (Windows용)

echo === BPF Door 점검 시작 (Windows) ===
echo 점검 시간: %date% %time%
echo.

REM WSL 설치 확인
wsl --version >nul 2>&1
if %errorlevel% neq 0 (
    echo 오류: WSL이 설치되어 있지 않습니다.
    echo WSL을 설치하거나 Linux 환경에서 실행하세요.
    echo.
    echo WSL 설치 방법:
    echo 1. PowerShell을 관리자 권한으로 실행
    echo 2. wsl --install 명령 실행
    echo 3. 재부팅 후 Ubuntu 설치
    pause
    exit /b 1
)

echo WSL 환경에서 점검을 실행합니다...
echo.

REM WSL에서 스크립트 실행
wsl bash -c "cd '%cd%' && chmod +x run_check.sh && ./run_check.sh"

echo.
echo === 점검 완료 ===
pause