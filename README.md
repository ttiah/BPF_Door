# BPF Door 점검 도구

원격 서버에서 BPF Door 백도어를 점검하는 Ansible 플레이북과 Python 스크립트입니다.

## 구성 요소

### 1. 점검 스크립트 (`scripts/bpf_door_check.py`)
- BPF 관련 프로세스 확인
- 의심스러운 네트워크 연결 탐지
- 로드된 BPF 프로그램 확인
- 시스템 파일 무결성 점검
- 커널 모듈 확인

### 2. Ansible 플레이북 (`bpf_door_check_playbook.yml`)
- 원격 서버에 스크립트 배포
- 점검 실행 및 결과 수집
- 결과 분석 및 경고 알림

## 사용 방법

### 0. 원격 서버 파일 정리

점검 후 원격 서버에 남은 임시 파일들을 정리할 수 있습니다:

```bash
# 자동 정리 (점검과 함께)
./run_check.sh

# 수동 정리 (별도 실행)
./cleanup_remote.sh

# 또는 직접 Ansible 명령어 사용
ansible-playbook -i inventory.ini cleanup_remote_files.yml
```

### 1. 환경 설정

#### Windows 환경에서 실행시
Windows에서는 WSL(Windows Subsystem for Linux)을 사용하여 실행하는 것을 권장합니다:

```bash
# WSL에서 Ansible 및 필수 패키지 설치 (Ubuntu/Debian)
sudo apt update
sudo apt install ansible python3-pip python3-psutil

# 또는 pip로 설치
pip3 install ansible
```

#### Linux 환경에서 실행시
```bash
# Ubuntu/Debian (권장)
sudo apt update
sudo apt install ansible python3-psutil

# CentOS/RHEL
sudo yum install ansible python3-psutil

# 또는 pip로 설치 (최신 시스템에서는 권장하지 않음)
pip install ansible psutil
```

### 2. 인벤토리 설정

`inventory.ini` 파일을 편집하여 점검할 서버 정보를 추가하세요:

```ini
[target_servers]
server1 ansible_host=192.168.1.10 ansible_user=root
server2 ansible_host=192.168.1.11 ansible_user=admin ansible_become=yes
server3 ansible_host=example.com ansible_user=ubuntu ansible_ssh_private_key_file=~/.ssh/id_rsa
```

### 3. 점검 실행

#### 방법 1: 스크립트 사용
```bash
chmod +x run_check.sh
./run_check.sh
```

#### 방법 2: 직접 실행
```bash
# 전체 점검 실행
ansible-playbook bpf_door_check_playbook.yml

# 특정 태그만 실행
ansible-playbook bpf_door_check_playbook.yml --tags "check,report"

# 특정 서버만 점검
ansible-playbook bpf_door_check_playbook.yml --limit server1
```

### 4. 결과 확인

점검 결과는 다음 위치에 저장됩니다:
- `results/` 디렉토리: 각 서버별 JSON 결과 파일
- 콘솔 출력: 실시간 점검 결과 요약

## 점검 항목

### BPF 프로세스 확인
- 실행 중인 BPF 관련 프로세스 탐지
- 프로세스 ID, 이름, 명령줄 인수 수집

### 네트워크 연결 분석
- 비정상적인 포트(50000번 이상)에서 대기 중인 서비스
- 의심스러운 네트워크 연결 패턴

### BPF 프로그램 확인
- `bpftool`을 사용한 로드된 BPF 프로그램 목록
- 정상적인 시스템 BPF 프로그램과 의심스러운 프로그램 구분
- BPF 통계 활성화 상태 확인

### 시스템 파일 점검
- `/tmp`, `/var/tmp`, `/dev/shm` 등에서 의심스러운 파일 탐지
- BPF, door, backdoor 관련 파일명 패턴 검색
- 점검 스크립트 자체와 임시 파일 제외

### 커널 모듈 확인
- `lsmod`를 사용한 로드된 커널 모듈 확인
- BPF 관련 모듈 탐지

## 결과 해석

### 상태 코드
- `clean`: 정상 상태
- `found`: 의심스러운 요소 발견
- `not_found`: 해당 항목 없음
- `error`: 점검 중 오류 발생

### 경고 조건
다음 조건 중 하나라도 해당하면 경고가 표시됩니다:
- BPF 관련 프로세스 발견
- 의심스러운 네트워크 연결 발견
- 의심스러운 파일 발견

## 로컬에서 직접 실행

서버에 직접 접속하여 스크립트를 실행할 수도 있습니다:

```bash
# 의존성 설치
pip3 install psutil

# 스크립트 실행 (사람이 읽기 쉬운 형태)
python3 scripts/bpf_door_check.py

# JSON 형태로 결과 출력
python3 scripts/bpf_door_check.py --json
```

## 주의사항

1. **권한**: 일부 점검 항목은 root 권한이 필요합니다
2. **방화벽**: SSH 연결이 가능한지 확인하세요
3. **Python**: 대상 서버에 Python 3가 설치되어 있어야 합니다
4. **도구**: `bpftool`, `lsmod` 등의 시스템 도구가 필요합니다

## 문제 해결

### Ansible 인벤토리 인식 오류
World-writable 디렉토리에서 실행시 발생하는 문제입니다:

```bash
# 명시적으로 인벤토리 파일 지정하여 실행
ansible-playbook -i inventory.ini bpf_door_check_playbook.yml

# 또는 디렉토리 권한 변경 (Linux/WSL)
chmod 755 .
```

### JSON 파싱 오류
스크립트 실행 결과가 올바른 JSON이 아닐 때 발생합니다:

```bash
# 로컬에서 JSON 출력 테스트
python3 scripts/bpf_door_check.py --json 2>/dev/null | python3 -m json.tool

# 빠른 연결 및 JSON 테스트
ansible-playbook -i inventory.ini quick_test.yml

# 디버그 태그로 상세 정보 확인
ansible-playbook -i inventory.ini bpf_door_check_playbook.yml --tags "debug,check"

# 오류 무시하고 계속 진행
ansible-playbook -i inventory.ini bpf_door_check_playbook.yml --ignore-errors
```

### SSH 연결 실패
```bash
# SSH 키 확인
ssh-add -l

# 수동 연결 테스트
ssh -i ~/.ssh/id_rsa root@192.168.2.91

# Ansible 연결 테스트
ansible target_servers -i inventory.ini -m ping
```

### Python 모듈 오류 (externally-managed-environment)
최신 Ubuntu/Debian 시스템에서 발생하는 문제입니다:

```bash
# 시스템 패키지로 설치 (권장)
sudo apt install python3-psutil

# 또는 break-system-packages 옵션 사용 (주의)
sudo pip3 install psutil --break-system-packages

# 가상환경 사용 (안전한 방법)
python3 -m venv venv
source venv/bin/activate
pip install psutil
```

### 권한 오류
```bash
# sudo 권한 확인
ansible target_servers -i inventory.ini -m shell -a "sudo whoami" --ask-become-pass
```

### Windows 환경 문제
Windows에서는 WSL을 사용하거나 다음과 같이 직접 실행:

```bash
# PowerShell에서 WSL 실행
wsl

# WSL 내에서 스크립트 실행
cd /mnt/d/github/BPF_Door
./run_check.sh
```