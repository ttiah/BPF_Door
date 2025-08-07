#!/bin/bash

# BPF Door 점검 실행 스크립트

# 필요한 디렉토리 생성
mkdir -p results

# 스크립트 실행 권한 확인
if [ ! -f "scripts/bpf_door_check.py" ]; then
    echo "오류: scripts/bpf_door_check.py 파일을 찾을 수 없습니다."
    exit 1
fi

echo "=== BPF Door 점검 시작 ==="
echo "점검 시간: $(date)"
echo "점검 스크립트: scripts/bpf_door_check.py"
echo

# 인벤토리 파일 확인
if [ ! -f "inventory.ini" ]; then
    echo "오류: inventory.ini 파일을 찾을 수 없습니다."
    exit 1
fi

# Ansible 연결 테스트
echo "대상 서버 연결 테스트 중..."
ansible target_servers -i inventory.ini -m ping --one-line

if [ $? -ne 0 ]; then
    echo "경고: 일부 서버에 연결할 수 없습니다. 계속 진행합니다..."
fi

echo

# Ansible 플레이북 실행 (명시적으로 인벤토리 파일 지정)
ansible-playbook -i inventory.ini bpf_door_check_playbook.yml -v

echo
echo "=== 점검 완료 ==="
echo "결과 파일들이 results/ 디렉토리에 저장되었습니다."
echo

# 결과 파일 목록 출력
if [ -d "results" ] && [ "$(ls -A results)" ]; then
    echo "생성된 결과 파일들:"
    ls -la results/
    
    echo
    echo "원격 서버 임시 파일 정리 중..."
    ansible-playbook -i inventory.ini bpf_door_check_playbook.yml --tags cleanup
else
    echo "결과 파일이 생성되지 않았습니다. 오류를 확인하세요."
fi

echo
echo "=== 사용 가능한 추가 명령어 ==="
echo "원격 서버 파일 정리: ansible-playbook -i inventory.ini cleanup_remote_files.yml"
echo "점검만 실행: ansible-playbook -i inventory.ini bpf_door_check_playbook.yml --tags check,report"
echo "설정만 확인: ansible-playbook -i inventory.ini bpf_door_check_playbook.yml --tags setup"