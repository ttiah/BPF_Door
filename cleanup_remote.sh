#!/bin/bash

# BPF Door 점검 관련 원격 파일 정리 스크립트

echo "=== BPF Door 원격 파일 정리 시작 ==="
echo "정리 시간: $(date)"
echo

# 인벤토리 파일 확인
if [ ! -f "inventory.ini" ]; then
    echo "오류: inventory.ini 파일을 찾을 수 없습니다."
    exit 1
fi

# 현재 파일 상태 확인
echo "현재 원격 서버 파일 상태 확인 중..."
ansible-playbook -i inventory.ini cleanup_remote_files.yml --tags check

echo
read -p "정리를 계속하시겠습니까? (y/N): " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "정리가 취소되었습니다."
    exit 0
fi

echo
echo "원격 서버 파일 정리 실행 중..."
ansible-playbook -i inventory.ini cleanup_remote_files.yml --tags cleanup,verify

echo
echo "=== 정리 완료 ==="
echo "정리 로그가 cleanup_log_*.txt 파일에 저장되었습니다."

# 정리 로그 파일 목록 출력
if ls cleanup_log_*.txt 1> /dev/null 2>&1; then
    echo
    echo "생성된 정리 로그 파일들:"
    ls -la cleanup_log_*.txt
fi