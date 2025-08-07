# Scripts 디렉토리

이 디렉토리에는 BPF Door 점검을 위한 스크립트들이 포함되어 있습니다.

## 파일 목록

### bpf_door_check.py
BPF Door 백도어를 점검하는 메인 Python 스크립트입니다.

**기능:**
- BPF 관련 프로세스 탐지
- 의심스러운 네트워크 연결 확인
- 로드된 BPF 프로그램 점검
- 시스템 파일 무결성 확인
- 커널 모듈 점검

**사용법:**
```bash
# 일반 실행 (사람이 읽기 쉬운 형태)
python3 bpf_door_check.py

# JSON 형태로 결과 출력
python3 bpf_door_check.py --json
```

**의존성:**
- Python 3.6+
- psutil 라이브러리

**권한:**
- 일부 기능은 root 권한이 필요합니다
- 네트워크 연결 정보 수집시 권한 필요
- 시스템 파일 접근시 권한 필요

**출력 형태:**
- 표준 모드: 사람이 읽기 쉬운 텍스트 형태
- JSON 모드: 구조화된 JSON 데이터 (Ansible에서 파싱용)