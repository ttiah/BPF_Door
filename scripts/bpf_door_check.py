#!/usr/bin/env python3
"""
BPF Door 점검 스크립트
원격 서버에서 BPF Door 관련 프로세스, 포트, 파일을 점검합니다.
"""

import os
import sys
import json
import subprocess
import socket
from datetime import datetime

# JSON 모드 확인
JSON_MODE = len(sys.argv) > 1 and sys.argv[1] == '--json'

# psutil 모듈 import 시도
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False
    # JSON 모드가 아닐 때만 경고 출력
    if not JSON_MODE:
        print("경고: psutil 모듈을 찾을 수 없습니다. 일부 기능이 제한됩니다.", file=sys.stderr)

class BPFDoorChecker:
    def __init__(self):
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "hostname": socket.gethostname(),
            "checks": {}
        }
    
    def check_bpf_door_process(self):
        """BPF Door 관련 프로세스 확인"""
        try:
            bpf_processes = []
            current_pid = os.getpid()
            
            if PSUTIL_AVAILABLE:
                # psutil을 사용한 프로세스 확인
                for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'status']):
                    try:
                        cmdline = proc.info['cmdline'] or []
                        cmdline_str = ' '.join(cmdline)
                        
                        # 자기 자신 제외
                        if proc.info['pid'] == current_pid:
                            continue
                            
                        # 점검 스크립트 자체 제외
                        if 'bpf_door_check.py' in cmdline_str:
                            continue
                            
                        if any('bpf' in str(item).lower() for item in cmdline):
                            bpf_processes.append({
                                'pid': proc.info['pid'],
                                'name': proc.info['name'],
                                'cmdline': cmdline_str,
                                'status': proc.info['status']
                            })
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
            else:
                # ps 명령어를 사용한 fallback
                try:
                    result = subprocess.run(['ps', 'aux'], capture_output=True, text=True, timeout=10)
                    if result.returncode == 0:
                        lines = result.stdout.strip().split('\n')[1:]  # 헤더 제외
                        for line in lines:
                            if 'bpf' in line.lower() and 'bpf_door_check.py' not in line:
                                parts = line.split(None, 10)
                                if len(parts) >= 11:
                                    bpf_processes.append({
                                        'pid': parts[1],
                                        'name': parts[10].split()[0] if parts[10] else 'unknown',
                                        'cmdline': parts[10] if parts[10] else '',
                                        'status': 'running'
                                    })
                except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
                    pass
            
            self.results["checks"]["bpf_processes"] = {
                "status": "found" if bpf_processes else "not_found",
                "count": len(bpf_processes),
                "processes": bpf_processes
            }
        except Exception as e:
            self.results["checks"]["bpf_processes"] = {
                "status": "error",
                "error": str(e)
            }
    
    def check_suspicious_network_connections(self):
        """의심스러운 네트워크 연결 확인"""
        try:
            suspicious_connections = []
            
            if PSUTIL_AVAILABLE:
                # psutil을 사용한 네트워크 연결 확인
                connections = psutil.net_connections(kind='inet')
                
                for conn in connections:
                    # 일반적이지 않은 포트나 상태 확인
                    if conn.status == 'LISTEN' and conn.laddr.port > 50000:
                        try:
                            proc = psutil.Process(conn.pid) if conn.pid else None
                            suspicious_connections.append({
                                'local_address': f"{conn.laddr.ip}:{conn.laddr.port}",
                                'remote_address': f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A",
                                'status': conn.status,
                                'pid': conn.pid,
                                'process_name': proc.name() if proc else "Unknown"
                            })
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            continue
            else:
                # netstat 명령어를 사용한 fallback
                try:
                    result = subprocess.run(['netstat', '-tlnp'], capture_output=True, text=True, timeout=10)
                    if result.returncode == 0:
                        lines = result.stdout.strip().split('\n')
                        for line in lines:
                            if 'LISTEN' in line:
                                parts = line.split()
                                if len(parts) >= 4:
                                    local_addr = parts[3]
                                    if ':' in local_addr:
                                        port = int(local_addr.split(':')[-1])
                                        if port > 50000:
                                            suspicious_connections.append({
                                                'local_address': local_addr,
                                                'remote_address': 'N/A',
                                                'status': 'LISTEN',
                                                'pid': parts[6].split('/')[0] if len(parts) > 6 and '/' in parts[6] else 'unknown',
                                                'process_name': parts[6].split('/')[1] if len(parts) > 6 and '/' in parts[6] else 'unknown'
                                            })
                except (subprocess.TimeoutExpired, FileNotFoundError, ValueError, Exception):
                    pass
            
            self.results["checks"]["suspicious_connections"] = {
                "status": "found" if suspicious_connections else "clean",
                "count": len(suspicious_connections),
                "connections": suspicious_connections
            }
        except Exception as e:
            self.results["checks"]["suspicious_connections"] = {
                "status": "error",
                "error": str(e)
            }
    
    def check_bpf_programs(self):
        """로드된 BPF 프로그램 확인"""
        try:
            bpf_programs = []
            suspicious_programs = []
            
            # 정상적인 시스템 BPF 프로그램 패턴
            normal_patterns = [
                'hid_tail_call',
                'sd_devices',
                'sd_fw_egress',
                'sd_fw_ingress',
                'systemd',
                'cgroup'
            ]
            
            # bpftool을 사용하여 BPF 프로그램 확인
            try:
                result = subprocess.run(['bpftool', 'prog', 'list'], 
                                      capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    lines = result.stdout.strip().split('\n') if result.stdout.strip() else []
                    for line in lines:
                        bpf_programs.append(line)
                        
                        # 의심스러운 BPF 프로그램 확인
                        line_lower = line.lower()
                        is_normal = any(pattern in line_lower for pattern in normal_patterns)
                        
                        if not is_normal and any(suspicious in line_lower for suspicious in ['door', 'backdoor', 'rootkit']):
                            suspicious_programs.append(line)
                            
            except (subprocess.TimeoutExpired, FileNotFoundError):
                # bpftool이 없거나 실행 실패시 /proc/sys/kernel/bpf_stats_enabled 확인
                if os.path.exists('/proc/sys/kernel/bpf_stats_enabled'):
                    with open('/proc/sys/kernel/bpf_stats_enabled', 'r') as f:
                        bpf_enabled = f.read().strip()
                        bpf_programs.append(f"BPF stats enabled: {bpf_enabled}")
            
            self.results["checks"]["bpf_programs"] = {
                "status": "suspicious" if suspicious_programs else ("found" if bpf_programs else "not_found"),
                "count": len(bpf_programs),
                "suspicious_count": len(suspicious_programs),
                "programs": bpf_programs[:10],  # 처음 10개만 표시
                "suspicious_programs": suspicious_programs
            }
        except Exception as e:
            self.results["checks"]["bpf_programs"] = {
                "status": "error",
                "error": str(e)
            }
    
    def check_system_files(self):
        """시스템 파일 무결성 확인"""
        try:
            suspicious_files = []
            check_paths = [
                '/tmp',
                '/var/tmp',
                '/dev/shm',
                '/proc/self/fd'
            ]
            
            # 제외할 파일 패턴
            exclude_patterns = [
                'bpf_door_check.py',
                'bpf_door_results_',
                '.ansible'
            ]
            
            for path in check_paths:
                if os.path.exists(path):
                    try:
                        for item in os.listdir(path):
                            item_path = os.path.join(path, item)
                            if os.path.isfile(item_path):
                                # 제외할 파일 확인
                                if any(exclude in item for exclude in exclude_patterns):
                                    continue
                                    
                                # 의심스러운 파일명 패턴 확인
                                if any(pattern in item.lower() for pattern in ['bpf', 'door', 'backdoor']):
                                    stat_info = os.stat(item_path)
                                    suspicious_files.append({
                                        'path': item_path,
                                        'size': stat_info.st_size,
                                        'modified': datetime.fromtimestamp(stat_info.st_mtime).isoformat(),
                                        'reason': 'suspicious filename pattern'
                                    })
                    except PermissionError:
                        continue
            
            self.results["checks"]["suspicious_files"] = {
                "status": "found" if suspicious_files else "clean",
                "count": len(suspicious_files),
                "files": suspicious_files
            }
        except Exception as e:
            self.results["checks"]["suspicious_files"] = {
                "status": "error",
                "error": str(e)
            }
    
    def check_kernel_modules(self):
        """커널 모듈 확인"""
        try:
            suspicious_modules = []
            
            try:
                result = subprocess.run(['lsmod'], capture_output=True, text=True, timeout=10)
                if result.returncode == 0:
                    lines = result.stdout.strip().split('\n')[1:]  # 헤더 제외
                    for line in lines:
                        parts = line.split()
                        if len(parts) >= 1:
                            module_name = parts[0]
                            if any(pattern in module_name.lower() for pattern in ['bpf', 'door']):
                                suspicious_modules.append({
                                    'name': module_name,
                                    'size': parts[1] if len(parts) > 1 else 'unknown',
                                    'used_by': parts[3] if len(parts) > 3 else 'none'
                                })
            except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
                pass
            
            self.results["checks"]["kernel_modules"] = {
                "status": "found" if suspicious_modules else "clean",
                "count": len(suspicious_modules),
                "modules": suspicious_modules
            }
        except Exception as e:
            self.results["checks"]["kernel_modules"] = {
                "status": "error",
                "error": str(e)
            }
    
    def run_all_checks(self):
        """모든 점검 실행"""
        # JSON 모드에서는 진행 상황을 stderr로 출력
        if JSON_MODE:
            print("BPF Door 점검을 시작합니다...", file=sys.stderr)
        else:
            print("BPF Door 점검을 시작합니다...")
        
        self.check_bpf_door_process()
        self.check_suspicious_network_connections()
        self.check_bpf_programs()
        self.check_system_files()
        self.check_kernel_modules()
        
        return self.results
    
    def generate_report(self):
        """점검 결과 리포트 생성"""
        results = self.run_all_checks()
        
        print(f"\n=== BPF Door 점검 결과 ===")
        print(f"점검 시간: {results['timestamp']}")
        print(f"호스트명: {results['hostname']}")
        print("=" * 50)
        
        for check_name, check_result in results['checks'].items():
            print(f"\n[{check_name.upper()}]")
            print(f"상태: {check_result['status']}")
            
            if check_result['status'] == 'error':
                print(f"오류: {check_result['error']}")
            elif 'count' in check_result:
                print(f"발견된 항목 수: {check_result['count']}")
                
                # 상세 정보 출력 (최대 3개)
                for key in ['processes', 'connections', 'programs', 'files', 'modules']:
                    if key in check_result and check_result[key]:
                        print(f"상세 정보:")
                        for i, item in enumerate(check_result[key][:3]):
                            print(f"  {i+1}. {item}")
                        if len(check_result[key]) > 3:
                            print(f"  ... 및 {len(check_result[key]) - 3}개 더")
        
        return results

def main():
    try:
        if JSON_MODE:
            # JSON 형태로 결과 출력
            checker = BPFDoorChecker()
            results = checker.run_all_checks()
            # JSON만 stdout으로 출력
            json_output = json.dumps(results, indent=2, ensure_ascii=False)
            print(json_output)
        else:
            # 사람이 읽기 쉬운 형태로 리포트 출력
            checker = BPFDoorChecker()
            checker.generate_report()
    except Exception as e:
        if JSON_MODE:
            # JSON 모드에서 오류 발생시 최소한의 JSON 출력
            error_result = {
                "timestamp": datetime.now().isoformat(),
                "hostname": socket.gethostname(),
                "error": str(e),
                "checks": {}
            }
            print(json.dumps(error_result, indent=2, ensure_ascii=False))
        else:
            print(f"오류 발생: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()