# npm 버전 diff 규칙 스캔 — 최종 실험 후보

같은 npm 패키지의 이전판과 새판에서 **새로 도달하거나 변경된 실행 경로**를 정적으로 비교한다. 입력 tarball의 신원·해시 검증과 안전한 추출은 호출 측의 책임이다. 패키지 코드와 설치 훅은 실행하지 않는다. 이 규칙 결과는 ML 입력과 별도이며, **모든 적중은 검토 경고(`review`)**다. 단독으로 악성 확정이나 자동 차단을 하지 않는다.

| 활성 규칙 | diff에서 찾는 연결 | 판정 한계 |
|---|---|---|
| `R_download_exec` | 새 설치 훅의 `curl`/`wget` 결과와 동일 경로의 실행, 또는 다운로드 출력을 셸·Node로 연결 | 정상 설치기에서도 가능 |
| `R_secret_send` | 새 설치 경로의 자격정보 원천과 외부 전송 인자를 연결 | 정적 변수·인자 추적 범위가 제한됨 |
| `R_new_gyp_command_exec` | 새로 설치 과정에 도달하는 `.gyp`/`.gypi`에서 명령 치환 또는 조건식의 프로세스 호출을 확인 | 동적 경로와 일부 GYP 구문은 해석하지 못함 |
| `R_install_second_stage_process` | 설치 진입 JS의 프로세스 실행 인자와 신판에서 변경된 부속 실행 파일을 연결 | 정상 빌드·검사 실행도 경고할 수 있음 |
| `R_install_encoded_file_exec` | 설치 진입 JS의 긴 base64 데이터, 파일 기록, 그 파일 실행을 연결 | 복원된 내용의 악성 여부는 별도 확인 필요 |
| `R_install_native_loader` | 설치 진입 JS의 OS 네이티브 로더 호출과 변경된 DLL 인자를 연결 | Windows 실행 경로 및 실제 로드 여부는 미확인 |
| `R_install_remote_code_exec` | 새 설치 진입 JS의 HTTP GET 응답 조각을 한 콜백 안에서 모아 `eval`/`Function`에 전달 | `fetch`와 간접 변수 흐름 등은 현재 미지원 |
| `R_diff_obfuscation` | 새 디코딩 결과를 `eval`/`Function`에 바로 전달 | 난독화 자체가 악성이라는 뜻은 아님 |

기본 세트에서 `R_install_root_wipe`를 제외했다. 문자열 출력도 루트 삭제로 오인해 높은 확신 경고를 낸 재현 사례가 있다. `R_concealed_destination`과 `R_install_opaque_child`는 독립 양성 근거가 없고 정상 사용·특정 난독화 스타일에 대한 경고 위험이 커 제외했다. 과거 후보 코드는 이전 실험 브랜치에 남아 있다. 의존성 선언만 추가된 diff에는 이 여덟 규칙이 경고하지 않는다.

설치 경로 검사는 JS 주석·문서용 문자열을 실행 코드로 오인하지 않도록 제외한다. 보통 JS 파일에서 CRLF/LF만 다른 경우는 새 부속 파일로 세지 않는다. 템플릿 문자열이나 줄연결이 있는 파일은 값이 달라질 수 있어 이 예외를 적용하지 않는다. 이 처리는 제한된 정적 구문 검사이며 완전한 JavaScript 해석이 아니다. 파일 누락·크기 초과 등으로 확인할 수 없는 경우 `unknown`을 반환하며, `no_hit`도 안전 판정은 아니다.

```bash
python -m depbee_analyzer.rules.diff_scan \
  --normal-dir /path/to/old/package \
  --target-dir /path/to/new/package
```

Python에서는 `scan_pair(old_files, new_files)`에 상대경로→bytes 맵 두 개를 전달하거나 `scan_pair_dirs`에 추출된 두 디렉터리를 전달한다.
