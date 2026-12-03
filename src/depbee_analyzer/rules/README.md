# npm 버전 diff 규칙 스캔

`diff_scan.py`는 같은 패키지의 이전·대상 버전에서 **새로 생긴 행위**를 정적으로 찾는다. 두 버전의 추출된 파일을 읽으며 패키지 코드나 설치 스크립트를 실행하지 않는다. 결과는 모델 feature와 별도인 규칙 판정이다.

| 규칙 | 적중 조건 | 우려사항 |
|---|---|---|
| `R_download_exec` **필수** | 새 설치 훅이 내려받은 파일을 실행하거나 `curl`/`wget` 표준출력을 곧바로 `sh`/`bash`/`node`에 연결 | 정상 설치기도 가능하므로 **검토** |
| `R_secret_send` **필수** | 새 설치 훅의 직접 명령이나 직접 참조한 Node 파일에서 자격정보 원천이 외부 POST 본문으로 이어짐 | 자격정보 파일·민감 환경변수·전체 환경을 대상으로 함. 정적 변수 추적의 오탐 가능성이 남아 **검토 전용** |
| `R_install_root_wipe` | 설치 훅에 `rm -rf --no-preserve-root /` 추가 | 실행·삭제 성공은 권한과 플랫폼에 따라 다름 |
| `R_diff_obfuscation` | 이전 버전에 없던 디코딩 결과가 같은 표현식의 `eval`/`Function`으로 바로 전달됨 | 난독화만으로 악성 확정 불가. **검토** |
| `R_concealed_destination` | 새 `String.fromCharCode` 또는 base64 literal이 외부 HTTP(S) 주소로 정적으로 해독되고 `sourceUrl` 속성이나 네트워크 호출 인자로 연결됨 | 주소의 목적과 실제 호출 여부는 별도 검토. **검토** |
| `R_install_opaque_child` | 새 설치 훅이 직접 참조하는 난독화된 JS 파일에 분리 실행 옵션이 달린 `spawn`/`exec` 형태의 호출이 추가됨 | 프로세스 API의 실제 출처와 실행 성공은 확인하지 못함. **검토** |

실험 규칙 묶음 `2026-12-03.1-experimental`에서는 사례별 조건에 가까웠던 `R_ci_secret_send`와 `R_remote_admin_auth_override`를 활성 목록에서 제외했다. `R_credential_endpoint_switch`는 요청 대상과 설정값의 연결을 검증할 때까지 별도 후보로 둔다. 설치 훅에서 유출·삭제·별도 실행 경로가 보여도 이는 **코드 근거**이며 실행 성공이나 침해 경위를 확정하지 않는다. 규칙 적중만으로 최종 악성 판정을 내리지 않는다. `R_secret_send`와 `R_install_opaque_child`는 설치 훅이 직접 가리키는 파일만 따라가며 import한 helper나 동적으로 만든 경로는 추적하지 않는다. JavaScript 호출·변수 연결은 범위가 제한된 정적 검사다. 확인하지 못한 구문은 미탐할 수 있으므로 규칙 미적중을 안전 판정으로 쓰지 않는다. 이전 버전에 이미 있던 디코딩 표현식이나 URL·사용 관계는 변경되지 않은 것으로 처리해 번들 한 줄의 무관한 변경이 적중하지 않도록 한다.

```bash
python -m depbee_analyzer.rules.diff_scan \
  --normal-dir /path/to/old/package \
  --target-dir /path/to/new/package
```

Python에서는 `from depbee_analyzer.rules.diff_scan import scan_pair, scan_pair_dirs`로 호출한다. `scan_pair`는 상대경로→bytes 맵 두 개를 받고, `scan_pair_dirs`는 두 추출 디렉터리를 받는다. 입력 tarball의 출처·해시 검증과 안전한 추출은 호출 측에서 수행한다. 파일 누락이나 다른 패키지명은 `unknown`으로 표시하며, 이를 음성 판정으로 바꾸지 않는다.
