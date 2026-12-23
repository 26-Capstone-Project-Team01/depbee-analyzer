# depbee-analyzer

depbee-analyzer는 npm 패키지의 두 버전을 비교하는 분석기입니다. 새 버전에서 달라진 점을 숫자와 참/거짓 값인 특징(feature)으로 뽑고, 의심스러운 변화를 찾는 정적 규칙 8개를 실행합니다. 패키지의 파일은 읽기만 하며 코드를 실행하지 않습니다.

이 저장소의 명령은 학습용 데이터셋을 만들고 규칙을 시험하는 개발용 도구입니다. 위험 점수를 계산하거나 설치해도 되는지 판정하지 않습니다. 설치하기 전에 패키지를 검사하려면 [depbee](https://github.com/26-Capstone-Project-Team01/depbee)를 쓰세요.

## depbee와의 관계

depbee는 이 분석기를 Python 라이브러리로 불러 씁니다.

- **특징:** 분석기는 특징을 35개까지 만들고, depbee의 최종 모델 `D08-G2g-B27-R0-T05-S20261109`가 그중 27개로 위험 점수를 계산합니다. 어떤 특징을 쓰는지는 [특징](#특징)에 있습니다.
- **규칙:** depbee는 규칙 적중을 검토용 근거로 보여 줍니다. 적중만으로 판정을 바꾸지 않지만, 규칙을 끝까지 검사하지 못하면 보류로 처리합니다.
- **버전:** depbee는 이 저장소의 커밋 `2247f72247c65beed90510c11e7fef677fef90f1`을 고정해 설치합니다. 지금 쓰는 커밋은 depbee의 [`pyproject.toml`](https://github.com/26-Capstone-Project-Team01/depbee/blob/main/pyproject.toml)에서 확인합니다.

| 저장소 | 내용 |
| --- | --- |
| [depbee](https://github.com/26-Capstone-Project-Team01/depbee) | 최종 사용자용 검사 도구. 학습된 모델이 들어 있음 |
| [model-training](https://github.com/26-Capstone-Project-Team01/model-training) | ML 모델의 학습과 평가 |
| `npm-malware-package-pairs` | 학습에 쓴 패키지 쌍을 관리하는 팀 데이터 저장소. **비공개** |

## 설치

Python 3.10 이상과 Git이 필요합니다. 패키지의 압축을 푸는 기능 때문에 Python 3.10은 3.10.12 이상, 3.11은 3.11.4 이상이어야 합니다. PyPI에는 배포하지 않으므로 공개 저장소의 소스를 가상환경에 설치합니다.

**Windows PowerShell** (Python 3.13 예시)

```powershell
git clone https://github.com/26-Capstone-Project-Team01/depbee-analyzer.git
cd depbee-analyzer
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
depbee-analyzer --help
```

**macOS/Linux**

```sh
git clone https://github.com/26-Capstone-Project-Team01/depbee-analyzer.git
cd depbee-analyzer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
depbee-analyzer --help
```

마지막 줄이 사용법을 출력하면 설치가 끝난 것입니다. `[dev]`는 테스트에 쓰는 pytest를 함께 설치합니다. Ubuntu에서 가상환경을 만들지 못하면 `python3-venv` 패키지를 먼저 설치합니다.

저장소를 내려받지 않고 depbee가 쓰는 커밋만 설치할 수도 있습니다.

```sh
python -m pip install "depbee-analyzer @ git+https://github.com/26-Capstone-Project-Team01/depbee-analyzer@2247f72247c65beed90510c11e7fef677fef90f1"
```

## 빠른 시작

정상 패키지인 `lodash`의 두 버전을 비교합니다. npm registry에서 두 버전을 받으므로 네트워크가 필요합니다.

```sh
depbee-analyzer single --package lodash --old 4.17.20 --new 4.17.21 --label 0 --extractors package_json,obfuscation,code_context
```

결과는 Python dict 한 줄로 나옵니다. 아래는 특징 35개 중 6개만 남기고 줄을 나눈 것입니다.

```text
{'package': 'lodash', 'old_version': '4.17.20', 'new_version': '4.17.21',
 'installScriptAdded': False, 'newDependencyCount': 0, 'updateType': 'patch',
 'obfChangedFileCount': 12, 'obfHexIdentRatioChangedCode': 0.0,
 'addedNetworkCallCount': 0, 'label': 0}
```

`--label`은 데이터셋에 적을 정답 값입니다(정상 `0`, 악성 `1`). 계산에는 쓰지 않고 결과에 그대로 옮깁니다.

## 사용법

| 명령 | 하는 일 | 입력 |
| --- | --- | --- |
| `single` | 한 쌍의 특징을 화면에 출력 | 패키지 이름과 두 버전 |
| `batch` | 여러 쌍의 특징을 CSV로 저장. 모든 버전을 npm registry에서 받음 | 쌍 목록 CSV |
| `batch-manifest` | 여러 쌍의 특징을 CSV로 저장. 버전마다 npm registry와 로컬 폴더 중 읽을 곳을 지정 | 출처를 적은 쌍 목록 CSV |
| `batch-local` | 팀 데이터 저장소의 악성 쌍을 CSV로 저장. `label`은 항상 `1` | 비공개 데이터 저장소의 로컬 사본 |

옵션은 `depbee-analyzer <명령> --help`로 봅니다. 정적 규칙은 [별도 명령](#정적-규칙-실행)으로 실행합니다.

`batch-local`은 비공개 저장소인 `npm-malware-package-pairs`의 폴더 구조만 읽습니다. 이 저장소에 접근할 수 없으면 `batch-local` 대신 `batch`나 `batch-manifest`를 씁니다. 접근 권한이 있는 팀원은 먼저 `--limit`으로 몇 쌍만 확인합니다.

```sh
depbee-analyzer batch-local --archive-root ../npm-malware-package-pairs --output data/processed/dataset.csv --limit 5
```

### 여러 쌍 처리

`package,old_version,new_version,label` 컬럼을 가진 CSV를 BOM 없는 UTF-8로 저장합니다. 다른 컬럼은 무시합니다. 다음은 `pairs.csv`의 예입니다.

```csv
package,old_version,new_version,label
lodash,4.17.20,4.17.21,0
```

```sh
depbee-analyzer batch --pairs-file pairs.csv --output data/processed/dataset.csv
```

### 추출기 선택

추출기(extractor)는 특징을 종류별로 계산하는 단위입니다. `--extractors`를 생략하면 `package_json`과 `obfuscation`을 실행해 특징 29개를 냅니다. `code_context`는 이름을 적어야 실행됩니다.

```sh
# 특징 35개 전부. 최종 모델이 쓰는 27개가 모두 들어 있음
depbee-analyzer batch --pairs-file pairs.csv --output data/processed/dataset.csv --extractors package_json,obfuscation,code_context

# package.json 특징 7개만. 패키지 tarball을 받지 않음
depbee-analyzer batch --pairs-file pairs.csv --output data/processed/dataset.csv --extractors package_json
```

`obfuscation`과 `code_context`는 소스 코드가 필요하므로 두 버전의 tarball을 registry에서 받고, 그 쌍의 처리가 끝나면 지웁니다. 로컬 폴더에서 읽는 버전은 받지 않습니다.

### 정적 규칙 실행

규칙은 압축을 푼 두 패키지 폴더를 비교합니다. 빈 폴더에서 실행합니다. `npm pack`을 쓰려면 Node.js와 npm이 필요합니다.

```sh
npm pack lodash@4.17.20 lodash@4.17.21
mkdir old
mkdir new
tar -xzf lodash-4.17.20.tgz -C old
tar -xzf lodash-4.17.21.tgz -C new
python -X utf8 -m depbee_analyzer.rules.diff_scan --normal-dir old/package --target-dir new/package --output rules.json
```

`-X utf8`은 결과를 UTF-8로 저장하게 합니다. 빼면 Windows에서 결과의 한글이 시스템 인코딩으로 저장됩니다. `--output`을 생략하면 화면에 출력합니다. 다음은 결과의 규칙 8개 중 첫 번째만 남긴 것입니다.

```json
{
  "ruleset_version": "2026-12-03.6-final-review-experimental",
  "package": "lodash",
  "normal_version": "4.17.20",
  "target_version": "4.17.21",
  "identity_match": true,
  "findings": [
    {
      "rule_id": "R_download_exec",
      "status": "no_hit",
      "disposition": "review",
      "reason": "신규 동일 파일 다운로드·실행 경로 미확인",
      "paths": [],
      "lines": []
    }
  ],
  "skipped": {
    "normal": [],
    "target": []
  }
}
```

규칙이 적중해도 종료 코드는 `0`이므로 `status`를 읽어야 합니다. 값의 뜻은 [정적 규칙](#정적-규칙)에 있습니다.

### 버전마다 출처 지정

registry에서 삭제된 버전처럼 로컬 폴더에서 읽어야 할 때 `batch-manifest`를 씁니다. 다음 `manifest.csv`는 이전 버전을 registry에서, 새 버전을 위에서 만든 `new` 폴더에서 읽습니다.

```csv
package,old_version,new_version,label,old_source,new_source
lodash,4.17.20,4.17.21,0,registry,archive:new
```

```sh
depbee-analyzer batch-manifest --manifest manifest.csv --archive-root . --output dataset.csv
```

- `archive:` 뒤에는 `--archive-root` 기준 상대 경로를 적습니다. 그 폴더 아래에 `package/package.json`이 정확히 하나 있어야 합니다.
- 배포 시각은 로컬 폴더에서 읽을 때도 registry에서 조회합니다.
- 컬럼이 빠졌거나, 출처 값이 잘못됐거나, 경로가 `--archive-root` 밖을 가리키면 이전 결과 파일을 건드리지 않고 종료 코드 `2`로 멈춥니다.

## 출력

`batch`, `batch-manifest`, `batch-local`은 실행할 때마다 두 파일을 새로 씁니다.

| 파일 | 내용 |
| --- | --- |
| `--output`에 적은 CSV | 성공한 쌍마다 한 행. `package,old_version,new_version`, 특징, `label` 순서 |
| `dataset.errors.csv` | 실패한 쌍마다 한 행. `source_ref,package,old_version,new_version,reason` 순서 |

- 빈 칸은 계산할 수 없는 값(결측)이며 `0`이나 `False`와 다릅니다. 예를 들어 바뀐 JS 파일이 없으면 `...ChangedCode` 특징이 비어 있습니다.
- 오류 파일은 `--output`의 파일 이름과 관계없이 같은 폴더의 `dataset.errors.csv`입니다. 한 폴더에 결과를 여러 개 만들 때는 덮어쓰지 않도록 `--errors-output`으로 이름을 따로 정합니다.
- 추출기별로 만든 CSV는 `package,old_version,new_version`으로 합칩니다. 추출기마다 실패하는 쌍이 다를 수 있어 행이 서로 같지 않을 수 있습니다.

| 종료 코드 | 뜻 |
| --- | --- |
| `0` | 실행을 마침. `batch` 계열은 일부 쌍이 실패해도 `0`이므로 오류 파일을 확인 |
| `1` | `single`에서 특징을 뽑지 못했거나, `batch`의 입력 CSV 형식이 잘못됨 |
| `2` | 옵션, 경로, manifest가 잘못됨 |

## 특징

| 추출기 | 보는 것 | 기본 실행 | 특징 수 | 최종 모델이 쓰는 수 |
| --- | --- | --- | ---: | ---: |
| `package_json` | 설치 스크립트(`preinstall`, `install`, `postinstall`)와 의존성 추가, 버전 변경 종류, 배포 간격 | 예 | 7 | 6 |
| `obfuscation` | 난독화 지표 7개를 새 버전 전체(`...New`), 이전 대비 변화(`...Change`), 바뀐 코드(`...ChangedCode`)에서 잰 값과 바뀐 JS 파일 수 | 예 | 22 | 15 |
| `code_context` | 설치 스크립트가 실행하는 대상의 변화 4개, 바뀐 JS의 프로세스 실행과 네트워크 호출 수 2개 | 아니요 | 6 | 6 |
| 합계 | | 29 | 35 | 27 |

최종 모델은 `updateInterval`과 `...New` 특징 7개를 쓰지 않습니다. 입력 27개의 이름과 순서는 depbee의 [모델 manifest](https://github.com/26-Capstone-Project-Team01/depbee/blob/main/src/depbee/assets/model/manifest.json)에 있습니다.

`code_context`는 실험할 때 X1이라고 불렀습니다. `--help`와 설계 문서에는 "실험용"이라는 표시가 남아 있지만 최종 모델이 6개를 모두 씁니다. 기본 실행에 넣으면 depbee가 받는 기본 특징이 달라지므로 이름을 적을 때만 실행하고, depbee는 이 추출기를 따로 불러 씁니다.

특징의 정의와 결측 규칙은 다음 문서에 있습니다. 두 문서는 설계와 평가 당시의 기록이라 데이터 수와 depbee 연결 상태는 최종과 다를 수 있습니다.

- [난독화 특징의 정의, 지표를 고른 근거, 평가](docs/obfuscation-features.md)
- [코드 문맥 특징의 정의, 결측 규칙, 한계](docs/x1-code-context-features.md)

## 정적 규칙

규칙은 이전 버전에 없던 행위가 새 버전에 생겼는지 봅니다. 규칙 결과는 특징과 별개이며 모델 입력에 들어가지 않습니다.

| 규칙 | 찾는 것 |
| --- | --- |
| `R_download_exec` | 설치 명령이 내려받은 파일을 실행하거나 셸이나 Node로 넘김 |
| `R_secret_send` | 설치 과정에서 자격정보를 읽어 외부로 보냄 |
| `R_new_gyp_command_exec` | 설치할 때 새로 읽는 GYP 빌드 파일이 명령을 실행함 |
| `R_install_second_stage_process` | 설치 스크립트가 프로세스를 실행하면서 이번 버전에서 바뀐 다른 파일도 참조함 |
| `R_install_encoded_file_exec` | 설치 스크립트가 긴 base64 내용을 파일로 풀어 실행함 |
| `R_install_native_loader` | 설치 스크립트가 운영체제 로더를 호출하면서 이번 버전에서 바뀐 DLL도 참조함 |
| `R_install_remote_code_exec` | 설치 스크립트가 HTTP 응답을 `eval`이나 `Function`으로 실행함 |
| `R_diff_obfuscation` | 새 코드가 디코딩한 결과를 바로 `eval`이나 `Function`으로 실행함 |

| `status` | 뜻 |
| --- | --- |
| `hit` | 규칙이 찾는 연결이 새로 생김. 사람이 확인할 근거이며 악성 확정이 아님 |
| `no_hit` | 해당 연결을 찾지 못함. 안전하다는 뜻이 아님 |
| `unknown` | 파일이 빠졌거나 해석할 수 없어 확인하지 못함 |

정상 설치 프로그램도 적중할 수 있어 여덟 규칙의 `disposition`은 모두 `review`(검토용)입니다. [규칙별 한계와 제외한 규칙](src/depbee_analyzer/rules/README.md)

## 한계

- **정적 분석입니다.** 실행 중에 만들어지는 코드, 변수로만 전달되는 명령과 주소, 동적으로 불러오는 모듈은 놓칠 수 있습니다. 특징 값이 `0`이거나 규칙이 적중하지 않아도 안전하다는 뜻이 아닙니다.
- **난독화는 악성의 증거가 아닙니다.** 압축(minify)한 정상 코드도 일부 지표에서 난독화된 코드와 비슷한 값이 나옵니다.
- **특징은 `.js`, `.mjs`, `.cjs` 파일만 봅니다.** `node_modules`는 제외합니다. JS 파일이 5,000개를 넘거나 한 파일이 64 MiB를 넘으면 `obfuscation`은 그 쌍을 오류로 처리하고, `code_context`의 호출 수 2개는 결측이 됩니다.
- **규칙은 파일당 8 MiB, 버전당 80 MiB까지 읽습니다.** 읽지 못한 파일은 결과의 `skipped`에 남고, 영향을 받는 규칙은 `unknown`이 됩니다.
- **npm 공식 registry의 공개 패키지만 받습니다.** 사설 registry는 지원하지 않습니다. registry에서 삭제된 버전은 받을 수 없습니다.
- **받은 tarball의 해시를 확인하지 않습니다.** depbee는 tarball을 직접 받아 registry의 `integrity` 값과 대조한 뒤 분석기에 넘깁니다.
- **`code_context`의 설치 스크립트 특징이 depbee와 다를 수 있습니다.** `depbee-analyzer` 명령은 registry에서 받는 버전의 `package.json`을 registry 정보에서 읽고, depbee와 학습 데이터는 tarball 안의 `package.json`을 읽습니다. registry가 `install` 같은 스크립트를 보충한 패키지에서는 값이 달라질 수 있습니다.
- **`batch`는 입력 CSV를 미리 검사하지 않습니다.** 컬럼이 빠졌거나 `label`이 정수가 아니면 이전 결과를 비운 뒤 Python 오류로 끝납니다.

모델의 탐지 성능과 오탐은 depbee의 [모델과 성능](https://github.com/26-Capstone-Project-Team01/depbee#모델과-성능)에 있습니다.

## 개발

저장소 루트에서 테스트를 실행합니다. 테스트는 네트워크를 쓰지 않습니다. 이 저장소에는 CI가 없으므로 PR을 올리기 전에 직접 실행합니다.

```sh
python -m pytest
```

### 새 추출기 추가

1. `src/depbee_analyzer/extractors/`에 `BaseExtractor`를 상속한 클래스를 만듭니다.
2. `required_data`에 필요한 데이터(`"package_json"`, `"source"`)를 적습니다. 파이프라인은 이 값을 보고 tarball을 받을지 정합니다.
3. `src/depbee_analyzer/extractors/__init__.py`의 `OPTIONAL_EXTRACTOR_REGISTRY`에 등록합니다. 기본 실행에 넣으려면 `EXTRACTOR_REGISTRY`에 등록합니다. depbee도 이 기본 목록을 쓰므로 `EXTRACTOR_REGISTRY`를 바꾸면 depbee의 특징 출력도 바뀝니다.

`"source"`를 적으면 `PackageVersionSnapshot.source_dir`이 `package.json`이 있는 패키지 루트를 가리킵니다. 파일을 직접 순회하지 말고 `core/source_files.py`의 `collect_source_files(snapshot)`을 씁니다. 대상 확장자, 제외 폴더, 크기와 개수 상한을 이 함수 한 곳에서 정해야 추출기마다 보는 파일이 달라지지 않습니다.

### 이전 이름에서 옮기기

커밋 `a83cc4b`부터 배포명과 명령은 `depbee-analyzer`, import 이름은 `depbee_analyzer`입니다. 그 전에는 `feature-extractor`와 `feature_extractor`였습니다.

- **편집 설치를 옮길 때:** 이전 환경에서 `python -m pip uninstall feature-extractor`를 실행하고 새 커밋으로 checkout한 뒤 다시 설치합니다. `src/feature_extractor/`나 `src/feature_extractor.egg-info/`가 남아 있으면 직접 만든 파일이 없는지 확인하고 지웁니다. 코드의 import도 `depbee_analyzer`로 바꿉니다.
- **이전 실험을 재현할 때:** 기록된 전체 커밋 SHA를 별도 checkout과 가상환경에 고정합니다. 이름이 바뀌기 전과 후의 배포 버전이 모두 `0.1.0`이므로 실험 기록에는 버전과 SHA를 함께 남깁니다.
