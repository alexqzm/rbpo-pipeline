#!/usr/bin/env bash
# Прогон шагов rbpo-pipeline (коммит 3c99544) на открытом проекте вне GitHub Actions.
# Повторяет задачи рабочего процесса rbpo.yml: analyze -> build, rebuild -> verify -> report.
# Каждая задача получает свежую копию репозитория по одному и тому же пути и свой интерпретатор,
# как отдельный исполнитель GitHub. Недоступны: база Grype (5.16.3.4), ClamAV (5.17.3.5),
# хранилище артефактов GitHub (5.13.3.5) и аттестации происхождения (5.20.3.4).
#
# Использование: run_project.sh ИМЯ ВЛАДЕЛЕЦ/РЕПОЗИТОРИЙ ТЕГ "КОМАНДА_УСТАНОВКИ" "КОМАНДА_ТЕСТОВ"
set -u
NAME=$1; SLUG=$2; TAG=$3; INSTALL=$4; TEST=$5
RUN=${RBPO_RUN_DIR:-$PWD/run}   # каталог прогона: tools/, bin/, rules/, stage/ (см. README)
STAGE=$RUN/stage/$NAME
BASE=$RUN/ws/$NAME
WS=$BASE/src
PARTS=$RUN/parts/$NAME
OUT=$RUN/out/$NAME
LOG=$RUN/logs/$NAME
CFG=$RUN/config/$NAME.yaml
PY=${PYTHON:-$(command -v python3.13)}   # интерпретатор задач (в статье Python 3.13)
SEMGREP=$RUN/tools/semgrep-venv/bin/semgrep
RULES_NAME="semgrep-rules 8eb1ac1, правила */security/ (python, c, bash, javascript, typescript, dockerfile)"
BUILD_CMD="python -m pip install build==1.6.1 && python -m build --outdir dist ."

export SYFT_CHECK_FOR_APP_UPDATE=false GRYPE_CHECK_FOR_APP_UPDATE=false PIP_DISABLE_PIP_VERSION_CHECK=1
export GITHUB_EVENT_NAME=push GITHUB_REF="refs/tags/$TAG" GITHUB_REPOSITORY="$SLUG" SEMGREP_SEND_METRICS=off
# Проверка новой версии Semgrep обращается к semgrep.dev; здесь этот узел закрыт, и проверка
# зависает дольше тайм-аута шага env. На исполнителях GitHub она проходит быстро.
export SEMGREP_ENABLE_VERSION_CHECK=0
unset GH_TOKEN GITHUB_TOKEN GITHUB_EVENT_PATH SOURCE_DATE_EPOCH
BASEPATH=$RUN/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

rm -rf "$BASE" "$PARTS" "$OUT" "$LOG"
mkdir -p "$BASE" "$PARTS"/{analyze,build,rebuild,verify} "$OUT" "$LOG" "$RUN/config"
ln -s "$RUN/rules/ruleset" "$BASE/semgrep-rules"
printf 'project: "%s %s"\n' "$SLUG" "$TAG" > "$CFG"
T() { date +%s.%N; }
declare -A DUR

fresh_checkout() {  # $1: full | shallow
  cd "$BASE" || exit 2
  rm -rf "$WS"
  if [ "$1" = full ]; then
    git clone --quiet --no-local "$STAGE" "$WS" && git -C "$WS" -c advice.detachedHead=false checkout --quiet "$TAG"
  else
    git clone --quiet --depth 1 --branch "$TAG" "file://$STAGE" "$WS" 2>/dev/null
  fi
}

# ---------------------------------------------------------------- analyze
t0=$(T); A=$PARTS/analyze
fresh_checkout full; cd "$WS" || exit 2
export PATH=$BASEPATH
rbpo-pipeline source --out "$A" --config "$CFG" --project . --no-api > "$LOG/source.log" 2>&1

mkdir -p "$A/secrets"
gitleaks git --no-banner --redact --exit-code 3 --report-format json \
  --report-path "$A/secrets/gitleaks.json" "$WS" > "$LOG/gitleaks.log" 2>&1; code=$?
rbpo-pipeline secrets --out "$A" --config "$CFG" --report "$A/secrets/gitleaks.json" --exit-code "$code" >> "$LOG/steps.log" 2>&1

mkdir -p "$A/sast"; ts=$(T)
"$SEMGREP" scan --config ../semgrep-rules --metrics=off --disable-version-check --quiet \
  --sarif-output="$A/sast/semgrep.sarif" --json-output="$A/sast/semgrep.json" . > "$LOG/semgrep.log" 2>&1; code=$?
DUR[sast]=$(echo "$(T) - $ts" | bc)
rbpo-pipeline sast --out "$A" --config "$CFG" --project . --sarif "$A/sast/semgrep.sarif" \
  --json "$A/sast/semgrep.json" --config-name "$RULES_NAME" --exit-code "$code" >> "$LOG/steps.log" 2>&1

mkdir -p "$A/sca"
syft scan dir:. --quiet -o cyclonedx-json="$A/sca/sbom.cdx.json" > "$LOG/syft.log" 2>&1; scode=$?
rbpo-pipeline sca --out "$A" --config "$CFG" --project . --sbom "$A/sca/sbom.cdx.json" --sbom-exit-code "$scode" >> "$LOG/steps.log" 2>&1

rbpo-pipeline org --out "$A" --config "$CFG" --project . >> "$LOG/steps.log" 2>&1

"$PY" -m venv "$BASE/venv-analyze"; export PATH=$BASE/venv-analyze/bin:$BASEPATH
ts=$(T); bash -c "$INSTALL" > "$LOG/install.log" 2>&1; echo "install exit $?" >> "$LOG/steps.log"
mkdir -p "$A/tests"
RBPO_JUNIT="$A/tests/junit.xml" timeout 2700 bash -c "$TEST" > "$A/tests/test.log" 2>&1; code=$?
DUR[tests]=$(echo "$(T) - $ts" | bc)
rbpo-pipeline tests --out "$A" --junit "$A/tests/junit.xml" --log "$A/tests/test.log" --exit-code "$code" >> "$LOG/steps.log" 2>&1

PATH=$RUN/tools/semgrep-venv/bin:$PATH rbpo-pipeline env --out "$A" >> "$LOG/steps.log" 2>&1
DUR[analyze]=$(echo "$(T) - $t0" | bc)

# ---------------------------------------------------------------- build, rebuild
for role in build rebuild; do
  t0=$(T)
  fresh_checkout shallow; cd "$WS" || exit 2
  rm -rf "$BASE/venv-$role"; "$PY" -m venv "$BASE/venv-$role"; export PATH=$BASE/venv-$role/bin:$BASEPATH
  rbpo-pipeline build-run --out "$PARTS/$role" --role "$role" --command "$BUILD_CMD" --dist dist --clean \
    > "$LOG/$role.log" 2>&1; echo "$role exit $?" >> "$LOG/steps.log"
  rm -rf "$BASE/dist-$role"; cp -r "$WS/dist" "$BASE/dist-$role" 2>/dev/null
  DUR[$role]=$(echo "$(T) - $t0" | bc)
done

# ---------------------------------------------------------------- verify
export PATH=$BASEPATH; V=$PARTS/verify
rbpo-pipeline repro --out "$V" --build "$PARTS/build/build/SHA256SUMS" --rebuild "$PARTS/rebuild/rebuild/SHA256SUMS" >> "$LOG/steps.log" 2>&1
rbpo-pipeline attest-verify --out "$V" --dist "$BASE/dist-build" \
  --skip "аттестации происхождения создаются только в GitHub Actions" >> "$LOG/steps.log" 2>&1

# ---------------------------------------------------------------- report
for p in analyze build rebuild verify; do cp -r "$PARTS/$p/." "$OUT/"; done
cd "$WS" || exit 2
rbpo-pipeline assemble --out "$OUT" --config "$CFG" > "$RUN/out/$NAME.assemble.json" 2>> "$LOG/steps.log"
rbpo-pipeline decision --out "$OUT" > "$LOG/decision.log" 2>&1; echo "decision exit $?" >> "$LOG/steps.log"
{
  echo "{"
  for k in "${!DUR[@]}"; do echo "  \"$k\": ${DUR[$k]},"; done
  echo "  \"tag\": \"$TAG\", \"slug\": \"$SLUG\", \"commit\": \"$(git -C "$STAGE" rev-parse "$TAG^{commit}")\""
  echo "}"
} > "$RUN/out/$NAME.timing.json"
echo "done $NAME"
