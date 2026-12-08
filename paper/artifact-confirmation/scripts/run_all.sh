#!/usr/bin/env bash
# Прогон шагов rbpo-pipeline на шести открытых проектах ПО промышленных протоколов.
# Команды установки и тестов взяты из конфигураций CI и tox самих проектов.
S=$(dirname "$0")/run_project.sh
J='--junitxml="$RBPO_JUNIT"'
$S minimalmodbus pyhys/minimalmodbus 2.1.1 \
  'python -m pip install -e . pyserial pytest' "python -m pytest $J tests"
$S canopen christiansandberg/canopen v2.4.1 \
  'python -m pip install -e . -r requirements-dev.txt' "python -m pytest $J"
$S cantools cantools/cantools 45.3.1 \
  'python -m pip install -e ".[plot,cache]" "pytest==7.4.*" "parameterized==0.9.*" "freezegun>=1.5.2,<1.6.0"' \
  "python -m pytest $J"
$S python-can hardbyte/python-can v4.6.1 \
  'python -m pip install -e ".[canalystii,mf4,multicast,serial,viewer]" --group test' "python -m pytest $J"
$S pymodbus pymodbus-dev/pymodbus v3.16.3 \
  'python -m pip install -e ".[development,simulator]"' "python -m pytest $J"
$S asyncua FreeOpcUa/opcua-asyncio v2.2.0 \
  'python -m pip install -e . --group dev' "python -m pytest $J tests"
echo ALL DONE
