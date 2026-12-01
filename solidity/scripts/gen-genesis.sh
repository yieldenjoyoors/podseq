#!/usr/bin/env bash
# Injects the bridge contracts as genesis predeploys at fixed addresses:
#
#   0x4200000000000000000000000000000000000010  BridgeFactory
#   0x4200000000000000000000000000000000000011  Bridge (canonical SUI token)
#   0x4200000000000000000000000000000000000012  Carrier (forced-inclusion record)
#
# Genesis `alloc` plants runtime bytecode with NO constructor execution, so both
# boot unconfigured. After the chain starts the operator calls, once:
#   BridgeFactory.initialize(relayer), Bridge.initialize(name, symbol,
#   coinType, relayer), then BridgeFactory.adoptBridge(coinType, token)
# (see solidity/README.md). Other coin types get tokens at runtime through the
# factory's permissionless createBridge. The Carrier boots ready: `carry` is
# permissionless and the contract has no configuration.
#
# Usage:
#   ./solidity/scripts/gen-genesis.sh <base-genesis.json> [factory-address] [bridge-address] [carrier-address]
#   ./solidity/scripts/gen-genesis.sh examples/reth-genesis.json
#
# Requires: forge (built), python3.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BASE="${1:-$ROOT/examples/reth-genesis.json}"
FACTORY_ADDR="${2:-0x4200000000000000000000000000000000000010}"
BRIDGE_ADDR="${3:-0x4200000000000000000000000000000000000011}"
CARRIER_ADDR="${4:-0x4200000000000000000000000000000000000012}"

runtime_code() {
  local artifact="$1"
  if [ ! -f "$artifact" ]; then
    echo "Building solidity…" >&2
    (cd "$ROOT/solidity" && forge build)
  fi
  # Foundry stores deployed runtime bytecode under `.deployedBytecode.object`.
  local code
  code="$(GENESIS_ARTIFACT="$artifact" python3 -c 'import json,os; print(json.load(open(os.environ["GENESIS_ARTIFACT"]))["deployedBytecode"]["object"], end="")')"
  case "$code" in
    0x60*) ;;  # sanity: EVM bytecode starts with PUSH1 0x80 0x60…
    *) echo "error: unexpected deployedBytecode in $artifact (got '${code:0:10}…')" >&2; exit 1;;
  esac
  printf '%s' "$code"
}

FACTORY_CODE="$(runtime_code "$ROOT/solidity/out/BridgeFactory.sol/BridgeFactory.json")"
BRIDGE_CODE="$(runtime_code "$ROOT/solidity/out/Bridge.sol/Bridge.json")"
CARRIER_CODE="$(runtime_code "$ROOT/solidity/out/Carrier.sol/Carrier.json")"

GENESIS_INJECT="$BASE" \
GENESIS_FACTORY_CODE="$FACTORY_CODE" GENESIS_FACTORY_ADDR="$FACTORY_ADDR" \
GENESIS_BRIDGE_CODE="$BRIDGE_CODE" GENESIS_BRIDGE_ADDR="$BRIDGE_ADDR" \
GENESIS_CARRIER_CODE="$CARRIER_CODE" GENESIS_CARRIER_ADDR="$CARRIER_ADDR" \
python3 - <<'PY'
import json, os

path = os.environ["GENESIS_INJECT"]
with open(path) as f:
    genesis = json.load(f)
for name in ("factory", "bridge", "carrier"):
    code = os.environ[f"GENESIS_{name.upper()}_CODE"]
    addr = os.environ[f"GENESIS_{name.upper()}_ADDR"]
    genesis["alloc"][addr] = {"balance": "0x0", "code": code}
with open(path, "w") as f:
    json.dump(genesis, f, indent=2)
    f.write("\n")
PY

echo "Injected BridgeFactory at $FACTORY_ADDR, Bridge at $BRIDGE_ADDR, Carrier at $CARRIER_ADDR" >&2
