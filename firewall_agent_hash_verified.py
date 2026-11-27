from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
from pathlib import Path
from datetime import datetime, timezone

import subprocess
import time
import json
import csv
import ipaddress
import ctypes
import os


# ============================================================
# CONFIGURATION
# ============================================================

RPC_URL = "https://purechainnode.com:8547"
CHAIN_ID = 900520900520

CONTRACT_ADDRESS_FILE = Path(".purechain_contract_address")
CONTRACT_ABI_FILE = Path("our_contract_abi.json")

MAPPING_FILE = Path("results/trusted_ip_mapping.json")
FIREWALL_LOG = Path("results/firewall_action_log_hash_verified.csv")

POLL_INTERVAL = 5
RULE_PREFIX = "IoMT_Verified_"


# ============================================================
# 1. NORMALIZE BLOCKCHAIN ENTITY HASH
# ============================================================

def normalized_hash(value):

    if isinstance(value, (bytes, bytearray)):
        value = value.hex()

    value = str(value).lower().removeprefix("0x")

    if len(value) != 64 or any(
        c not in "0123456789abcdef" for c in value
    ):
        raise ValueError("Invalid bytes32 entity hash")

    return value


# ============================================================
# 2. RESOLVE AND VERIFY TRUSTED SOURCE IP
# ============================================================

def resolve_verified_ip(entity_hash):

    target_hash = normalized_hash(entity_hash)

    try:
        mappings = json.loads(
            MAPPING_FILE.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Cannot read trusted IP mapping: {exc}"
        ) from exc

    if not isinstance(mappings, dict):
        raise ValueError(
            "Trusted IP mapping must be a JSON object"
        )

    candidates = []

    for stored_hash, candidate in mappings.items():

        try:
            if normalized_hash(stored_hash) != target_hash:
                continue
        except ValueError:
            continue

        if not isinstance(candidate, str):
            raise ValueError("Mapped IP must be a string")

        candidate = candidate.strip()
        ip = ipaddress.ip_address(candidate)

        if ip.version != 4 or str(ip) != candidate:
            raise ValueError(
                "Only canonical IPv4 addresses are supported"
            )

        calculated_hash = normalized_hash(
            Web3.keccak(text=candidate)
        )

        if calculated_hash != target_hash:
            raise ValueError(
                "Mapped IP fails Keccak-256 verification"
            )

        candidates.append(candidate)

    if len(candidates) != 1:
        raise ValueError(
            "No unique verified IP exists for the blockchain hash"
        )

    return candidates[0]


# ============================================================
# 3. GENERATE FIREWALL RULE NAME
# ============================================================

def rule_name_for_hash(entity_hash):

    return RULE_PREFIX + normalized_hash(entity_hash)[:16]


# ============================================================
# 4. INSPECT ACTUAL WINDOWS FIREWALL RULE
# ============================================================

def inspect_rule(rule_name):

    ps = r"""
$ErrorActionPreference = 'Stop'

$rules = @(
    Get-NetFirewallRule `
        -DisplayName $env:IOMT_RULE_NAME `
        -ErrorAction SilentlyContinue
)

if ($rules.Count -eq 0) {
    exit 10
}

if ($rules.Count -ne 1) {
    exit 11
}

$r = $rules[0]

$a = @(
    $r | Get-NetFirewallAddressFilter
)

if ($a.Count -ne 1) {
    exit 12
}

[PSCustomObject]@{
    Enabled = [string]$r.Enabled
    Direction = [string]$r.Direction
    Action = [string]$r.Action
    RemoteAddress = @($a[0].RemoteAddress)
} | ConvertTo-Json -Compress -Depth 4
"""

    env = os.environ.copy()
    env["IOMT_RULE_NAME"] = rule_name

    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps
        ],
        capture_output=True,
        text=True,
        timeout=30,
        env=env
    )

    if result.returncode == 10:
        return None

    if result.returncode != 0:
        raise RuntimeError(
            f"Firewall inspection failed ({result.returncode}): "
            f"{(result.stderr or result.stdout).strip()}"
        )

    try:
        return json.loads(result.stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Unexpected firewall inspection output: {result.stdout}"
        ) from exc


# ============================================================
# 5. CREATE AND VERIFY IP-SPECIFIC FIREWALL RULE
# ============================================================

def enforce_ip_block(source_ip, entity_hash):

    parsed_ip = ipaddress.ip_address(source_ip)

    if parsed_ip.version != 4 or str(parsed_ip) != source_ip:
        raise ValueError(
            "Only canonical IPv4 addresses are supported"
        )

    calculated_hash = normalized_hash(
        Web3.keccak(text=source_ip)
    )

    if calculated_hash != normalized_hash(entity_hash):
        raise ValueError(
            "Source IP does not match entity hash"
        )

    rule_name = rule_name_for_hash(entity_hash)

    existing = inspect_rule(rule_name)

    if existing is not None:
        return (
            "EXISTING_RULE_REVIEW",
            rule_name,
            "Rule already exists; not modified"
        )

    command = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        f"remoteip={source_ip}",
        "enable=yes"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=30
    )

    if result.returncode != 0:
        return (
            "FAILED",
            rule_name,
            (result.stderr or result.stdout).strip()
        )

    try:
        actual = inspect_rule(rule_name)

        if actual is None:
            return (
                "VERIFY_FAILED",
                rule_name,
                "New rule not found"
            )

        addresses = actual.get("RemoteAddress", [])

        if isinstance(addresses, str):
            addresses = [addresses]

        valid = (
            str(actual.get("Enabled", "")).lower() == "true"
            and str(actual.get("Direction", "")).lower() == "inbound"
            and str(actual.get("Action", "")).lower() == "block"
            and addresses == [source_ip]
        )

        if not valid:
            return (
                "VERIFY_FAILED",
                rule_name,
                f"Unexpected rule properties: {actual}"
            )

    except Exception as exc:
        return (
            "VERIFY_FAILED",
            rule_name,
            str(exc)
        )

    return (
        "BLOCKED",
        rule_name,
        f"Verified remote IP: {source_ip}"
    )


# ============================================================
# 6. RECORD FIREWALL ACTIONS
# ============================================================

def log_action(
    threat_id,
    threat_type,
    severity,
    entity_hash,
    source_ip,
    action,
    rule_name,
    detail
):

    FIREWALL_LOG.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    new_file = not FIREWALL_LOG.exists()

    with FIREWALL_LOG.open(
        "a",
        newline="",
        encoding="utf-8"
    ) as handle:

        writer = csv.writer(handle)

        if new_file:
            writer.writerow([
                "Timestamp_UTC",
                "Threat_ID",
                "Threat_Type",
                "Severity",
                "Entity_Hash",
                "Source_IP",
                "Firewall_Action",
                "Rule_Name",
                "Detail"
            ])

        writer.writerow([
            datetime.now(timezone.utc).isoformat(),
            threat_id,
            threat_type,
            severity,
            entity_hash,
            source_ip,
            action,
            rule_name,
            detail
        ])


# ============================================================
# 7. CONNECT TO BLOCKCHAIN AND MONITOR ALERTS
# ============================================================

def main():

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError(
            "Run this agent in an Administrator terminal"
        )

    address = Web3.to_checksum_address(
        CONTRACT_ADDRESS_FILE.read_text().strip()
    )

    abi = json.loads(
        CONTRACT_ABI_FILE.read_text(encoding="utf-8")
    )

    w3 = Web3(
        Web3.HTTPProvider(
            RPC_URL,
            request_kwargs={"timeout": 30}
        )
    )

    w3.middleware_onion.inject(
        ExtraDataToPOAMiddleware,
        layer=0
    )

    if not w3.is_connected():
        raise ConnectionError(
            "Cannot connect to PureChain"
        )

    if w3.eth.chain_id != CHAIN_ID:
        raise ConnectionError(
            "PureChain chain ID mismatch"
        )

    if not w3.eth.get_code(address):
        raise ValueError(
            "No deployed contract at configured address"
        )

    contract = w3.eth.contract(
        address=address,
        abi=abi
    )

    if not hasattr(contract.functions, "isBlocked"):
        raise ValueError(
            "Contract ABI must expose isBlocked(bytes32)"
        )

    print(f"Connected to PureChain. Chain ID: {CHAIN_ID}")
    print(f"Contract: {address}")
    print(f"Mapping: {MAPPING_FILE}")
    print(f"Firewall log: {FIREWALL_LOG}")

    last_block = w3.eth.block_number

    print(
        f"Monitoring new alerts after block {last_block}. "
        "Press Ctrl+C to stop."
    )

    blocked_cache = set()

    while True:

        try:
            current_block = w3.eth.block_number

            if current_block > last_block:

                events = contract.events.AlertLogged.get_logs(
                    from_block=last_block + 1,
                    to_block=current_block
                )

                for event in events:

                    args = event["args"]

                    threat_id = int(args["threatId"])
                    threat_type = str(args["threatType"])
                    severity = int(args["severity"])

                    entity_hash = ""
                    source_ip = ""
                    rule_name = ""

                    try:
                        tx = w3.eth.get_transaction(
                            event["transactionHash"]
                        )

                        function, decoded = (
                            contract.decode_function_input(
                                tx["input"]
                            )
                        )

                        if function.fn_name != "logAlert":
                            raise ValueError(
                                "Unexpected contract function"
                            )

                        if (
                            int(decoded["threatId"]) != threat_id
                            or str(decoded["threatType"]) != threat_type
                            or int(decoded["severity"]) != severity
                        ):
                            raise ValueError(
                                "Alert event and transaction input disagree"
                            )

                        raw_hash = decoded["entityHash"]
                        entity_hash = normalized_hash(raw_hash)

                        on_chain_blocked = (
                            contract.functions.isBlocked(
                                raw_hash
                            ).call(
                                block_identifier=event["blockNumber"]
                            )
                        )

                        if severity < 7 or not on_chain_blocked:

                            action = "NO_ACTION"

                            detail = (
                                    "Severity below threshold or entity not blocked "
                                    "on-chain at alert block"
                                )

                        else:

                            source_ip = resolve_verified_ip(
                                entity_hash
                            )

                            if entity_hash in blocked_cache:

                                action = "ALREADY_BLOCKED"

                                detail = (
                                    "Previously blocked in this session"
                                )

                                rule_name = rule_name_for_hash(
                                    entity_hash
                                )

                            else:

                                (
                                    action,
                                    rule_name,
                                    detail
                                ) = enforce_ip_block(
                                    source_ip,
                                    entity_hash
                                )

                                if action == "BLOCKED":
                                    blocked_cache.add(
                                        entity_hash
                                    )

                    except Exception as exc:

                        action = "REJECTED"
                        detail = str(exc)

                    log_action(
                        threat_id,
                        threat_type,
                        severity,
                        entity_hash,
                        source_ip,
                        action,
                        rule_name,
                        detail
                    )

                    print(
                        f"Threat {threat_id} | "
                        f"Severity {severity} | "
                        f"IP {source_ip or 'unresolved'} | "
                        f"{action} | {detail}"
                    )

                last_block = current_block

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            print("Agent stopped.")
            break

        except Exception as exc:
            print(f"Polling error: {exc}")
            time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()