from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
import subprocess
import time
import json
import csv
import os
from datetime import datetime

# ============================================================
# CONFIGURATION
# ============================================================

RPC_URL = "https://purechainnode.com:8547"

# Our deployed PureChain smart contract
CONTRACT_ADDRESS = "0x05eE2e90e6Af33FDDE42fd50F671d13ce6Ac89De"

SEVERITY_THRESHOLD = 7
POLL_INTERVAL = 5

# File used to record the REAL Windows Firewall response
FIREWALL_LOG = "results/firewall_action_log.csv"


# ============================================================
# CONTRACT ABI
# ============================================================

CONTRACT_ABI = json.loads('''[
    {
        "anonymous": false,
        "inputs": [
            {
                "indexed": false,
                "internalType": "uint256",
                "name": "threatId",
                "type": "uint256"
            },
            {
                "indexed": false,
                "internalType": "string",
                "name": "threatType",
                "type": "string"
            },
            {
                "indexed": false,
                "internalType": "uint256",
                "name": "severity",
                "type": "uint256"
            }
        ],
        "name": "AlertLogged",
        "type": "event"
    },
    {
        "inputs": [
            {
                "internalType": "uint256",
                "name": "threatId",
                "type": "uint256"
            },
            {
                "internalType": "string",
                "name": "threatType",
                "type": "string"
            },
            {
                "internalType": "uint256",
                "name": "severity",
                "type": "uint256"
            },
            {
                "internalType": "bytes32",
                "name": "entityHash",
                "type": "bytes32"
            }
        ],
        "name": "logAlert",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    }
]''')


# ============================================================
# PREPARE FIREWALL ACTION LOG
# ============================================================

os.makedirs("results", exist_ok=True)

if not os.path.exists(FIREWALL_LOG):
    with open(FIREWALL_LOG, "w", newline="") as f:
        writer = csv.writer(f)

        writer.writerow([
            "Timestamp",
            "Threat_ID",
            "Threat_Type",
            "Severity",
            "Entity_Hash",
            "Firewall_Action",
            "Rule_Name"
        ])


# ============================================================
# CONNECT TO PURECHAIN
# ============================================================

w3 = Web3(Web3.HTTPProvider(RPC_URL))

w3.middleware_onion.inject(
    ExtraDataToPOAMiddleware,
    layer=0
)

if not w3.is_connected():
    print("❌ Cannot connect to PureChain node. Exiting.")
    exit()

print(
    f"✅ Connected to PureChain | "
    f"Chain ID: {w3.eth.chain_id}"
)


# ============================================================
# LOAD CONTRACT
# ============================================================

contract = w3.eth.contract(
    address=Web3.to_checksum_address(CONTRACT_ADDRESS),
    abi=CONTRACT_ABI
)

blocked_cache = set()


# ============================================================
# LOG FIREWALL ACTION
# ============================================================

def log_firewall_action(
    threat_id,
    threat_type,
    severity,
    entity_hash_hex,
    firewall_action,
    rule_name
):

    with open(FIREWALL_LOG, "a", newline="") as f:

        writer = csv.writer(f)

        writer.writerow([
            datetime.now().isoformat(),
            threat_id,
            threat_type,
            severity,
            entity_hash_hex,
            firewall_action,
            rule_name
        ])


# ============================================================
# WINDOWS FIREWALL BLOCK FUNCTION
# ============================================================

def block_ip_in_firewall(entity_hash_hex):

    rule_name = f"Block_{entity_hash_hex[:16]}"

    result = subprocess.run([
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        "remoteip=any",
        "enable=yes"
    ],
        capture_output=True,
        text=True
    )

    if result.returncode == 0:

        print(
            f"   🔥 Firewall rule added: {rule_name}"
        )

        return "BLOCKED", rule_name

    else:

        print(
            f"   ⚠️ Firewall rule failed: "
            f"{result.stderr.strip()}"
        )

        return "FAILED", rule_name


# ============================================================
# START FIREWALL AGENT
# ============================================================

print(
    f"🔍 Firewall agent started | "
    f"Severity threshold: {SEVERITY_THRESHOLD} | "
    f"Polling every {POLL_INTERVAL}s"
)

print("─" * 65)

last_block = w3.eth.block_number


# ============================================================
# MAIN AGENT LOOP
# ============================================================

while True:

    try:

        current_block = w3.eth.block_number

        if current_block > last_block:

            events = contract.events.AlertLogged.get_logs(
                from_block=last_block + 1,
                to_block=current_block
            )

            for event in events:

                threat_id = event["args"]["threatId"]
                threat_type = event["args"]["threatType"]
                severity = event["args"]["severity"]

                print(
                    f"\n[NEW] "
                    f"ThreatID: {threat_id} | "
                    f"Type: {threat_type} | "
                    f"Severity: {severity}"
                )

                # =================================================
                # SEVERITY >= 7 -> FIREWALL BLOCK
                # =================================================

                if severity >= SEVERITY_THRESHOLD:

                    print(
                        f"   ⚠️ Severity {severity} >= "
                        f"{SEVERITY_THRESHOLD} — blocking entity..."
                    )

                    try:

                        # Get original blockchain transaction
                        tx_data = w3.eth.get_transaction(
                            event["transactionHash"]
                        )

                        # Decode logAlert() input
                        decoded = contract.decode_function_input(
                            tx_data["input"]
                        )

                        entity_hash_hex = (
                            decoded[1]["entityHash"].hex()
                        )

                        # -----------------------------------------
                        # Entity not already blocked this session
                        # -----------------------------------------

                        if entity_hash_hex not in blocked_cache:

                            print(
                                f"   🚨 BLOCKING entity hash: "
                                f"{entity_hash_hex}"
                            )

                            firewall_action, rule_name = (
                                block_ip_in_firewall(
                                    entity_hash_hex
                                )
                            )

                            # Only cache successful firewall blocks
                            if firewall_action == "BLOCKED":
                                blocked_cache.add(
                                    entity_hash_hex
                                )

                            print(
                                f"   📦 Total blocked so far: "
                                f"{len(blocked_cache)}"
                            )

                            # Record actual firewall result
                            log_firewall_action(
                                threat_id,
                                threat_type,
                                severity,
                                entity_hash_hex,
                                firewall_action,
                                rule_name
                            )

                        # -----------------------------------------
                        # Already blocked during this session
                        # -----------------------------------------

                        else:

                            print(
                                f"   ℹ️ Already blocked: "
                                f"{entity_hash_hex}"
                            )

                            rule_name = (
                                f"Block_{entity_hash_hex[:16]}"
                            )

                            log_firewall_action(
                                threat_id,
                                threat_type,
                                severity,
                                entity_hash_hex,
                                "ALREADY_BLOCKED",
                                rule_name
                            )

                    except Exception as decode_err:

                        print(
                            f"   ⚠️ Could not decode entity hash: "
                            f"{decode_err}"
                        )

                        log_firewall_action(
                            threat_id,
                            threat_type,
                            severity,
                            "DECODE_FAILED",
                            "FAILED",
                            ""
                        )

                # =================================================
                # SEVERITY < 7 -> NO FIREWALL ACTION
                # =================================================

                else:

                    print(
                        f"   ✅ Severity {severity} < "
                        f"{SEVERITY_THRESHOLD} — "
                        f"no action taken."
                    )

                    # We still record the decision.
                    log_firewall_action(
                        threat_id,
                        threat_type,
                        severity,
                        "",
                        "NO_ACTION",
                        ""
                    )

            last_block = current_block

        time.sleep(POLL_INTERVAL)


    except KeyboardInterrupt:

        print("\n🛑 Agent stopped by user.")

        print(
            f"📊 Total entities blocked this session: "
            f"{len(blocked_cache)}"
        )

        print(
            f"📁 Firewall log saved in: "
            f"{FIREWALL_LOG}"
        )

        break


    except Exception as e:

        print(f"[!] Error: {e}")

        time.sleep(POLL_INTERVAL)