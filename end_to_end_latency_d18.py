
import csv
import json
import pickle
import subprocess
import time
from datetime import datetime
from pathlib import Path

import lightgbm as lgb
import numpy as np
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware


# ============================================================
# D18: REAL END-TO-END RESPONSE LATENCY
# LightGBM -> PureChain -> Hash-Verified Firewall
# ============================================================

RPC_URL = "https://purechainnode.com:8547"

# Synthetic test IP already present in trusted_ip_mapping.json
SOURCE_IP = "192.168.250.251"

ENTITY_HASH = Web3.keccak(text=SOURCE_IP)
HASH_HEX = ENTITY_HASH.hex().removeprefix("0x")

RULE_NAME = "IoMT_Verified_" + HASH_HEX[:16]

RESULTS_FILE = Path("results/end_to_end_latency_d18.csv")

FIREWALL_TIMEOUT = 90
POLL_CHECK_INTERVAL = 0.25


# ============================================================
# 1. SEVERITY MAPPING
# ============================================================

severity_scores = {
    "TCP_IP-DDoS-ICMP1_test": 10,
    "TCP_IP-DDoS-ICMP2_test": 10,

    "MQTT-DDoS-Connect_Flood_test": 9,
    "MQTT-DDoS-Publish_Flood_test": 9,
    "TCP_IP-DDoS-TCP_test": 9,
    "TCP_IP-DDoS-SYN_test": 9,
    "TCP_IP-DDoS-UDP1_test": 9,
    "TCP_IP-DDoS-UDP2_test": 9,

    "MQTT-DoS-Connect_Flood_test": 8,
    "MQTT-DoS-Publish_Flood_test": 8,

    "ARP_Spoofing_test": 7,
    "TCP_IP-DoS-ICMP_test": 7,
    "TCP_IP-DoS-SYN_test": 7,
    "TCP_IP-DoS-UDP_test": 7,
    "TCP_IP-DoS-TCP_test": 7,

    "Recon-VulScan_test": 6,
    "MQTT-Malformed_Data_test": 6,

    "Recon-OS_Scan_test": 5,
    "Recon-Port_Scan_test": 5,
    "Recon-Ping_Sweep_test": 4,

    "Benign_test": 0
}


# ============================================================
# 2. INSPECT WINDOWS FIREWALL RULE
# ============================================================

def get_firewall_rule():

    ps_script = f"""
    $ErrorActionPreference = 'Stop'

    $r = Get-NetFirewallRule `
        -DisplayName '{RULE_NAME}' `
        -ErrorAction SilentlyContinue

    if ($null -eq $r) {{
        Write-Output 'MISSING'
        exit 0
    }}

    $a = @($r | Get-NetFirewallAddressFilter)

    [pscustomobject]@{{
        Enabled = [string]$r.Enabled
        Direction = [string]$r.Direction
        Action = [string]$r.Action
        RemoteAddress = @($a[0].RemoteAddress)
    }} | ConvertTo-Json -Compress -Depth 4
    """

    result = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps_script
        ],
        capture_output=True,
        text=True,
        timeout=15
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    output = result.stdout.strip()

    if output == "MISSING":
        return None

    state = json.loads(output)

    addresses = state.get("RemoteAddress", [])

    if isinstance(addresses, str):
        addresses = [addresses]

    return {
        "enabled": str(state["Enabled"]).lower()
                   in ("true", "yes", "1"),
        "direction": str(state["Direction"]).lower(),
        "action": str(state["Action"]).lower(),
        "addresses": [str(a) for a in addresses]
    }


def firewall_verified(state):

    return bool(
        state
        and state["enabled"]
        and state["direction"] == "inbound"
        and state["action"] == "block"
        and SOURCE_IP in state["addresses"]
    )


def remove_test_rule():

    result = subprocess.run(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={RULE_NAME}"
        ],
        capture_output=True,
        text=True,
        timeout=15
    )

    if result.returncode != 0:
        print("WARNING: Firewall cleanup may have failed.")
        print(result.stderr.strip())


def milliseconds(start, end):

    if start is None or end is None:
        return ""

    return round((end - start) * 1000, 3)


# ============================================================
# 3. MAIN EXPERIMENT
# ============================================================

def main():

    print("=" * 65)
    print("D18: REAL END-TO-END LATENCY EXPERIMENT")
    print("=" * 65)

    print("Model       : Original LightGBM")
    print("Blockchain  : PureChain")
    print("Enforcement : Hash-Verified Windows Firewall")
    print("Source IP   :", SOURCE_IP)
    print("Rule name   :", RULE_NAME)

    # --------------------------------------------------------
    # 4. VERIFY TRUSTED IP MAPPING
    # --------------------------------------------------------

    with open(
        "results/trusted_ip_mapping.json",
        "r",
        encoding="utf-8"
    ) as f:
        mapping = json.load(f)

    mapped_ip = mapping.get(HASH_HEX)

    if mapped_ip is None:
        mapped_ip = mapping.get("0x" + HASH_HEX)

    if mapped_ip != SOURCE_IP:
        raise RuntimeError(
            "Synthetic IP is not present in trusted mapping."
        )

    print("\nTrusted IP mapping verified.")

    # --------------------------------------------------------
    # 5. ENSURE TEST FIREWALL RULE IS ABSENT
    # --------------------------------------------------------

    existing_rule = get_firewall_rule()

    if existing_rule is not None:
        raise RuntimeError(
            "Test firewall rule already exists. "
            "Stop here to avoid invalid latency measurements."
        )

    print("Test firewall rule is absent.")

    # --------------------------------------------------------
    # 6. LOAD TRAINED MODEL AND TEST DATA
    # --------------------------------------------------------

    model = lgb.Booster(
        model_file="lightgbm_model.txt"
    )

    with open("X_test_scaled.pkl", "rb") as f:
        X_test = pickle.load(f)

    with open("label_enc.pkl", "rb") as f:
        label_enc = pickle.load(f)

    if model.num_feature() != X_test.shape[1]:
        raise RuntimeError(
            "Model and test feature dimensions do not match."
        )

    print("\nLightGBM loaded successfully.")
    print("Trees:", model.num_trees())
    print("Test samples:", len(X_test))

    # --------------------------------------------------------
    # 7. CONNECT TO BLOCKCHAIN
    # --------------------------------------------------------

    w3 = Web3(
        Web3.HTTPProvider(
            RPC_URL,
            request_kwargs={"timeout": 20}
        )
    )

    w3.middleware_onion.inject(
        ExtraDataToPOAMiddleware,
        layer=0
    )

    if not w3.is_connected():
        raise ConnectionError(
            "Cannot connect to PureChain."
        )

    account_address = Path(
        ".purechain_address"
    ).read_text().strip()

    private_key = Path(
        ".purechain_private_key"
    ).read_text().strip()

    contract_address = Path(
        ".purechain_contract_address"
    ).read_text().strip()

    with open("our_contract_abi.json", "r") as f:
        abi = json.load(f)

    contract = w3.eth.contract(
        address=Web3.to_checksum_address(
            contract_address
        ),
        abi=abi
    )

    threshold = int(
        contract.functions.severityThreshold().call()
    )

    print("\nConnected to PureChain.")
    print("Chain ID:", w3.eth.chain_id)
    print("Contract:", contract_address)
    print("Severity threshold:", threshold)

    # --------------------------------------------------------
    # 8. SELECT A REAL BLOCK-ELIGIBLE TEST SAMPLE
    # --------------------------------------------------------

    # Preparation is outside the latency timer.
    # We need an actual prediction with severity >= threshold.

    selected_index = None

    for idx in range(min(500, len(X_test))):

        probabilities = np.asarray(
            model.predict(X_test[idx:idx + 1])
        )

        prediction_index = int(
            np.argmax(probabilities[0])
        )

        predicted_class = str(
            label_enc.inverse_transform(
                [prediction_index]
            )[0]
        )

        severity = severity_scores.get(
            predicted_class, -1
        )

        if severity >= threshold:
            selected_index = idx
            break

    if selected_index is None:
        raise RuntimeError(
            "No block-eligible sample found "
            "among the first 500 test samples."
        )

    print("\nSelected test sample:", selected_index)
    print("Predicted attack:", predicted_class)
    print("Severity:", severity)

    print("\nIMPORTANT:")
    print("The firewall agent must already be running.")
    print("This experiment sends ONE live blockchain transaction.")
    print("It may temporarily create a Windows Firewall rule.")

    confirmation = input(
        "\nType YES to begin D18: "
    ).strip()

    if confirmation != "YES":
        print("Experiment cancelled.")
        return

    # --------------------------------------------------------
    # 9. START END-TO-END TIMER
    # --------------------------------------------------------

    t_start = time.perf_counter()

    # REAL LightGBM inference

    probabilities = np.asarray(
        model.predict(
            X_test[selected_index:selected_index + 1]
        )
    )

    prediction_index = int(
        np.argmax(probabilities[0])
    )

    predicted_class = str(
        label_enc.inverse_transform(
            [prediction_index]
        )[0]
    )

    confidence = float(
        probabilities[0][prediction_index]
    )

    severity = severity_scores[predicted_class]

    t_detection = time.perf_counter()

    if severity < threshold:
        raise RuntimeError(
            "Prediction does not meet blocking threshold."
        )

    print("\n--- DETECTION ---")
    print("Class:", predicted_class)
    print("Confidence:", round(confidence, 6))
    print("Severity:", severity)
    print(
        "Detection latency (ms):",
        milliseconds(t_start, t_detection)
    )

    # --------------------------------------------------------
    # 10. SEND REAL BLOCKCHAIN TRANSACTION
    # --------------------------------------------------------

    tx_hash_hex = ""
    receipt_status = ""
    block_number = ""

    t_blockchain = None
    t_firewall = None

    result_status = "error"

    try:

        nonce = w3.eth.get_transaction_count(
            account_address,
            "pending"
        )

        threat_id = int(
            time.time() * 1000
        ) % 2_000_000_000

        transaction = contract.functions.logAlert(
            threat_id,
            predicted_class,
            severity,
            ENTITY_HASH
        ).build_transaction({
            "chainId": w3.eth.chain_id,
            "from": account_address,
            "nonce": nonce,
            "gas": 300000,
            "gasPrice": 0
        })

        signed = w3.eth.account.sign_transaction(
            transaction,
            private_key
        )

        tx_hash = w3.eth.send_raw_transaction(
            signed.raw_transaction
        )

        tx_hash_hex = tx_hash.hex()

        print("\n--- BLOCKCHAIN ---")
        print("Transaction:", tx_hash_hex)
        print("Waiting for confirmation...")

        receipt = w3.eth.wait_for_transaction_receipt(
            tx_hash,
            timeout=120
        )

        t_blockchain = time.perf_counter()

        receipt_status = int(receipt.status)
        block_number = int(receipt.blockNumber)

        print("Receipt status:", receipt_status)
        print("Block number:", block_number)

        if receipt_status != 1:
            raise RuntimeError(
                "Blockchain transaction failed."
            )

        # ----------------------------------------------------
        # 11. WAIT FOR ACTUAL FIREWALL ENFORCEMENT
        # ----------------------------------------------------

        print("\n--- FIREWALL ENFORCEMENT ---")
        print("Waiting for verified IP-specific rule...")

        deadline = (
            time.perf_counter() + FIREWALL_TIMEOUT
        )

        while time.perf_counter() < deadline:

            state = get_firewall_rule()

            if firewall_verified(state):

                t_firewall = time.perf_counter()
                result_status = "success"

                print("Firewall enforcement verified.")
                print("Blocked IP:", SOURCE_IP)

                break

            if state is not None:
                raise RuntimeError(
                    "Unexpected firewall rule configuration: "
                    + str(state)
                )

            time.sleep(POLL_CHECK_INTERVAL)

        if t_firewall is None:
            result_status = "firewall_timeout"
            print("Firewall verification timed out.")

    except Exception as exc:

        result_status = (
            f"error: {type(exc).__name__}: {exc}"
        )

        print("Experiment error:", result_status)

    finally:

        # ----------------------------------------------------
        # 12. CLEAN UP TEMPORARY TEST RULE
        # ----------------------------------------------------

        try:
            if get_firewall_rule() is not None:
                remove_test_rule()
                print("\nTemporary firewall rule removed.")
        except Exception as exc:
            print(
                "WARNING: Check firewall cleanup manually:",
                exc
            )

        # ----------------------------------------------------
        # 13. CALCULATE LATENCIES
        # ----------------------------------------------------

        detection_ms = milliseconds(
            t_start,
            t_detection
        )

        blockchain_ms = milliseconds(
            t_detection,
            t_blockchain
        )

        enforcement_ms = milliseconds(
            t_blockchain,
            t_firewall
        )

        total_ms = milliseconds(
            t_start,
            t_firewall
        )

        # ----------------------------------------------------
        # 14. SAVE RESULTS
        # ----------------------------------------------------

        result_row = {
            "Timestamp": datetime.now().isoformat(
                timespec="seconds"
            ),
            "Configuration":
                "Original_LightGBM_Hash_Verified_Firewall",
            "Sample_Index": selected_index,
            "Predicted_Class": predicted_class,
            "Confidence": round(confidence, 6),
            "Severity": severity,
            "Synthetic_Source_IP": SOURCE_IP,
            "Transaction_Hash": tx_hash_hex,
            "Transaction_Status": receipt_status,
            "Block_Number": block_number,
            "Detection_ms": detection_ms,
            "Blockchain_Stage_ms": blockchain_ms,
            "Post_Confirmation_to_Firewall_ms":
                enforcement_ms,
            "Total_End_to_End_ms": total_ms,
            "Result": result_status
        }

        RESULTS_FILE.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        file_exists = (
            RESULTS_FILE.exists()
            and RESULTS_FILE.stat().st_size > 0
        )

        with open(
            RESULTS_FILE,
            "a",
            newline="",
            encoding="utf-8"
        ) as f:

            writer = csv.DictWriter(
                f,
                fieldnames=result_row.keys()
            )

            if not file_exists:
                writer.writeheader()

            writer.writerow(result_row)

        print("\n" + "=" * 65)
        print("D18 EXPERIMENT RESULTS")
        print("=" * 65)

        print("Status:", result_status)
        print("Detection (ms):", detection_ms)
        print("Blockchain stage (ms):", blockchain_ms)
        print(
            "Post-confirmation to firewall (ms):",
            enforcement_ms
        )
        print("TOTAL END-TO-END (ms):", total_ms)

        print("\nSaved to:", RESULTS_FILE)


if __name__ == "__main__":
    main()
