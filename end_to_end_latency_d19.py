
import argparse
import csv
import json
import pickle
import statistics
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import lightgbm as lgb
import numpy as np
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware


# ============================================================
# D19: REPEATED END-TO-END RESPONSE LATENCY
# 20 trials: LightGBM -> PureChain -> Hash-Verified Firewall
# ============================================================

TRIALS = 20
RPC_URL = "https://purechainnode.com:8547"

MODEL_FILE = Path("lightgbm_model.txt")
TEST_FILE = Path("X_test_scaled.pkl")
ENCODER_FILE = Path("label_enc.pkl")
ABI_FILE = Path("our_contract_abi.json")

MAPPING_FILE = Path("results/trusted_ip_mapping.json")
BACKUP_FILE = Path("results/trusted_ip_mapping_before_d19_run5.json")

RESULTS_FILE = Path("results/end_to_end_latency_d19_run5.csv")
SUMMARY_FILE = Path("results/end_to_end_latency_d19_run5_summary.csv")

# Reserved documentation IP addresses, not real devices.
TEST_IPS = [f"192.0.2.{i}" for i in range(191, 211)]

# Leave the existing agent's polling interval unchanged.
FIREWALL_TIMEOUT_SECONDS = 90
FIREWALL_CHECK_INTERVAL = 0.25
BETWEEN_TRIALS_SECONDS = 6

SEVERITY = {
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
    "Benign_test": 0,
}


def entity_hash_for(ip):
    return Web3.keccak(text=ip)


def hash_hex_for(ip):
    return entity_hash_for(ip).hex().removeprefix("0x")


def rule_name_for(ip):
    return "IoMT_Verified_" + hash_hex_for(ip)[:16]


def elapsed_ms(start, end):
    if start is None or end is None:
        return ""
    return round((end - start) * 1000, 3)


# ============================================================
# PREPARATION: ADD 20 TRUSTED SYNTHETIC IP MAPPINGS
# ============================================================

def prepare():

    MAPPING_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not MAPPING_FILE.exists():
        raise FileNotFoundError(MAPPING_FILE)

    mapping = json.loads(
        MAPPING_FILE.read_text(encoding="utf-8")
    )

    if not BACKUP_FILE.exists():
        BACKUP_FILE.write_text(
            json.dumps(mapping, indent=4),
            encoding="utf-8"
        )

    for ip in TEST_IPS:
        key = hash_hex_for(ip)

        if key in mapping and mapping[key] != ip:
            raise RuntimeError(f"Mapping conflict: {ip}")

        mapping[key] = ip

    MAPPING_FILE.write_text(
        json.dumps(mapping, indent=4),
        encoding="utf-8"
    )

    print("=" * 65)
    print("D19 PREPARATION COMPLETE")
    print("=" * 65)
    print("20 trusted synthetic IP mappings prepared.")
    print("First IP:", TEST_IPS[0])
    print("Last IP :", TEST_IPS[-1])
    print("Mapping :", MAPPING_FILE)
    print("Backup  :", BACKUP_FILE)
    print()
    print("NEXT: Start the hash-verified firewall agent.")
    print("Then run this script with --run.")


# ============================================================
# WINDOWS FIREWALL INSPECTION
# ============================================================

def firewall_state(ip):

    name = rule_name_for(ip)

    ps_script = f"""
    $ErrorActionPreference = 'Stop'

    $r = Get-NetFirewallRule `
        -DisplayName '{name}' `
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
        timeout=20
    )

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())

    output = result.stdout.strip()

    if output == "MISSING":
        return None

    data = json.loads(output)

    addresses = data.get("RemoteAddress", [])

    if isinstance(addresses, str):
        addresses = [addresses]

    return {
        "enabled": str(data["Enabled"]).lower()
                   in ("true", "yes", "1"),
        "direction": str(data["Direction"]).lower(),
        "action": str(data["Action"]).lower(),
        "addresses": [str(x) for x in addresses]
    }


def verified_rule(state, ip):

    return bool(
        state
        and state["enabled"]
        and state["direction"] == "inbound"
        and state["action"] == "block"
        and ip in state["addresses"]
    )


def remove_rule(ip):

    name = rule_name_for(ip)

    result = subprocess.run(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={name}"
        ],
        capture_output=True,
        text=True,
        timeout=20
    )

    return result.returncode == 0


# ============================================================
# LOAD MODEL AND BLOCKCHAIN
# ============================================================

def load_environment():

    model = lgb.Booster(model_file=str(MODEL_FILE))

    with TEST_FILE.open("rb") as f:
        X_test = pickle.load(f)

    with ENCODER_FILE.open("rb") as f:
        encoder = pickle.load(f)

    if model.num_feature() != X_test.shape[1]:
        raise RuntimeError("Model feature mismatch.")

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
        raise ConnectionError("PureChain unavailable.")

    account = Path(
        ".purechain_address"
    ).read_text().strip()

    private_key = Path(
        ".purechain_private_key"
    ).read_text().strip()

    contract_address = Path(
        ".purechain_contract_address"
    ).read_text().strip()

    abi = json.loads(
        ABI_FILE.read_text(encoding="utf-8")
    )

    contract = w3.eth.contract(
        address=Web3.to_checksum_address(contract_address),
        abi=abi
    )

    threshold = int(
        contract.functions.severityThreshold().call()
    )

    return (
        model, X_test, encoder,
        w3, account, private_key,
        contract, threshold
    )


def select_samples(model, X_test, encoder, threshold):

    # Select 20 distinct actual test rows.
    # Their synthetic IPs are assigned independently.
    selected = []

    for index in range(min(len(X_test), 5000)):

        probs = np.asarray(
            model.predict(X_test[index:index + 1])
        )

        class_index = int(np.argmax(probs[0]))

        predicted = str(
            encoder.inverse_transform(
                [class_index]
            )[0]
        )

        if SEVERITY.get(predicted, -1) >= threshold:
            selected.append(index)

        if len(selected) == TRIALS:
            break

    if len(selected) < TRIALS:
        raise RuntimeError(
            "Insufficient block-eligible samples."
        )

    return selected


# ============================================================
# CSV RESULTS
# ============================================================

FIELDS = [
    "Timestamp",
    "Trial",
    "Configuration",
    "Sample_Index",
    "Predicted_Class",
    "Confidence",
    "Severity",
    "Synthetic_Source_IP",
    "Entity_Hash",
    "Transaction_Hash",
    "Transaction_Status",
    "Block_Number",
    "Detection_ms",
    "Blockchain_Stage_ms",
    "Post_Confirmation_to_Firewall_ms",
    "Total_End_to_End_ms",
    "Result",
    "Cleanup_Verified",
]


def save_result(row):

    RESULTS_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    exists = (
        RESULTS_FILE.exists()
        and RESULTS_FILE.stat().st_size > 0
    )

    with RESULTS_FILE.open(
        "a",
        newline="",
        encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=FIELDS
        )

        if not exists:
            writer.writeheader()

        writer.writerow(row)


# ============================================================
# ONE REAL END-TO-END TRIAL
# ============================================================

def run_trial(
    trial_number,
    sample_index,
    ip,
    model,
    X_test,
    encoder,
    w3,
    account,
    private_key,
    contract,
    threshold
):

    row = {field: "" for field in FIELDS}

    row.update({
        "Timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "Trial": trial_number,
        "Configuration":
            "Original_LightGBM_Hash_Verified_Firewall",
        "Sample_Index": sample_index,
        "Synthetic_Source_IP": ip,
        "Entity_Hash": hash_hex_for(ip),
        "Result": "not_started",
        "Cleanup_Verified": False
    })

    print("\n" + "=" * 65)
    print(f"D19 TRIAL {trial_number}/{TRIALS}")
    print("=" * 65)
    print("Synthetic IP:", ip)

    # Preflight: do not alter any existing firewall rule.
    if firewall_state(ip) is not None:
        row["Result"] = "preexisting_firewall_rule"
        save_result(row)
        print("SKIPPED: Existing firewall rule.")
        return row

    # Ensure this entity has not already been blocked on-chain.
    entity_hash = entity_hash_for(ip)

    try:
        already_blocked = bool(
            contract.functions.isBlocked(
                entity_hash
            ).call()
        )
    except Exception as exc:
        row["Result"] = (
            "preflight_blockchain_error: " + str(exc)
        )
        save_result(row)
        return row

    if already_blocked:
        row["Result"] = "preexisting_onchain_block"
        save_result(row)
        print("SKIPPED: Entity already blocked on-chain.")
        return row

    t_start = None
    t_detection = None
    t_blockchain = None
    t_firewall = None
    transaction_sent = False

    try:

        # --------------------------------------------
        # LIGHTGBM DETECTION
        # --------------------------------------------

        t_start = time.perf_counter()

        probs = np.asarray(
            model.predict(
                X_test[
                    sample_index:sample_index + 1
                ]
            )
        )

        class_index = int(np.argmax(probs[0]))

        predicted = str(
            encoder.inverse_transform(
                [class_index]
            )[0]
        )

        confidence = float(
            probs[0][class_index]
        )

        severity = SEVERITY[predicted]

        t_detection = time.perf_counter()

        row["Predicted_Class"] = predicted
        row["Confidence"] = round(confidence, 6)
        row["Severity"] = severity
        row["Detection_ms"] = elapsed_ms(
            t_start, t_detection
        )

        if severity < threshold:
            row["Result"] = "below_threshold"
            return row

        print("Predicted:", predicted)
        print("Severity :", severity)
        print("Detection:", row["Detection_ms"], "ms")

        # --------------------------------------------
        # BLOCKCHAIN TRANSACTION
        # --------------------------------------------

        nonce = w3.eth.get_transaction_count(
            account, "pending"
        )

        threat_id = (
            int(time.time_ns() // 1_000_000)
            % 2_000_000_000
        )

        tx = contract.functions.logAlert(
            threat_id,
            predicted,
            severity,
            entity_hash
        ).build_transaction({
            "chainId": w3.eth.chain_id,
            "from": account,
            "nonce": nonce,
            "gas": 300000,
            "gasPrice": 0
        })

        signed = w3.eth.account.sign_transaction(
            tx, private_key
        )

        tx_hash = w3.eth.send_raw_transaction(
            signed.raw_transaction
        )

        transaction_sent = True

        row["Transaction_Hash"] = tx_hash.hex()

        receipt = w3.eth.wait_for_transaction_receipt(
            tx_hash,
            timeout=120
        )

        t_blockchain = time.perf_counter()

        row["Transaction_Status"] = int(
            receipt.status
        )

        row["Block_Number"] = int(
            receipt.blockNumber
        )

        row["Blockchain_Stage_ms"] = elapsed_ms(
            t_detection, t_blockchain
        )

        print(
            "Blockchain:",
            row["Blockchain_Stage_ms"],
            "ms"
        )

        if receipt.status != 1:
            row["Result"] = "transaction_failed"
            return row

        # --------------------------------------------
        # FIREWALL ENFORCEMENT
        # --------------------------------------------

        deadline = (
            time.perf_counter()
            + FIREWALL_TIMEOUT_SECONDS
        )

        while time.perf_counter() < deadline:

            state = firewall_state(ip)

            if verified_rule(state, ip):

                t_firewall = time.perf_counter()

                row["Post_Confirmation_to_Firewall_ms"] = (
                    elapsed_ms(
                        t_blockchain,
                        t_firewall
                    )
                )

                row["Total_End_to_End_ms"] = elapsed_ms(
                    t_start, t_firewall
                )

                row["Result"] = "success"

                print("Firewall verified:", ip)
                print(
                    "End-to-end:",
                    row["Total_End_to_End_ms"],
                    "ms"
                )

                break

            if state is not None:
                row["Result"] = (
                    "incorrect_firewall_rule"
                )
                break

            time.sleep(FIREWALL_CHECK_INTERVAL)

        if row["Result"] == "not_started":
            row["Result"] = "firewall_timeout"

        return row

    except Exception as exc:

        row["Result"] = (
            f"error: {type(exc).__name__}: {exc}"
        )

        print("ERROR:", row["Result"])

        return row

    finally:

        # Allow the agent to finish any in-flight
        # action before checking and cleaning up.
        if transaction_sent:
            time.sleep(1)

        try:
            state = firewall_state(ip)

            if state is not None:

                # Delete only a correctly configured
                # D19 test rule.
                if verified_rule(state, ip):
                    remove_rule(ip)

                    row["Cleanup_Verified"] = (
                        firewall_state(ip) is None
                    )
                else:
                    print(
                        "WARNING: Unexpected rule "
                        "configuration; not deleting."
                    )

            else:
                row["Cleanup_Verified"] = True

        except Exception as exc:
            print("Cleanup warning:", exc)

        save_result(row)

        print("Result:", row["Result"])
        print(
            "Cleanup verified:",
            row["Cleanup_Verified"]
        )


# ============================================================
# SUMMARY STATISTICS
# ============================================================

def percentile_95(values):

    ordered = sorted(values)

    if not ordered:
        return ""

    position = 0.95 * (len(ordered) - 1)

    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)

    weight = position - lower

    return (
        ordered[lower] * (1 - weight)
        + ordered[upper] * weight
    )


def summarize(rows):

    metrics = [
        "Detection_ms",
        "Blockchain_Stage_ms",
        "Post_Confirmation_to_Firewall_ms",
        "Total_End_to_End_ms"
    ]

    successful = [
        row for row in rows
        if row["Result"] == "success"
    ]

    success_rate = (
        len(successful) / len(rows) * 100
        if rows else 0
    )

    summary_rows = []

    for metric in metrics:

        values = [
            float(row[metric])
            for row in successful
            if row[metric] != ""
        ]

        if values:

            summary_rows.append({
                "Metric": metric,
                "N": len(values),
                "Mean_ms": round(
                    statistics.mean(values), 3
                ),
                "Median_ms": round(
                    statistics.median(values), 3
                ),
                "P95_ms": round(
                    percentile_95(values), 3
                ),
                "Std_ms": round(
                    statistics.stdev(values), 3
                ) if len(values) > 1 else 0,
                "Min_ms": round(min(values), 3),
                "Max_ms": round(max(values), 3),
                "Success_Rate_Percent": round(
                    success_rate, 2
                )
            })

    SUMMARY_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    if summary_rows:

        with SUMMARY_FILE.open(
            "w",
            newline="",
            encoding="utf-8"
        ) as f:

            writer = csv.DictWriter(
                f,
                fieldnames=summary_rows[0].keys()
            )

            writer.writeheader()
            writer.writerows(summary_rows)

    print("\n" + "=" * 65)
    print("D19 SUMMARY")
    print("=" * 65)

    print("Total trials:", len(rows))
    print("Successful trials:", len(successful))
    print("Success rate:", round(success_rate, 2), "%")

    for row in summary_rows:

        print("\n", row["Metric"])
        print("Mean  :", row["Mean_ms"], "ms")
        print("Median:", row["Median_ms"], "ms")
        print("P95   :", row["P95_ms"], "ms")
        print("Std   :", row["Std_ms"], "ms")

    print("\nIndividual results:", RESULTS_FILE)
    print("Summary statistics:", SUMMARY_FILE)


# ============================================================
# RUN 20 TRIALS
# ============================================================

def run_experiment():

    mapping = json.loads(
        MAPPING_FILE.read_text(encoding="utf-8")
    )

    for ip in TEST_IPS:

        key = hash_hex_for(ip)

        if mapping.get(key) != ip:
            raise RuntimeError(
                f"Trusted mapping missing: {ip}. "
                "Run --prepare first."
            )

    (
        model, X_test, encoder,
        w3, account, private_key,
        contract, threshold
    ) = load_environment()

    selected = select_samples(
        model, X_test, encoder, threshold
    )

    print("=" * 65)
    print("D19: 20 REPEATED END-TO-END TRIALS")
    print("=" * 65)

    print("Model: Original LightGBM")
    print("Blockchain: PureChain")
    print("Enforcement: Hash-Verified Firewall")
    print("Trials:", TRIALS)
    print("Threshold:", threshold)
    print("Agent polling interval: 5 seconds")

    print("\nIMPORTANT:")
    print("Start the firewall agent BEFORE running D19.")
    print("Each trial sends a live blockchain transaction.")
    print("Blockchain records persist after the experiment.")
    print("Do not run another D19 process simultaneously.")

    if RESULTS_FILE.exists() and RESULTS_FILE.stat().st_size:
        raise RuntimeError(
            "D19 results file already exists. "
            "Preserve it; do not accidentally append "
            "a second 20-trial batch."
        )

    confirmation = input(
        "\nType YES to run 20 trials: "
    ).strip()

    if confirmation != "YES":
        print("Experiment cancelled.")
        return

    rows = []

    for index, (sample_index, ip) in enumerate(
        zip(selected, TEST_IPS),
        start=1
    ):

        row = run_trial(
            index,
            sample_index,
            ip,
            model,
            X_test,
            encoder,
            w3,
            account,
            private_key,
            contract,
            threshold
        )

        rows.append(row)

        if index < TRIALS:
            time.sleep(BETWEEN_TRIALS_SECONDS)

    summarize(rows)


# ============================================================
# COMMAND-LINE ENTRY POINT
# ============================================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--prepare",
        action="store_true",
        help="Prepare 20 trusted synthetic IP mappings"
    )

    parser.add_argument(
        "--run",
        action="store_true",
        help="Execute 20 live end-to-end trials"
    )

    args = parser.parse_args()

    if args.prepare == args.run:
        parser.error(
            "Choose exactly one: --prepare or --run"
        )

    if args.prepare:
        prepare()

    if args.run:
        run_experiment()


if __name__ == "__main__":
    main()
