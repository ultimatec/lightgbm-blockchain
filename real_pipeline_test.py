
import json
import pickle
import numpy as np
import lightgbm as lgb
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
import csv
import os
from datetime import datetime

# ============================================================
# AUTOMATIC LIGHTGBM -> BLOCKCHAIN -> FIREWALL PIPELINE
# CICIoMT2024 saved test sample
# ============================================================

MARGIN_THRESHOLD = 0.70
RPC_URL = "https://purechainnode.com:8547"

# ============================================================
# 1. Load saved model and test data
# ============================================================

model = lgb.Booster(model_file="lightgbm_model.txt")

with open("X_test_scaled.pkl", "rb") as f:
    X_test = pickle.load(f)

with open("label_enc.pkl", "rb") as f:
    label_enc = pickle.load(f)

print("=" * 65)
print("AUTOMATIC ML -> BLOCKCHAIN -> FIREWALL PIPELINE")
print("=" * 65)

print(f"LightGBM trees    : {model.num_trees()}")
print(f"Model features    : {model.num_feature()}")
print(f"Test-set shape    : {X_test.shape}")
print(f"Number of classes : {len(label_enc.classes_)}")

# ============================================================
# 2. Severity mapping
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
# 3. Select random saved test sample
# ============================================================

SAMPLE_INDEX = np.random.randint(0, len(X_test))

sample = X_test[SAMPLE_INDEX:SAMPLE_INDEX + 1]

# ============================================================
# 4. LightGBM prediction and uncertainty
# ============================================================

pred_prob = np.asarray(model.predict(sample))

pred_idx = int(np.argmax(pred_prob, axis=1)[0])

confidence = float(pred_prob[0][pred_idx])

sorted_probs = np.sort(pred_prob[0])[::-1]

prediction_margin = float(
    sorted_probs[0] - sorted_probs[1]
)

predicted_class = label_enc.inverse_transform(
    [pred_idx]
)[0]

if predicted_class not in severity_scores:
    raise ValueError(
        f"No severity mapping for: {predicted_class}"
    )

severity = severity_scores[predicted_class]

print("\n--- ML DETECTION ---")
print(f"Sample index      : {SAMPLE_INDEX}")
print(f"Predicted class   : {predicted_class}")
print(f"Confidence        : {confidence:.6f}")
print(f"Prediction margin : {prediction_margin:.6f}")
print(f"Assigned severity : {severity}")

# ============================================================
# 5. Generate synthetic source IP
# ============================================================

source_ip = f"192.168.250.{(SAMPLE_INDEX % 250) + 1}"

entity_hash = Web3.keccak(text=source_ip)

print("\n--- ENTITY INFORMATION ---")
print(f"Source IP         : {source_ip}")
print(f"Entity hash       : {entity_hash.hex()}")

# ============================================================
# 6. Connect to PureChain
# ============================================================

w3 = Web3(Web3.HTTPProvider(RPC_URL))

w3.middleware_onion.inject(
    ExtraDataToPOAMiddleware,
    layer=0
)

if not w3.is_connected():
    raise ConnectionError("Could not connect to PureChain.")

print("\n--- BLOCKCHAIN CONNECTION ---")
print(f"Connected         : {w3.is_connected()}")
print(f"Chain ID          : {w3.eth.chain_id}")

# ============================================================
# 7. Load account and smart contract
# ============================================================

account = open(".purechain_address").read().strip()

private_key = open(
    ".purechain_private_key"
).read().strip()

contract_address = open(
    ".purechain_contract_address"
).read().strip()

with open("our_contract_abi.json", "r") as f:
    abi = json.load(f)

contract = w3.eth.contract(
    address=Web3.to_checksum_address(contract_address),
    abi=abi
)

threshold = contract.functions.severityThreshold().call()

print(f"Contract          : {contract_address}")
print(f"Severity threshold: {threshold}")
print(f"Margin threshold  : {MARGIN_THRESHOLD}")

# ============================================================
# 8. Automatic response decision
# ============================================================

severity_eligible = severity >= threshold
margin_eligible = prediction_margin >= MARGIN_THRESHOLD

if not severity_eligible:
    decision = "NO_ACTION"
    reason = "Severity below contract threshold"

elif not margin_eligible:
    decision = "NO_ACTION"
    reason = "Prediction margin below uncertainty threshold"

else:
    decision = "SUBMIT_TO_BLOCKCHAIN"
    reason = "High severity and sufficient prediction margin"

print("\n--- AUTOMATIC RESPONSE DECISION ---")
print(f"Severity eligible : {severity_eligible}")
print(f"Margin eligible   : {margin_eligible}")
print(f"Decision          : {decision}")
print(f"Reason            : {reason}")

# ============================================================
# 9. Initialize result fields
# ============================================================

threat_id = 200000 + SAMPLE_INDEX

tx_hash_text = ""
transaction_status = ""
block_number = ""
blocked = False

# ============================================================
# 10. Blockchain submission ONLY for eligible predictions
# ============================================================

if decision == "SUBMIT_TO_BLOCKCHAIN":

    nonce = w3.eth.get_transaction_count(
        account,
        "pending"
    )

    tx = contract.functions.logAlert(
        threat_id,
        predicted_class,
        severity,
        entity_hash
    ).build_transaction({
        "chainId": w3.eth.chain_id,
        "from": account,
        "nonce": nonce,
        "gas": 300000,
        "gasPrice": 0
    })

    signed_tx = w3.eth.account.sign_transaction(
        tx,
        private_key
    )

    tx_hash = w3.eth.send_raw_transaction(
        signed_tx.raw_transaction
    )

    tx_hash_text = tx_hash.hex()

    print("\n--- BLOCKCHAIN TRANSACTION ---")
    print(f"Threat ID         : {threat_id}")
    print(f"Threat type       : {predicted_class}")
    print(f"Severity          : {severity}")
    print(f"Transaction hash  : {tx_hash_text}")
    print("Waiting for confirmation...")

    receipt = w3.eth.wait_for_transaction_receipt(
        tx_hash,
        timeout=120
    )

    transaction_status = receipt.status
    block_number = receipt.blockNumber

    print(f"Transaction status: {transaction_status}")
    print(f"Block number      : {block_number}")

    if transaction_status == 1:
        blocked = contract.functions.isBlocked(
            entity_hash
        ).call()

        print("\n--- CONTRACT DECISION ---")
        print(f"Entity blocked    : {blocked}")

        if blocked:
            print(
                "Blockchain authorized blocking. "
                "Check firewall agent for enforcement."
            )
        else:
            print(
                "Contract has not marked this entity blocked."
            )

    else:
        print(
            "Transaction failed. "
            "No successful authorization confirmed."
        )

else:
    print("\n--- NO ACTION ---")
    print("No blockchain transaction submitted.")
    print("No new firewall block requested.")

# ============================================================
# 11. Save experiment result
# ============================================================

os.makedirs("results", exist_ok=True)

results_file = "results/pipeline_experiment_results.csv"

result_row = {
    "Timestamp": datetime.now().isoformat(timespec="seconds"),
    "Sample_Index": SAMPLE_INDEX,
    "Threat_ID": threat_id,
    "Predicted_Class": predicted_class,
    "Confidence": confidence,
    "Severity": severity,
    "Source_IP": source_ip,
    "Entity_Hash": entity_hash.hex(),
    "Contract_Threshold": threshold,
    "Transaction_Hash": tx_hash_text,
    "Transaction_Status": transaction_status,
    "Block_Number": block_number,
    "Contract_Blocked": blocked
}

# Preserve existing CSV columns and previous rows.
file_exists = (
    os.path.exists(results_file)
    and os.path.getsize(results_file) > 0
)

if file_exists:
    with open(
        results_file,
        "r",
        newline="",
        encoding="utf-8"
    ) as f:
        reader = csv.DictReader(f)
        existing_fields = reader.fieldnames or []
        existing_rows = list(reader)

    fieldnames = list(existing_fields)

    for field in result_row:
        if field not in fieldnames:
            fieldnames.append(field)

    with open(
        results_file,
        "w",
        newline="",
        encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=fieldnames
        )
        writer.writeheader()
        writer.writerows(existing_rows)
        writer.writerow(result_row)

else:
    with open(
        results_file,
        "w",
        newline="",
        encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=result_row.keys()
        )
        writer.writeheader()
        writer.writerow(result_row)

# ============================================================
# 12. Final summary
# ============================================================

print("\n" + "=" * 65)
print("PIPELINE TEST COMPLETED")
print("=" * 65)

print(f"Sample index      : {SAMPLE_INDEX}")
print(f"Prediction        : {predicted_class}")
print(f"Confidence        : {confidence:.6f}")
print(f"Prediction margin : {prediction_margin:.6f}")
print(f"Severity          : {severity}")
print(f"Source IP         : {source_ip}")
print(f"Decision          : {decision}")
print(f"Contract blocked  : {blocked}")
print(f"Result saved      : {results_file}")

if decision == "SUBMIT_TO_BLOCKCHAIN" and blocked:
    print(
        "\nCheck the firewall-agent terminal to confirm "
        "whether the Windows Firewall rule was created."
    )
