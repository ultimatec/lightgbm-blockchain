import json
from web3 import Web3

RPC_URL = "https://purechainnode.com:8547"
CHAIN_ID = 900520900520

w3 = Web3(Web3.HTTPProvider(RPC_URL))

account = open(".purechain_address").read().strip()
private_key = open(".purechain_private_key").read().strip()
contract_address = open(".purechain_contract_address").read().strip()

with open("our_contract_abi.json", "r") as f:
    abi = json.load(f)

contract = w3.eth.contract(
    address=Web3.to_checksum_address(contract_address),
    abi=abi
)

# TEST CASE 1: BENIGN TRAFFIC
# source_ip = "192.0.2.140"
# threat_id = 300
# threat_type = "Benign_test"
# severity = 0

# TEST CASE 2: LOW-SEVERITY ATTACK
source_ip = "192.0.2.200"
threat_id = 303
threat_type = "Low_Severity_Test"
severity = 6

# TEST CASE 3: HIGH-SEVERITY ATTACK
# source_ip = "192.168.250.251"
# threat_id = 302
# threat_type = "Test-DDoS"
# severity = 10

threshold = contract.functions.severityThreshold().call()

entity_hash = Web3.keccak(text=source_ip)

print("\n--- ALERT INFORMATION ---")
print("Source IP:", source_ip)
print("Threat ID:", threat_id)
print("Threat type:", threat_type)
print("Severity:", severity)
print("Contract threshold:", threshold)
print("Entity hash:", entity_hash.hex())

previously_blocked = contract.functions.isBlocked(
    entity_hash
).call()

print("Previously blocked:", previously_blocked)

# Submit alert regardless of severity
nonce = w3.eth.get_transaction_count(account, "pending")

tx = contract.functions.logAlert(
    threat_id,
    threat_type,
    severity,
    entity_hash
).build_transaction({
    "chainId": CHAIN_ID,
    "from": account,
    "nonce": nonce,
    "gas": 300000,
    "gasPrice": 0
})

signed = w3.eth.account.sign_transaction(tx, private_key)
tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)

print("\n--- BLOCKCHAIN TRANSACTION ---")
print("Transaction hash:", tx_hash.hex())
print("Waiting for confirmation...")

receipt = w3.eth.wait_for_transaction_receipt(
    tx_hash, timeout=120
)

print("Transaction status:", receipt.status)
print("Block number:", receipt.blockNumber)

if receipt.status != 1:
    raise RuntimeError("Blockchain transaction failed.")

# Read the smart contract state
blocked = contract.functions.isBlocked(
    entity_hash
).call(block_identifier=receipt.blockNumber)

print("\n--- SMART CONTRACT RESULT ---")
print("Entity blocked:", blocked)

if not blocked:
    print("Decision: NO_BLOCK")
    print("Firewall blocking not authorized.")
elif previously_blocked:
    print("Entity was already blocked before this alert.")
    print("Check firewall agent for current alert response.")
else:
    print("Decision: BLOCK")
    print("Check firewall agent for enforcement.")

print("\nTEST COMPLETED")