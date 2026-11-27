from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware
import subprocess

RPC = "https://purechainnode.com:8547"
CONTRACT = "0xC7f20054e3E29f781D5c318Db1bbaa981288dF25"
BLOCK = 932306
THRESHOLD = 7

w3 = Web3(Web3.HTTPProvider(RPC))
w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)

abi = [
    {
        "anonymous": False,
        "inputs": [
            {"indexed": False, "name": "threatId", "type": "uint256"},
            {"indexed": False, "name": "threatType", "type": "string"},
            {"indexed": False, "name": "severity", "type": "uint256"}
        ],
        "name": "AlertLogged",
        "type": "event"
    },
    {
        "inputs": [
            {"name": "threatId", "type": "uint256"},
            {"name": "threatType", "type": "string"},
            {"name": "severity", "type": "uint256"},
            {"name": "entityHash", "type": "bytes32"}
        ],
        "name": "logAlert",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function"
    }
]

contract = w3.eth.contract(
    address=Web3.to_checksum_address(CONTRACT),
    abi=abi
)

events = contract.events.AlertLogged.get_logs(
    from_block=BLOCK,
    to_block=BLOCK
)

event = events[0]

threat_id = event["args"]["threatId"]
threat_type = event["args"]["threatType"]
severity = event["args"]["severity"]

print("Threat ID:", threat_id)
print("Threat type:", threat_type)
print("Severity:", severity)

if severity >= THRESHOLD:

    tx = w3.eth.get_transaction(event["transactionHash"])
    _, args = contract.decode_function_input(tx["input"])

    entity_hash = args["entityHash"].hex()
    rule_name = f"Block_{entity_hash[:16]}"

    print("Entity hash:", entity_hash)
    print("Decision: BLOCK")
    print("Creating firewall rule:", rule_name)

    result = subprocess.run([
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        "remoteip=any",
        "enable=yes"
    ], capture_output=True, text=True)

    print("Firewall output:", result.stdout.strip())

else:
    print("Decision: NO BLOCK")