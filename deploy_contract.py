import json
import solcx
from web3 import Web3

RPC_URL = "https://purechainnode.com:8547"
CHAIN_ID = 900520900520

w3 = Web3(Web3.HTTPProvider(RPC_URL))
if not w3.is_connected():
    raise RuntimeError("Could not connect to PureChain")

print("Connected to PureChain")

account = open(".purechain_address").read().strip()
private_key = open(".purechain_private_key").read().strip()

print("Deployer:", account)

solcx.set_solc_version("0.8.20")
source = open("smart_contract.sol").read()

compiled = solcx.compile_source(
    source,
    output_values=["abi", "bin"]
)

contract_interface = list(compiled.values())[0]
abi = contract_interface["abi"]
bytecode = contract_interface["bin"]

print("Contract compiled successfully")

Contract = w3.eth.contract(abi=abi, bytecode=bytecode)

nonce = w3.eth.get_transaction_count(account)

transaction = Contract.constructor(7).build_transaction({
    "chainId": CHAIN_ID,
    "from": account,
    "nonce": nonce,
    "gas": 1000000,
    "gasPrice": 0
})

signed = w3.eth.account.sign_transaction(
    transaction,
    private_key
)

tx_hash = w3.eth.send_raw_transaction(
    signed.raw_transaction
)

print("Deployment transaction:", tx_hash.hex())
print("Waiting for confirmation...")

receipt = w3.eth.wait_for_transaction_receipt(
    tx_hash,
    timeout=120
)

print("Status:", receipt.status)
print("Block:", receipt.blockNumber)
print("Contract address:", receipt.contractAddress)

if receipt.status != 1:
    raise RuntimeError("Contract deployment failed")

open(".purechain_contract_address", "w").write(receipt.contractAddress)

with open("our_contract_abi.json", "w") as f:
    json.dump(abi, f, indent=2)

print("Contract address saved.")
print("ABI saved.")
print("Deployment successful.")
