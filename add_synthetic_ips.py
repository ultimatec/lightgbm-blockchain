
import json
from web3 import Web3

path = "results/trusted_ip_mapping.json"

with open(path, "r") as f:
    mapping = json.load(f)

for i in range(1, 251):
    ip = f"192.168.250.{i}"
    ip_hash = Web3.keccak(text=ip).hex()
    mapping[ip_hash] = ip

with open(path, "w") as f:
    json.dump(mapping, f, indent=2)

print("Total mapped IPs:", len(mapping))
print("Synthetic IPs added: 250")
