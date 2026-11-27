
import ctypes
import json
import time
import subprocess
from pathlib import Path

import numpy as np
import pandas as pd
from web3 import Web3

# Step D17: Controlled Windows Firewall Enforcement Benchmark
# Run in Administrator PowerShell.

if not ctypes.windll.shell32.IsUserAnAdmin():
    raise PermissionError("Administrator PowerShell is required.")

repetitions_d17 = 10
test_ip_d17 = "192.0.2.123"
expected_hash_d17 = Web3.keccak(text=test_ip_d17).hex()

results_d17 = []


def run_command(command):
    return subprocess.run(
        command,
        capture_output=True,
        text=True
    )


def verify_firewall_rule(rule_name, expected_ip):
    ps_script = (
        f"$r = Get-NetFirewallRule -DisplayName '{rule_name}' "
        "-ErrorAction Stop; "
        "$a = $r | Get-NetFirewallAddressFilter; "
        "[PSCustomObject]@{ "
        "Enabled=[string]$r.Enabled; "
        "Direction=[string]$r.Direction; "
        "Action=[string]$r.Action; "
        "RemoteAddress=[string]($a.RemoteAddress -join ',') "
        "} | ConvertTo-Json -Compress"
    )

    check = run_command([
        "powershell.exe",
        "-NoProfile",
        "-Command",
        ps_script
    ])

    if check.returncode != 0:
        return False, check.stderr.strip()

    try:
        details = json.loads(check.stdout.strip())

        enabled = str(details["Enabled"]).strip().lower()
        direction = str(details["Direction"]).strip().lower()
        action = str(details["Action"]).strip().lower()
        remote_ip = str(details["RemoteAddress"]).strip().lower()

        verified = (
            enabled in ("true", "1")
            and direction in ("inbound", "1")
            and action in ("block", "4")
            and remote_ip == expected_ip.lower()
        )

        return verified, "" if verified else str(details)

    except Exception as exc:
        return False, f"{exc}; output={check.stdout.strip()}"


for approach in ["Original", "Hash-Verified"]:
    print(f"\nTesting {approach} approach...")

    for i in range(repetitions_d17):
        rule_name = f"IoMT_D17_{approach.replace('-', '_')}_{i}"
        remote_ip = "any" if approach == "Original" else test_ip_d17

        # Remove leftover rules from previous interrupted tests.
        run_command([
            "netsh", "advfirewall", "firewall",
            "delete", "rule", f"name={rule_name}"
        ])

        verified = False
        latency_ms = float("nan")
        error = ""

        try:
            start = time.perf_counter()

            if approach == "Hash-Verified":
                calculated_hash = Web3.keccak(text=test_ip_d17).hex()

                if calculated_hash != expected_hash_d17:
                    raise ValueError("IP hash verification failed")

            result = run_command([
                "netsh", "advfirewall", "firewall",
                "add", "rule",
                f"name={rule_name}",
                "dir=in",
                "action=block",
                f"remoteip={remote_ip}",
                "enable=yes"
            ])

            latency_ms = (time.perf_counter() - start) * 1000

            if result.returncode != 0:
                error = result.stderr.strip() or result.stdout.strip()
            else:
                verified, error = verify_firewall_rule(
                    rule_name, remote_ip
                )

        except Exception as exc:
            error = str(exc)

        finally:
            cleanup = run_command([
                "netsh", "advfirewall", "firewall",
                "delete", "rule", f"name={rule_name}"
            ])

            if cleanup.returncode != 0:
                print(f"WARNING: Cleanup failed for {rule_name}")

        results_d17.append({
            "Approach": approach,
            "Run": i + 1,
            "Latency_ms": round(latency_ms, 3),
            "Success": verified,
            "Error": error
        })

        print(
            f"Run {i + 1}: "
            f"{latency_ms:.2f} ms | "
            f"Verified: {verified}"
        )

        if error:
            print("Details:", error)


df_d17 = pd.DataFrame(results_d17)

Path("results").mkdir(exist_ok=True)

df_d17.to_csv(
    "results/firewall_latency_d17.csv",
    index=False
)

summary_d17 = df_d17.groupby("Approach").agg(
    Runs=("Run", "count"),
    Success_Rate=("Success", "mean"),
    Mean_ms=("Latency_ms", "mean"),
    Median_ms=("Latency_ms", "median"),
    P95_ms=("Latency_ms", lambda x: np.nanpercentile(x, 95))
).round(3)

summary_d17["Success_Rate"] *= 100

print("\n=== STEP D17: FIREWALL BENCHMARK RESULTS ===")
print(summary_d17.to_string())

print("\nSaved: results/firewall_latency_d17.csv")
