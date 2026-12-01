import json
from azure_adapter import apply_policy, list_rules

policy = {"action": "BLOCK", "source": "203.0.113.45", "direction": "INBOUND",
          "protocol": "ALL", "duration": "24 HOURS", "reason": "HIGH-RISK C2 IOC"}

print("--- 1. dry run ---")
print(json.dumps(apply_policy(policy, dry_run=True), indent=2))

print("--- 2. safety checks (should all be rejected) ---")
for bad in ["10.0.0.5", "127.0.0.1", "evil.example.com"]:
    r = apply_policy({**policy, "source": bad}, dry_run=True)
    print(bad, "->", r["status"], "|", r["detail"])

print("--- 3. real apply ---")
print(json.dumps(apply_policy(policy, dry_run=False), indent=2))

print("--- 4. rules now in the NSG ---")
for r in list_rules():
    print(r)