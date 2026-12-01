import json, time
from azure_adapter import apply_policy, list_rules, expire_rules

base = {"action": "BLOCK", "direction": "INBOUND", "protocol": "ALL",
        "reason": "TEST"}

print("--- 1. duplicate (same policy as before) ---")
r = apply_policy({**base, "source": "203.0.113.45", "duration": "24 HOURS"}, dry_run=False)
print(r["status"], "|", r["detail"])

print("--- 2. rollback test (forced verify failure) ---")
r = apply_policy({**base, "source": "203.0.113.99", "duration": "24 HOURS"},
                 dry_run=False, fail_verify=True)
print(r["status"], "|", r["detail"])
print("rules now:", [x["name"] for x in list_rules()])

print("--- 3. expiry test (rule lives ~36 seconds) ---")
r = apply_policy({**base, "source": "203.0.113.77", "duration": 0.01}, dry_run=False)
print(r["status"], "|", r["detail"])
print("rules now:", [x["name"] for x in list_rules()])
print("waiting 45 seconds...")
time.sleep(45)
print("deleted by expiry:", expire_rules())
print("rules now:", [x["name"] for x in list_rules()])