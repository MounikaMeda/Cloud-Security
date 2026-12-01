from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional, Union
from azure_adapter import apply_policy, list_rules, expire_rules

app = FastAPI(title="Azure adapter")

class Policy(BaseModel):
    action: str
    source: str
    direction: str = "INBOUND"
    protocol: str = "ALL"
    duration: Union[str, float] = "24 HOURS"
    reason: str = ""
    ioc_id: Optional[str] = None
    detected_at: Optional[str] = None

@app.post("/enforce/azure")
def enforce(policy: Policy, dry_run: bool = False):
    return apply_policy(policy.model_dump(), dry_run=dry_run)

@app.post("/expire/azure")
def expire():
    return {"deleted": expire_rules()}

@app.get("/azure/rules")
def rules():
    return list_rules()