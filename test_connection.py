import os
from dotenv import load_dotenv
from azure.identity import ClientSecretCredential
from azure.mgmt.network import NetworkManagementClient

load_dotenv()

cred = ClientSecretCredential(
    tenant_id=os.environ["AZURE_TENANT_ID"],
    client_id=os.environ["AZURE_CLIENT_ID"],
    client_secret=os.environ["AZURE_CLIENT_SECRET"],
)
client = NetworkManagementClient(cred, os.environ["AZURE_SUBSCRIPTION_ID"])

nsg = client.network_security_groups.get(
    os.environ["AZURE_RESOURCE_GROUP"], os.environ["AZURE_NSG_NAME"]
)
print("Connected. NSG:", nsg.name, "| Region:", nsg.location)
print("Existing custom rules:", len(nsg.security_rules or []))