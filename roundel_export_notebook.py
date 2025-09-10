# Databricks notebook source
# Step 1: Import libraries
import base64
import json
import time
import uuid
import requests
import re
import pandas as pd
from datetime import datetime, timedelta
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

# COMMAND ----------
# Widgets for run-time date overrides
dbutils.widgets.text("EVENT_START_DATE", "")
dbutils.widgets.text("EVENT_END_DATE", "")

# COMMAND ----------
# Date parameters (modify as needed)
CAMP_START_DATE = "2025-01-01"  # Format: YYYY-MM-DD
CAMP_END_DATE = "2025-07-31"    # Format: YYYY-MM-DD

# read widget values if provided (fall back to hardcoded test values)
EVENT_START_DATE = dbutils.widgets.get("EVENT_START_DATE") or "2025-07-01"
EVENT_END_DATE = dbutils.widgets.get("EVENT_END_DATE") or "2025-07-31"

# COMMAND ----------
# Environment and email settings
ENV = "prod"  # Change to "dev" for development
EMAIL_RECIPIENTS = ["mahitchirayan.ar@pg.com","halzonov.g@pg.com"]  # Add multiple emails as needed

# COMMAND ----------
# Fetch Account IDs to process (modify as required)
ACCOUNT_IDS = ["626429496758190080"]

# Table configuration
TABLE_NAME = "SEARCH_ACTIVITY"
VIEW_NAME = "SEARCH_ACTIVITY"
REPORT_SUB_TYPE = "SEARCH_ACTIVITY"
REPORTING_TYPE = "PACING_PERFORMANCE"

print(f"Configuration loaded:")
print(f"- Processing {len(ACCOUNT_IDS)} account(s)")
print(f"- Date range: {EVENT_START_DATE} to {EVENT_END_DATE}")
print(f"- Environment: {ENV}")
print(f"- Table: {TABLE_NAME}")

# COMMAND ----------
# DBTITLE 1,Fetch Credentials from Key vault
env = ENV

api_key = dbutils.secrets.get(scope="data-drop", key="roundel-kiosk-api-key")
client_id = dbutils.secrets.get(scope="data-drop", key="roundel-kiosk-client-id")
client_secret = dbutils.secrets.get(scope="data-drop", key="roundel-kiosk-client-secret")
nuid_username = dbutils.secrets.get(scope="data-drop", key="roundel-kiosk-nuid-username")
private_key_pem = dbutils.secrets.get(scope="data-drop", key="roundel-kiosk-rsa-key")
storage_account_key = dbutils.secrets.get(scope="data-drop", key="ak-blobcdhlaunchpadna38dv")

print(f"Credentials loaded for {env}")

# COMMAND ----------
# DBTITLE 1,Generate JWT and Bearer Token
def generate_jwt_token():
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode('utf-8'),
        password=None
    )
    current_time = int(time.time())
    random_uuid = uuid.uuid4().hex.lower()
    unique_n = f"{current_time}{random_uuid}"
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {"v": "2.0", "t": current_time, "n": unique_n}
    def b64url_encode(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode().rstrip("=")
    encoded_header = b64url_encode(json.dumps(header).encode())
    encoded_payload = b64url_encode(json.dumps(payload).encode())
    jwt_unsigned = f"{encoded_header}.{encoded_payload}"
    signature = private_key.sign(
        jwt_unsigned.encode(),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    encoded_signature = b64url_encode(signature)
    return f"{jwt_unsigned}.{encoded_signature}"

def get_bearer_token():
    token_url = {
        "dev": "https://oauth.iam.perf.target.com/auth/oauth/v2/token2",
        "prod": "https://oauth.iam.target.com/auth/oauth/v2/token2"
    }[env]
    cache_path = f"/mnt/blob/lp/data/roundel_kiosk_downloads/target_{env}_bearer_token.json"
    def load_cached_token():
        try:
            dbutils.fs.ls(cache_path)
            cached_content = dbutils.fs.head(cache_path, 4096)
            return json.loads(cached_content)
        except Exception:
            return None
    def save_token_to_cache(token_data):
        token_json = json.dumps(token_data)
        dbutils.fs.put(cache_path, token_json, overwrite=True)
        print(f"Bearer token cached at: {cache_path}")
    def is_token_valid(token_cache):
        expiry_time = token_cache.get("expiry_time", 0)
        current_time = int(time.time())
        return current_time < expiry_time
    def get_new_bearer_token():
        jwt_token = generate_jwt_token()
        auth_string = f"{client_id}:{client_secret}"
        auth_b64 = base64.b64encode(auth_string.encode()).decode()
        headers = {
            "x-api-key": api_key,
            "Authorization": f"Basic {auth_b64}",
            "Content-Type": "application/x-www-form-urlencoded"
        }
        body = {
            "grant_type": "password",
            "username": nuid_username,
            "password": jwt_token,
            "scope": "profile email openid"
        }
        response = requests.post(token_url, headers=headers, data=body)
        if response.status_code == 200:
            bearer_token_data = response.json()
            bearer_token = bearer_token_data.get("access_token")
            expires_in = bearer_token_data.get("expires_in", 259200)
            expiry_time = int(time.time()) + expires_in - 60
            print(f"New bearer token received. Expires in {expires_in // 3600} hours.")
            return {
                "access_token": bearer_token,
                "expiry_time": expiry_time
            }
        else:
            raise Exception(f"Failed to get bearer token: HTTP {response.status_code} - {response.text}")
    token_cache = load_cached_token()
    if token_cache and is_token_valid(token_cache):
        bearer_token = token_cache["access_token"]
        print("Using cached bearer token.")
    else:
        token_cache = get_new_bearer_token()
        save_token_to_cache(token_cache)
        bearer_token = token_cache["access_token"]
    return bearer_token

bearer_token = get_bearer_token()
print("Bearer token ready to use.")

# COMMAND ----------
def get_account_details(account_ids_list):
    url = "https://api.target.com/roundel_rik_campaigns/v2/search"
    headers = {
        "Authorization": f"Bearer {bearer_token}",
        "x-api-key": api_key,
        "Content-Type": "application/json"
    }
    payload = {"field_group": "ACCOUNT","account_ids": account_ids_list}
    response = requests.post(url, headers=headers, json=payload)
    if response.status_code == 200:
        data = response.json()
        account_details = {}
        for item in data:
            for account in item.get("accounts", []):
                account_id = account.get("account_id")
                account_details[account_id] = {
                    "account_name": account.get("account_name"),
                    "full_data_line_count_limit": account.get("full_data_line_count_limit")
                }
        return account_details
    else:
        raise Exception(f"Failed to fetch account details: HTTP {response.status_code} - {response.text}")

account_details = get_account_details(ACCOUNT_IDS)
print(f" Retrieved details for {len(account_details)} accounts")

# COMMAND ----------
def get_campaigns_for_account(account_id, start_date, end_date):
    url = "https://api.target.com/roundel_rik_campaigns/v2/search"
    headers = {
        "Authorization": f"Bearer {bearer_token}",
        "x-api-key": api_key,
        "Content-Type": "application/json"
    }
    payload = {
        "field_group": "CAMPAIGN",
        "account_ids": [account_id],
        "start_date_filter": {
            "date_operator": "BETWEEN",
            "date_selector": "CUSTOM",
            "date_value": start_date,
            "date_value2": end_date
        }
    }
    response = requests.post(url, headers=headers, json=payload)
    if response.status_code == 200:
        data = response.json()
        campaign_ids = []
        for account in data:
            for campaign in account.get("campaigns", []):
                campaign_ids.append(campaign.get("campaign_id"))
        return campaign_ids
    else:
        print(f"Warning: Failed to fetch campaigns for account {account_id}: HTTP {response.status_code}")
        return []

# COMMAND ----------
def create_data_export_request(account_id, account_name, campaign_ids, table_name, start_date, end_date):
    api_base_url = {"dev": "https://stage-api.target.com","prod": "https://api.target.com"}[env]
    api_path = "/roundel_rik_campaigns_data/v1/offline_exports"
    api_headers = {
        "x-api-key": api_key,
        "Authorization": f"Bearer {bearer_token}",
        "Content-Type": "application/json",
        "Accept": "application/json"
    }
    clean_account_name = re.sub(r'_+', '_', re.sub(r'[^A-Za-z0-9_]', '_', account_name.replace("P&G", "PG"))).strip('_')[:31].ljust(3, "_")
    email_subject = f"{table_name}_Data_{clean_account_name}_{start_date}_to_{end_date}"
    payload = {
        "tables": [{
            "table_name": f"{clean_account_name}",
            "account_ids": [account_id],
            "campaign_ids": campaign_ids,
            "dimensions": ["ACCOUNT_NAME","BRAND_NAME","FLIGHT_NAME","END_DATE","EVENT_DAY",
                           "MEDIA_CHANNEL","MEDIA_ID","MEDIA_NAME","PLATFORM_NAME","PRODUCT_NAME",
                           "QUARTER","REPORT_NAME","SEARCH_TYPE","START_DATE","WEEK","YEAR",
                           "MONTH_YEAR","QUARTER_YEAR","MEDIA_START_DATE","MEDIA_END_DATE",
                           "PRODUCT_ADS_PAGE_TYPE","ADVERTISED_TCIN","ADVERTISED_ITEM_NAME",
                           "ADVERTISED_ITEM_BRAND"],
            "metrics": ["COST_PER_1000_IMPRESSIONS_(CPM)","COST_PER_CLICK_(CPC)","STORE_SALES",
                        "CLICKS","ONLINE_ORDERS","ONLINE_UNITS","ONLINE_SALES","TOTAL_UNITS",
                        "ROAS","FREQUENCY","TOTAL_SALES","STORE_UNITS","CTR","STORE_TRANS",
                        "TOTAL_ORDERS","IMPRESSIONS"],
            "filters": [{"field": "EVENT_DAY","operator": "BETWEEN","date_selector": "CUSTOM",
                         "value": start_date,"value2": end_date}],
            "sorts": [],"report_sub_type": REPORT_SUB_TYPE,"reporting_type": REPORTING_TYPE
        }],
        "view_name": f"{clean_account_name}",
        "request_type": "OFFLINE_REQUEST",
        "export_format": "CSV",
        "amazon_bucket_details": {},
        "google_bucket_details": {},
        "azure_bucket_details": {"account_name": "arulmilne","account_key": "changeme","bucket_name": "data"},
        "reporting_type": REPORTING_TYPE,
        "email_recipients": EMAIL_RECIPIENTS,
        "email_subject": email_subject,
        "delivery_mode": "AZURE"
    }
    response = requests.post(api_base_url + api_path, headers=api_headers, json=payload)
    return response, email_subject

# COMMAND ----------
def make_clean_account_name(account_name: str) -> str:
    cleaned = re.sub(r'[^A-Za-z0-9_]', '_', account_name.replace("P&G", "PG"))
    cleaned = re.sub(r'_+', '_', cleaned).strip('_')[:31].ljust(3, "_")
    return cleaned

print("=" * 80)
print(f"PROCESSING DATA EXPORTS")
print(f"Date Range: {EVENT_START_DATE} to {EVENT_END_DATE}")
print(f"Table: {TABLE_NAME}")
print("=" * 80)

results_summary = []

for account_id in ACCOUNT_IDS:
    try:
        if account_id not in account_details:
            results_summary.append({"account_id": account_id,"account_name": "Unknown","clean_account_name": "","campaign_count": 0,"status": "SKIPPED - Account details not found","email_subject": "N/A"})
            continue
        account_name = account_details[account_id]["account_name"]
        clean_acc_name = make_clean_account_name(account_name)
        campaign_ids = get_campaigns_for_account(account_id, CAMP_START_DATE, CAMP_END_DATE)
        if not campaign_ids:
            results_summary.append({"account_id": account_id,"account_name": account_name,"clean_account_name": clean_acc_name,"campaign_count": 0,"status": "SKIPPED - No campaigns found","email_subject": "N/A"})
            continue
        response, email_subject = create_data_export_request(account_id, account_name, campaign_ids, TABLE_NAME, EVENT_START_DATE, EVENT_END_DATE)
        status = "SUCCESS" if response is not None and response.status_code in [200,202] else f"FAILED - HTTP {getattr(response,'status_code','N/A')}"
        results_summary.append({"account_id": account_id,"account_name": account_name,"clean_account_name": clean_acc_name,"campaign_count": len(campaign_ids),"status": status,"email_subject": email_subject})
        time.sleep(2)
    except Exception as e:
        clean_acc_name = make_clean_account_name(account_details.get(account_id, {}).get("account_name", "Unknown"))
        results_summary.append({"account_id": account_id,"account_name": account_details.get(account_id, {}).get("account_name", "Unknown"),"clean_account_name": clean_acc_name,"campaign_count": 0,"status": f"ERROR - {str(e)}","email_subject": "N/A"})

# COMMAND ----------
summary_df = pd.DataFrame(results_summary)
display(summary_df)

run_timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
dbfs_dir = f"dbfs:/mnt/blob/lp/data/roundel_kiosk_downloads/run_logs"
local_dbfs_path = f"/dbfs/mnt/blob/lp/data/roundel_kiosk_downloads/run_logs"
csv_filename = f"roundel_export_summary_{run_timestamp}.csv"
csv_dbfs_path = f"{dbfs_dir}/{csv_filename}"
csv_local_path = f"{local_dbfs_path}/{csv_filename}"

try:
    dbutils.fs.mkdirs(dbfs_dir)
except Exception:
    pass

try:
    summary_df.to_csv(csv_local_path, index=False)
    print(f" Summary saved to: {csv_dbfs_path}")
except Exception:
    csv_text = summary_df.to_csv(index=False)
    dbutils.fs.put(csv_dbfs_path, csv_text, overwrite=True)
    print(f" Summary saved to (fallback): {csv_dbfs_path}")

total_accounts = len(results_summary)
successful_exports = len([r for r in results_summary if r["status"] == "SUCCESS"])
failed_exports = len([r for r in results_summary if r["status"].startswith("FAILED")])
error_exports = len([r for r in results_summary if r["status"].startswith("ERROR")])

if failed_exports > 0 or error_exports > 0:
    raise Exception(f"{failed_exports} failed export(s) and {error_exports} error(s) detected. Notebook failed. Summary saved to: {csv_dbfs_path}")
else:
    print("All export requests were successful - completing notebook run.")
