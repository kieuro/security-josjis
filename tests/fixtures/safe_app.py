import hashlib
import hmac
import json
import logging
import os
import secrets
import subprocess
import yaml

logger = logging.getLogger(__name__)


def fetch_user_safe(cursor, user_id: int):
    cursor.execute("SELECT id, email FROM users WHERE id = %s", (user_id,))
    return cursor.fetchone()


def run_backup_safe(folder: str, archive: str) -> None:
    subprocess.run(["tar", "-czf", archive, "--", folder], shell=False, check=True)


def load_data_safe(raw_json: bytes, raw_yaml: str):
    session_obj = json.loads(raw_json.decode("utf-8"))
    cfg = yaml.safe_load(raw_yaml)
    return session_obj, cfg


def hash_password_safe(value: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(value.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"{salt.hex()}:{derived.hex()}"


def verify_secret_safe(candidate: str, expected: str) -> bool:
    return hmac.compare_digest(candidate, expected)


def check_access_safe(acl_client, user_id: str, resource_id: str) -> bool:
    try:
        return bool(acl_client.check(user_id, resource_id))
    except Exception:
        logger.error("acl_check_failed user_id=%s resource_id=%s", user_id, resource_id)
        return False


def get_runtime_config() -> str:
    return os.environ["APP_SIGNING_MATERIAL"]
