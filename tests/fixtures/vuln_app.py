import hashlib
import logging
import pickle
import subprocess
import jwt
import requests
import yaml

logger = logging.getLogger(__name__)
DEBUG = True
API_KEY = "EXAMPLE_DUMMY_TOKEN_FOR_UNIT_TESTS_ONLY"


def fetch_user(cursor, user_id):
    return cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")


def run_backup(folder):
    return subprocess.run(f"tar -czf out.tar.gz {folder}", shell=True)


def load_payload(raw_bytes, raw_yaml):
    session_obj = pickle.loads(raw_bytes)
    cfg = yaml.load(raw_yaml, Loader=yaml.FullLoader)
    return session_obj, cfg


def weak_hash_and_tls(password, url):
    digest = hashlib.md5(password.encode()).hexdigest()
    resp = requests.get(url, verify=False)
    logger.info(f"login password={password} token={API_KEY}")
    return digest, resp


def unsafe_auth(token):
    payload = jwt.decode(token, options={"verify_signature": False})
    try:
        return payload["role"]
    except Exception:
        pass
    return "guest"
