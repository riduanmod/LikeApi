import os
import time
import json
import asyncio
import logging
import binascii
import threading
import warnings
import base64
import concurrent.futures
import game_version
import like_pb2
import like_count_pb2
import uid_generator_pb2
import aiohttp
import requests
from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from google.protobuf.json_format import MessageToJson
from google.protobuf.message import DecodeError
from urllib3.exceptions import InsecureRequestWarning
from datetime import datetime, timedelta

warnings.simplefilter('ignore', InsecureRequestWarning)

app = Flask(__name__)
app.logger.setLevel(logging.INFO)

TOKEN_REFRESH_INTERVAL_HOURS = 5

REGION_LANG = {
    "ME": "ar", "IND": "hi", "ID": "id", "VN": "vi", "TH": "th", 
    "BD": "bn", "PK": "ur", "TW": "zh", "CIS": "ru", "SAC": "es", 
    "BR": "pt", "SG": "en", "NA": "en"
}
LOGIN_HEX_KEY = "32656534343831396539623435393838343531343130363762323831363231383734643064356437616639643866376530306331653534373135623764316533"
LOGIN_KEY = bytes.fromhex(LOGIN_HEX_KEY)

def get_available_servers():
    """ফোল্ডারে থাকা Accounts বা Token ফাইল থেকে সার্ভারের লিস্ট তৈরি করবে"""
    servers = set()
    for f in os.listdir('.'):
        if f.startswith('Accounts.') and f.endswith('.json'):
            parts = f.split('.')
            if len(parts) >= 3:
                servers.add(parts[1].upper())
        elif f.startswith('token_') and f.endswith('.json'):
            parts = f.split('_')
            if len(parts) >= 2:
                servers.add(parts[1].replace('.json', '').upper())
    return list(servers)

def get_accounts_file_by_server(server_name):
    server = server_name.upper()
    if server == "IND": return "Accounts.ind.json"
    elif server in {"BR", "US", "SAC", "NA"}: return "Accounts.br.json"
    elif server == "BD": return "Accounts.bd.json"
    else: return f"Accounts.{server.lower()}.json"

def get_token_file_by_server(server_name):
    server = server_name.upper()
    if server == "IND": return "token_ind.json"
    elif server in {"BR", "US", "SAC", "NA"}: return "token_br.json"
    elif server == "BD": return "token_bd.json"
    else: return f"token_{server.lower()}.json"

def load_accounts_from_json(server_name):
    file_path = get_accounts_file_by_server(server_name)
    try:
        if not os.path.exists(file_path): return []
        with open(file_path, "r", encoding="utf-8") as f:
            accounts = json.load(f)
            if isinstance(accounts, list): return accounts
            else: return []
    except Exception as e:
        return []

def update_token_json(new_accounts_data, token_file):
    try:
        existing_data = []
        if os.path.exists(token_file):
            with open(token_file, "r", encoding="utf-8") as f:
                try: existing_data = json.load(f)
                except json.JSONDecodeError: existing_data = []
        
        uid_to_existing = {item["uid"]: item for item in existing_data}
        for new_item in new_accounts_data: uid_to_existing[new_item["uid"]] = new_item
        merged_data = list(uid_to_existing.values())
        
        if os.path.exists(token_file): os.rename(token_file, f"{token_file}.backup")
        with open(token_file, "w", encoding="utf-8") as f: json.dump(merged_data, f, indent=2)
        return True
    except Exception as e:
        return False

def encrypt_login_payload(plain_text):
    plain_text = bytes.fromhex(plain_text)
    key_bytes = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
    iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plain_text, AES.block_size)).hex()

def decode_jwt(token):
    try:
        parts = token.split('.')
        payload = parts[1] + '=' * (4 - len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload))
        return str(data.get('account_id') or data.get('external_id'))
    except Exception: return "Unknown"

def generate_token_locally(uid, password, region):
    try:
        url_auth = "https://100067.connect.garena.com/oauth/guest/token/grant"
        headers_auth = {
            "User-Agent": "GarenaMSDK/5.5.2P3(ASUS_I005DA;Android 9;en;US;)", 
            "Content-Type": "application/x-www-form-urlencoded"
        }
        body_auth = {"uid": uid, "password": password, "response_type": "token", "client_type": "2", "client_secret": LOGIN_KEY, "client_id": "100067"}
        
        resp_auth = requests.post(url_auth, headers=headers_auth, data=body_auth, timeout=20, verify=False)
        data_auth = resp_auth.json()
        if 'access_token' not in data_auth: return None
            
        access_token, open_id = data_auth['access_token'], data_auth['open_id']

        if region in ["ME", "TH"]: url_login, host = "https://loginbp.common.ggbluefox.com/MajorLogin", "loginbp.common.ggbluefox.com"
        else: url_login, host = "https://loginbp.ggblueshark.com/MajorLogin", "loginbp.ggblueshark.com"
            
        lang = REGION_LANG.get(region, "en")
        binary_head = b'\x1a\x132025-08-30 05:19:21"\tfree fire(\x01:\x081.120.13B2Android OS 9 / API-28 (PI/rel.cjw.20220518.114133)J\x08HandheldR\nATM MobilsZ\x04WIFI`\xb6\nh\xee\x05r\x03300z\x1fARMv7 VFPv3 NEON VMH | 2400 | 2\x80\x01\xc9\x0f\x8a\x01\x0fAdreno (TM) 640\x92\x01\rOpenGL ES 3.2\x9a\x01+Google|dfa4ab4b-9dc4-454e-8065-e70c733fa53f\xa2\x01\x0e105.235.139.91\xaa\x01\x02'
        binary_tail = b'\xb2\x01 1d8ec0240ede109973f3321b9354b44d\xba\x01\x014\xc2\x01\x08Handheld\xca\x01\x10Asus ASUS_I005DA\xea\x01@afcfbf13334be42036e4f742c80b956344bed760ac91b3aff9b607a610ab4390\xf0\x01\x01\xca\x02\nATM Mobils\xd2\x02\x04WIFI\xca\x03 7428b253defc164018c604a1ebbfebdf\xe0\x03\xa8\x81\x02\xe8\x03\xf6\xe5\x01\xf0\x03\xaf\x13\xf8\x03\x84\x07\x80\x04\xe7\xf0\x01\x88\x04\xa8\x81\x02\x90\x04\xe7\xf0\x01\x98\x04\xa8\x81\x02\xc8\x04\x01\xd2\x04=/data/app/com.dts.freefireth-PdeDnOilCSFn37p1AH_FLg==/lib/arm\xe0\x04\x01\xea\x04_2087f61c19f57f2af4e7feff0b24d9d9|/data/app/com.dts.freefireth-PdeDnOilCSFn37p1AH_FLg==/base.apk\xf0\x04\x03\xf8\x04\x01\x8a\x05\x0232\x9a\x05\n2019119621\xb2\x05\tOpenGLES2\xb8\x05\xff\x7f\xc0\x05\x04\xe0\x05\xf3F\xea\x05\x07android\xf2\x05pKqsHT5ZLWrYljNb5Vqh//yFRlaPHSO9NWSQsVvOmdhEEn7W+VHNUK+Q+fduA3ptNrGB0Ll0LRz3WW0jOwesLj6aiU7sZ40p8BfUE/FI/jzSTwRe2\xf8\x05\xfb\xe4\x06\x88\x06\x01\x90\x06\x01\x9a\x06\x014\xa2\x06\x014\xb2\x06"GQ@O\x00\x0e^\x00D\x06UA\x0ePM\r\x13hZ\x07T\x06\x0cm\\V\x0ejYV;\x0bU5'
        
        full_payload = binary_head + lang.encode("ascii") + binary_tail
        temp_data = full_payload.replace(b'afcfbf13334be42036e4f742c80b956344bed760ac91b3aff9b607a610ab4390', access_token.encode())
        temp_data = temp_data.replace(b'1d8ec0240ede109973f3321b9354b44d', open_id.encode())
        final_body = bytes.fromhex(encrypt_login_payload(temp_data.hex()))
        
        headers_login = {
            "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_I005DA Build/PI)", 
            "Content-Type": "application/x-www-form-urlencoded", "Host": host, 
            "X-GA": "v1 1", "ReleaseVersion": game_version.RELEASE_VERSION
        }
        resp_login = requests.post(url_login, headers=headers_login, data=final_body, verify=False, timeout=30)
        
        if "eyJ" in resp_login.text:
            token_str = resp_login.text[resp_login.text.find("eyJ"):]
            end = token_str.find(".", token_str.find(".") + 1)
            jwt_token = token_str[:end + 44] if end != -1 else None
            if jwt_token:
                account_uid = decode_jwt(jwt_token)
                if account_uid == "Unknown": account_uid = uid
                return {"uid": str(account_uid), "token": jwt_token, "region": region}
        return None
    except Exception as e: return None

def refresh_all_tokens():
    servers = get_available_servers()
    
    if not servers:
        print("No Accounts.*.json files found to process.")
        return

    for server in servers:
        accounts = load_accounts_from_json(server)
        token_file = get_token_file_by_server(server)
        
        if not accounts:
            continue
            
        total_accounts = len(accounts)
        print(f"\nStarted processing tokens for server {server} ({total_accounts} accounts)...")
        successful_accounts = []
        
        for index, acc in enumerate(accounts, start=1):
            uid = acc.get('uid')
            password = acc.get('password')
            if not uid or not password:
                continue
                
            result = generate_token_locally(uid, password, server)
            if result:
                successful_accounts.append(result)

            print(f"[{server}] Tokens Generated: {len(successful_accounts)}/{total_accounts} (Last UID: {uid})", end="\r", flush=True)
            time.sleep(0.5) 
            
        print() 
        
        if successful_accounts:
            update_token_json(successful_accounts, token_file)
            print(f"Completed! '{token_file}' updated successfully with {len(successful_accounts)} entries.")
        else:
            print(f"Failed to generate any tokens for {server}.")

def scheduled_token_refresh():
    while True:
        refresh_all_tokens()
        time.sleep(TOKEN_REFRESH_INTERVAL_HOURS * 3600)

def start_background_scheduler():
    scheduler_thread = threading.Thread(target=scheduled_token_refresh, daemon=True)
    scheduler_thread.start()

def load_tokens(server_name):
    token_file = get_token_file_by_server(server_name)
    try:
        with open(token_file, "r", encoding="utf-8") as f: return json.load(f)
    except Exception as e: return None

def encrypt_message(plaintext):
    try:
        key, iv = b'Yg&tc%DEuh6%Zc^8', b'6oyZDr22E3ychjM%'
        cipher = AES.new(key, AES.MODE_CBC, iv)
        padded_message = pad(plaintext, AES.block_size)
        return binascii.hexlify(cipher.encrypt(padded_message)).decode('utf-8')
    except Exception: return None

def create_protobuf_message(user_id, region):
    try:
        message = like_pb2.like()
        message.uid = int(user_id)
        message.region = region
        return message.SerializeToString()
    except Exception: return None

def create_protobuf(uid):
    try:
        message = uid_generator_pb2.uid_generator()
        message.saturn_ = int(uid)
        message.garena = 1
        return message.SerializeToString()
    except Exception: return None

def enc(uid):
    protobuf_data = create_protobuf(uid)
    return encrypt_message(protobuf_data) if protobuf_data else None

async def send_request(encrypted_uid, token, url):
    try:
        edata = bytes.fromhex(encrypted_uid)
        headers = {
            'User-Agent': f"Dalvik/2.1.0 (Linux; U; {game_version.ANDROID_OS_VERSION}; {game_version.USER_AGENT_MODEL} Build/PI)",
            'Connection': "Keep-Alive", 'Accept-Encoding': "gzip", 'Authorization': f"Bearer {token}",
            'Content-Type': "application/x-www-form-urlencoded", 'Expect': "100-continue",
            'X-Unity-Version': game_version.UNITY_VERSION, 'X-GA': "v1 1", 'ReleaseVersion': game_version.RELEASE_VERSION
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(url, data=edata, headers=headers) as response:
                return await response.text() if response.status == 200 else response.status
    except Exception: return None

async def send_multiple_requests(uid, server_name, url):
    region = server_name
    protobuf_message = create_protobuf_message(uid, region)
    if not protobuf_message: return None
    encrypted_uid = encrypt_message(protobuf_message)
    tokens = load_tokens(server_name)
    if not encrypted_uid or not tokens: return None
    
    tasks = []
    for i in range(100):
        if len(tokens) > 0:
            token = tokens[i % len(tokens)]["token"]
            tasks.append(send_request(encrypted_uid, token, url))
    return await asyncio.gather(*tasks, return_exceptions=True)

def make_request(encrypt, server_name, token):
    try:
        if server_name == "IND": url = "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"
        elif server_name in {"BR", "US", "SAC", "NA"}: url = "https://client.us.freefiremobile.com/GetPlayerPersonalShow"
        elif server_name == "BD": url = "https://clientbp.ggblueshark.com/GetPlayerPersonalShow"
        else: url = f"https://client.{server_name.lower()}.freefiremobile.com/GetPlayerPersonalShow"
            
        edata = bytes.fromhex(encrypt)
        headers = {
            'User-Agent': f"Dalvik/2.1.0 (Linux; U; {game_version.ANDROID_OS_VERSION}; {game_version.USER_AGENT_MODEL} Build/PI)",
            'Connection': "Keep-Alive", 'Accept-Encoding': "gzip", 'Authorization': f"Bearer {token}",
            'Content-Type': "application/x-www-form-urlencoded", 'Expect': "100-continue",
            'X-Unity-Version': game_version.UNITY_VERSION, 'X-GA': "v1 1", 'ReleaseVersion': game_version.RELEASE_VERSION
        }
        response = requests.post(url, data=edata, headers=headers, verify=False)
        binary = bytes.fromhex(response.content.hex())
        
        items = like_count_pb2.Info()
        items.ParseFromString(binary)
        return items
    except Exception: return None

def check_single_server(uid, server_name):
    """একটি নির্দিষ্ট সার্ভারে UID চেক করে ভ্যালিড কিনা তা যাচাই করে"""
    try:
        tokens = load_tokens(server_name)
        if not tokens: return None
        token = tokens[0]['token']
        encrypted_uid = enc(uid)
        if not encrypted_uid: return None
        
        info = make_request(encrypted_uid, server_name, token)
        if info:
            data = json.loads(MessageToJson(info))
            fetched_uid = int(data.get('AccountInfo', {}).get('UID', 0))
            if fetched_uid == int(uid):
                return server_name, info, token
    except Exception:
        pass
    return None

def auto_detect_server(uid):
    """সবগুলো সার্ভারে একসাথে রিকোয়েস্ট পাঠিয়ে ১ সেকেন্ডের মধ্যে সঠিক সার্ভার বের করবে"""
    servers = get_available_servers()
    if not servers:
        servers = ["BD", "IND", "BR", "SG"] 
        
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(servers)) as executor:
        futures = [executor.submit(check_single_server, uid, s) for s in servers]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                return result 
    return None, None, None

@app.route('/', methods=['GET'])
def home():

    auto_servers = get_available_servers()
    if not auto_servers:
        auto_servers = ["BD", "IND", "BR", "SG"]
    response_data = {
        "Developer": "Riduanul Islam",
        "TelegramBot": "https://t.me/RiduanFFBot",
        "TelegramChannel": "https://t.me/RiduanOfficialBD",
        "Message": "Welcome to Free Fire Auto Like API",
        "API_Usage_Guide": {
            "API_Format": {
                "Auto_Detect_Server_Format": "/like?uid=[Enter_UID]",
                "Manual_Server_Format": "/like?uid=[Enter_UID]&server_name=[Enter_Server]"
            },
            "Auto_Supported_Servers": auto_servers,
            "Examples": {
                "Auto_Detect_Server": "/like?uid=2764669166",
                "Manual_Server": "/like?uid=2764669166&server_name=BD"
            }
        }
    }
    
    return app.response_class(
        response=json.dumps(response_data, sort_keys=False, indent=2),
        status=200,
        mimetype='application/json'
    )


@app.route('/like', methods=['GET'])
def handle_requests():
    uid = request.args.get("uid")

    server_name_manual = request.args.get("server_name", "").upper()
    
    if not uid:
        return jsonify({"error": "UID is required"}), 400

    try:
        if not server_name_manual:
            detected_server, before, token = auto_detect_server(uid)
            if not detected_server:
                raise Exception("Could not automatically detect region for this UID. Invalid UID or server tokens unavailable.")
            server_name = detected_server
            encrypted_uid = enc(uid)
        else:
            server_name = server_name_manual
            tokens = load_tokens(server_name)
            if not tokens: raise Exception(f"Failed to load tokens for server {server_name}.")
            token = tokens[0]['token']
            encrypted_uid = enc(uid)
            if not encrypted_uid: raise Exception("Encryption of UID failed.")
            before = make_request(encrypted_uid, server_name, token)
            if before is None: raise Exception("Failed to retrieve initial player info.")
        
        data_before = json.loads(MessageToJson(before))
        before_like = int(data_before.get('AccountInfo', {}).get('Likes', 0))

        if server_name == "IND": url = "https://client.ind.freefiremobile.com/LikeProfile"
        elif server_name in {"BR", "US", "SAC", "NA"}: url = "https://client.us.freefiremobile.com/LikeProfile"
        elif server_name == "BD": url = "https://clientbp.ggblueshark.com/LikeProfile"
        else: url = f"https://client.{server_name.lower()}.freefiremobile.com/LikeProfile"

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(send_multiple_requests(uid, server_name, url))
        loop.close()

        after = make_request(encrypted_uid, server_name, token)
        if after is None: raise Exception("Failed to retrieve player info after like requests.")
        
        data_after = json.loads(MessageToJson(after))
        after_like = int(data_after.get('AccountInfo', {}).get('Likes', 0))
        player_uid = int(data_after.get('AccountInfo', {}).get('UID', 0))
        player_name = str(data_after.get('AccountInfo', {}).get('PlayerNickname', ''))

        like_given = after_like - before_like
        status = 1 if like_given != 0 else 2
        
        response_data = {
            "Developer": "Riduanul Islam",
            "TelegramBot": "https://t.me/RiduanFFBot",
            "TelegramChannel": "https://t.me/RiduanOfficialBD",
            "PlayerNickname": player_name,
            "UID": int(player_uid),
            "LikesGivenByAPI": like_given,
            "LikesafterCommand": after_like,
            "LikesbeforeCommand": before_like,
            "Region": server_name,
            "status": status
        }
        
        return app.response_class(
            response=json.dumps(response_data, sort_keys=False, indent=2),
            status=200,
            mimetype='application/json'
        )
                
    except Exception as e:
        app.logger.error(f"Main request processing failed: {e}")
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    start_background_scheduler()
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False, threaded=True)