
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import MajorLogin_res_pb2
from datetime import datetime, timezone
import base64, json, time
import socket
import sys
import traceback
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)  
# ----------------- SimpleProtobuf Class -----------------
class SimpleProtobuf:
    @staticmethod
    def encode_varint(value):
        """Encode integer as varint"""
        result = bytearray()
        while value > 0x7F:
            result.append((value & 0x7F) | 0x80)
            value >>= 7
        result.append(value & 0x7F)
        return bytes(result)
    
    @staticmethod
    def encode_string(field_number, value):
        """Encode string field"""
        if isinstance(value, str):
            value = value.encode('utf-8')
        
        result = bytearray()
        result.extend(SimpleProtobuf.encode_varint((field_number << 3) | 2))
        result.extend(SimpleProtobuf.encode_varint(len(value)))
        result.extend(value)
        return bytes(result)
    
    @staticmethod
    def encode_int32(field_number, value):
        """Encode int32 field"""
        result = bytearray()
        result.extend(SimpleProtobuf.encode_varint((field_number << 3) | 0))
        result.extend(SimpleProtobuf.encode_varint(value))
        return bytes(result)
    
    @staticmethod
    def create_login_payload(open_id, access_token, platform):
        """Create FreeFire login payload"""
        payload = bytearray()
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        payload.extend(SimpleProtobuf.encode_string(3, current_time))
        payload.extend(SimpleProtobuf.encode_string(22, open_id))  # open_id
        payload.extend(SimpleProtobuf.encode_string(23, platform))  # platform
        payload.extend(SimpleProtobuf.encode_string(29, access_token))  # access_token
        payload.extend(SimpleProtobuf.encode_string(99, platform))
        return bytes(payload)

# ----------------- 1) Config / initial token -----------------
access_token = 'f7a01dd1ac3c4ed061427c69e2db5f2ac9bfa548b98180ab0aa5246edc635f33'
inspect_url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
inspect_headers = {
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "close",
    "Content-Type": "application/x-www-form-urlencoded",
    "Host": "100067.connect.garena.com",
    "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)"
}
# ----------------- 2) Helpers -----------------
def b64url_decode(input_str: str) -> bytes:
    rem = len(input_str) % 4
    if rem:
        input_str += '=' * (4 - rem)
    return base64.urlsafe_b64decode(input_str)

def parse_results(parsed_results):
    result_dict = {}
    for result in parsed_results:
        field_data = {}
        field_data["wire_type"] = result.wire_type
        if result.wire_type == "varint":
            field_data["data"] = result.data
        if result.wire_type == "string":
            field_data["data"] = result.data
        if result.wire_type == "bytes":
            field_data["data"] = result.data
        elif result.wire_type == "length_delimited":
            field_data["data"] = parse_results(result.data.results)
        result_dict[result.field] = field_data
    return result_dict

def get_available_room(input_text):
    """Parse protobuf manually without blackboxprotobuf"""
    try:
        data = bytes.fromhex(input_text)
        result = {}
        index = 0
        
        while index < len(data):
            # Read field number and wire type
            if index >= len(data):
                break
                
            tag = data[index]
            field_num = tag >> 3
            wire_type = tag & 0x07
            index += 1
            
            if wire_type == 0:  # Varint
                value = 0
                shift = 0
                while index < len(data):
                    byte = data[index]
                    index += 1
                    value |= (byte & 0x7F) << shift
                    if not (byte & 0x80):
                        break
                    shift += 7
                result[str(field_num)] = {"wire_type": "varint", "data": value}
                
            elif wire_type == 2:  # Length-delimited (string/bytes)
                length = 0
                shift = 0
                while index < len(data):
                    byte = data[index]
                    index += 1
                    length |= (byte & 0x7F) << shift
                    if not (byte & 0x80):
                        break
                    shift += 7
                
                if index + length <= len(data):
                    value_bytes = data[index:index + length]
                    index += length
                    # Try to decode as string
                    try:
                        value_str = value_bytes.decode('utf-8')
                        result[str(field_num)] = {"wire_type": "string", "data": value_str}
                    except:
                        result[str(field_num)] = {"wire_type": "bytes", "data": value_bytes.hex()}
            else:
                # Skip unknown wire types
                break
                
        return json.dumps(result)
    except Exception as e:
        print(f"error parsing protobuf: {e}")
        return None

def extract_jwt_payload_dict(jwt_s: str):
    try:
        parts = jwt_s.split('.')
        if len(parts) < 2:
            return None
        payload_b64 = parts[1]
        payload_bytes = b64url_decode(payload_b64)
        payload = json.loads(payload_bytes.decode('utf-8', errors='ignore'))
        if isinstance(payload, dict):
            return payload
    except Exception:
        pass
    return None

def extract_account_id_from_jwt(jwt_s: str):
    payload = extract_jwt_payload_dict(jwt_s)
    if not payload:
        return None
    for k in ("account_id", "accountId", "uid", "open_id"):
        if k in payload:
            try:
                return int(payload[k])
            except Exception:
                try:
                    return int(str(payload[k]))
                except Exception:
                    pass
    for v in payload.values():
        if isinstance(v, int):
            return int(v)
    return None

def encrypt_aes_cbc_hex(hex_string: str, aes_key_hex: str, aes_iv_hex: str) -> str:
    aes_key = bytes.fromhex(aes_key_hex)
    aes_iv  = bytes.fromhex(aes_iv_hex)
    data = bytes.fromhex(hex_string)
    cipher = AES.new(aes_key, AES.MODE_CBC, aes_iv)
    encrypted = cipher.encrypt(pad(data, AES.block_size))
    return encrypted.hex()

def dec_to_hex(num: int) -> str:
    return hex(int(num))[2:]

def hexdump(b: bytes, width=16) -> str:
    lines = []
    for i in range(0, len(b), width):
        chunk = b[i:i+width]
        hex_bytes = " ".join(f"{x:02x}" for x in chunk)
        ascii_bytes = "".join((chr(x) if 32 <= x <= 126 else ".") for x in chunk)
        lines.append(f"{i:04x}:  {hex_bytes:<{width*3}}  {ascii_bytes}")
    return "\n".join(lines)

def parse_ip_port(value):
    if isinstance(value, bytes):
        value = value.decode().strip()
    else:
        value = str(value).strip()
    if not value or ":" not in value:
        raise ValueError(f"Invalid ip:port value: {value!r}")
    ip, port_str = value.split(":", 1)
    return ip.strip(), int(port_str.strip())

# ----------------- 3) Inspect access token -----------------
try:
    resp = requests.get(inspect_url, headers=inspect_headers, timeout=10)
    data = resp.json()
    if 'error' in data:
        print("[!] token error:", data.get('error'))
        sys.exit(1)
except Exception as e:
    print("[!] Failed to inspect access token:", e)
    sys.exit(1)

NEW_OPEN_ID = data.get('open_id')
platform_ = data.get('platform')
print("[INFO] inspect response: ✅ 200 ")
print("[INFO] open id:", NEW_OPEN_ID)
print("[INFO] platform :", platform_)
print("[INFO] access_token:", access_token)

# ----------------- 4) MajorLogin request (encrypted protobuf) -----------------
key = b'Yg&tc%DEuh6%Zc^8'
iv = b'6oyZDr22E3ychjM%'
MajorLogin_url = "https://loginbp.ggblueshark.com/MajorLogin"
MajorLogin_headers = {
    "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-S908E Build/TP1A.220624.014)",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip",
    "Content-Type": "application/octet-stream",
    "Expect": "100-continue",
    "X-GA": "v1 1",
    "X-Unity-Version": "2018.4.11f1",
    "ReleaseVersion": "OB51"
}
data_pb = SimpleProtobuf.create_login_payload(NEW_OPEN_ID, access_token, str(platform_))
data_padded = pad(data_pb, 16)
cipher = AES.new(key, AES.MODE_CBC, iv)
enc_data = cipher.encrypt(data_padded)

try:
    response = requests.post(MajorLogin_url, headers=MajorLogin_headers, data=enc_data, timeout=15)
    print("[INFO] MajorLogin HTTP status:", response.status_code)
except Exception as e:
    print("[!] MajorLogin request failed:", e)
    sys.exit(1)

if not response.ok:
    print("[!] MajorLogin returned error code:", response.status_code)
    sys.exit(1)

resp_msg = MajorLogin_res_pb2.MajorLoginRes()
resp_enc = response.content
cipher_resp = AES.new(key, AES.MODE_CBC, iv)

def print_selected_fields(resp_msg):
    print(f"account_id: {resp_msg.account_id}")
    #print(f'account_jwt: "{resp_msg.account_jwt}"')
    print(f'key: "{resp_msg.key.hex()}"')
    print(f'iv: "{resp_msg.iv.hex()}"')

try:
    resp_dec = unpad(cipher_resp.decrypt(resp_enc), 16)
    resp_msg.ParseFromString(resp_dec)
    print("[DEBUG] Parsed MajorLoginRes from decrypted payload")
    print_selected_fields(resp_msg)
except Exception:
    resp_msg.ParseFromString(resp_enc)
    print_selected_fields(resp_msg)

# ----------------- 5) GetLoginData -----------------
GetLoginData_resURL = "https://clientbp.ggblueshark.com/GetLoginData"
GetLoginData_res_headers = {
    'Expect': '100-continue',
    'Authorization': f'Bearer {resp_msg.account_jwt}',
    'X-Unity-Version': '2018.4.11f1',
    'X-GA': 'v1 1',
    'ReleaseVersion': 'OB51',
    'Content-Type': 'application/x-www-form-urlencoded',
    'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; G011A Build/PI)',
    'Host': 'clientbp.ggblueshark.com',
    'Connection': 'close',
    'Accept-Encoding': 'gzip, deflate, br',
}

try:
    r2 = requests.post(GetLoginData_resURL, headers=GetLoginData_res_headers, data=enc_data, timeout=12, verify=False)
    print("[INFO] GetLoginData HTTP status:", r2.status_code)
    r2.raise_for_status()
except Exception as e:
    print("[!] GetLoginData request failed:", e)
    sys.exit(1)

# استخدام الطريقة الجديدة لتحليل الاستجابة
online_ip = None
online_port = None

if r2.status_code == 200:
    try:
        x = r2.content.hex()
        json_result = get_available_room(x)
        
        if json_result:
            parsed_data = json.loads(json_result)
            if '14' in parsed_data and 'data' in parsed_data['14']:
                online_address = parsed_data['14']['data']
                print(f"[DEBUG] online_address: {online_address}")
                online_ip = online_address[:len(online_address) - 6]
                online_port = int(online_address[len(online_address) - 5:])
            else:
                sys.exit(1)
        else:
            print("[!] Failed to parse GetLoginData response")
            sys.exit(1)
    except Exception as e:
        print(f"[!] Error processing GetLoginData response: {e}")
        traceback.print_exc()
        sys.exit(1)
else:
    print("[!] GetLoginData returned error:", r2.status_code, r2.text)
    sys.exit(1)

# التحقق من أن IP و Port تم استخراجهما بنجاح
if not online_ip or not online_port:
    print("[!] Failed to extract IP and Port")
    sys.exit(1)

# ----------------- 6) Build final packet (EXP-28800 + fixed field sizes) -----------------
payload = extract_jwt_payload_dict(resp_msg.account_jwt)
if payload is None:
    print("[!] Failed to decode JWT payload")
    sys.exit(1)

try:
    account_id = int(payload.get("account_id", 0))
except Exception:
    account_id = 0

if "exp" not in payload:
    print("[!] No 'exp' in JWT payload — aborting.")
    sys.exit(1)

try:
    exp = int(payload["exp"])
except Exception:
    print("[!] JWT 'exp' not an integer — aborting.")
    sys.exit(1)

exp_adj = exp - 28800
if exp_adj < 0:
    exp_adj = 0

acc_hex = account_id.to_bytes(8, "big").hex()
time_hex = exp_adj.to_bytes(4, "big").hex()

jwt_hex = resp_msg.account_jwt.encode("utf-8").hex()
aes_key_hex = resp_msg.key.hex()
aes_iv_hex = resp_msg.iv.hex()

enc_hex = encrypt_aes_cbc_hex(jwt_hex, aes_key_hex, aes_iv_hex)

body_len = len(enc_hex) // 2
body_len_hex = body_len.to_bytes(4, "big").hex()

header_hex = "0115" + acc_hex + time_hex + body_len_hex
final_token_hex = header_hex + enc_hex

# ----------------- 7) DEBUG -----------------
print("\n[DEBUG] ===== Final packet debug =====")
print("[DEBUG] account_id:", account_id)
print("[DEBUG] acc_hex:", acc_hex)
print("[DEBUG] exp (orig):", exp, "->", hex(exp))
print("[DEBUG] exp_adj   :", exp_adj, "->", hex(exp_adj))
print("[DEBUG] time_hex  :", time_hex)
print("[DEBUG] aes_key_hex (len):", len(aes_key_hex), aes_key_hex)
print("[DEBUG] aes_iv_hex  (len):", len(aes_iv_hex), aes_iv_hex)
print("[DEBUG] encrypted_token length (bytes):", body_len)
print("[DEBUG] body_len_hex:", body_len_hex)
print("[DEBUG] header_hex  :", header_hex)
print("[DEBUG] final_token_hex length (hex chars):", len(final_token_hex))
print("[DEBUG] final_token_hex (head 200):", final_token_hex[:200], "...")

# ----------------- 8) Networking -----------------
def send_once(local_ip, local_port, remote_ip, remote_port, payload_bytes, recv_timeout=3.0, connect_timeout=8.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((local_ip, local_port))
    except OSError:
        pass
    s.settimeout(connect_timeout)
    try:
        s.connect((remote_ip, remote_port))
    except Exception as e:
        s.close()
        raise
    try:
        s.sendall(payload_bytes)
    except Exception:
        s.close()
        raise
    s.settimeout(recv_timeout)
    chunks = []
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    except socket.timeout:
        pass
    finally:
        s.close()
    return b"".join(chunks)

def send_and_receive_loop(local_ip, local_port, remote_ip, remote_port, payload_bytes,
                          count=1, interval=1.0, recv_timeout=3.0, stop_on_response=False):
    i = 0
    try:
        while True:
            i += 1
            if count != 0 and i > count:
                break
            print(f"[i] Iteration {i} - sending to {remote_ip}:{remote_port}")
            try:
                response = send_once(local_ip, local_port, remote_ip, remote_port, payload_bytes, recv_timeout)
                if response:
                    print(f"[i] Got {len(response)} bytes response:")
                    print("----- HEXDUMP (response) -----")
                    print(hexdump(response))
                    if stop_on_response:
                        print("[i] stop_on_response=True => exiting.")
                        break
                else:
                    print("[i] No response (0 bytes).")
            except Exception as e:
                print("[!] Error during send/recv:", e)
            if count == 0 or i < count:
                time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[i] Interrupted by user. Exiting loop.")
    except Exception:
        print("[!] Unexpected error in loop:")
        traceback.print_exc()
    print("[i] Loop finished.")

# ----------------- 9) Main -----------------
if __name__ == "__main__":
    try:
        payload_bytes = bytes.fromhex(final_token_hex)
    except Exception as e:
        print("[!] Error: invalid hex payload:", e)
        sys.exit(1)

    send_and_receive_loop(
        local_ip="0.0.0.0",
        local_port=0,
        remote_ip=online_ip,
        remote_port=online_port,
        payload_bytes=payload_bytes,
        count=0,
        interval=1.0,
        recv_timeout=3.0,
        stop_on_response=False
    )