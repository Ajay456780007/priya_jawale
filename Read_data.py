import hashlib
import os
import pickle
import warnings
from sklearn.preprocessing import LabelEncoder
import cv2
from PIL import Image
import pandas as pd
import json
from sklearn.impute import KNNImputer
import numpy as np
from sklearn.preprocessing import StandardScaler
from cryptography.fernet import Fernet
import json, time, secrets, qrcode
from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES
from hashlib import sha256
# qr_auth_blockchain_pos.py
import random
import warnings

# from pyzbar.pyzbar import decode

warnings.filterwarnings('ignore')

import json
import hashlib
import os

import pandas as pd
import qrcode

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from web3 import Web3
from web3.middleware import geth_poa_middleware  # if needed for Ganache UI

# ================== CONFIG ==================

GANACHE_URL = "http://127.0.0.1:7545"

# Path to your compiled ProofOfStake contract JSON
POS_JSON_PATH = "SmartContract/build/contracts/ProofOfStake.json"

# Deployed address of ProofOfStake on Ganache
POS_CONTRACT_ADDRESS = "0xYourProofOfStakeDeployedAddress"  # CHANGE

# Directory to store QR PNGs
QR_DIR = "QR_Data/QRs"
os.makedirs(QR_DIR, exist_ok=True)


# ================== WEB3 / CONTRACT ==================

def get_web3_and_contract():
    w3 = Web3(Web3.HTTPProvider(GANACHE_URL))
    assert w3.is_connected(), "Ganache not running / wrong URL"

    # If you run Ganache UI with PoA‑like config, keep this; otherwise you can comment it
    try:
        w3.middleware_onion.inject(geth_poa_middleware, layer=0)
    except Exception:
        pass

    with open(POS_JSON_PATH) as f:
        contract_data = json.load(f)
        abi = contract_data["abi"]

    contract = w3.eth.contract(
        address=Web3.to_checksum_address(POS_CONTRACT_ADDRESS),
        abi=abi
    )
    return w3, contract


# ================== GANACHE ACCOUNTS ==================

class Blockchain2:
    @staticmethod
    def Get_Acc_PKY_Details(index):
        if index == 1:
            address = '0xBfEB716e7fA76bc9B40dE7db191d04F9D7DC8F98'
            prikey = '0xc656704e21aebc314fbf6b853522ae0a6af41a2fbbdbe145ee7384e6c78d69ab'
        elif index == 2:
            address = '0x3848D4D1F16d1539bB49B59279cF3B3b341d0507'
            prikey = '0xf98cb99556204960803afcc17be7c1f08c7c317a919b72ef82586f0005b57a5e'
        elif index == 3:
            address = '0x1CD4676C7483b6F4506aB29DC24ed24A3c0fD94E'
            prikey = '0x1e8fd9db1abd8d2cb4d96814e98a375c342b66644aebaf69fe919de23616942f'
        elif index == 4:
            address = '0x287594AD2D2EB9F923aCc7680AB0dE4f0249627C'
            prikey = '0x35df298eb3fcac149a810d446e4d7d71b08f37a2143e3f56abb5c44ea20e064e'
        elif index == 5:
            address = '0xCd10eb4b3f28976C89b6936689115D2b412feDf1'
            prikey = '0x457d068d78ab9abc9625626acf4c22dd8615f0821c9b813f5cda3aa2ddf7a560'
        elif index == 6:
            address = '0xd25fFeC64a94dDAc31bA570165cb74760F97065b'
            prikey = '0x940b30f2e88fcbe577897f97332bbeb3e7f4806e9e0936ce0e0646bd64c5d63d'
        elif index == 7:
            address = '0x2944ce94624bcA97F13ac3D42CC86Dade87d01ef'
            prikey = '0x561d9fa865e4310fdee9d02c891f62fcc1e944459c544c3904923b6a1d9e9da5'
        elif index == 8:
            address = '0xf2BBfDEd00C620a90058F3F61899008133B6DBdB'
            prikey = '0x1783442fa9dab25ca76357a0c4a552e4f83a347ad260f36971fdcd23c79fd3d2'
        elif index == 9:
            address = '0x694fC184D0D043a82378E69C486Ef0DDe2c6fC93'
            prikey = '0x7b989e0b96fc10c61b252840eec1312d8e0b000ab6aa842cbf32220c04a5cf3c'
        else:
            address = '0x697c86F491CC6Ab08ca27e717e163B545f0885e5'
            prikey = '0xca42e79f57b3b95b2c1bb096012f304cdb82bf23c19e44d1de05e97b7dc2dd5a'
        return address, prikey


# ================== HELPER: REGISTER / VERIFY ON CHAIN ==================

def bc_register_user(user_index: int, username: str, password: str) -> str:
    """
    Calls ProofOfStake.registerUser(username, hashPwd)
    using Ganache account corresponding to user_index.
    """
    w3, contract = get_web3_and_contract()
    addr, prikey = Blockchain2.Get_Acc_PKY_Details(user_index)

    sender = Web3.to_checksum_address(addr)
    pwd_hash_hex = hashlib.sha256(password.encode()).hexdigest()
    hash_bytes32 = bytes.fromhex(pwd_hash_hex)

    tx = contract.functions.registerUser(username, hash_bytes32).build_transaction({
        "from": sender,
        "nonce": w3.eth.get_transaction_count(sender),
        "gas": 200000,
        "gasPrice": w3.to_wei("5", "gwei")
    })
    signed = w3.eth.account.sign_transaction(tx, private_key=prikey)
    tx_hash = w3.eth.send_raw_transaction(signed.rawTransaction)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    return receipt.transactionHash.hex()


def bc_verify_user(username: str, password: str) -> bool:
    """
    Read‑only call to ProofOfStake.verifyUser(username, hashPwd)
    """
    w3, contract = get_web3_and_contract()
    pwd_hash_hex = hashlib.sha256(password.encode()).hexdigest()
    hash_bytes32 = bytes.fromhex(pwd_hash_hex)
    return contract.functions.verifyUser(username, hash_bytes32).call()


# ================== LOCAL STORAGE FOR ENCRYPTED ROWS ==================

Final_DB = {}  # num -> AES materials


# ================== AUTHENTICATION CLASS ==================

class Authentication:
    def __init__(self, data_row: pd.Series, num: int):
        """
        data_row: one row from normalized dataframe (pandas Series)
        num: index used to identify this user (also used for Ganache account and username)
        """
        self.data = data_row
        self.num = num

    def Registration(self) -> str:
        """
        Encrypt row, create username & password, store hash on chain,
        generate QR with username+password, return QR filename.
        """
        # 1) AES‑EAX encrypt this row
        data_bytes = self.data.to_json().encode('utf-8')
        key = get_random_bytes(16)
        cipher = AES.new(key, AES.MODE_EAX)
        ciphertext, tag = cipher.encrypt_and_digest(data_bytes)
        nonce = cipher.nonce

        Final_DB[self.num] = {
            "key": key,
            "ciphertext": ciphertext,
            "tag": tag,
            "nonce": nonce,
        }

        # 2) username / password
        username = f"user_{self.num}"
        password = f"pass_{self.num}"  # for research; you can randomize

        # 3) store hash in ProofOfStake via blockchain
        tx_hash = bc_register_user(self.num, username, password)
        print(f"[BC] Registered {username} in ProofOfStake, tx = {tx_hash}")

        # 4) generate QR with username + password
        qr_payload = json.dumps({"u": username, "p": password})
        img = qrcode.make(qr_payload)
        qr_filename = f"QR_{username}.png"
        img.save(os.path.join(QR_DIR, qr_filename))

        return qr_filename

    def Login(self, username: str, password: str):
        """
        Given username & password obtained from QR scan:
        - verify via ProofOfStake.smart contract
        - if ok, decrypt AES row and return JSON string
        """
        # 1) verify on blockchain
        ok = bc_verify_user(username, password)
        if not ok:
            return None, "Blockchain verification failed"

        # 2) map username -> num
        try:
            num = int(username.split("_")[1])
        except Exception:
            return None, "Username format error"

        if num not in Final_DB:
            return None, "No encrypted data for this user"

        rec = Final_DB[num]
        cipher = AES.new(rec["key"], AES.MODE_EAX, nonce=rec["nonce"])
        data_bytes = cipher.decrypt_and_verify(rec["ciphertext"], rec["tag"])
        json_str = data_bytes.decode("utf-8")

        return json_str, "OK"


# ================== EXAMPLE USAGE ==================

# if __name__ == "__main__":
#     # Example: load CSV, take one row, run registration & login
#     df = pd.read_csv("normalized_data.csv")  # your preprocessed dataset
#     row_index = 0
#     row = df.iloc[row_index]
#
#     auth = Authentication(row, num=row_index + 1)  # +1 so user_1 uses account index 1
#     qr_file = auth.Registration()
#     print("QR image stored at:", os.path.join(QR_DIR, qr_file))
#
#     # Simulate QR scan: read back the payload that would be inside the QR
#     # (In real system, scanner returns qr_payload directly)
#     qr_payload = json.dumps({"u": f"user_{row_index + 1}", "p": f"pass_{row_index + 1}"})
#
#     payload = json.loads(qr_payload)
#     username = payload["u"]
#     password = payload["p"]
#
#     recovered_json, status = auth.Login(username, password)
#     print("Login status:", status)
#     if status == "OK":
#         print("Recovered row JSON:", recovered_json)


def read_nab_data(root_folder, label_json_path):
    with open(label_json_path, "r") as f:
        label_dict = json.load(f)

    all_dfs = []

    for sub_folder in os.listdir(root_folder):
        sub_folder_path = os.path.join(root_folder, sub_folder)
        if os.path.isdir(sub_folder_path):
            for file in os.listdir(sub_folder_path):
                if file.endswith(".csv"):

                    file_path = os.path.join(sub_folder_path, file)

                    df = pd.read_csv(file_path)

                    df['timestamp'] = pd.to_datetime(df['timestamp'])

                    df['label'] = 0

                    relative_path = os.path.relpath(file_path, start="Dataset/NAB/NAB-master/NAB-master/data/")
                    relative_path = relative_path.replace("\\", "/")  # for Windows compatibility

                    intervals = label_dict.get(relative_path, [])

                    for interval in intervals:
                        start_time = pd.to_datetime(interval[0])
                        end_time = pd.to_datetime(interval[1])

                        mask = (df['timestamp'] >= start_time) & (df['timestamp'] <= end_time)
                        df.loc[mask, 'label'] = 1

                    all_dfs.append(df)

    combined_df = pd.concat(all_dfs, ignore_index=True)

    return combined_df


def Read_data(DB):
    if DB == "NAB":
        root_folder = "Dataset/NAB/NAB-master/NAB-master/data"
        label_json_path = "Dataset/NAB/NAB-master/NAB-master/labels/combined_windows.json"
        data = read_nab_data(root_folder, label_json_path)

        data = data.drop_duplicates()

        X = data.drop(columns=["label"])

        y = data["label"]

        object_columns = X.select_dtypes(
            include=["object"]).columns.tolist()

        label_encoders = {}

        for col in object_columns:
            le = LabelEncoder()
            X[col] = le.fit_transform(X[col].astype(str))
            label_encoders[col] = le

        os.makedirs("Encoders/", exist_ok=True)
        with open(f"Encoders/{DB}_label_encoders.pkl", "wb") as f:
            pickle.dump(label_encoders, f)

        Imp = KNNImputer(n_neighbors=3)

        temp1 = X.drop(columns='timestamp')

        After_imputation = Imp.fit_transform(temp1)

        # If you really need to impute y as well
        y_array = Imp.fit_transform(np.array(y).reshape(-1, 1)).ravel()

        std = StandardScaler()
        std_out = std.fit_transform(After_imputation)
        std_df = pd.DataFrame(std_out, columns=temp1.columns)

        df = pd.concat(
            [X["timestamp"].reset_index(drop=True), std_df.reset_index(drop=True)],
            axis=1
        )

        # ------------ Registration ------------
        qr_files = []
        for i in range(len(df)):
            auth = Authentication(df.iloc[i], num=i + 1)  # user_1, user_2, ...
            qr_filename = auth.Registration()  # encrypt + blockchain + QR
            qr_files.append(qr_filename)

        # ------------ Login phase on 3 random users ------------
        test_indices = random.sample(range(len(df)), 3)
        sel_features = []
        sel_labels = []

        for i in test_indices:
            # 1) Read QR image for this user
            qr_filename = qr_files[i]
            qr_path = os.path.join(QR_DIR, qr_filename)

            img = cv2.imread(qr_path)
            detector = cv2.QRCodeDetector()
            payload, bbox, straight = detector.detectAndDecode(img)

            if not payload:
                print(f"[WARN] Could not decode QR for row {i}")
                continue

            # 2) Extract username & password from QR JSON
            try:
                info = json.loads(payload)
                username = info["u"]
                password = info["p"]
            except Exception as e:
                print(f"[ERROR] Invalid QR payload for row {i}: {e}")
                continue

            # 3) Login → blockchain verify + decrypt
            auth = Authentication(df.iloc[i], num=i + 1)
            decrypted_json, status = auth.Login(username, password)

            if status != "OK":
                print(f"[ERROR] Login failed for row {i}: {status}")
                continue

            # 4) Convert JSON string back to feature vector (Series)
            row_series = pd.read_json(decrypted_json, typ="series")

            # Exclude timestamp when saving as features (optional)
            feature_vec = row_series.drop(labels=["timestamp"]).to_numpy(dtype=float)

            sel_features.append(feature_vec)
            sel_labels.append(y_array[i])

        # ------------ Save selected features + labels ------------
        os.makedirs(f"Data_loader\\{DB}", exist_ok=True)
        np.save(f"Data_loader\\{DB}\\features.npy", np.array(sel_features))
        np.save(f"Data_loader\\{DB}\\labels.npy", np.array(sel_labels))
