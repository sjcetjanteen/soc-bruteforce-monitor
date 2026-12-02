uvicorn app:app --host 192.168.56.1 --port 8000 --reload




kali

mkdir -p ~/jtr_corpus && cd ~/jtr_corpus

.............................

python3 - << 'EOF' > hashes.txt
import subprocess, secrets

samples = [
    ("user1", "password123"),
    ("user2", "qwerty"),
    ("user3", "Summer2026!"),
    ("user4", "P@ssw0rd1"),
    ("user5", "letmein"),
    ("user6", "Tr0ub4dor&3!x9Z"),
]

for u, pw in samples:
    salt = secrets.token_hex(8)
    h = subprocess.check_output(
        ["openssl", "passwd", "-6", "-salt", salt, pw],
        text=True
    ).strip()
    print(f"{u}:{h}")
EOF
cat hashes.txt

....................
run john ripper as planned

john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt
john --show hashes.txt

.......................

curl -s -X POST http://192.168.56.1:8000/api/runs \
  -H "Content-Type: application/json" \
  -d '{
    "tool_name": "john_the_ripper_rockyou",
    "target_user": "corpus_batch",
    "attempts": 14344391,
    "cracked_password": "3/6 (qwerty, letmein, password123)",
    "notes": "Offline sha512crypt dictionary attack with rockyou.txt"
  }'

  .................................