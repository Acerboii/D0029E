import hashlib
import py_compile, importlib.util, os
import subprocess
from pathlib import Path
import sys


# ------------------------------
# RSA KEY GENERATION & ENCRYPT/DECRYPT
# ------------------------------

def generate_rsa_key(p_hex, q_hex, e_hex):
    # Convert hex primes and exponent to integers
    p = int(p_hex, 16)
    q = int(q_hex, 16)
    e = int(e_hex, 16)

    # Compute RSA modulus n and Euler's totient φ(n)
    n = p * q
    phi = (p - 1) * (q - 1)

    # Compute private key exponent d (modular inverse of e mod φ(n))
    d = pow(e, -1, phi)

    # Return (public key, private key) as tuples of hex strings
    return (hex(e)[2:], hex(n)[2:]), (hex(d)[2:], hex(n)[2:])


def rsa_encrypt(msg: bytes, pub):
    # Convert public key parts back to integers
    e = int(pub[0], 16)
    n = int(pub[1], 16)

    # Convert message bytes to integer
    m = int.from_bytes(msg, "big")

    # RSA encryption: c = m^e mod n
    return hex(pow(m, e, n))[2:]


def rsa_decrypt(ct_hex, priv):
    # Convert private key parts and ciphertext back to integers
    d = int(priv[0], 16)
    n = int(priv[1], 16)
    c = int(ct_hex, 16)

    # RSA decryption: m = c^d mod n
    m = pow(c, d, n)

    # Convert decrypted integer back to bytes
    return m.to_bytes((m.bit_length() + 7) // 8, "big")


# ------------------------------
# TASK 1 – RSA KEY GENERATION & BASIC ENCRYPT/DECRYPT
# ------------------------------

def task1():
    print("Task 1.1")
    # Generate RSA keys from given primes and exponent
    pub, priv = generate_rsa_key(
        'F7E75FDC469067FFDC4E847C51F452DF',
        'E85CED54AF57E53E092113E62F436F4F',
        '0D88C3'
    )
    print("pub:", pub, "\npriv:", priv, "\n")

    print("Task 1.2")
    # Predefined public and private key pair (lab values)
    pub_lab = ("010001", "DCBFFE3E51F62E09CE7032E2677A78946A849DC4CDDE3A4D0CB81629242FB1A5")
    priv_lab = ("74D806F9F3A62BAE331FFE3F0A68AFE35B3D2E4794148AACBC26AA381CD7D30D", pub_lab[1])

    # Encrypt a short message using public key
    msg = b"A top secret!"
    ct = rsa_encrypt(msg, pub_lab)
    print("ct:", ct)

    # Decrypt ciphertext using private key
    decrypted = rsa_decrypt(ct, priv_lab)
    print("decrypted:", decrypted.decode(), "\n")

    print("Task 1.3")
    # Decrypt a given ciphertext and print plaintext
    C = "8C0F971DF2F3672B28811407E2DABBE1DA0FEBBBDFC7DCB67396567EA1E2493F"
    print("plaintext:", rsa_decrypt(C, priv_lab).decode(errors="ignore"), "\n")

    # Return (e, d, n) for use in later tasks
    d = int(priv[0], 16)
    n = int(priv[1], 16)
    e = int(pub[0], 16)

    return e, d, n  


# ------------------------------
# TASK 2 – DIGITAL SIGNATURE DEMO
# ------------------------------

def task2(e, d, n):
    print("Task 2.1")

    # Example message to sign
    M = "I owe you $2000."
    m = int.from_bytes(M.encode(), "big")

    # Sign message (s = m^d mod n)
    s = pow(m, d, n)
    print("s =", s)

    # Verify by recovering original message (m = s^e mod n)
    verified_m = pow(s, e, n)
    recovered_M = verified_m.to_bytes((verified_m.bit_length() + 7) // 8, "big").decode()
    print(f"Recovered message: {recovered_M}")

    print("Task 2.2")
    # Demonstrate verifying a precomputed signature
    M2 = "Launch a missile."
    s2 = 0x643D6F34902D9C7EC90CB0B2BCA36C47FA37165C0005CAB026C0542CBDB6802F
    e2 = 0x010001
    n2 = 0xAE1CD4DC432798D933779FBD46C6E1247F0CF1233595113AA51B450F18116115

    verified_m2 = pow(s2, e2, n2)
    recovered_M2 = verified_m2.to_bytes((verified_m2.bit_length() + 7) // 8, "big").decode()
    print(f"Recovered message: {recovered_M2}")


# ------------------------------
# TASK 2.3 & 2.4 – SIGNING & VERIFYING MD5 HASHES
# ------------------------------

def sign_md5_hash(M, d, n):
    print("Task 2.3")
    # Compute MD5 hash of message
    m = hashlib.md5(M.encode()).digest()
    m_int = int.from_bytes(m, "big")

    # Sign hash using RSA private key
    s = pow(m_int, d, n)
    print("s =", s)
    print(m)
    return s


def verify_md5_hash(M, s, e, n):
    print("Task 2.4")
    # Decrypt signature using public key
    verified_m = pow(s, e, n)

    # Convert decrypted integer back to 16-byte MD5 hash
    recovered_M = verified_m.to_bytes(16, "big")

    # Compute MD5 of message again
    m_hash = hashlib.md5(M.encode()).digest()

    print(f"Recovered message: {recovered_M}")
    print(m_hash == recovered_M)
    return m_hash == recovered_M


# ------------------------------
# TASK 3 – CERTIFICATE SIGNATURE VERIFICATION
# ------------------------------

def verify_cert_signature(sig, pub, body_hash):
    # Convert inputs to integers
    e = int(pub[0], 16)
    n = int(pub[1], 16)
    s = int(sig, 16)

    # "Decrypt" the signature (verifies the signature value)
    m = pow(s, e, n)
    recovered = m.to_bytes((m.bit_length() + 7) // 8, "big")

    # Extract hash from end of decrypted signature structure
    recovered_hash = recovered[-32:]
    expected_hash = bytes.fromhex(body_hash)

    print("Recovered digest:", recovered_hash.hex())
    print("Expected digest: ", expected_hash.hex())
    return recovered_hash == expected_hash


def task3():
    print("task3")
    # Example issuer public key (RSA)
    e = "10001"
    n = "A567708DD0568164151761CDB906D4AD19908C2650379816639254DBD9CC840593ECD3EC081BA0605143487D2BC748969EB42DDA9DC8273B57A19FABF0D60ED40E30CA6F9BB1D1D6A49D323E584E356F4558687117FC3ED85D82A02FB2516CB01A5DB859CE3565C88BA1AF1037FFE39C5DC2491734FF8C2B8B8DF0BC712C930C1D05C4BAC7CDAAC95E7CD1C901F79C03F6FC0A5DF4DA7BE6DB764270EBF44D22DA00776FD6C95F17FDDA752EA5570CF6EA5CB6E073A568CFA174E275827E109FC1F5A2EB01E938B10A44CCD3C289F54935820A34B31CE988C2474E820E0A36F0474F8AF1290475DACDE19A5CFF5E9D9895BA9A43D04AA21705010430D332B38F"
    pub = (e, n)

    # Example signature & expected body hash (hex)
    sig = "3c161d3e92a2d8d42622be86539c3d49c82e8084361ec264e1028198c2117e7f498ee814a4b7c30bceabaaf8a355ea8c1d5cfa2f24a8e8ce142609306cbccfa3ea76b0497fae3576a7e52302ea30009ca3b1a1edf52ef98ba7590ab438a5d27686216bfad84e9795a50af9ed1d51466e8efbeb9481a26a8094736fafa4e4f1d925f6f2b6229755c1519dce0f12d5466d422d45d1a638f5f1c7602d91728d25622af30dc77848e4e3e5f874c01438cd63bc26a7a700c4a1613e6bc4470e891519d8fdc9adcd8ad53c672b96f1f72a32dd8e5ee70360ab374eaedb3970f06e5218cb1f3d7678d8609b6b89c8abb0989616e52d7f6470ed9041907dea4b4a77214b"
    body_hash = "571737b2d6af08ff10bee92ec1d1b5494ce508a844a53ada205d146ac691329d"
    

    # Verify that signature matches expected body hash
    ok = verify_cert_signature(sig, pub, body_hash)
    print("Signature valid?", ok)


# ------------------------------
# TASK 4 – MD5 COLLISION ATTACK ON PYTHON BYTECODE
# ------------------------------

def task4(d,n):
    print("task 4.3")

    # Helper to find runs of bytes (needle) in file
    def detect_run(data: bytes, needle: bytes) -> int:
        idx = data.find(needle)
        if idx == -1:
            raise ValueError("Needle not found")
        return idx

    # Compile a python file to .pyc bytecode
    source = "source.py"
    py_compile.compile(source)
    pycache = Path("__pycache__")
    candidates = list(pycache.glob("source.*.pyc"))
    
    pyc_path = candidates[0]
    original = bytearray(pyc_path.read_bytes())

    # Locate placeholder runs of 'x' and 'y'
    start_x = detect_run(original, b"x" * 32)
    start_y = detect_run(original, b"y" * 32)

    # Compute lengths of these runs
    def run_len(data: bytes, start: int, ch: bytes) -> int:
        i = start
        while i < len(data) and data[i:i+1] == ch:
            i += 1
        return i - start

    len_x = run_len(original, start_x, b"x")
    len_y = run_len(original, start_y, b"y")
    print(f"[+] Detected x-string length = {len_x}, y-string length = {len_y}")

    # Ensure x appears before y
    if start_y < start_x:
        start_x, start_y = start_y, start_x
        len_x, len_y = len_y, len_x
        print("[*] x/y order swapped to ensure x appears before y in memory")

    def next_mult(n, b):
        # Round up n to nearest multiple of b (blocksize, mult of 64)
        return ((n + b - 1) // b) * b

    # Start with 64-byte guess for collision block size
    block_guess = 64
    prefix_len = next_mult(start_x, block_guess)
    last_p = last_q = None

    # Iteratively search for collision block size using md5collgen
    for _ in range(8):
        tmp = bytearray(original)
        offset = start_y + prefix_len - start_x

        # Fill region between x and y with 'x' to align data
        if offset > start_y:
            tmp[start_y:offset] = b"x" * (offset - start_y)

        # Also pad after collision block start
        after_block_start = offset + block_guess
        if after_block_start < start_y + len_y:
            tmp[after_block_start:start_y + len_y] = b"x" * (start_y + len_y - after_block_start)

        # Run chosen-prefix collision generator
        subprocess.run(["md5collgen", "-p", "/dev/stdin", "-o", "p", "q"], input=bytes(tmp[:prefix_len]), check=True)
        
        # Read outputs
        p_data = Path("p").read_bytes()
        q_data = Path("q").read_bytes()
        # We slice off just the collision block (the part after our chosen prefix)
        p_block = p_data[prefix_len:]
        q_block = q_data[prefix_len:]

        collision_size = len(p_block)
        new_prefix = next_mult(start_x, collision_size)
        print(f"    iter: block_guess={block_guess}, collision_size={collision_size}, prefix_len={prefix_len} -> new_prefix_len={new_prefix}")

        if new_prefix == prefix_len and collision_size == block_guess:
            # Found stable collision size
            last_p, last_q = p_block, q_block
            break

        # Adjust guess and try again
        block_guess = collision_size
        prefix_len = new_prefix
        last_p, last_q = p_block, q_block

    # Use final chosen-prefix collision result
    collision_size = len(last_p)
    prefix_len = next_mult(start_x, collision_size)
    print(f"[+] Using collision_size = {collision_size}, prefix_len = {prefix_len}")

    offset = start_y + prefix_len - start_x
    
    final = bytearray(original)
    # Align final data
    if offset > start_y:
        final[start_y:offset] = b"x" * (offset - start_y)
    after_block_start = offset + collision_size
    if after_block_start < start_y + len_y:
        final[after_block_start:start_y + len_y] = b"x" * (start_y + len_y - after_block_start)

    # Construct benign version (both blocks = p)
    benign = bytearray(final)
    benign[offset:offset + collision_size] = last_p
    benign[prefix_len:prefix_len + collision_size] = last_p
    Path("benign.pyc").write_bytes(benign)

    # Construct malicious version (one block = q)
    malicious = bytearray(final)
    malicious[offset:offset + collision_size] = last_p
    malicious[prefix_len:prefix_len + collision_size] = last_q
    Path("malicious.pyc").write_bytes(malicious)

    # Verify MD5 hashes match (collision successful)
    md_b = hashlib.md5(Path("benign.pyc").read_bytes()).hexdigest()
    md_m = hashlib.md5(Path("malicious.pyc").read_bytes()).hexdigest()
    print(f"[+] MD5(benign.pyc)   = {md_b}")
    print(f"[+] MD5(malicious.pyc)= {md_m}")

    if md_b == md_m:
        print("[+] Success: MD5s are identical.")

    md_b_bytes = bytes.fromhex(md_b)
    md_m_bytes = bytes.fromhex(md_m)

    # Sign hash using RSA private key
    m_int1 = int.from_bytes(md_b_bytes, "big")
    m_int2 = int.from_bytes(md_m_bytes, "big")
    
    s1 = pow(m_int1, d, n)
    s2 = pow(m_int2, d, n)
    
    print("Signatures are identical:", s1==s2)
    

# ------------------------------
# MAIN ENTRYPOINT
# ------------------------------

def main():
    e, d, n = task1()
    task2(e, d, n)
    M = "Launch a missile."
    s = sign_md5_hash(M, d, n)
    b = verify_md5_hash(M, s, e, n)
    task3()
    task4(d,n)

# Run full workflow
main()
