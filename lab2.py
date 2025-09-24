import hashlib

def generate_rsa_key(p_hex, q_hex, e_hex):
    p = int(p_hex, 16)
    q = int(q_hex, 16)
    e = int(e_hex, 16)
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    return (hex(e)[2:], hex(n)[2:]), (hex(d)[2:], hex(n)[2:])

def rsa_encrypt(msg: bytes, pub):
    e = int(pub[0], 16)
    n = int(pub[1], 16)
    m = int.from_bytes(msg, "big")

    return hex(pow(m, e, n))[2:]

def rsa_decrypt(ct_hex, priv):
    d = int(priv[0], 16)
    n = int(priv[1], 16)
    c = int(ct_hex, 16)
    m = pow(c, d, n)

    return m.to_bytes((m.bit_length() + 7) // 8, "big")

def task1():
    print("Task 1.1")
    pub, priv = generate_rsa_key(
        'F7E75FDC469067FFDC4E847C51F452DF',
        'E85CED54AF57E53E092113E62F436F4F',
        '0D88C3'
    )
    print("pub:", pub, "\npriv:", priv, "\n")

    print("Task 1.2")
    pub_lab = ("010001", "DCBFFE3E51F62E09CE7032E2677A78946A849DC4CDDE3A4D0CB81629242FB1A5")
    priv_lab = ("74D806F9F3A62BAE331FFE3F0A68AFE35B3D2E4794148AACBC26AA381CD7D30D", pub_lab[1])
    msg = b"A top secret!"
    ct = rsa_encrypt(msg, pub_lab)
    print("ct:", ct)
    decrypted = rsa_decrypt(ct, priv_lab)
    print("decrypted:", decrypted.decode(), "\n")

    print("Task 1.3")
    C = "8C0F971DF2F3672B28811407E2DABBE1DA0FEBBBDFC7DCB67396567EA1E2493F"
    print("plaintext:", rsa_decrypt(C, priv_lab).decode(errors="ignore"), "\n")

    # Extract e, d, n here
   
    d = int(priv[0], 16)
    n = int(priv[1], 16)
    e = int(pub[0], 16)

    return e, d, n  

def task2(e, d, n):
    print("Task 2.1")
    # s = m^d mod n
    # Message

    M = "I owe you $2000."
    # s = 21545259874271691418506792125851414902961813270677874141492099420776103070707
    #M = "I owe you $3000."
    # s = 62615738298251019787539017231551277997396734886440496106853914641576354058561

    m = int.from_bytes(M.encode(), "big")  # convert message to integer

    s = pow(m, d, n)
    print("s =", s)

    verified_m = pow(s, e, n)
    recovered_M = verified_m.to_bytes((verified_m.bit_length() + 7) // 8, "big").decode()
    print(f"Recovered message: {recovered_M}")

    print("Task 2.2")
    M2 = "Launch a missile."
    s2 = 0x643D6F34902D9C7EC90CB0B2BCA36C47FA37165C0005CAB026C0542CBDB6802F
    #s2 = 0x643D6F34902D9C7EC90CB0B2BCA36C47FA37165C0005CAB026C0542CBDB6803F
    e2 = 0x010001
    n2 = 0xAE1CD4DC432798D933779FBD46C6E1247F0CF1233595113AA51B450F18116115
    verified_m2 = pow(s2, e2, n2)
    recovered_M2 = verified_m2.to_bytes((verified_m2.bit_length() + 7) // 8, "big").decode()
    print(f"Recovered message: {recovered_M2}")

def sign_md5_hash(M, d, n):

    print("Task 2.3")
    m = hashlib.md5(M.encode()).digest()
    m_int = int.from_bytes(m, "big")
    s = pow(m_int, d, n)
    print("s =", s)
    print(m)
    #print(m_int)
    #print("MD5 hash (hex):", hashlib.md5(M.encode()).hexdigest())
    return s

def verify_md5_hash(M, s, e, n):
    print("Task 2.4")
    verified_m = pow(s, e, n)
    recovered_M = verified_m.to_bytes(16, "big")
    m_hash = hashlib.md5(M.encode()).digest()

    print(f"Recovered message: {recovered_M}")
    
    print(m_hash == recovered_M)
    return m_hash == recovered_M

def main():
    e, d, n = task1()
    task2(e, d, n)
    M = "Launch a missile."
    s = sign_md5_hash(M, d, n)
    #print(s)
    b = verify_md5_hash(M, s, e, n)
    #print(b)


main()
