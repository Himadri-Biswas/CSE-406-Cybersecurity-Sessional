import socket
import os
import sys
import time
import importlib.util


def make_output_safe():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass


make_output_safe()


# SECTION 1 : LOAD HELPER MODULES

def load_module_from_file(module_alias, filename):
    """
    Load a Python file as a module, even if the filename starts with a digit.
    module_alias: a name we give the module (any valid identifier)
    filename:     the actual filename (e.g. '2105047_aes.py')
    """
    # Find the directory this script lives in
    script_dir = os.path.dirname(os.path.abspath(__file__))
    filepath = os.path.join(script_dir, filename)
    spec = importlib.util.spec_from_file_location(module_alias, filepath)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Load the AES module (encryption, decryption, padding, key schedule)
aes_mod = load_module_from_file("aes_module", "2105047_aes.py")

# Load the DH module (prime generation, secret generation)
dh_mod = load_module_from_file("dh_module", "2105047_dh.py")


# SECTION 2 : SOCKET MESSAGING HELPERS
#
# Every message is framed as:
#   [4 bytes: message length in bytes, big-endian] [message bytes in UTF-8]
#
# This tells the receiver exactly how many bytes to read, TCP stream e mixed up hoye jay na

def send_msg(sock, text):
    """
    Send a text string over the socket.
    Prepends a 4-byte big-endian length so the receiver knows how
    many bytes to read.
    """
    # Encode to bytes
    data = text.encode('utf-8')
    n = len(data)

    # Build 4-byte big-endian length prefix
    b0 = (n >> 24) & 0xFF
    b1 = (n >> 16) & 0xFF
    b2 = (n >> 8)  & 0xFF
    b3 =  n & 0xFF
    length_prefix = bytes([b0, b1, b2, b3])

    # Send length, then the message body
    sock.sendall(length_prefix)
    sock.sendall(data)


def recv_msg(sock):
    """
    Receive a text string that was sent with send_msg().
    Reads the 4-byte length first, then reads exactly that many bytes.
    Returns the decoded string.
    """
    # Read the 4-byte length prefix
    len_buf = b""
    while len(len_buf) < 4:
        chunk = sock.recv(4 - len(len_buf))
        if not chunk:
            return ""
        len_buf = len_buf + chunk

    # Decode the big-endian length
    n = ((len_buf[0] << 24) |
         (len_buf[1] << 16) |
         (len_buf[2] << 8)  |
          len_buf[3])

    # Read exactly n bytes of message body
    body = b""
    while len(body) < n:
        chunk= sock.recv(n - len(body))
        if not chunk:
            break
        body= body + chunk

    return body.decode('utf-8')


# SECTION 3 : HEX ENCODING FOR DATA TRANSMISSION
# Binary ciphertext is converted to a compact hex string (no spaces) so that only plain ASCII characters travel over the socket.
# Binary data and peculiar characters e problem hoy na tai

def bytes_to_compact_hex(byte_list):
    """
    Convert a list of byte values to a compact hex string with NO spaces.
    e.g. [0x3e, 0x51, 0x02] -> '3e5102'
    """
    result= ""
    for b in byte_list:
        result = result + format(b, '02x')
    return result


def compact_hex_to_bytes(hex_str):
    """
    Convert a compact hex string (no spaces) back to a list of byte values.
    e.g. '3e5102' -> [0x3e, 0x51, 0x02]
    """
    result = []
    i=0
    while i + 1 < len(hex_str):
        byte_val = int(hex_str[i: i + 2], 16)
        result.append(byte_val)
        i = i + 2
    return result


# SECTION 4 : AES KEY DERIVATION FROM DH SHARED SECRET
#
# After DH, both Alice and Bob have the same large integer s.
# We derive the AES key by taking the low k bits of s.

def derive_aes_key_bytes(shared_secret, k):
    """
    Extract the low k bits of shared_secret as a big-endian byte list.
    k must be 128, 192, or 256 (matching the AES key size).
    Returns a list of k//8 byte values.
    """
    key_len = k // 8    # 16, 24, or 32 bytes

    # Take the low k bits by masking the integer
    mask = (1 << k) - 1
    key_int = shared_secret & mask

    # Extract bytes from the low end (age LSB extracted hobe. [0] te thakbe)
    raw = []
    temp= key_int
    for i in range(key_len):
        raw.append(temp & 0xFF)
        temp = temp >> 8

    # Reverse to get big-endian order (ekhon MSB will be in lowest index, in key_byets[0], just like we read)
    raw.reverse()
    return raw


# SECTION 5 : MAIN ALICE PROGRAM

def main():
    print("   Alice (Sender / Client)...............")
    print()

    # STEP 1: Ask the user what to send
    print("What do you want to send to Bob?")
    print("  1) A text message")
    print("  2) A file (image, PDF, etc.)") 
    send_choice = input("Enter choice [1/2] (default = 1): ").strip()
    print()

    send_type= "TEXT"
    file_path= ""
    file_name = ""
    data_bytes = []    # the raw bytes to encrypt (text or file)
    text_input = ""    # only used for displaying the original text later

    if send_choice == "2":
        #other file types
        send_type = "FILE"
        file_path = input("Enter the full path to the file: ").strip()

        if not os.path.isfile(file_path):
            print("File not found: " + file_path)
            print("Falling back to text message mode.")
            send_type = "TEXT"
        else:
            file_name = os.path.basename(file_path)
            # Read the file as raw bytes
            f = open(file_path, 'rb')
            raw_file = f.read()
            f.close()
            for b in raw_file:
                data_bytes.append(b)
            print("File '" + file_name + "' loaded: " + str(len(data_bytes)) + " bytes.")
            print()

    if send_type == "TEXT":
        text_input = input("Enter the message to send to Bob: ")
        # Convert each character to its ASCII byte value
        for ch in text_input:
            data_bytes.append(ord(ch))

    # STEP 2: Choose encryption mode
    print()
    print("Choose AES encryption mode:")
    print("  1) ECB")
    print("  2) CBC")
    mode_choice = input("Enter choice [1/2] (default = 2 for CBC): ").strip()
    print()

    if mode_choice == "1":
        mode_label = "ECB"
    else:
        mode_label = "CBC"

    # STEP 3: Choose AES key size (k bits) which also sets the DH prime size
    print("Choose DH prime bit length k  (also sets AES key size):")
    print("  1) k = 128  ->  AES-128 key")
    print("  2) k = 192  ->  AES-192 key")
    print("  3) k = 256  ->  AES-256 key")
    k_choice = input("Enter choice [1/2/3] (default = 1 for k=128): ").strip()
    print()

    if k_choice == "2":
        k  = 192
        nk = 6        
    elif k_choice == "3":
        k  = 256
        nk = 8       
    else:
        k  = 128
        nk = 4

    # STEP 4: Ask for Bobs IP and connect
    bob_ip = input("Bob's IP address (press Enter for 127.0.0.1): ").strip()
    if bob_ip == "":
        bob_ip = "127.0.0.1"
    bob_port = 9999

    print()
    print("Connecting to Bob at " + bob_ip + ":" + str(bob_port) + " ...")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((bob_ip, bob_port))
        print("Connected to Bob!")
    except ConnectionRefusedError:
        print()
        print("ERROR: Connection refused.")
        print("Please start Bob first: python 2105047_bob.py")
        return
    except Exception as e:
        print("ERROR: " + str(e))
        return

    print()

    # PHASE A: DIFFIE-HELLMAN KEY EXCHANGE

    print("Phase A: Diffie-Hellman Key Exchange  (k = " + str(k) + " bits)")
    print()

    # Generate a k-bit prime P
    print("Generating " + str(k) + "-bit prime P ...")
    t_prime_start = time.perf_counter()
    p = dh_mod.generate_prime(k)
    t_prime_ms = (time.perf_counter() - t_prime_start) * 1000
    print("Done. (" + format(t_prime_ms, ".4f") + " ms)")
    print()

    #g = 2    # fixed generator
    #generate a random generator g in the range [2, p-2]
    g = dh_mod.find_generator(p)

    # Alice's private secret Ka and public value A
    ka = dh_mod.generate_secret(p)
    A  = pow(g, ka, p)    # A = g^Ka mod P

    # Print Alice's DH parameters
    print("Alice's DH parameters:")
    print("  Prime P  (" + str(p.bit_length()) + " bits):")
    print("    " + str(p))
    print("  Generator g = " + str(g))
    print("  Secret Ka   = " + str(ka) + "   [kept private]")
    print("  Public A    = g^Ka mod P")
    print("    " + str(A))
    print()

    # Send k, P, g, A to Bob in one framed message
    dh_init = ("K=" + str(k)  + "\n" +
               "P=" + str(p)  + "\n" +
               "G=" + str(g)  + "\n" +
               "A=" + str(A))
    send_msg(sock, dh_init)
    print("Sent (k, P, g, A) to Bob.")

    # Receive Bob's public value B
    dh_reply = recv_msg(sock)
    B = 0
    for line in dh_reply.split('\n'):
        line = line.strip()
        if line.startswith("B="):
            B = int(line[2:])

    print("Received Bob's public value B:")
    print("  B = " + str(B))
    print()

    # Compute the shared secret: s = B^Ka mod P
    t_secret_start = time.perf_counter()
    shared_secret  = pow(B, ka, p)
    t_secret_ms    = (time.perf_counter() - t_secret_start) * 1000

    print("Shared secret  s = B^Ka mod P")
    print("  s = " + str(shared_secret))
    print("  (computed in " + format(t_secret_ms, ".6f") + " ms)")
    print()

    # PHASE B: AES KEY DERIVATION

    print("Phase B: AES Key Derivation")
    print()

    # Extract the low k bits of s as the AES key
    aes_key_bytes = derive_aes_key_bytes(shared_secret, k)

    # Run the key schedule and time it
    t_ks_start = time.perf_counter()
    round_keys, nr = aes_mod.key_expansion(aes_key_bytes, nk)
    t_ks_ms    = (time.perf_counter() - t_ks_start) * 1000

    print("Method: AES key = low " + str(k) + " bits of shared secret s")
    print("AES-" + str(k) + " key:")
    print("  In HEX: " + aes_mod.to_hex_string(aes_key_bytes))
    print("  Key schedule computed in " + format(t_ks_ms, ".6f") + " ms")
    print()

    # Tell Bob we are ready; wait for Bob's READY
    send_msg(sock, "READY")
    bob_ready = recv_msg(sock)
    if bob_ready.strip() == "READY":
        print("Both sides ready. Proceeding to encryption.")
    print()

    # PHASE C: AES ENCRYPTION

    print("Phase C: AES-" + str(k) + " / " + mode_label + " Encryption")
    print()

    t_enc_start = time.perf_counter()

    if mode_label == "ECB":
        padded, ciphertext = aes_mod.ecb_encrypt(data_bytes, round_keys, nr)
        full_output = list(ciphertext)    # no IV for ECB

    else:   # CBC
        padded, iv, ciphertext, full_output = aes_mod.cbc_encrypt(data_bytes, round_keys, nr)

    t_enc_ms = (time.perf_counter() - t_enc_start) * 1000

    # Print the plaintext / file info
    if send_type == "TEXT":
        print("Plain Text:")
        print("  In ASCII: " + text_input)
        print("  In HEX:   " + aes_mod.to_hex_string(data_bytes))
        print("  In ASCII (After Padding): " + aes_mod.to_ascii_string(padded))
        print("  In HEX (After Padding):   " + aes_mod.to_hex_string(padded))
    else:
        # other file types
        print("File: " + file_name + "  (" + str(len(data_bytes)) + " bytes)")    
        print("Padded size: " + str(len(padded)) + " bytes")

    print()

    # Print the ciphertext
    print("Ciphered Text:")
    if mode_label == "CBC":
        print("(IV is the first 16 bytes, followed by the actual ciphertext)")
    print("  In HEX:   " + aes_mod.to_hex_string(full_output))
    print("  In ASCII: " + aes_mod.to_ascii_string(full_output))
    print()
    print("Encryption Time: " + str(t_enc_ms) + " ms")
    print()

    # PHASE D: SEND CIPHERTEXT TO BOB

    print("Phase D: Sending to Bob")
    print()

    # Hex-encode the ciphertext (no spaces) for safe transmission
    cipher_hex = bytes_to_compact_hex(full_output)

    if send_type == "TEXT":
        payload = ("TYPE=TEXT\n" +
                   "MODE=" + mode_label + "\n" +
                   "DATA=" + cipher_hex)
    else:
        # other file types : include the original filename so Bob can save it
        payload = ("TYPE=FILE\n" +
                   "NAME=" + file_name + "\n" +
                   "MODE=" + mode_label + "\n" +
                   "DATA=" + cipher_hex)   

    send_msg(sock, payload)
    print("Ciphertext sent to Bob.")
    print("  Payload size: " + str(len(cipher_hex) // 2) + " bytes ("
          + str(len(cipher_hex)) + " hex chars)")
    print()

    # PHASE E: RECEIVE BOB'S CONFIRMATION

    print("Phase E: Bob's Response")
    print()

    bob_response = recv_msg(sock)

    # Parse the response line by line
    status_ok = False
    for line in bob_response.split('\n'):
        line = line.strip()
        if line == "OK":
            status_ok = True
            print("  Status: OK  (Bob decrypted successfully)")

        elif line.startswith("TEXT="):
            # Bob sends the decrypted text as compact hex so any char is safe
            decoded_hex = line[5:]
            decoded_bytes = compact_hex_to_bytes(decoded_hex)
            decrypted_str = ""
            for b in decoded_bytes:
                decrypted_str = decrypted_str + chr(b)
            print("  Bob's decrypted message: " + decrypted_str)

        elif line.startswith("SAVED="):
            # other_file_types : Bob tells us where he saved the file
            saved_path = line[6:]
            print("  Bob saved the decrypted file as: " + saved_path)    # other file types

    if not status_ok:
        print("  WARNING: Did not receive a clean OK from Bob.")
        print("  Raw response: " + bob_response)

    # PRINT TIMING SUMMARY

    print()
    print("=" * 60)
    print("Execution Time Details:")
    print("=" * 60)
    print("  DH prime generation:         " + format(t_prime_ms,  ".6f") + " ms")
    print("  DH shared secret (B^Ka mod P): " + format(t_secret_ms, ".6f") + " ms")
    print("  AES key schedule:            " + format(t_ks_ms,     ".6f") + " ms")
    print("  AES encryption:              " + format(t_enc_ms,    ".6f") + " ms")
    print()
    print("Alice's session complete. Closing connection.")

    sock.close()


if __name__ == "__main__":
    main()


# What Alice does:
#   1. Connects to Bob's server (port 9999)
#   2. Runs DH key exchange: generates prime P and secret Ka,
#      sends P, g, A to Bob; receives B; computes shared secret s = B^Ka mod P
#   3. Derives an AES key from the low k bits of s
#   4. Encrypts a text message (or a file (bonus hehe)) using ECB or CBC mode
#   5. Sends the ciphertext to Bob
#   6. Receives Bob's decryption confirmation and prints it