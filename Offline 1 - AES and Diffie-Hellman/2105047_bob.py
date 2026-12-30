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

#SECTION 1: loading
def load_module_from_file(module_alias, filename):
    """
    Load a Python file as a module, even if its filename starts with a digit.
    module_alias: any valid Python identifier we assign as the module name
    filename:the actual file name (e.g. '2105047_aes.py')
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    filepath =os.path.join(script_dir, filename)
    spec = importlib.util.spec_from_file_location(module_alias, filepath)
    mod= importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Load our AES module (decryption, key expansion, padding, display helpers)
aes_mod= load_module_from_file("aes_module", "2105047_aes.py")

# Load our DH module (secret key generation)
dh_mod =load_module_from_file("dh_module", "2105047_dh.py")


# SECTION 2 : SOCKET MESSAGING HELPERS

# Every message is framed as:
#   [4 bytes: message length, big-endian] [message body, UTF-8]
# length er LSB thakbe array er shobche higher index e, msb thakbe [0] te, just like we read from left to right

#for example, the string "Hello" is sent as:
 # [0, 0, 0, 5] [72, 101, 108, 108, 111]   (length=5, body="Hello")

def send_msg(sock, text):
    """Send a text string with a 4-byte big-endian length prefix."""
    data = text.encode('utf-8')
    n= len(data)
    b0 = (n >> 24) & 0xFF
    b1 = (n >> 16) & 0xFF
    b2 = (n >> 8)& 0xFF
    b3 =  n & 0xFF
    sock.sendall(bytes([b0, b1, b2, b3]))
    sock.sendall(data)


def recv_msg(sock):
    """Receive a text string that was sent with send_msg()."""
    # Read the 4-byte length prefix
    len_buf = b""
    while len(len_buf) < 4:
        chunk = sock.recv(4 - len(len_buf))
        if not chunk:
            return ""
        len_buf = len_buf + chunk

    n = ((len_buf[0] << 24) |
         (len_buf[1] << 16) |
         (len_buf[2]<< 8) |
          len_buf[3])

    # Read exactly n bytes of message body
    body = b""
    while len(body) < n:
        chunk = sock.recv(n - len(body))
        if not chunk:
            break
        body=body + chunk

    return body.decode('utf-8')


# SECTION 3 : HEX ENCODING FOR DATA TRANSMISSION
# Binary bytes are encoded as compact hex (no spaces) for sending, and decoded back to bytes on arrival.

def bytes_to_compact_hex(byte_list):
    """Convert a list of byte values to a compact hex string(no spaces)."""
    result = ""
    for b in byte_list:
        result= result + format(b, '02x')
    return result


def compact_hex_to_bytes(hex_str):
    """Convert a compact hex string (no spaces) back to a list of byte values."""
    result = []
    i= 0
    while i+ 1 < len(hex_str):
        byte_val= int(hex_str[i: i + 2], 16)
        result.append(byte_val)
        i= i + 2
    return result


# SECTION 4 : AES KEY DERIVATION FROM DH SHARED SECRET
#
# Same method as Alice: take the low k bits of the shared secret s,
# expressed in big-endian byte order, as the AES key.
# Both sides must use identical logic so they produce the same key.

def derive_aes_key_bytes(shared_secret, k):
    """
    Extract the low k bits of shared_secret as a big-endian byte list.
    k = 128, 192, or 256  (matching the AES key size in bits).
    Returns a list of k//8 byte values.
    """
    key_len = k // 8   # 16, 24, or 32 bytes

    # Mask off all but the low k bits
    mask= (1 << k) - 1
    key_int = shared_secret & mask

    # Extract bytes, starting from LSB
    raw = []
    temp = key_int
    for i in range(key_len):
        raw.append(temp & 0xFF)
        temp = temp >> 8

    # Reverse to get big-endian order, jate MSB thake [0] te, just like we read from left to right
    raw.reverse()
    return raw


# SECTION 5 : HANDLE ONE ALICE SESSION
# Called once per accepted connection.
# Runs the full DH + AES decrypt + display + reply flow.


def handle_session(conn, alice_addr):
    """
    Handle one complete Alice->Bob session over the given socket.
    conn: the accepted socket connection
    alice_addr: (ip, port) tuple of Alice's address
    """
    print()
    print("New connection from Alice: " + alice_addr[0] + ":" + str(alice_addr[1]))
    print()

    # PHASE A: RECEIVE DH PARAMETERS FROM ALICE AND SEND BACK B

    print("Phase A: Diffie-Hellman Key Exchange")
    print()

    # Receive Alice's message: "K=<k>\nP=<P>\nG=<g>\nA=<A>"
    dh_init = recv_msg(conn)

    # Parse the message line by line
    k = 128    # default
    p = 0
    g = 2
    A = 0

    for line in dh_init.split('\n'):
        line = line.strip()
        if line.startswith("K="):
            k = int(line[2:])
        elif line.startswith("P="):
            p = int(line[2:])
        elif line.startswith("G="):
            g = int(line[2:])
        elif line.startswith("A="):
            A = int(line[2:])

    # Figure out nk from k so key schedule uses the right size
    if k == 128:
        nk = 4
    elif k == 192:
        nk = 6     
    else:
        nk = 8    

    print("Received from Alice:")
    print("  k (prime bit length) = " + str(k))
    print("  Prime P (" + str(p.bit_length()) + " bits):")
    print("    " + str(p))
    print("  Generator g = " + str(g))
    print("  Alice's public A:")
    print("    " + str(A))
    print()

    # Bob generates his own secret Kb and public value B = g^Kb mod P
    kb = dh_mod.generate_secret(p)
    B= pow(g, kb, p)     # B = g^Kb mod P

    print("Bob's DH parameters:")
    print("  Secret Kb = " + str(kb) + "   [kept private]")
    print("  Public B  = g^Kb mod P")
    print("    " + str(B))
    print()

    # Send B to Alice
    send_msg(conn, "B=" + str(B))
    print("Sent public value B to Alice.")
    print()

    # Bob computes the shared secret: s = A^Kb mod P = g^(Ka*Kb) mod P
    t_secret_start = time.perf_counter()
    shared_secret= pow(A, kb, p)     # A^Kb mod P
    t_secret_ms= (time.perf_counter() - t_secret_start) * 1000

    print("Shared secret  s = A^Kb mod P")
    print("  s = " + str(shared_secret))
    print("  (computed in " + format(t_secret_ms, ".6f") + " ms)")
    print()

    # PHASE B: DERIVE THE AES KEY

    print("Phase B: AES Key Derivation")
    print()

    # Derive AES key bytes from the low k bits of s
    aes_key_bytes = derive_aes_key_bytes(shared_secret, k)

    # Run key schedule and time it
    t_ks_start = time.perf_counter()
    round_keys, nr = aes_mod.key_expansion(aes_key_bytes, nk)
    t_ks_ms= (time.perf_counter() - t_ks_start) * 1000

    print("Method: AES key = low " + str(k) + " bits of shared secret s")
    print("AES-" + str(k) + " key:")
    print("  In HEX: " + aes_mod.to_hex_string(aes_key_bytes))
    print("  Key schedule computed in " + format(t_ks_ms, ".6f") + " ms")
    print()

    # SYNC: Exchange READY signals with Alice

    # Receive Alice's READY
    alice_ready = recv_msg(conn)
    # Send our READY back
    send_msg(conn, "READY")

    if alice_ready.strip() == "READY":
        print("Both sides ready. Waiting for ciphertext...")
    print()

    # PHASE C: RECEIVE AND DECRYPT THE CIPHERTEXT

    print("Phase C: Receiving and Decrypting")
    print()

    # Receive Alice's payload
    # Format (TEXT): "TYPE=TEXT\nMODE=<ECB|CBC>\nDATA=<compact_hex>"
    # Format (FILE):  "TYPE=FILE\nNAME=<filename>\nMODE=<ECB|CBC>\nDATA=<compact_hex>"
    payload = recv_msg(conn)

    # Parse payload fields
    send_type  = "TEXT"
    file_name  = ""
    mode_label = "CBC"
    cipher_hex = ""

    for line in payload.split('\n'):
        line = line.strip()
        if line.startswith("TYPE="):
            send_type = line[5:]
        elif line.startswith("NAME="):
            file_name = line[5:]     # other file types
        elif line.startswith("MODE="):
            mode_label = line[5:]
        elif line.startswith("DATA="):
            cipher_hex = line[5:]

    # Decode the compact hex back to bytes
    full_output = compact_hex_to_bytes(cipher_hex)

    print("Received payload:")
    print("  Type:  " + send_type)
    if send_type == "FILE":
        print("  File:  " + file_name)      # other file types
    print("  Mode:  " + mode_label)
    print("  Size:  " + str(len(full_output)) + " bytes of ciphertext")
    print()

    # Print the ciphertext (matching the sample output format)
    print("=" * 24 + " AES / " + mode_label + " " + "=" * 24)
    print()
    print("Ciphered Text received from Alice:")
    if mode_label == "CBC":
        print("(IV is the first 16 bytes, followed by the actual ciphertext)")
    print("In HEX:   " + aes_mod.to_hex_string(full_output))
    print("In ASCII: " + aes_mod.to_ascii_string(full_output))
    print()

    # Decrypt
    t_dec_start = time.perf_counter()

    if mode_label == "ECB":
        before_unpad, after_unpad = aes_mod.ecb_decrypt(full_output, round_keys, nr)
    else:
        # full_output = IV (first 16 bytes) + ciphertext
        before_unpad, after_unpad = aes_mod.cbc_decrypt(full_output, round_keys, nr)

    t_dec_ms = (time.perf_counter() - t_dec_start) * 1000

    # PHASE D: DISPLAY DECRYPTED RESULT

    if send_type == "TEXT":
        # Show the decryption output in the Task-1 sample format
        print("Deciphered Text:")
        print("Before Unpadding:")
        print("In HEX:   " + aes_mod.to_hex_string(before_unpad))
        print("In ASCII: " + aes_mod.to_ascii_string(before_unpad))
        print("After Unpadding:")
        print("In ASCII: " + aes_mod.to_ascii_string(after_unpad))
        print("In HEX:   " + aes_mod.to_hex_string(after_unpad))
        print()

    else:
        # other file types : save the decrypted file bytes to disk
        save_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),"received_files")
        if not os.path.exists(save_dir):
            os.makedirs(save_dir)

        save_path = os.path.join(save_dir, file_name)

        # Write the raw bytes to the file
        f = open(save_path, 'wb')
        for b in after_unpad:
            f.write(bytes([b]))
        f.close()

        print("Decrypted file saved:")                                          
        print("  File name:     " + file_name)                                 
        print("  Saved to:      " + save_path)                                
        print("  Size on disk:  " + str(len(after_unpad)) + " bytes")          

    # Print timing summary
    print("Execution Time Details:")
    print("  DH shared secret (A^Kb mod P): " + format(t_secret_ms, ".6f") + " ms")
    print("  AES key schedule:              " + format(t_ks_ms,     ".6f") + " ms")
    print("  AES decryption:                " + format(t_dec_ms,    ".6f") + " ms")
    print()

    # PHASE E: SEND CONFIRMATION BACK TO ALICE

    if send_type == "TEXT":
        # Send OK + the decrypted text (hex-encoded for safe transmission)
        response = ("OK\n" +
                    "TEXT=" + bytes_to_compact_hex(after_unpad))
    else:
        # other file types : tell Alice the saved filename
        response = ("OK\n" +
                    "SAVED=" + save_path)    # other file types

    send_msg(conn, response)
    print("Sent confirmation to Alice.")

    conn.close()
    print()
    print("Session with Alice complete.")
    print("-" * 60)


# SECTION 6- MAIN BOB SERVER PROGRAM

def main():
    print("   Bob (Receiver / Server) ...................")
    print()
    

    # Ask for the port (default 9999)
    port_input = input("Server port (press Enter for 9999): ").strip()
    if port_input == "":
        port = 9999
    else:
        try:
            port = int(port_input)
        except ValueError:
            port = 9999

    print()

    # Create the TCP server socket
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server_sock.bind(('0.0.0.0', port))
    server_sock.listen(5)

    print("Bob's server is running on port " + str(port))
    print("Waiting for Alice to connect... (press Ctrl+C to stop)")
    print()

    # Keep accepting sessions until the user presses Ctrl+C
    try:
        while True:
            try:
                conn, alice_addr = server_sock.accept()
                handle_session(conn, alice_addr)
                print("Ready for next connection.")
                print()
            except Exception as session_err:
                print("Session error: " + str(session_err))
                print("Waiting for next connection...")
                print()

    except KeyboardInterrupt:
        print()
        print("Bob's server stopped by user.")

    server_sock.close()


if __name__ == "__main__":
    main()



# What Bob does:
#   1. Listens on port 9999 as a TCP server
#   2. Accepts a connection from Alice
#   3. Receives DH parameters (K, P, g, A) from Alice
#   4. Generates his own secret Kb, computes B = g^Kb mod P, sends B to Alice
#   5. Computes the shared secret s = A^Kb mod P
#   6. Derives the same AES key Alice has (low k bits of s)
#   7. Exchanges READY signal with Alice
#   8. Receives Alice's encrypted payload (ciphertext)
#   9. Decrypts and displays the message (or saves a file, bonus hehe)
#  10. Sends a confirmation with the decrypted text back to Alice
#  11. Keeps the server running for more sessions (Ctrl+C to stop)
