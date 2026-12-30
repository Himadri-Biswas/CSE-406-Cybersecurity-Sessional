import os
import time

# SECTION 0 : RANDOM NUMBER + MILLER-RABIN PRIMALITY TEST

def get_random_bits(bit_len):
    """
    Make a random integer that is exactly bit_len bits long.
    force the top bit to 1  -> so it really is bit_len bits (not shorter)
    force the bottom bit to 1 -> so it is odd (even numbers > 2 can never be prime)
    """
    # koto byte lagbe bit_len ta bit dhorte
    num_bytes = (bit_len + 7)// 8
    rand_bytes= os.urandom(num_bytes)

    # bytes gulo ke integer e convert kori
    n= 0
    for b in rand_bytes:
        n=(n << 8) | b

    # only keep the low bit_len bits
    n= n & ((1 << bit_len) - 1)

    # top bit ke 1 kori -> guarantees exactly bit_len bits
    n = n | (1 << (bit_len - 1))

    # bottom bit ke 1 kori -> makes it odd
    n=n | 1

    return n


def miller_rabin(n, rounds=40):
    """
    Miller-Rabin primality test.
    Returns True if n is (very probably) prime, False if n is definitely composite.
    'rounds' = how many random witnesses we test. More rounds = more confidence.
    """
    # handle edge cases first
    if n < 2:
        return False
    if n== 2 or n == 3:
        return True
    if n%2 == 0:
        return False

    # write n-1 as (2^r)*d , where d is odd
    d = n-1
    r= 0
    while d%2 == 0:
        d=d // 2
        r=r+1

    # 'rounds' bar random witness diye test kori
    for _ in range(rounds):
        # pick a random base a in the range [2, n-2]
        a = 2 + (get_random_bits(n.bit_length()) % (n - 3))

        x= pow(a, d, n)    # a^d mod n

        if x==1 or x == n-1:
            continue    # ei witness bole "probably prime", next witness e jai

        # square x up to (r-1) times, looking for n-1
        found = False
        for _ in range(r - 1):
            x= (x*x) % n
            if x == n-1:
                found= True
                break

        if not found:
            return False    # a is a witness that n is composite

    return True    # passed every round , so probably prime


# SECTION 1 : SAFE PRIME GENERATION

def generate_prime(bit_len):
    """
    Generate a safe prime P of exactly bit_len bits.
    Safe prime mane P = 2*Q + 1 where Q is ALSO prime.
    so finding generator only needs to test the two prime factors (2 and Q) of P-1.
    """
    while True:
        # Q needs (bit_len - 1) bits, so that P = 2*Q + 1 comes out to bit_len bits
        q = get_random_bits(bit_len - 1)

        # Q itself must be prime first
        if not miller_rabin(q):
            continue    # bad Q, try a fresh one

        # Build the candidate safe prime
        p = 2*q + 1

        # check if p is prime
        if miller_rabin(p):
            return p
        # Otherwise, try a brand new Q



def find_generator(p):
    q = (p - 1)// 2  # the other prime factor of p-1

    g = 2
    while True:
        if pow(g,2,p) != 1 and pow(g, q, p)!= 1:
            return g    # g is a primitive root of p
        g= g+1        # otherwise try the next candidate


def generate_secret(p):
    """
    Generate a random DH private secret in the range [2^(k-1), p-2],
    where k is the bit length of p.
    Lower bound 2^(k-1) diye guarantee kori secret ta at least k bits lomba
    (spec chay Ka and Kb >= k bits). Upper bound p-2 is the largest valid secret.
    """
    # koto byte lagbe prime p ke hold korte
    num_bytes = (p.bit_length() + 7) // 8

    k= p.bit_length()
    low = 2** (k- 1)  # smallest k-bit number
    high=p-2 # largest allowed secret

    # koto ta value ache [low, high] range e
    span= high - low + 1

    while True:
        # Get random bytes
        rand_bytes = os.urandom(num_bytes)

        # Convert to integer
        secret_raw = 0
        for b in rand_bytes:
            secret_raw = (secret_raw << 8) | b

        # Map into [low, high]:
        # (secret_raw % span) is in [0, span-1]
        # adding low , so [low, high] range e chole ashe
        secret = low + (secret_raw % span)

        # Safety check to be absolutely certain the range is correct
        if low <= secret <= high:
            return secret


# SECTION 3 : ONE COMPLETE DH EXCHANGE
#Public parameters: P (large safe prime), g (a verified primitive root of P)

# Alice picks secret Ka, sends A = g^Ka mod P to Bob.
#Bob picks secret Kb, sends B= g^Kb mod P to Alice.
#
# Alice computes shared secret: s= B^Ka mod P = g^(Ka*Kb) mod P
# Bob computes shared secret: s = A^Kb mod P = g^(Ka*Kb) mod P
#
# Both get the same s without ever revealing Ka or Kb.


def run_one_dh_exchange(bit_len):

    t_start= time.perf_counter()

    # Step 1: Generate a safe prime P of bit_len bits
    p = generate_prime(bit_len)

    # Step 2: Find a primitive root (generator) g of P
    g= find_generator(p)

    # Step 3: Alice tar secret Ka choose korbe and computes public value A
    ka = generate_secret(p)
    t_a_start = time.perf_counter()
    A = pow(g, ka, p)    # g^Ka mod P
    t_a_ms= (time.perf_counter() - t_a_start) * 1000

    # Step 4: Bob tar secret Kb choose korbe and computes public value B
    kb= generate_secret(p)
    t_b_start= time.perf_counter()
    B = pow(g, kb, p)# g^Kb mod P
    t_b_ms =(time.perf_counter() - t_b_start) * 1000

    # Step 5: Each side uses the others public value to compute the shared secret
    t_shared_start = time.perf_counter()
    s_alice = pow(B, ka, p)    # B^Ka mod P = g^(Ka*Kb) mod P
    s_bob= pow(A, kb, p)    # A^Kb mod P = g^(Ka*Kb) mod P
    # both sides do one modexp of the same size, so average the two
    t_shared_ms = (time.perf_counter() - t_shared_start) * 1000 / 2

    t_end =time.perf_counter()
    elapsed_ms= (t_end - t_start) * 1000   # convert seconds to ms (full exchange, kept for reference)

    # Both shared secrets must be identical
    secrets_match = (s_alice == s_bob)

    return {
        "p": p,
        "g": g,
        "ka": ka,
        "A": A,
        "kb": kb,
        "B": B,
        "shared_secret": s_alice,
        "secrets_match": secrets_match,
        "time_ms": elapsed_ms,
        "time_a_ms": t_a_ms,      # time to compute A = g^Ka mod P
        "time_b_ms": t_b_ms,      # time to compute B = g^Kb mod P
        "time_shared_ms":t_shared_ms  # time to compute shared key s
    }


# SECTION 4 : TIMING TABLE
#
# Runs 5 complete DH exchanges for each of k = 128, 192, 256 bits.
# Separately times the computation of A, B, and the shared key s, then averages each over the 5 trials.

def run_timing_table():
    """
    Run 5 DH exchanges each for k = 128, 192, 256 bits.
    Print the summary table required by the spec:
        k | Computation time for A | B | shared key s
    (each column is the average over the 5 trials).
    Returns a dict: { k: [result1, result2, result3, result4, result5] }.
    """
    num_trials = 5
    key_sizes  = [128, 192, 256]

    # Collect results for all key sizes first, then format the table
    all_times = {}

    for k in key_sizes:
        print("  k = " + str(k) + " bits:")
        results_for_k =[]

        for trial_num in range(num_trials):
            result = run_one_dh_exchange(k)
            results_for_k.append(result)
            print("    Trial " + str(trial_num + 1) +
                  ":  A=" + format(result["time_a_ms"], ".4f") + " ms" +
                  "   B=" + format(result["time_b_ms"], ".4f") + " ms" +
                  "   shared key s=" + format(result["time_shared_ms"], ".4f") + " ms")

        all_times[k]= results_for_k
        print()

    #  Print the summary table (format required by the assignment spec)
    print("=" * 65)
    print("     Diffie-Hellman Timing Table  (avg over 5 trials)")
    print("=" * 65)

    # Header
    header_line = ("| " + "k (bits)".center(9) + " | " +
                    "A (ms)".center(14)         + " | " +
                    "B (ms)".center(14)         + " | " +
                    "shared key s (ms)".center(18) + " |")
    print(header_line)

    # Divider
    divider = "|" + "-" * 11 + "|" + "-" * 16 + "|" + "-" * 16 + "|" + "-" * 20 + "|"
    print(divider)

    # One data row per key size, averaged over the 5 trials
    for k in key_sizes:
        results = all_times[k]

        total_a = 0.0
        total_b = 0.0
        total_shared = 0.0
        for result in results:
            total_a = total_a + result["time_a_ms"]
            total_b = total_b+ result["time_b_ms"]
            total_shared =total_shared + result["time_shared_ms"]

        avg_a = total_a / num_trials
        avg_b= total_b/num_trials
        avg_shared = total_shared / num_trials

        row = ("| " + str(k).center(9) + " | " +
               format(avg_a, ".4f").center(14) + " | " +
               format(avg_b, ".4f").center(14) + " | " +
               format(avg_shared, ".4f").center(18) + " |")
        print(row)

    print("=" * 65)

    return all_times


# SECTION 5 : DISPLAY HELPERS

def int_to_hex_str(n):
    """
    Convert a large integer n to a lowercase, space-separated hex string.
    e.g. 255 -> 'ff', 256 -> '01 00'
    """
    if n == 0:
        return "00"

    # Extract bytes from the integer (little-endian first, then reverse)
    num_bytes= (n.bit_length() + 7) // 8
    byte_list = []
    temp = n
    for i in range(num_bytes):
        byte_list.append(temp & 0xFF)
        temp= temp >> 8

    # Reverse to get big-endian order (most significant byte first)
    byte_list.reverse()

    # Convert each byte to a two-character hex string
    parts = []
    for b in byte_list:
        parts.append(format(b, '02x'))

    return ' '.join(parts)


# SECTION 6 : INTERACTIVE MAIN PROGRAM
#
# Part 1: Timing table (automatic, k = 128 / 192 / 256, 5 trials each)
# Part 2: Step-by-step interactive DH demo for a user-chosen k

def main():
    print("Diffie-Hellman Key Exchange")
    print()
    print("This program has two parts:")
    print("Part 1 : Automatic timing table (k = 128, 192, 256 bits, 5 trials each)")
    print("Part 2 : Interactive step-by-step DH demo for a chosen k")
    print()

    # PART 1: TIMING TABLE
    print("PART 1: Timing Table")
    print()
    print("Running 5 DH exchanges for each of k = 128, 192, 256 bits.")
    print("Each trial covers: prime generation + public key computation + shared secret.")
    print()

    all_times = run_timing_table()

    print()
    input("Press Enter to continue to Part 2 (interactive demo)...")
    print()

    # PART 2: INTERACTIVE STEP-BY-STEP DH DEMO
    print("PART 2: Interactive DH Exchange Demo")
    print()

    # Ask the user for the prime bit length
    k_input = input("Enter bit length k for prime P (e.g. 128, 192, 256): ").strip()
    try:
        k = int(k_input)
        if k<8:
            print("k must be at least 8. Using k = 128.")
            k = 128
    except ValueError:
        print("Invalid input. Using k = 128.")
        k = 128

    print()

    # Generate the safe prime P
    print("Generating a " + str(k) + "-bit safe prime P...")
    t_prime_start = time.perf_counter()
    p= generate_prime(k)
    t_prime_end = time.perf_counter()
    t_prime_ms =(t_prime_end - t_prime_start) * 1000

    print("Prime generated in " + format(t_prime_ms, ".4f") + " ms")

    # Find a primitive root (generator) of P 
    print("Finding a primitive root (generator) g of P...")
    t_gen_start = time.perf_counter()
    g= find_generator(p)
    t_gen_end = time.perf_counter()
    t_gen_ms =(t_gen_end - t_gen_start) * 1000

    print("Generator found in " + format(t_gen_ms, ".4f") + " ms")
    print()
    print("Public DH Parameters:")
    print("  P (" + str(p.bit_length()) + " bits) = " + str(p))
    print("  P in HEX = " + int_to_hex_str(p))
    print("  g (verified primitive root) = " + str(g))
    print()

    # Alice's side 
    print("Alice's Side:")

    ka = generate_secret(p)
    print("  Secret key Ka = " + str(ka))

    t_start = time.perf_counter()
    A = pow(g, ka, p)    # g^Ka mod P
    t_end = time.perf_counter()
    t_A_ms = (t_end - t_start) * 1000

    print("  Public value A = g^Ka mod P")
    print("               A = " + str(A))
    print("  (A computed in " + format(t_A_ms, ".6f") + " ms)")
    print()
    print("  [Alice sends A to Bob over the network]")
    print()

    # Bob's side
    print("Bob's Side:")

    kb = generate_secret(p)
    print("  Secret key Kb = " + str(kb))

    t_start = time.perf_counter()
    B = pow(g, kb, p)    # g^Kb mod P
    t_end = time.perf_counter()
    t_B_ms= (t_end - t_start) * 1000

    print("  Public value B = g^Kb mod P")
    print("               B = " + str(B))
    print("  (B computed in " + format(t_B_ms, ".6f") + " ms)")
    print()
    print("  [Bob sends B to Alice over the network]")
    print()

    # Shared secret computation 
    print("Shared Secret Computation:")

    # Alice uses B (received from Bob) and her secret Ka
    t_start = time.perf_counter()
    s_alice= pow(B, ka, p)    # B^Ka mod P = g^(Ka*Kb) mod P
    t_end = time.perf_counter()
    t_s_alice_ms = (t_end - t_start) * 1000

    # Bob uses A (received from Alice) and his secret Kb
    t_start = time.perf_counter()
    s_bob= pow(A, kb, p)      # A^Kb mod P = g^(Ka*Kb) mod P
    t_end = time.perf_counter()
    t_s_bob_ms=(t_end - t_start) * 1000

    print("  Alice: s = B^Ka mod P = " + str(s_alice))
    print("         (computed in " + format(t_s_alice_ms, ".6f") + " ms)")
    print()
    print("  Bob:   s = A^Kb mod P = " + str(s_bob))
    print("         (computed in " + format(t_s_bob_ms, ".6f") + " ms)")
    print()

    if s_alice == s_bob:
        print("  Shared secrets MATCH: True  (DH exchange successful)")
    else:
        print("  ERROR: Shared secrets do NOT match!")

    print()

    # Derive AES key from shared secret 
    # Method: take the low k bits of the shared secret integer s.
    # This gives us a k-bit value that both sides can compute identically.
    print("AES Key Derivation:")
    print("  Method: AES key = low " + str(k) + " bits of shared secret s")

    key_bit_mask = (1 << k) - 1
    key_int = s_alice & key_bit_mask

    print("  Key as integer = " + str(key_int))

    # Convert key_int to a list of bytes (big-endian)
    key_len_bytes = k // 8    # k bits -> k/8 bytes
    key_bytes_list = []
    temp_key = key_int
    i = 0
    while i < key_len_bytes:
        key_bytes_list.append(temp_key & 0xFF)
        temp_key = temp_key >> 8
        i = i + 1
    key_bytes_list.reverse()   # reverse to get big-endian

    # Format as hex
    hex_key_parts = []
    for b in key_bytes_list:
        hex_key_parts.append(format(b, '02x'))
    print("  AES-" + str(k) + " key (HEX): " + ' '.join(hex_key_parts))
    print()


if __name__ == "__main__":
    main()
