# CSE 406 | Cyber Security Sessional

Coursework for CSE 406, Department of CSE, BUET (January 2026 term). The course had two take-home assignments (offlines), onlines, and a group project.

| Work | Topic | Where |
|---|---|---|
| Offline 1 | AES and Diffie-Hellman from scratch, with encrypted transfer over sockets | [folder](Offline%201%20-%20AES%20and%20Diffie-Hellman) |
| Offline 2 | Timing side-channel attack on a PIN check | [folder](Offline%202%20-%20Timing%20Side-Channel%20Attack) |
| Project | Jailbreak attacks and a layered defense for large language models | [CSE-406-Project](https://github.com/Himadri-Biswas/CSE-406-Project) |

Apart from the two offlines, we also had onlines (lab tests) on **buffer overflow attack** and **ethical hacking**. Those were done in the lab and are not in this repository.

## Offline 1: AES and Diffie-Hellman

Two parties, Alice and Bob, agree on a key with Diffie-Hellman and then use it to send AES-encrypted data over a TCP connection. The task is described in the [specification](Offline%201%20-%20AES%20and%20Diffie-Hellman/Assignment%201%20Specification.pdf).

| File | What it does |
|---|---|
| `2105047_aes.py` | AES-128, 192 and 256 with ECB and CBC modes, PKCS#7 padding, and timing output |
| `2105047_dh.py` | Safe prime generation with Miller-Rabin, generator search, key exchange, and a timing table for 128, 192 and 256 bits |
| `2105047_bob.py` | The receiver. Listens on port 9999, decrypts what arrives, and saves files |
| `2105047_alice.py` | The sender. Encrypts a text message or any file and sends it to Bob |
| `2105047_bonus_image.py` | Encrypts the pixels of an image in ECB and in CBC for comparison |
| `aes_helpers.py` | S-boxes and GF(2^8) multiplication, provided by the course |

Run it from inside the offline 1 folder:

```bash
pip install -r requirements.txt

python 2105047_aes.py     # AES on its own
python 2105047_dh.py      # Diffie-Hellman on its own

python 2105047_bob.py     # terminal 1, start this first
python 2105047_alice.py   # terminal 2
```

The AES key is the lowest 128, 192 or 256 bits of the Diffie-Hellman shared secret. When you type a key by hand in `2105047_aes.py`, a short key is padded with zero bytes and a long one is cut.

The image script shows why ECB is unsafe. Equal plaintext blocks give equal ciphertext blocks, so the flat colour bands of the original are still visible. With CBC they are gone.

![Original image, ECB encryption and CBC encryption](Offline%201%20-%20AES%20and%20Diffie-Hellman/output_images/ecb_vs_cbc.png)

This is a learning exercise. The key exchange has no authentication and the primes are small, so do not use it to protect real data.

## Offline 2: Timing side-channel attack

A local server checks a 4-digit PIN one digit at a time and stops at the first wrong digit. A guess with more correct leading digits therefore takes longer to reject. [`2105047.py`](Offline%202%20-%20Timing%20Side-Channel%20Attack/2105047.py) uses that delay to recover the PIN from response times alone. The task is described in the [specification](Offline%202%20-%20Timing%20Side-Channel%20Attack/Assignment%202%20Specification.pdf).

For each position the script tries all ten digits, sends each guess 5 times, and keeps the digit with the highest average time. It stops as soon as the server answers `200 OK`. This needs at most 40 guesses, compared with up to 10,000 for brute force.

In the [saved run](Offline%202%20-%20Timing%20Side-Channel%20Attack/sample_run.txt) it recovered the PIN **9265**:

| Position | Correct digit | Its average time | Slowest wrong digit |
|---|---|---|---|
| 1 | 9 | 30.3 ms | 16.9 ms |
| 2 | 2 | 46.9 ms | 32.5 ms |
| 3 | 6 | 61.7 ms | 49.1 ms |
| 4 | 5 | 77.8 ms | 64.7 ms |

The script also draws a bar chart for each position. This one is for the last digit, from a later run on the same PIN:

![Response time for each candidate digit at position 4](Offline%202%20-%20Timing%20Side-Channel%20Attack/Plots/position_4.png)

To run it, start the course's server in one terminal and the script in another:

```bash
pip install -r requirements.txt
python 2105047.py
```

The server program was handed out on Moodle and is not included here. `template.py` is the starter code we were given.

The usual fix for this weakness is a constant-time comparison, such as Python's `hmac.compare_digest`.

## Project: LLM jailbreak battery and layered defense

We built 250 jailbreak prompts and a five-layer defense, then tested them on four open-weight language models. The code, report and results are in a separate repository:

**[github.com/Himadri-Biswas/CSE-406-Project](https://github.com/Himadri-Biswas/CSE-406-Project)**
