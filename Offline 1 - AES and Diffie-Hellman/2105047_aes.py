from aes_helpers import Sbox, InvSbox, Rcon, Mixer, InvMixer, gf_mult
import os
import sys
import time

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except Exception:
        pass

def main():

    #step1: chppse key size
    print("Choose AES key size:")
    print("1. 128 bits")
    print("2. 192 bits")
    print("3. 256 bits")
    size_choice = input("Enter choice [1/2/3] (default=1): ").strip()
    print()

    if size_choice == '2':
        nk=6
        key_len=24
    elif size_choice == '3':
        nk=8
        key_len=32
    else:
        nk=4
        key_len=16

    #step2: get key, process it
    key_input = input("Enter the encryption key: ")
    #convert each caharacter to its ASCII value and store in a list
    raw_key_bytes= []
    for ch in key_input:
        raw_key_bytes.append(ord(ch))
    #process , so that exacty key_len 
    key_bytes=[]
    for i in range(key_len):
        if i < len(raw_key_bytes):
            key_bytes.append(raw_key_bytes[i])
        else:
            key_bytes.append(0x00)  # pad with zeros if input is shorter than key_len    
    
    #step 3 : get plaintext
    plaintext_input = input("Enter the plaintext: ")

    # convert each char to ascii byte vlaue
    plaintext_bytes = []
    for ch in plaintext_input:
        plaintext_bytes.append(ord(ch))

    #step 4: choose mode 
    print()
    print("Choose mode: ")
    print("1.ECB")
    print("2.CBC")
    mode_choice=input("Enter choice [1/2] (default=2): ").strip()
    print()

    if mode_choice == '1':
        mode_label = "ECB"
    else:
        mode_label = "CBC"

    # run key schedule and record times
    ks_start_time = time.perf_counter()
    round_keys, nr = key_expansion(key_bytes, nk)
    ks_end_time = time.perf_counter()
    ks_time = ks_end_time - ks_start_time

    # run encryption and record times
    enc_start_time = time.perf_counter()

    if mode_label == "ECB":
        padded, ciphertext=ecb_encrypt(plaintext_bytes, round_keys, nr)
    else:
        padded, iv,ciphertext, full_output= cbc_encrypt(plaintext_bytes, round_keys, nr)

    enc_end_time = time.perf_counter()
    enc_time = (enc_end_time - enc_start_time)*1000

    #run decryption and record times
    dec_start_time = time.perf_counter()

    if mode_label == "ECB":
        before_unpad, after_unpad=ecb_decrypt(ciphertext, round_keys, nr)
    else:
        before_unpad, after_unpad=cbc_decrypt(full_output, round_keys, nr)
    
    dec_end_time = time.perf_counter()
    dec_time = (dec_end_time - dec_start_time)*1000

    #print results
    print()
    print("..............AES" + mode_label + "..............")
    print()

    #info of key
    print("Key:")
    print("In ASCII:", to_ascii_string(key_bytes))
    print("In HEX:", to_hex_string(key_bytes))
    print()

    #info of plaintext
    print("Plaintext:")
    print("In ASCII:",plaintext_input)
    print("In HEX:", to_hex_string(plaintext_bytes))
    print("in ASCII (After padding):", to_ascii_string(padded))
    print("in HEX (After padding):", to_hex_string(padded))
    print()

    #info of ciphertext
    print("Ciphertext:")
    if mode_label == "CBC":
        print("IV is the first 16 bytes.")
        print("in hex:", to_hex_string(full_output))
        print("in ascii:", to_ascii_string(full_output))
    else:
        #ECB has no IV
        print("in hex:", to_hex_string(ciphertext))
        print("in ascii:", to_ascii_string(ciphertext))
    print()

    #info of decrypted text
    print("Decrypted text:")
    print("Before unpadding:")
    print("in hex:", to_hex_string(before_unpad))
    print("in ascii:", to_ascii_string(before_unpad))
    print("After unpadding:")
    print("in hex:", to_hex_string(after_unpad))
    print("in ascii:", to_ascii_string(after_unpad))
    print()

    #times
    print("TIMES:")
    print("Key schedule time:", ks_time*1000, "ms")
    print("Encryption time:", enc_time, "ms")
    print("Decryption time:", dec_time, "ms")

# SECTION 1: STATE MATRIX HELPERS
def bytes_to_state(block):
    state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    #Col major
    for i in range(16):
        row=i%4
        col= i//4
        state[row][col]=block[i]
    return state

def state_to_bytes(state):
    result =[]
    for col in range(4):
        for row in range(4):
            result.append(state[row][col])
    return result

#SECTION 2: 4 aes transformations
def sub_bytes(state):
    new_state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    for row in range(4):
        for col in range(4):
            byte_val=state[row][col]
            new_state[row][col]= Sbox[byte_val]
    return new_state

def inv_sub_bytes(state):
    new_state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    for row in range(4):
        for col in range(4):
            byte_val=state[row][col]
            new_state[row][col]= InvSbox[byte_val]
    return new_state

def shift_rows(state):
    new_state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    
    #row 0: no shift at all
    new_state[0][0] = state[0][0]
    new_state[0][1] = state[0][1]
    new_state[0][2] = state[0][2]
    new_state[0][3] = state[0][3]

    #row 1: shift left by 1
    new_state[1][0] = state[1][1]
    new_state[1][1] = state[1][2]
    new_state[1][2] = state[1][3]
    new_state[1][3] = state[1][0]

    #row 2: shift left by 2
    new_state[2][0] = state[2][2]
    new_state[2][1] = state[2][3]
    new_state[2][2] = state[2][0]
    new_state[2][3] = state[2][1]

    #row 3: shift left by 3
    new_state[3][0] = state[3][3]
    new_state[3][1] = state[3][0]
    new_state[3][2] = state[3][1]
    new_state[3][3] = state[3][2]

    return new_state

def inv_shift_rows(state):
    new_state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    
    #row 0: no shift at all
    new_state[0][0] = state[0][0]
    new_state[0][1] = state[0][1]
    new_state[0][2] = state[0][2]
    new_state[0][3] = state[0][3]

    #row 1: shift right by 1
    new_state[1][0] = state[1][3]
    new_state[1][1] = state[1][0]
    new_state[1][2] = state[1][1]
    new_state[1][3] = state[1][2]
    

    #row 2: shift right by 2
    new_state[2][0] = state[2][2]
    new_state[2][1] = state[2][3]
    new_state[2][2] = state[2][0]
    new_state[2][3] = state[2][1]
    

    #row 3: shift right by 3
    new_state[3][0] = state[3][1]
    new_state[3][1] = state[3][2]
    new_state[3][2] = state[3][3]
    new_state[3][3] = state[3][0]
    

    return new_state


def mix_columns(state):
    new_state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    
    for col in range(4):
        # Extract the 4 bytes of the current column
        c0 = state[0][col]
        c1 = state[1][col]
        c2 = state[2][col]
        c3 = state[3][col]

        # Row 0 of the output column (dot product of Mixer row 0 with column)
        new_state[0][col] = (gf_mult(Mixer[0][0], c0) ^ gf_mult(Mixer[0][1], c1) ^ gf_mult(Mixer[0][2], c2) ^ gf_mult(Mixer[0][3], c3))
        # Row 1
        new_state[1][col] = (gf_mult(Mixer[1][0], c0) ^ gf_mult(Mixer[1][1], c1) ^ gf_mult(Mixer[1][2], c2) ^ gf_mult(Mixer[1][3], c3))
        # Row 2
        new_state[2][col] = (gf_mult(Mixer[2][0], c0) ^ gf_mult(Mixer[2][1], c1) ^ gf_mult(Mixer[2][2], c2) ^ gf_mult(Mixer[2][3], c3))
        # Row 3
        new_state[3][col] = (gf_mult(Mixer[3][0], c0) ^ gf_mult(Mixer[3][1], c1) ^ gf_mult(Mixer[3][2], c2) ^ gf_mult(Mixer[3][3], c3))

    return new_state

def inv_mix_columns(state):
    new_state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    
    for col in range(4):
        # Extract the 4 bytes of the current column
        c0 = state[0][col]
        c1 = state[1][col]
        c2 = state[2][col]
        c3 = state[3][col]

        # Row 0 of the output column (dot product of InvMixer row 0 with column)
        new_state[0][col] = (gf_mult(InvMixer[0][0], c0) ^ gf_mult(InvMixer[0][1], c1) ^ gf_mult(InvMixer[0][2], c2) ^ gf_mult(InvMixer[0][3], c3))
        # Row 1
        new_state[1][col] = (gf_mult(InvMixer[1][0], c0) ^ gf_mult(InvMixer[1][1], c1) ^ gf_mult(InvMixer[1][2], c2) ^ gf_mult(InvMixer[1][3], c3))
        # Row 2
        new_state[2][col] = (gf_mult(InvMixer[2][0], c0) ^ gf_mult(InvMixer[2][1], c1) ^ gf_mult(InvMixer[2][2], c2) ^ gf_mult(InvMixer[2][3], c3))
        # Row 3
        new_state[3][col] = (gf_mult(InvMixer[3][0], c0) ^ gf_mult(InvMixer[3][1], c1) ^ gf_mult(InvMixer[3][2], c2) ^ gf_mult(InvMixer[3][3], c3))

    return new_state

def add_round_key(state, round_key_bytes):
    #matrix kora lagbe age
    rk_matrix = bytes_to_state(round_key_bytes)
    new_state=[
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0],
        [0, 0, 0, 0]
    ]
    for row in range(4):
        for col in range(4):
            new_state[row][col] = state[row][col] ^ rk_matrix[row][col]
    return new_state

#SECTION 3: KEY SCHEDULE (KEY EXPANSION)

def key_expansion(key_bytes, nk):
    #how many rounds
    if nk == 4:
        nr = 10
    elif nk == 6:
        nr = 12
    elif nk == 8:
        nr = 14


    total_words = 4 * (nr + 1) 

    # w[] will hold all the words (4-byte each) . each word is an array of 4 ta bytes. so w is a list of lists
    w=[]

    #load the first nk words diretcly from the key
    for i in range(nk):
        word= [
            key_bytes[4*i],
            key_bytes[4*i + 1],
            key_bytes[4*i + 2],
            key_bytes[4*i + 3]
        ]
        w.append(word)  #word nijei ekta list, append holo list of list e

    #generate the remaining words one by one
    i=nk
    while i < total_words:
        #a copy of the previous word
        temp = [w[i-1][0], w[i-1][1],w[i-1][2], w[i-1][3]]

        if i % nk== 0:
            #every nk-th word will go through g() first
            #where g= rotword + subword + rcon

            #RotWord: rotate left by 1 byte
            saved = temp[0]
            temp[0] = temp[1]
            temp[1] = temp[2]
            temp[2] = temp[3]
            temp[3] = saved

            #SubWord: apply S-box to each byte
            temp[0] = Sbox[temp[0]]
            temp[1] = Sbox[temp[1]]
            temp[2] = Sbox[temp[2]]
            temp[3] = Sbox[temp[3]]

            #Rcon: XOR the first byte with the round constant
            rcon_index = i // nk
            temp[0] = temp[0] ^ Rcon[rcon_index]

        elif nk ==8 and (i%nk == 4):
            #for AES-256, every 4th word (i.e., i mod nk == 4) goes through SubWord only
            temp[0] = Sbox[temp[0]]
            temp[1] = Sbox[temp[1]]
            temp[2] = Sbox[temp[2]]
            temp[3] = Sbox[temp[3]]

        # New word = word (nk positions back) XOR temp
        new_word = [
            w[i - nk][0] ^ temp[0],
            w[i - nk][1] ^ temp[1],
            w[i - nk][2] ^ temp[2],
            w[i - nk][3] ^ temp[3]
        ]
        w.append(new_word) #add the list to the list of lists
        i = i + 1

    # Step 3: Group words into round keys (each round key is 16 bytes)
    round_keys = [] #also a list of lists, each inner list is 16 bytes
    for rk_num in range(nr + 1): #total 11 inner list hobe, 0 theke 10 porjonto
        rk_bytes=[] #an inner list of 16 bytes for this round key
        word_start=rk_num * 4 #prothom bar w[] er 0th word lagbe, ekhan theke porpor 4 ta word nibo, so total 16 ta byte.  Next rk_num er jonno 4th word lagbe, okhan theke porpor 4 ta word nibo. another 16 bytes
        for j in range(4): 
            word= w[word_start + j] #get the j-th word first 
            rk_bytes.append(word[0]) #first single byte of the word
            rk_bytes.append(word[1]) #second byte
            rk_bytes.append(word[2]) #third byte
            rk_bytes.append(word[3]) #fourth byte
        round_keys.append(rk_bytes) #16 bytes er list formed, add it to the outer list of round keys
    
    return round_keys, nr

#SECTION 4: 1ta BLOCK ENCRYPT ba DECRUPT

def aes_encrypt_block(block_bytes, round_keys, nr):
    #convert to state matrix first
    state= bytes_to_state(block_bytes)

    #inital round key add
    state =add_round_key(state, round_keys[0])

    #main rounds 1 theke (nr-1) porjonto
    #each round 4 trans
    for round_num in range(1, nr):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[round_num])

    #final round (but mix cols nai ebar)
    state = sub_bytes(state)
    state= shift_rows(state)
    state= add_round_key(state, round_keys[nr])

    #convert back to bytes
    encrypted_block = state_to_bytes(state)
    return encrypted_block

def aes_decrypt_block(block, round_keys, nr):
    #convert to state matix first
    state= bytes_to_state(block)

    #undo the final encryption round first
    state = add_round_key(state, round_keys[nr])
    state=inv_shift_rows(state)
    state= inv_sub_bytes(state)

    #main rounds (nr-1) theke 1 porjonto in revese order
    round_num=nr-1
    while round_num >= 1:
        state =add_round_key(state, round_keys[round_num])
        state = inv_mix_columns(state)
        state= inv_shift_rows(state)
        state = inv_sub_bytes(state)
        round_num-= 1
    
    #undo the initial round key add (xor kora jinish k abar xor korle original jinish pawa jabe)
    state = add_round_key(state, round_keys[0])

    return state_to_bytes(state)


#SECTION 5: pkcs7 padding

def pkcs7_pad(data_bytes):
    remainder= len(data_bytes) % 16
    pad_len= 16-remainder 

    padded=list(data_bytes) 
    for i in range(pad_len):
        padded.append(pad_len)  # joto khali, totobar toto value append
    return padded

def pkcs7_unpad(data_bytes):
    if len(data_bytes) == 0:
        return []
    
    #last byte bolbe koyta byte baad dite hobe
    pad_len= data_bytes[len(data_bytes)-1]
    
    #padding baad debo ebar
    result= []
    end_idx=len(data_bytes) - pad_len
    for i in range(end_idx):
        result.append(data_bytes[i])

    return result

#SECTION 6 : output helpers
def to_hex_string(byte_list):
    parts=[]
    for b in byte_list:
        parts.append(format(b, '02x'))  # 2 digit lowercase hex
    return ' '.join(parts)

def to_ascii_string(byte_list):
    result=""
    for b in byte_list:
        result += chr(b)
    return result

# SECTION 7: ECB mode
def ecb_encrypt(plaintext_bytes, round_keys, nr):
    #pad first
    padded= pkcs7_pad(plaintext_bytes) #ashol plaintext 16 bytes hole, total 32 bytes, so 2 ta block

    #alada alada block encrypt
    ciphertext=[]
    num_blocks= len(padded) // 16 #2 ta block hobe for simu example 
    for block_idx in range(num_blocks): #prothome idx 0, pore 1
        start= block_idx* 16 #prothome 0 theke suru , pore 16 theke suru
        #extract block
        block=[]
        for k in range(16):
            block.append(padded[start+k]) #16 byte niye 1 ta block 
        #encrypt and append result
        enc_block= aes_encrypt_block(block, round_keys, nr)
        for b in enc_block:
            ciphertext.append(b) # 2 block er cipher
        
    return padded, ciphertext

def ecb_decrypt(ciphertext_bytes, round_keys, nr):
    #alada alada block decrypt
    decrypted = []
    num_blocks = len(ciphertext_bytes)// 16
    for block_idx in range(num_blocks):
        start= block_idx * 16
        block = []
        for k in range(16):
            block.append(ciphertext_bytes[start + k])
        dec_block = aes_decrypt_block(block, round_keys, nr)
        for b in dec_block:
            decrypted.append(b)

    before_unpad = list(decrypted)
    # Remove padding
    after_unpad= pkcs7_unpad(decrypted)
    return before_unpad, after_unpad


#SECTION 8: CBC mode
def cbc_encrypt(plaintext_bytes, round_keys, nr):

    #generate random IV
    iv= []
    for i in range(16):
        rand_byte= os.urandom(1)[0]
        iv.append(rand_byte)

    #pad first
    padded= pkcs7_pad(plaintext_bytes)

    #ecrypt block by block chain er moto
    ciphertext=[]
    prev_block= list(iv)  # prothom prev_block holo IV

    num_blocks=len(padded) // 16
    for block_idx in range(num_blocks):
        start= block_idx* 16
        
        # Extract current plaintext block
        block = []
        for k in range(16):
            block.append(padded[start+ k])

        # XOR this plaintext block with the previous ciphertext block (or IV)
        xored = []
        for j in range(16):
            xored.append(block[j] ^ prev_block[j])

        # Encrypt the XORed block
        enc_block= aes_encrypt_block(xored, round_keys, nr)

        # Append to output ciphertext
        for b in enc_block:
            ciphertext.append(b)

        # Ei encrypted block "prev_block" hoye jay next iter e 
        prev_block = list(enc_block)

    # Full output: IV prepended plus actual ciphertext
    full_output= list(iv) + list(ciphertext)
    return padded, iv, ciphertext, full_output



def cbc_decrypt(ciphertext_with_iv, round_keys, nr):
    # prothom 16 bytes holo the IV
    iv = []
    for i in range(16):
        iv.append(ciphertext_with_iv[i])

    # The rest actual ciphertext
    ciphertext = []
    for i in range(16, len(ciphertext_with_iv)):
        ciphertext.append(ciphertext_with_iv[i])

    # Decrypt block by block, XORing with the previous ciphertext block
    decrypted = []
    prev_block = list(iv)

    num_blocks = len(ciphertext) // 16
    for block_idx in range(num_blocks):
        start = block_idx * 16

        # Extract current ciphertext block
        block = []
        for k in range(16):
            block.append(ciphertext[start + k])

        # Decrypt the block
        dec_block = aes_decrypt_block(block, round_keys, nr)

        # XOR decrypted output with previous ciphertext block to get plaintext
        for j in range(16):
            decrypted.append(dec_block[j] ^ prev_block[j])

        # Ei encrypted block "prev_block" hoye jay next iter e 
        prev_block = list(block)

    before_unpad = list(decrypted)
    after_unpad = pkcs7_unpad(decrypted)
    return before_unpad, after_unpad


if __name__ == "__main__":
    main()

    

