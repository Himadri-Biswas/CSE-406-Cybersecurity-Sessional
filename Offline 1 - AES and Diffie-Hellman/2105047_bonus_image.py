#   1. Ask the user for an image file path (or auto-generate a 16x16 test image)
#   2. Encrypt only the pixel bytes using AES-128 ECB mode
#   3. Encrypt only the pixel bytes using AES-128 CBC mode
#   4. Scale all results up to 256x256 , valo kore dekhar jonno viewer diye
#   5. Save FIVE BMP files to output_images/:
#        original.bmp       : the original image (scaled to 256x256)
#        ecb_encrypted.bmp  : ECB: image structure partially visible (insecure, karon patternn bojha jay)
#        cbc_encrypted.bmp  : CBC: looks like random noise (secure)
#        ecb_decrypted.bmp  : ECB decrypted  (should match original)
#        cbc_decrypted.bmp  : CBC decrypted  (should match original)

# Requires: pip install Pillow

import os
import importlib.util

try:
    from PIL import Image
except ImportError:
    print("ERROR: The Pillow library is not installed.")
    print("Install it with:  pip install Pillow")
    print("Then run this script again.")
    raise SystemExit(1)


# SECTION 1 : LOAD AES MODULE

def load_module_from_file(module_alias, filename):
    """Load a .py file as a module even when its name starts with a digit."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    filepath   = os.path.join(script_dir, filename)
    spec = importlib.util.spec_from_file_location(module_alias, filepath)
    mod  = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


aes_mod = load_module_from_file("aes_module", "2105047_aes.py")


# SECTION 2: TEST IMAGE GENERATION
#
# Creates a 16x16 RGB image with four large flat colour bands
# plus a yellow diagonal stripe and a white border.


def create_test_image():
    """
    Build a 16x16 RGB PIL Image with four horizontal colour bands,
    a yellow diagonal stripe, and a white border.
    Returns the PIL Image object.
    """
    width  = 16
    height = 16

    # Build a flat list of (R, G, B) tuples for every pixel,
    # row by row top-to-bottom, left to right.
    all_pixels = []

    for y in range(height):
        for x in range(width):

            # 4 equal bands of 4 rows each
            band = y // 4     # 0, 1, 2, or 3

            if band == 0:
                color = (255, 255, 255)    # top:    white
            elif band == 1:
                color = (220, 30, 30)      # second: red
            elif band == 2:
                color = (30, 30, 220)      # third:  blue
            else:
                color = (0, 0, 0)          # bottom: black

            # Diagonal yellow stripe where |x - y| < 2
            dist = x - y
            if dist < 0:
                dist = -dist
            if dist < 2:
                color = (255, 220, 0)      # yellow stripe

            # White border: outer ring of 1 pixel
            if x == 0 or x == width - 1 or y == 0 or y == height - 1:
                color = (255, 255, 255)    # white border

            all_pixels.append(color)

    img = Image.new('RGB', (width, height))
    img.putdata(all_pixels)    # set all pixels at once (faster than putpixel)
    return img


# SECTION 3 : SCALE UP FOR DISPLAY


def scale_up(img, target_size=256):
    """
    Scale a PIL Image up to target_size x target_size using
    nearest-neighbour resampling (no interpolation or blending).
    """
    try:
        resample = Image.Resampling.NEAREST
    except AttributeError:
        resample = Image.NEAREST     # older Pillow

    return img.resize((target_size, target_size), resample)


# SECTION 4 : RAW PIXEL HELPERS


def img_to_raw_bytes(img):
    """
    Return the raw RGB pixel bytes of a PIL Image as a plain list of ints.
    Order: row 0 left-to-right, then row 1, ..., then row (height-1).
    Each pixel contributes 3 bytes: R, G, B.
    """
    raw = img.tobytes()    # bytes object
    result = []
    for b in raw:
        result.append(b)
    return result


def raw_bytes_to_img(raw_bytes, width, height):
    """
    Reconstruct a PIL RGB Image from a flat list of raw RGB byte values.
    Inverse of img_to_raw_bytes().
    """
    return Image.frombytes('RGB', (width, height), bytes(raw_bytes))


# SECTION 5 : SAVE IMAGE TO OUTPUT FOLDER

def save_image_bmp(img, out_dir, filename):
    """Save a PIL Image as a BMP file in out_dir."""
    path = os.path.join(out_dir, filename)
    img.save(path, format='BMP')
    return path


# SECTION 6 : MAIN PROGRAM

def main():
    print("ECB vs CBC Image Comparison")  
    print()

    # STEP 1: Get or generate the source image
    img_input = input(
        "Enter path to an image file\n"
        "(press Enter to auto-generate a 16x16 test image): "
    ).strip()
    print()

    width  = 0
    height = 0

    if img_input != "" and os.path.isfile(img_input):
        print("Loading: " + img_input + " ...")
        try:
            img = Image.open(img_input).convert('RGB')
            width  = img.width
            height = img.height
            print("Loaded: " + str(width) + " x " + str(height) + " pixels (RGB)")
            if width * height * 3 > 3072:    # larger than 32x32 RGB
                print("WARNING: This image has " + str(width * height * 3 // 16)
                      + " AES blocks. Encryption will take "
                      + str(round(width * height * 3 / 16 * 0.115 * 2, 0))
                      + " seconds approx.")
        except Exception as err:
            print("Could not open that file: " + str(err))
            print("Using auto-generated test image instead.")
            img_input = ""

    if img_input == "" or not os.path.isfile(img_input):
        img = create_test_image()
        width  = img.width
        height = img.height
        print("Auto-generated test image: " + str(width) + " x " + str(height) + " pixels")
        # print("  Band 0 (rows 0-3):   white")
        # print("  Band 1 (rows 4-7):   red")
        # print("  Band 2 (rows 8-11):  blue")
        # print("  Band 3 (rows 12-15): black")
        # print("  Yellow diagonal stripe + white border")

    print()

    # STEP 2: Ask for the AES-128 key
    key_input = input(
        "Enter AES-128 key (16 ASCII chars)\n"
        "(press Enter for default 'BUET CSE20 Batch'): "
    ).strip()

    if key_input == "":
        key_input = "BUET CSE20 Batch"

    raw_key = []
    for ch in key_input:
        raw_key.append(ord(ch))

    key_bytes = []
    for i in range(16):
        if i < len(raw_key):
            key_bytes.append(raw_key[i])
        else:
            key_bytes.append(0x00)

    print()
    print("AES-128 key: " + aes_mod.to_hex_string(key_bytes))
    round_keys, nr = aes_mod.key_expansion(key_bytes, 4)    # nk=4 = AES-128

    # STEP 3: Extract raw pixel bytes
    pixel_bytes = img_to_raw_bytes(img)
    num_blocks  = len(pixel_bytes) // 16
    print("Pixel data: " + str(len(pixel_bytes)) + " bytes = "
          + str(num_blocks) + " full AES blocks"
          + (" + " + str(len(pixel_bytes) % 16) + " extra bytes"
             if len(pixel_bytes) % 16 != 0 else " (exact multiple, clean)"))
    print()

    # STEP 4: Set up output folder
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out_dir= os.path.join(script_dir, "output_images")
    if not os.path.exists(out_dir):
        os.makedirs(out_dir)

    # STEP 5: Save the original image (scaled to 256x256)
    original_big = scale_up(img)
    orig_path=save_image_bmp(original_big, out_dir, "original.bmp")
    print("Saved: original.bmp  (" + str(width) + "x" + str(height)
          + " source, scaled to 256x256)")

    # STEP 6: ECB ENCRYPTION OF PIXEL DATA             

    print("ECB Encryption  (each 16-byte pixel block encrypted alone)")
    print("Encrypting", num_blocks + 1, "blocks (including PKCS#7 pad block) ...")

    import time
    t_ecb= time.perf_counter()
    padded_ecb, ecb_ct_full = aes_mod.ecb_encrypt(pixel_bytes, round_keys, nr)
    t_ecb_ms =(time.perf_counter() - t_ecb) * 1000

    # Trim encrypted bytes to original pixel data size
    ecb_display_bytes = []
    for i in range(len(pixel_bytes)):
        ecb_display_bytes.append(ecb_ct_full[i])

    # Reconstruct as PIL image and scale up
    ecb_img= raw_bytes_to_img(ecb_display_bytes, width, height)
    ecb_img_big = scale_up(ecb_img)
    ecb_enc_path =save_image_bmp(ecb_img_big, out_dir, "ecb_encrypted.bmp")

    print("Done. (" + format(t_ecb_ms, ".1f") + " ms)")
    print("Saved: ecb_encrypted.bmp")
    

    # STEP 7: CBC ENCRYPTION OF PIXEL DATA            
    print()
    print("CBC Encryption  (each block chained with previous ciphertext)")
    print("Encrypting", num_blocks + 1, "blocks ...")

    t_cbc = time.perf_counter()
    padded_cbc, cbc_iv, cbc_ct_full, cbc_full = aes_mod.cbc_encrypt(pixel_bytes, round_keys, nr)
    t_cbc_ms = (time.perf_counter() - t_cbc) * 1000

    # Trim encrypted bytes to original pixel data size
    cbc_display_bytes = []
    for i in range(len(pixel_bytes)):
        cbc_display_bytes.append(cbc_ct_full[i])

    cbc_img= raw_bytes_to_img(cbc_display_bytes, width, height)
    cbc_img_big = scale_up(cbc_img)
    cbc_enc_path = save_image_bmp(cbc_img_big, out_dir, "cbc_encrypted.bmp")

    print("Done. (" + format(t_cbc_ms, ".1f") + " ms)")
    print("IV used: " + aes_mod.to_hex_string(cbc_iv))
    print("Saved: cbc_encrypted.bmp")
    

    # STEP 8: DECRYPTION and VERIFICATION     # ecb_vs_cbc_image comparison
    print()
    print("-" * 55)
    print("Decryption (verification that decrypt(encrypt(x)) == x)")
    print("-" * 55)

    # ECB decrypt: pass the FULL ciphertext (includes PKCS#7 padding)
    t_ed = time.perf_counter()
    ecb_before, ecb_after = aes_mod.ecb_decrypt(ecb_ct_full, round_keys, nr)
    t_ed_ms = (time.perf_counter() - t_ed) * 1000
    ecb_dec_img= raw_bytes_to_img(ecb_after, width, height)
    ecb_dec_img_big = scale_up(ecb_dec_img)
    ecb_dec_path= save_image_bmp(ecb_dec_img_big, out_dir, "ecb_decrypted.bmp")
    ecb_ok = (ecb_after == pixel_bytes)
    print("ECB decrypted.bmp: matches original = " + str(ecb_ok) + "  (" + format(t_ed_ms, ".1f") + " ms)")

    # CBC decrypt: pass cbc_full = IV (16 bytes) + ciphertext
    t_cd = time.perf_counter()
    cbc_before, cbc_after = aes_mod.cbc_decrypt(cbc_full, round_keys, nr)
    t_cd_ms = (time.perf_counter() - t_cd) * 1000
    cbc_dec_img = raw_bytes_to_img(cbc_after, width, height)
    cbc_dec_img_big =scale_up(cbc_dec_img)
    cbc_dec_path= save_image_bmp(cbc_dec_img_big, out_dir, "cbc_decrypted.bmp")
    cbc_ok = (cbc_after == pixel_bytes)
    print("CBC decrypted.bmp: matches original = " + str(cbc_ok) + "  (" + format(t_cd_ms, ".1f") + " ms)")
 


if __name__ == "__main__":
    main()
