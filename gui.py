import os
import tkinter as tk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives import serialization

from crypto_utils import *

# ---------------- LOAD RSA KEYS ----------------

if not os.path.exists("keys/private.pem") or not os.path.exists("keys/public.pem"):
    root = tk.Tk()
    root.withdraw()
    messagebox.showerror(
        "Keys Missing",
        "Please run generate_keys.py first."
    )
    exit()

with open("keys/private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )

with open("keys/public.pem", "rb") as f:
    public_key = serialization.load_pem_public_key(
        f.read()
    )

selected_file = ""

# ---------------- FILE SELECT ----------------

def choose_file():
    global selected_file

    selected_file = filedialog.askopenfilename()

    if selected_file:
        file_label.config(
            text=os.path.basename(selected_file)
        )
        status_label.config(text="")


# ---------------- ENCRYPT ----------------

def encrypt_file():

    if not selected_file:
        messagebox.showerror(
            "Error",
            "Please select a file first."
        )
        return

    try:

        with open(selected_file, "rb") as f:
            data = f.read()

        # Generate hash
        data_hash = generate_hash(data)

        # Digital Signature
        signature = sign_data(
            private_key,
            data_hash
        )

        # AES Key
        aes_key = os.urandom(32)

        # AES Encryption
        iv, ciphertext = aes_encrypt(
            data,
            aes_key
        )

        # RSA Encryption of AES Key
        encrypted_key = rsa_encrypt(
            public_key,
            aes_key
        )

        # Save encrypted data
        with open("encrypted.bin", "wb") as f:
            f.write(iv + ciphertext)

        # Save encrypted AES key
        with open("key.bin", "wb") as f:
            f.write(encrypted_key)

        # Save signature
        with open("signature.bin", "wb") as f:
            f.write(signature)

        # Save original filename
        with open("filename.txt", "w") as f:
            f.write(os.path.basename(selected_file))

        status_label.config(
            text="Encrypted Successfully ✅"
        )

        messagebox.showinfo(
            "Success",
            "File encrypted and signed successfully."
        )

    except Exception as e:
        messagebox.showerror(
            "Encryption Error",
            str(e)
        )


# ---------------- DECRYPT ----------------

def decrypt_file():

    try:

        if not os.path.exists("encrypted.bin"):
            raise Exception("encrypted.bin not found")

        if not os.path.exists("key.bin"):
            raise Exception("key.bin not found")

        if not os.path.exists("signature.bin"):
            raise Exception("signature.bin not found")

        if not os.path.exists("filename.txt"):
            raise Exception("filename.txt not found")

        with open("encrypted.bin", "rb") as f:
            encrypted_data = f.read()

        with open("key.bin", "rb") as f:
            encrypted_key = f.read()

        with open("signature.bin", "rb") as f:
            signature = f.read()

        with open("filename.txt", "r") as f:
            original_filename = f.read()

        # Extract IV
        iv = encrypted_data[:16]
        ciphertext = encrypted_data[16:]

        # Recover AES Key
        aes_key = rsa_decrypt(
            private_key,
            encrypted_key
        )

        # AES Decryption
        data = aes_decrypt(
            iv,
            ciphertext,
            aes_key
        )

        # Verify Hash
        new_hash = generate_hash(data)

        valid = verify_signature(
            public_key,
            signature,
            new_hash
        )

        if valid:

            save_path = filedialog.asksaveasfilename(
                title="Save Decrypted File",
                initialfile=original_filename
            )

            if save_path:

                with open(save_path, "wb") as f:
                    f.write(data)

                status_label.config(
                    text="Verified & Decrypted ✅"
                )

                messagebox.showinfo(
                    "Success",
                    "Integrity Verified.\nFile Decrypted Successfully."
                )

        else:

            messagebox.showerror(
                "Verification Failed",
                "File integrity check failed.\nThe file may have been tampered with."
            )

    except Exception as e:
        messagebox.showerror(
            "Decryption Error",
            str(e)
        )


# ---------------- GUI ----------------

root = tk.Tk()
root.title("Secure File Transfer System")
root.geometry("550x350")
root.resizable(False, False)

title = tk.Label(
    root,
    text="Secure File Transfer System",
    font=("Arial", 16, "bold")
)
title.pack(pady=20)

file_label = tk.Label(
    root,
    text="No File Selected",
    fg="blue",
    font=("Arial", 11)
)
file_label.pack(pady=10)

select_btn = tk.Button(
    root,
    text="Select File",
    width=20,
    command=choose_file
)
select_btn.pack(pady=10)

encrypt_btn = tk.Button(
    root,
    text="Encrypt & Sign",
    width=20,
    bg="lightgreen",
    command=encrypt_file
)
encrypt_btn.pack(pady=10)

decrypt_btn = tk.Button(
    root,
    text="Decrypt & Verify",
    width=20,
    bg="lightblue",
    command=decrypt_file
)
decrypt_btn.pack(pady=10)

status_label = tk.Label(
    root,
    text="",
    fg="green",
    font=("Arial", 10, "bold")
)
status_label.pack(pady=15)

root.mainloop()