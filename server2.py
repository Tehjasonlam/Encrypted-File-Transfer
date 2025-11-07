import socket
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# --- Helper Functions ---
def generate_rsa_key_pair():
    """Generate an RSA key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def serialize_public_key(public_key):
    """Serialize a public key to send over a socket."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def deserialize_public_key(public_key_bytes):
    """Deserialize a public key received from the socket."""
    return serialization.load_pem_public_key(public_key_bytes)

def rsa_encrypt(public_key, plaintext):
    """Encrypt plaintext with an RSA public key."""
    return public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def rsa_decrypt(private_key, ciphertext):
    """Decrypt ciphertext with an RSA private key."""
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def aes_encrypt(key, plaintext):
    """Encrypt plaintext with AES using the provided key."""
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return iv + ciphertext

def aes_decrypt(key, ciphertext):
    """Decrypt ciphertext with AES using the provided key."""
    iv = ciphertext[:16]
    actual_ciphertext = ciphertext[16:]
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    decryptor = cipher.decryptor()
    return decryptor.update(actual_ciphertext) + decryptor.finalize()

# --- Server Code ---
def server():
    HOST = '0.0.0.0'
    PORT = 6000
    UPLOAD_DIR = './uploads'
    os.makedirs(UPLOAD_DIR, exist_ok=True)

    # Generate RSA key pair
    server_private_key, server_public_key = generate_rsa_key_pair()
    server_public_key_bytes = serialize_public_key(server_public_key)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind((HOST, PORT))
        server_socket.listen(5)
        print(f"Server listening on {HOST}:{PORT} ...")

        while True:
            client_socket, client_address = server_socket.accept()
            print(f"Connection established with {client_address}.")

            try:
                # Send server public key
                client_socket.sendall(server_public_key_bytes)

                # Receive encrypted symmetric key
                encrypted_symmetric_key = client_socket.recv(256)
                symmetric_key = rsa_decrypt(server_private_key, encrypted_symmetric_key)

                # Receive file metadata
                file_name_length = int.from_bytes(client_socket.recv(4), 'big')
                file_name = client_socket.recv(file_name_length).decode()
                
                # Receive encrypted file content length
                encrypted_length = int.from_bytes(client_socket.recv(8), 'big')
                
                # Receive encrypted file content in chunks
                encrypted_file_content = bytearray()
                while len(encrypted_file_content) < encrypted_length:
                    chunk = client_socket.recv(min(4096, encrypted_length - len(encrypted_file_content)))
                    if not chunk:
                        break
                    encrypted_file_content.extend(chunk)
                
                # Decrypt file content
                decrypted_content = aes_decrypt(symmetric_key, encrypted_file_content)
                
                # Write the decrypted file
                file_path = os.path.join(UPLOAD_DIR, file_name)
                with open(file_path, 'wb') as f:
                    f.write(decrypted_content)
                print(f"File '{file_name}' received and saved.")

            except Exception as e:
                print(f"An error occurred: {e}")
            finally:
                client_socket.close()

# --- Entry Point ---
if __name__ == "__main__":
    server()

