from Crypto.Cipher import DES as LegacyDES, ARC4, AES
from Cryptodome.Cipher import ARC2 as LegacyRC2, Blowfish, DES3

LegacyDES.new(b"key", LegacyDES.MODE_ECB)
ARC4.new(b"key")
LegacyRC2.new(b"key")
Blowfish.new(b"key")
AES.new(b"key", AES.MODE_ECB)
AES.new(b"key", AES.MODE_CBC)
AES.new(b"key", AES.MODE_GCM)
DES3.new(b"key", DES3.MODE_CBC)

def local_cipher(ARC4):
    ARC4.new(b"key")
