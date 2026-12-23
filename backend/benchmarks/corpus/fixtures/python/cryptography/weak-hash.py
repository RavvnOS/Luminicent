import hashlib


def hashes(payload):
    md5_digest = hashlib.md5(payload).hexdigest()
    sha1_digest = hashlib.sha1(payload).hexdigest()
    generic_digest = hashlib.new("md5", payload).hexdigest()
    generic_modern_digest = hashlib.new("sha256", payload).hexdigest()
    modern_digest = hashlib.sha256(payload).hexdigest()
    non_security_md5 = hashlib.md5(payload, usedforsecurity=False).hexdigest()
    generic_non_security_md5 = hashlib.new("md5", payload, usedforsecurity=False).hexdigest()
    return md5_digest, sha1_digest, generic_digest, generic_modern_digest, modern_digest, non_security_md5, generic_non_security_md5
