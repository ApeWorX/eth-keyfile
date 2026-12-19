import copy
import codecs

from eth_utils import (
    decode_hex,
)

from eth_keyfile.keyfile import (
    decode_keyfile_json,
)


def test_decoding_keyfile(keyfile_data):
    password = codecs.encode(keyfile_data["password"], "utf8")
    keyfile_json = keyfile_data["json"]
    private_key = keyfile_data["priv"]

    derived_private_key = decode_keyfile_json(keyfile_json, password)
    assert decode_hex(private_key) == derived_private_key


def test_decoding_v4_keyfile_accepts_uppercase_and_prefixed_checksum():
    from eth_keyfile import create_keyfile_json

    private_key = b"\x01" * 32
    password = b"test"
    base_keyfile = create_keyfile_json(
        private_key,
        password,
        version=4,
        kdf="pbkdf2",
        iterations=1,
    )
    for transform in (str.upper, lambda s: f"0x{s}", lambda s: f"0x{s.upper()}"):
        keyfile_json = copy.deepcopy(base_keyfile)
        keyfile_json["crypto"]["checksum"]["message"] = transform(
            keyfile_json["crypto"]["checksum"]["message"]
        )
        assert decode_keyfile_json(keyfile_json, password) == private_key
