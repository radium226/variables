from typing import overload
from pathlib import Path
from re import Pattern
import re
from loguru import logger
from subprocess import run
import os

from .types import PrivateKey, PublicKey, KeyPair



# Matches both classic X25519 keys (AGE-SECRET-KEY-1...) and post-quantum
# hybrid ML-KEM-768 + X25519 keys (AGE-SECRET-KEY-PQ-1...)
PRIVATE_KEY_PATTERN: Pattern = re.compile(r"^(?P<private_key>AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]+)$")



PUBLIC_KEY_PATTERN: Pattern = re.compile(r"^# public key: (?P<public_key>age[a-z0-9]+)$")



@overload
def load_key_pair(text: str, /) -> KeyPair: ...



@overload
def load_key_pair(file_path: Path, /) -> KeyPair: ...



def load_key_pair(text_or_file_path: str | Path, /) -> KeyPair:
    if isinstance(text_or_file_path, Path):
        text = text_or_file_path.read_text(encoding="utf-8")
    else:
        text = text_or_file_path

    private_key: PrivateKey | None = None
    public_key: PublicKey | None = None
    for line in text.splitlines():
        line = line.strip()
        if match := PRIVATE_KEY_PATTERN.match(line):
            private_key = match.group("private_key")
        elif match := PUBLIC_KEY_PATTERN.match(line):
            public_key = match.group("public_key")
        
    assert private_key is not None, "Private key not found in the provided text."
    if public_key is None:
        logger.debug("No public key comment found, deriving it from the private key... ")
        public_key = derive_public_key(private_key)
    return KeyPair(
        private_key=private_key, 
        public_key=public_key
    )


def derive_public_key(private_key: PrivateKey) -> PublicKey:
    process = run(
        ["age-keygen", "-y"],
        input=f"{private_key}\n",
        capture_output=True,
        text=True,
    )
    if process.returncode != 0:
        raise Exception(f"Unable to derive the public key from the private key: {process.stderr.strip()}")
    return process.stdout.strip()


def find_key_pair() -> KeyPair | None:
    key_pair_content: str | None = os.getenv("VARIABLES_AGE_KEY_PAIR") or os.getenv("VARIABLES_KEY_PAIR")
    if key_pair_content is not None:
        return load_key_pair(key_pair_content)

    folder_path = Path.cwd()
    while True:
        if (key_pair_file_path := folder_path / "variables.key").exists():
            return load_key_pair(key_pair_file_path)
        
        if ( folder_path / ".git" ).exists():
            logger.debug("Reached the git root folder without finding a 'variables.key' file.")
            break

        folder_path = folder_path.parent

    return None