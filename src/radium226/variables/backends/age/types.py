from dataclasses import dataclass
from typing import TypeAlias


PrivateKey: TypeAlias = str


PublicKey: TypeAlias = str


POST_QUANTUM_PRIVATE_KEY_PREFIX = "AGE-SECRET-KEY-PQ-"



@dataclass(frozen=True, eq=True)
class KeyPair:
    private_key: PrivateKey
    public_key: PublicKey

    @property
    def is_post_quantum(self) -> bool:
        return self.private_key.startswith(POST_QUANTUM_PRIVATE_KEY_PREFIX)



Passphrase: TypeAlias = str
