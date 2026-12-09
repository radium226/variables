import pytest
from pytest import FixtureRequest
from typing import Generator
from pathlib import Path
from loguru import logger

from radium226.variables import Backend
from radium226.variables.backends import dummy
from radium226.variables.backends import age
from radium226.variables.backends.age.key_pair import load_key_pair
from radium226.variables.backends.age.types import KeyPair


SAMPLES_FOLDER_PATH = Path(__file__).parent / "samples"

CLASSIC_KEY_PAIR_FILE_PATH = SAMPLES_FOLDER_PATH / "age.key"

POST_QUANTUM_KEY_PAIR_FILE_PATH = SAMPLES_FOLDER_PATH / "age-pq.key"


@pytest.fixture
def backend(request: FixtureRequest) -> Generator[Backend, None, None]:
    match request.param:
        case "age-keypair":
            with age.create_backend(age.parse_config({
                "key_pair": str(CLASSIC_KEY_PAIR_FILE_PATH)}
            )) as backend:
                yield backend

        case "age-pq-keypair":
            with age.create_backend(age.parse_config({
                "key_pair": str(POST_QUANTUM_KEY_PAIR_FILE_PATH)}
            )) as backend:
                yield backend

        case "age-passphrase":
            with age.create_backend(age.parse_config({
                "passphrase": "my_secret_passphrase"
            })) as backend:
                yield backend

        case "dummy":
            with dummy.create_backend(dummy.parse_config({})) as backend:
                yield backend

        case _:
            raise ValueError(f"Unknown backend type: {request.param}")


@pytest.mark.parametrize(
    "backend",
    [
        "age-keypair",
        "age-pq-keypair",
        "age-passphrase",
        "dummy",
    ],
    indirect=True,
)
def test_backend(backend: Backend) -> None:
    value = "test_value"
    assert backend.decrypt_value(backend.encrypt_value(value.encode())) == value.encode("utf-8")


@pytest.mark.parametrize(
    "key_pair_file_path, expected_stanza, expected_is_post_quantum",
    [
        (CLASSIC_KEY_PAIR_FILE_PATH, b"-> X25519 ", False),
        (POST_QUANTUM_KEY_PAIR_FILE_PATH, b"-> mlkem768x25519 ", True),
    ],
)
def test_age_key_pair_kind(key_pair_file_path: Path, expected_stanza: bytes, expected_is_post_quantum: bool) -> None:
    config = age.parse_config({"key_pair": str(key_pair_file_path)})
    assert isinstance(config, KeyPair)
    assert config.is_post_quantum == expected_is_post_quantum
    with age.create_backend(config) as backend:
        assert expected_stanza in backend.encrypt_value(b"test_value")


@pytest.mark.parametrize(
    "key_pair_file_path, expected_warning",
    [
        (CLASSIC_KEY_PAIR_FILE_PATH, True),
        (POST_QUANTUM_KEY_PAIR_FILE_PATH, False),
    ],
)
def test_age_warns_when_not_post_quantum(key_pair_file_path: Path, expected_warning: bool) -> None:
    messages: list[str] = []
    handler_id = logger.add(messages.append, level="WARNING", format="{message}")
    try:
        with age.create_backend(age.parse_config({"key_pair": str(key_pair_file_path)})):
            pass
    finally:
        logger.remove(handler_id)
    assert any("not post-quantum" in message for message in messages) == expected_warning


@pytest.mark.parametrize(
    "key_pair_file_path",
    [
        CLASSIC_KEY_PAIR_FILE_PATH,
        POST_QUANTUM_KEY_PAIR_FILE_PATH,
    ],
)
def test_load_key_pair_without_public_key_comment(key_pair_file_path: Path) -> None:
    text = key_pair_file_path.read_text(encoding="utf-8")
    expected_key_pair = load_key_pair(text)
    text_without_comments = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    assert load_key_pair(text_without_comments) == expected_key_pair


def test_age_decrypt_with_wrong_key_pair_fails() -> None:
    with age.create_backend(age.parse_config({"key_pair": str(CLASSIC_KEY_PAIR_FILE_PATH)})) as classic_backend:
        encrypted_value = classic_backend.encrypt_value(b"test_value")

    with age.create_backend(age.parse_config({"key_pair": str(POST_QUANTUM_KEY_PAIR_FILE_PATH)})) as post_quantum_backend:
        with pytest.raises(Exception, match="Unable to decrypt"):
            post_quantum_backend.decrypt_value(encrypted_value)
