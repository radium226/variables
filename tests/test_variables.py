import pytest
from pathlib import Path
from base64 import b64encode
from loguru import logger
from click.testing import CliRunner
import re
import tempfile

from radium226.variables import (
    Variables,
    Variable,
    load_variables,
    encrypt_variables,
    decrypt_variables,
    VariableVisibility,
    VariableType,
    execute_with_variables,
    export_variables,
    render_variable_values,
    ExportTarget,
    CircularVariableReferenceError,
    set_variable,
    merge_variables,
    app,
    dump_variables,
    Backend,
)

from radium226.variables.backends.dummy import Dummy
from radium226.variables.types import mask_value
from radium226.variables.variables import find_variables_file


@pytest.fixture
def decrypted_variables() -> Variables:
    file_path = Path(__file__).parent / "samples" / "decrypted.yaml"
    return load_variables(
        file_path,
        override_suffix=None,
    )


@pytest.fixture
def encrypted_variables() -> Variables:
    file_path = Path(__file__).parent / "samples" / "encrypted.yaml"
    return load_variables(
        file_path,
        override_suffix=None,
    )


@pytest.fixture
def backend() -> Backend:
    return Dummy()



def test_encrypt_and_decrypt(backend: Backend, decrypted_variables: Variables) -> None:
    variables = decrypted_variables
    for _ in range(5):  # Test idempotency
        logger.debug("Encrypting variables...")
        variables = encrypt_variables(backend, variables)
        for variable in variables:
            if variable.visibility == VariableVisibility.SECRET:
                assert all(variable_value.startswith("encrypted:") for variable_value in variable.values.values())
            else:
                assert not any(variable_value.startswith("encrypted:") for variable_value in variable.values.values())
            
    
    for _ in range(5):  # Test idempotency
        logger.debug("Decrypting variables...")
        variables = decrypt_variables(backend, variables)
        for variable in variables:
            for override_suffix in variable.override_suffixes + [None]:
                variable_value = variable.value(override_suffix=override_suffix)
                assert variable_value is not None
                assert not variable_value.startswith("encrypted:")
                decrypted_variable = decrypted_variables.by_name(variable.name)
                assert decrypted_variable is not None
                decrypted_variable_value = decrypted_variable.value(override_suffix=override_suffix)
                assert decrypted_variable_value is not None
                assert variable_value == decrypted_variable_value

def test_execute_with(decrypted_variables: Variables) -> None:
    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('FOO')); print(os.getenv('BAR')); print(os.getenv('CONFIG'))"],
        decrypted_variables,
        override_suffix=None,
        capture_output=True,
        text=True,
    )

    stdout = process.stdout
    logger.debug(f"Process stdout:\n{stdout}")

    assert "foo" in stdout
    assert "bar" in stdout
    assert "settings" not in stdout  # CONFIG is a file, its content should not appear in stdout


def test_execute_with_interpolated_command(decrypted_variables: Variables) -> None:
    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('FOO')); print(os.getenv('BAR')); print('{{ CONFIG }}'); print('WIN!' if os.getenv('CONFIG') is None else 'LOSE!')"],
        decrypted_variables,
        override_suffix=None,
        capture_output=True,
        text=True
    )

    stdout = process.stdout
    logger.debug(f"Process stdout:\n{stdout}")

    assert "foo" in stdout
    assert "bar" in stdout
    assert "/tmp" in stdout
    assert "WIN!" in stdout


def test_execute_with_value_referencing_another_variable() -> None:
    variables = Variables([
        Variable(name="HOST", values={None: "example.com"}),
        Variable(name="URL", values={None: "https://{{ HOST }}/api"}),
    ])

    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('URL'))"],
        variables,
        override_suffix=None,
        capture_output=True,
        text=True,
    )

    assert "https://example.com/api" in process.stdout


def test_execute_with_chained_value_references() -> None:
    variables = Variables([
        Variable(name="A", values={None: "a"}),
        Variable(name="B", values={None: "{{ A }}b"}),
        Variable(name="C", values={None: "{{ B }}c"}),
    ])

    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('C'))"],
        variables,
        override_suffix=None,
        capture_output=True,
        text=True,
    )

    assert "abc" in process.stdout


def test_circular_value_reference_raises() -> None:
    variables = Variables([
        Variable(name="A", values={None: "{{ B }}"}),
        Variable(name="B", values={None: "{{ A }}"}),
    ])

    with pytest.raises(CircularVariableReferenceError):
        execute_with_variables(
            ["python", "-c", "pass"],
            variables,
            override_suffix=None,
            capture_output=True,
            text=True,
        )


def test_url_encode_filter_in_value() -> None:
    variables = Variables([
        Variable(name="PASSWORD", values={None: "p@ss/w:rd"}),
        Variable(name="DSN", values={None: "postgres://user:{{ PASSWORD | url_encode }}@host"}),
    ])

    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('DSN'))"],
        variables,
        override_suffix=None,
        capture_output=True,
        text=True,
    )

    assert "postgres://user:p%40ss%2Fw%3Ard@host" in process.stdout


def test_url_encode_filter_in_command() -> None:
    variables = Variables([
        Variable(name="PASSWORD", values={None: "p@ss/w:rd"}),
    ])

    process = execute_with_variables(
        ["python", "-c", "print('{{ PASSWORD | url_encode }}')"],
        variables,
        override_suffix=None,
        capture_output=True,
        text=True,
    )

    assert "p%40ss%2Fw%3Ard" in process.stdout


def test_plain_value_can_reference_secret(backend: Backend) -> None:
    variables = Variables([
        Variable(name="PASSWORD", values={None: "secret"}, visibility=VariableVisibility.SECRET),
        Variable(name="DSN", values={None: "postgres://user:{{ PASSWORD }}@host"}),
    ])
    variables = encrypt_variables(backend, variables)
    variables = decrypt_variables(backend, variables)

    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('DSN'))"],
        variables,
        override_suffix=None,
        capture_output=True,
        text=True,
    )

    assert "postgres://user:secret@host" in process.stdout


def test_export_bash_renders_value_templates() -> None:
    variables = Variables([
        Variable(name="HOST", values={None: "example.com"}),
        Variable(name="URL", values={None: "https://{{ HOST }}/api"}),
    ])

    output = export_variables(variables, ExportTarget.BASH, {}, override_suffix=None)

    assert "{{" not in output
    assert b64encode(b"https://example.com/api").decode("utf-8") in output


def test_export_kubectl_renders_value_templates() -> None:
    variables = Variables([
        Variable(name="HOST", values={None: "example.com"}),
        Variable(name="URL", values={None: "https://{{ HOST }}/api"}),
    ])

    output = export_variables(variables, ExportTarget.KUBECTL, {}, override_suffix=None)

    assert "{{" not in output
    assert "https://example.com/api" in output


def test_filter_by_name_keeps_only_matching_variables() -> None:
    variables = Variables([
        Variable(name="DB_HOST", values={None: "localhost"}),
        Variable(name="DB_PORT", values={None: "5432"}),
        Variable(name="API_KEY", values={None: "abc"}),
    ])

    filtered = variables.filter_by_name(re.compile(r"^DB_"))

    assert filtered.names == ["DB_HOST", "DB_PORT"]


def test_exclude_by_name_drops_matching_variables() -> None:
    variables = Variables([
        Variable(name="DB_HOST", values={None: "localhost"}),
        Variable(name="DB_PORT", values={None: "5432"}),
        Variable(name="API_KEY", values={None: "abc"}),
    ])

    filtered = variables.exclude_by_name(re.compile(r"^DB_"))

    assert filtered.names == ["API_KEY"]


def test_render_variable_values_passes_through_plain_values() -> None:
    assert render_variable_values({"FOO": "foo", "BAR": "bar"}) == {"FOO": "foo", "BAR": "bar"}


def test_set_variable_creates_new_with_defaults() -> None:
    """Test creating a new variable with default visibility (plain) and type (text)."""
    variables = Variables([
        Variable(name="EXISTING", values={None: "old_value"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT)
    ])

    result = set_variable(variables, name="NEW_VAR", value="new_value")

    # Should have both variables
    assert len(result) == 2

    # New variable should exist with defaults
    new_var = result.by_name("NEW_VAR")
    assert new_var is not None
    assert new_var.value() == "new_value"
    assert new_var.visibility == VariableVisibility.PLAIN
    assert new_var.type == VariableType.TEXT

    # Existing variable should be unchanged
    existing_var = result.by_name("EXISTING")
    assert existing_var is not None
    assert existing_var.value() == "old_value"


def test_set_variable_updates_existing_value_only() -> None:
    """Test updating an existing variable's value while preserving its properties."""
    variables = Variables([
        Variable(name="MY_VAR", values={None: "old_value"}, visibility=VariableVisibility.SECRET, type=VariableType.FILE)
    ])

    result = set_variable(variables, name="MY_VAR", value="new_value")

    # Should still have one variable
    assert len(result) == 1

    # Variable should have new value but same properties
    updated_var = result.by_name("MY_VAR")
    assert updated_var is not None
    assert updated_var.value() == "new_value"
    assert updated_var.visibility == VariableVisibility.SECRET
    assert updated_var.type == VariableType.FILE


def test_set_variable_with_explicit_visibility_and_type() -> None:
    """Test creating/updating with explicit visibility and type."""
    variables = Variables([
        Variable(name="EXISTING", values={None: "old_value"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT)
    ])

    # Create new variable with explicit properties
    result = set_variable(
        variables,
        name="NEW_SECRET",
        value="secret_value",
        visibility=VariableVisibility.SECRET,
        type=VariableType.FILE
    )

    new_var = result.by_name("NEW_SECRET")
    assert new_var is not None
    assert new_var.value() == "secret_value"
    assert new_var.visibility == VariableVisibility.SECRET
    assert new_var.type == VariableType.FILE

    # Update existing variable with changed properties
    result = set_variable(
        result,
        name="EXISTING",
        value="new_value",
        visibility=VariableVisibility.SECRET,
        type=VariableType.FILE
    )

    updated_var = result.by_name("EXISTING")
    assert updated_var is not None
    assert updated_var.value() == "new_value"
    assert updated_var.visibility == VariableVisibility.SECRET
    assert updated_var.type == VariableType.FILE


def test_cli_export_command_with_include() -> None:
    """Test the CLI export command only exports variables matching the --include regexp."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"

        initial_vars = Variables([
            Variable(name="DB_HOST", values={None: "localhost"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="DB_PORT", values={None: "5432"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="API_KEY", values={None: "abc"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
        ])
        dump_variables(initial_vars, variables_file)

        result = runner.invoke(app, [
            "-b", "dummy",
            "export",
            "-t", "bash",
            "-i", "^DB_",
            str(variables_file),
        ])

        assert result.exit_code == 0, f"Command failed: {result.output}"
        assert "DB_HOST" in result.output
        assert "DB_PORT" in result.output
        assert "API_KEY" not in result.output


def test_cli_export_command_with_exclude() -> None:
    """Test the CLI export command skips variables matching the --exclude regexp."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"

        initial_vars = Variables([
            Variable(name="DB_HOST", values={None: "localhost"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="DB_PORT", values={None: "5432"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="API_KEY", values={None: "abc"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
        ])
        dump_variables(initial_vars, variables_file)

        result = runner.invoke(app, [
            "-b", "dummy",
            "export",
            "-t", "bash",
            "-e", "^DB_",
            str(variables_file),
        ])

        assert result.exit_code == 0, f"Command failed: {result.output}"
        assert "DB_HOST" not in result.output
        assert "DB_PORT" not in result.output
        assert "API_KEY" in result.output


def test_cli_set_command() -> None:
    """Test the CLI set command updates the YAML file correctly."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"
        
        # Create initial variables file
        initial_vars = Variables([
            Variable(name="EXISTING", values={None: "old_value"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT)
        ])
        dump_variables(initial_vars, variables_file)

        # Run set command to add new variable
        result = runner.invoke(app, [
            "-b", "dummy",
            "set",
            "-v", str(variables_file),
            "NEW_VAR",
            "new_value"
        ])

        assert result.exit_code == 0, f"Command failed: {result.output}"

        # Load and verify
        updated_vars = load_variables(variables_file)
        assert len(updated_vars) == 2

        new_var = updated_vars.by_name("NEW_VAR")
        assert new_var is not None
        assert new_var.value() == "new_value"
        assert new_var.visibility == VariableVisibility.PLAIN
        assert new_var.type == VariableType.TEXT


def test_cli_set_command_with_stdin() -> None:
    """Test the CLI set command reads value from stdin when '-' is provided."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"
        
        # Create initial variables file
        initial_vars = Variables([])
        dump_variables(initial_vars, variables_file)

        # Run set command with stdin
        secret_value = "my-secret-password"
        result = runner.invoke(app, [
            "-b", "dummy",
            "set",
            "-v", str(variables_file),
            "PASSWORD",
            "-"
        ], input=secret_value)

        assert result.exit_code == 0, f"Command failed: {result.output}"

        # Load and verify
        updated_vars = load_variables(variables_file)
        assert len(updated_vars) == 1

        password_var = updated_vars.by_name("PASSWORD")
        assert password_var is not None
        assert password_var.value() == secret_value
        assert password_var.visibility == VariableVisibility.PLAIN
        assert password_var.type == VariableType.TEXT


def test_cli_set_command_auto_encrypts_secrets(backend: Backend) -> None:
    """Test that setting a variable with visibility=secret automatically encrypts it."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"
        
        # Create initial variables file
        initial_vars = Variables([])
        dump_variables(initial_vars, variables_file)

        # Run set command with visibility=secret
        secret_value = "super-secret-password"
        result = runner.invoke(app, [
            "-b", "dummy",
            "set",
            "-v", str(variables_file),
            "--visibility", "secret",
            "API_KEY",
            secret_value
        ])

        assert result.exit_code == 0, f"Command failed: {result.output}"

        # Load and verify it's encrypted
        updated_vars = load_variables(variables_file)
        assert len(updated_vars) == 1

        api_key_var = updated_vars.by_name("API_KEY")
        assert api_key_var is not None
        assert api_key_var.visibility == VariableVisibility.SECRET
        # Should be encrypted (starts with "encrypted:")
        variable_value = api_key_var.value()
        assert variable_value is not None
        assert variable_value.startswith("encrypted:"), f"Expected encrypted value, got: {api_key_var.value()}"

        # Verify we can decrypt it back to the original value
        decrypted_vars = decrypt_variables(backend, updated_vars)
        decrypted_var = decrypted_vars.by_name("API_KEY")
        assert decrypted_var is not None
        assert decrypted_var.value() == secret_value


def test_cli_check_command_passes_when_encrypted(backend: Backend) -> None:
    """Test that check command passes when all secret variables are encrypted."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"

        # Create variables with encrypted secret
        initial_vars = Variables([
            Variable(name="PLAIN_VAR", values={None: "plain_value"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="SECRET_VAR", values={None: "secret_value"}, visibility=VariableVisibility.SECRET, type=VariableType.TEXT),
        ])
        # Encrypt the variables
        encrypted_vars = encrypt_variables(backend, initial_vars)
        dump_variables(encrypted_vars, variables_file)

        # Run check command
        result = runner.invoke(app, [
            "-b", "dummy",
            "check",
            str(variables_file)
        ])

        assert result.exit_code == 0, f"Command failed: {result.output}"


def test_cli_check_command_fails_when_not_encrypted() -> None:
    """Test that check command fails when a secret variable is not encrypted."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"

        # Create variables with unencrypted secret
        initial_vars = Variables([
            Variable(name="PLAIN_VAR", values={None: "plain_value"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="SECRET_VAR", values={None: "unencrypted_secret"}, visibility=VariableVisibility.SECRET, type=VariableType.TEXT),
        ])
        dump_variables(initial_vars, variables_file)

        # Run check command
        result = runner.invoke(app, [
            "-b", "dummy",
            "check",
            str(variables_file)
        ])

        assert result.exit_code != 0, f"Command should have failed but passed: {result.output}"
        assert "SECRET_VAR" in result.output
        assert "not encrypted" in result.output


def test_merge_variables_with_none() -> None:
    """Test that merge_variables returns base when override is None."""
    base = Variables([
        Variable(name="FOO", values={None: "foo"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT)
    ])

    result = merge_variables(base, None)

    assert len(result) == 1
    assert result.by_name("FOO") is not None
    assert result.by_name("FOO").value() == "foo"  # type: ignore


def test_merge_variables_override_replaces() -> None:
    """Test that merge_variables replaces variables with the same name."""
    base = Variables([
        Variable(name="FOO", values={None: "base_foo"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
        Variable(name="BAR", values={None: "base_bar"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
    ])
    override = Variables([
        Variable(name="FOO", values={None: "override_foo"}, visibility=VariableVisibility.SECRET, type=VariableType.FILE),
    ])

    result = merge_variables(base, override)

    assert len(result) == 2
    foo_var = result.by_name("FOO")
    assert foo_var is not None
    assert foo_var.value() == "override_foo"
    assert foo_var.visibility == VariableVisibility.SECRET
    assert foo_var.type == VariableType.FILE

    bar_var = result.by_name("BAR")
    assert bar_var is not None
    assert bar_var.value() == "base_bar"


def test_merge_variables_adds_new() -> None:
    """Test that merge_variables adds variables only in override."""
    base = Variables([
        Variable(name="FOO", values={None: "foo"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
    ])
    override = Variables([
        Variable(name="BAZ", values={None: "baz"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
    ])

    result = merge_variables(base, override)

    assert len(result) == 2
    assert result.by_name("FOO") is not None
    assert result.by_name("BAZ") is not None


def test_load_variables_with_override_file() -> None:
    """Test loading variables when an override file exists alongside the base file."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"
        override_file = tmpdir_path / "variables.local.yaml"

        base_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: base_foo\n  visibility: plain\n  type: text\n"
            "- name: BAR\n  value: base_bar\n  visibility: plain\n  type: text\n"
        )
        override_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: override_foo\n  visibility: plain\n  type: text\n"
        )

        variables = load_variables(base_file, override_suffix="local")

        # FOO should have both base and override values
        foo = variables.by_name("FOO")
        assert foo is not None
        assert foo.value() == "base_foo"
        assert foo.value(override_suffix="local") == "override_foo"

        # BAR should only have the base value
        bar = variables.by_name("BAR")
        assert bar is not None
        assert bar.value() == "base_bar"
        # No override key exists, but value() falls back to base
        assert "local" not in bar.override_suffixes


def test_load_variables_without_override_file() -> None:
    """Test loading variables when no override file exists (should not fail)."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"

        base_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: base_foo\n  visibility: plain\n  type: text\n"
        )

        variables = load_variables(base_file, override_suffix="local")

        assert len(variables) == 1
        foo = variables.by_name("FOO")
        assert foo is not None
        assert foo.value() == "base_foo"


def test_load_variables_no_override_suffix() -> None:
    """Test loading variables with override_suffix=None skips override files entirely."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"
        override_file = tmpdir_path / "variables.local.yaml"

        base_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: base_foo\n  visibility: plain\n  type: text\n"
        )
        override_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: override_foo\n  visibility: plain\n  type: text\n"
        )

        variables = load_variables(base_file, override_suffix=None)

        foo = variables.by_name("FOO")
        assert foo is not None
        assert foo.value() == "base_foo"
        # No override was loaded, so no override suffix should be present
        assert "local" not in foo.override_suffixes


def test_dump_variables_writes_override_files() -> None:
    """Test that dump_variables writes base and override values to separate files."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"

        variables = Variables([
            Variable(name="FOO", values={None: "base_foo", "local": "override_foo"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="BAR", values={None: "base_bar"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
        ])

        dump_variables(variables, base_file)

        # Base file should exist with both variables (base values)
        assert base_file.exists()
        # Override file should exist with only FOO (the overridden one)
        override_file = tmpdir_path / "variables.local.yaml"
        assert override_file.exists()

        # Reload and verify base
        base_only = load_variables(base_file, override_suffix=None)
        assert len(base_only) == 2
        assert base_only.by_name("FOO") is not None
        assert base_only.by_name("FOO").value() == "base_foo"  # type: ignore
        assert base_only.by_name("BAR") is not None
        assert base_only.by_name("BAR").value() == "base_bar"  # type: ignore

        # Reload with override and verify merge
        merged = load_variables(base_file, override_suffix="local")
        foo = merged.by_name("FOO")
        assert foo is not None
        assert foo.value() == "base_foo"
        assert foo.value(override_suffix="local") == "override_foo"


def test_dump_and_load_round_trip() -> None:
    """Test that dumping and reloading variables preserves all values including overrides."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"

        original = Variables([
            Variable(name="DB_URL", values={None: "postgres://prod", "local": "postgres://localhost"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
            Variable(name="API_KEY", values={None: "prod_key", "local": "dev_key"}, visibility=VariableVisibility.SECRET, type=VariableType.TEXT),
            Variable(name="ONLY_BASE", values={None: "base_only"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
        ])

        dump_variables(original, base_file)
        reloaded = load_variables(base_file, override_suffix="local")

        assert len(reloaded) == 3

        db = reloaded.by_name("DB_URL")
        assert db is not None
        assert db.value() == "postgres://prod"
        assert db.value(override_suffix="local") == "postgres://localhost"

        api = reloaded.by_name("API_KEY")
        assert api is not None
        assert api.value() == "prod_key"
        assert api.value(override_suffix="local") == "dev_key"
        assert api.visibility == VariableVisibility.SECRET

        only_base = reloaded.by_name("ONLY_BASE")
        assert only_base is not None
        assert only_base.value() == "base_only"
        # No override key exists for this variable
        assert "local" not in only_base.override_suffixes


def test_encrypt_decrypt_with_overrides(backend: Backend) -> None:
    """Test that encrypt/decrypt operates on both base and override values."""
    variables = Variables([
        Variable(name="SECRET", values={None: "base_secret", "local": "local_secret"}, visibility=VariableVisibility.SECRET, type=VariableType.TEXT),
        Variable(name="PLAIN", values={None: "base_plain", "local": "local_plain"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
    ])

    encrypted = encrypt_variables(backend, variables)

    # Secret values should be encrypted for both base and override
    secret = encrypted.by_name("SECRET")
    assert secret is not None
    assert secret.values[None].startswith("encrypted:")
    assert secret.values["local"].startswith("encrypted:")

    # Plain values should remain unencrypted
    plain = encrypted.by_name("PLAIN")
    assert plain is not None
    assert not plain.values[None].startswith("encrypted:")
    assert not plain.values["local"].startswith("encrypted:")

    # Decrypt and verify round-trip
    decrypted = decrypt_variables(backend, encrypted)
    secret_dec = decrypted.by_name("SECRET")
    assert secret_dec is not None
    assert secret_dec.value() == "base_secret"
    assert secret_dec.value(override_suffix="local") == "local_secret"


def test_execute_with_override_values() -> None:
    """Test that execute_with_variables uses the override value when override_suffix is given."""
    variables = Variables([
        Variable(name="DB_HOST", values={None: "prod-db", "local": "localhost"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
    ])

    # Execute with override_suffix="local" — should use "localhost"
    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('DB_HOST'))"],
        variables,
        override_suffix="local",
        capture_output=True,
        text=True,
    )
    assert "localhost" in process.stdout

    # Execute with override_suffix=None — should use "prod-db"
    process = execute_with_variables(
        ["python", "-c", "import os; print(os.getenv('DB_HOST'))"],
        variables,
        override_suffix=None,
        capture_output=True,
        text=True,
    )
    assert "prod-db" in process.stdout


def test_dump_does_not_write_override_file_when_no_overrides() -> None:
    """Test that dump_variables does not create an override file when no variables have overrides."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"

        variables = Variables([
            Variable(name="FOO", values={None: "foo"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
        ])

        dump_variables(variables, base_file)

        assert base_file.exists()
        override_file = tmpdir_path / "variables.local.yaml"
        assert not override_file.exists()


def test_load_override_with_custom_suffix() -> None:
    """Test loading overrides with a non-default suffix (e.g. 'dev')."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"
        dev_file = tmpdir_path / "variables.dev.yaml"

        base_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: prod_val\n  visibility: plain\n  type: text\n"
        )
        dev_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: dev_val\n  visibility: plain\n  type: text\n"
        )

        variables = load_variables(base_file, override_suffix="dev")

        foo = variables.by_name("FOO")
        assert foo is not None
        assert foo.value() == "prod_val"
        assert foo.value(override_suffix="dev") == "dev_val"


def test_cli_log_level_option() -> None:
    """Test that --log-level controls loguru output."""
    runner = CliRunner()

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        variables_file = tmpdir_path / "variables.yaml"
        dump_variables(Variables([]), variables_file)

        result_debug = runner.invoke(app, [
            "-b", "dummy",
            "--log-level", "DEBUG",
            "encrypt",
            str(variables_file),
        ])
        assert result_debug.exit_code == 0
        assert "DEBUG" in result_debug.output

        result_warning = runner.invoke(app, [
            "-b", "dummy",
            "--log-level", "WARNING",
            "encrypt",
            str(variables_file),
        ])
        assert result_warning.exit_code == 0
        assert "DEBUG" not in result_warning.output

        result_invalid = runner.invoke(app, [
            "-b", "dummy",
            "--log-level", "INVALID",
            "encrypt",
            str(variables_file),
        ])
        assert result_invalid.exit_code != 0


def test_override_only_variable_in_override_file() -> None:
    """Test that a variable present only in the override file is loaded."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        base_file = tmpdir_path / "variables.yaml"
        override_file = tmpdir_path / "variables.local.yaml"

        base_file.write_text(
            "---\nvariables:\n"
            "- name: FOO\n  value: foo\n  visibility: plain\n  type: text\n"
        )
        override_file.write_text(
            "---\nvariables:\n"
            "- name: EXTRA\n  value: extra_val\n  visibility: plain\n  type: text\n"
        )

        variables = load_variables(base_file, override_suffix="local")

        assert len(variables) == 2
        extra = variables.by_name("EXTRA")
        assert extra is not None
        assert extra.value(override_suffix="local") == "extra_val"
        # Base value should be None since it only exists in override
        assert extra.values.get(None) is None


def test_mask_value() -> None:
    assert mask_value("abcdef") == "a****f"
    assert mask_value("ab") == "**"
    assert mask_value("a") == "*"


def test_no_secret_leak_in_logs() -> None:
    secret_value = "super-secret-password"
    variables = Variables([
        Variable(name="API_KEY", values={None: secret_value}, visibility=VariableVisibility.SECRET, type=VariableType.TEXT),
        Variable(name="HOST", values={None: "localhost"}, visibility=VariableVisibility.PLAIN, type=VariableType.TEXT),
    ])

    log_records: list[str] = []
    logger.add(log_records.append, level="DEBUG", format="{message}")

    execute_with_variables(
        ["python", "-c", "pass"],
        variables,
        override_suffix=None,
        capture_output=True,
    )

    all_logs = "\n".join(log_records)
    assert secret_value not in all_logs
    assert "localhost" in all_logs


def test_find_variables_file_in_current_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        (tmpdir_path / ".git").mkdir()
        variables_file = tmpdir_path / "variables.yaml"
        variables_file.touch()

        monkeypatch.chdir(tmpdir_path)
        assert find_variables_file() == variables_file


def test_find_variables_file_in_parent_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        (tmpdir_path / ".git").mkdir()
        variables_file = tmpdir_path / "variables.yaml"
        variables_file.touch()
        subdir = tmpdir_path / "subdir"
        subdir.mkdir()

        monkeypatch.chdir(subdir)
        assert find_variables_file() == variables_file


def test_find_variables_file_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir_path = Path(tmpdir)
        (tmpdir_path / ".git").mkdir()

        monkeypatch.chdir(tmpdir_path)
        assert find_variables_file() == tmpdir_path / "variables.yaml"

@pytest.mark.parametrize(
    "args",
    [
        ["--help"],
        ["encrypt", "--help"],
        ["decrypt", "--help"],
        ["exec", "--help"],
        ["export", "--help"],
        ["set", "--help"],
        ["migrate", "--help"],
        ["check", "--help"],
    ],
)
def test_help_without_key(args: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    for env_var in ["VARIABLES_AGE_KEY_PAIR", "VARIABLES_KEY_PAIR", "VARIABLES_PASSPHRASE"]:
        monkeypatch.delenv(env_var, raising=False)

    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "Usage:" in result.output


def test_set_plain_variable_without_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / ".git").mkdir()
    monkeypatch.chdir(tmp_path)
    for env_var in ["VARIABLES_AGE_KEY_PAIR", "VARIABLES_KEY_PAIR", "VARIABLES_PASSPHRASE"]:
        monkeypatch.delenv(env_var, raising=False)
    file_path = tmp_path / "variables.yaml"
    file_path.write_text("variables: []\n")

    result = CliRunner().invoke(app, ["set", "-v", str(file_path), "--visibility", "plain", "FOO", "bar"])
    assert result.exit_code == 0, result.output
    assert "FOO" in file_path.read_text()
