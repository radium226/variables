from click import option, Context, pass_context, argument, UNPROCESSED, group, Choice
from loguru import logger
from typing import Generator, cast
from types import SimpleNamespace
from pathlib import Path
from subprocess import CalledProcessError
import re
import sys

from .types import OptionalPrefixAndFilePath, Variable, Variables, Command, ExportTarget, VariableVisibility, VariableType, VariableNotEncryptedError
from .click import (
    OPTIONAL_PREFIX_AND_FILE_PATH,
    KEY_VALUE,
    REGEXP,
    to_list,
    to_dict,
)
from .variables import (
    load_variables,
    dump_variables,
    encrypt_variables,
    decrypt_variables,
    execute_with_variables,
    export_variables,
    set_variable,
    encrypt_variable,
    find_variables_file,
)

from .spi import (
    list_factories,
    Backend,
)


@group()
@option(
    "--backend",
    "-b",
    "backend_name",
    type=str,
    required=False,
    default="age",
)
@option(
    "--backend-config",
    "-c",
    "backend_config",
    multiple=True,
    type=KEY_VALUE,
    callback=to_dict,
)
@option(
    "--log-level",
    "-l",
    "log_level",
    type=Choice(["TRACE", "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"], case_sensitive=False),
    default="WARNING",
    show_default=True,
)
@pass_context
def app(
    context: Context,
    backend_name: str,
    backend_config: dict[str, str],
    log_level: str,
    # optional_prefixes_and_variables_file_paths: list[OptionalPrefixAndVariableFilePath],
) -> None:
    logger.remove()
    logger.add(sys.stderr, level=log_level.upper())
    logger.debug("App started! ")
    # The backend is created lazily (see get_backend()) so that commands which
    # don't need it (like --help) work without any key or passphrase
    context.obj = SimpleNamespace(
        backend_name=backend_name,
        backend_config=backend_config,
        backend=None,
    )


def get_backend(context: Context) -> Backend:
    root_context = context.find_root()
    if root_context.obj.backend is None:
        backend_name = cast(str, root_context.obj.backend_name)
        factories = list_factories()
        factory = next((f for f in factories if f.name == backend_name), None)
        assert factory is not None, f"Backend '{backend_name}' not found. Available backends: {[f.name for f in factories]}"
        config = factory.parse_config(root_context.obj.backend_config)
        root_context.obj.backend = root_context.with_resource(factory.create_backend(config))
    return cast(Backend, root_context.obj.backend)



@app.command()
@option("--override-suffix", "-s", "override_suffix", type=str, default="local")
@option("--no-override", "no_override", is_flag=True, default=False)
@argument("file_path", type=Path, required=False, default=None)
@pass_context
def encrypt(context: Context, file_path: Path | None, override_suffix: str, no_override: bool) -> None:
    backend = get_backend(context)
    file_path = file_path or find_variables_file()

    variables = load_variables(
        file_path,
        override_suffix=None if no_override else override_suffix,
    )
    variables = encrypt_variables(backend, variables)
    dump_variables(variables, file_path)



@app.command()
@option("--override-suffix", "-s", "override_suffix", type=str, default="local")
@option("--no-override", "no_override", is_flag=True, default=False)
@argument("file_path", type=Path, required=False, default=None)
@pass_context
def decrypt(context: Context, file_path: Path | None, override_suffix: str, no_override: bool) -> None:
    backend = get_backend(context)
    file_path = file_path or find_variables_file()

    variables = load_variables(
        file_path,
        override_suffix=None if no_override else override_suffix
    )
    variables = decrypt_variables(backend, variables)
    dump_variables(variables, file_path)



@app.command()
@option(
    "--variables",
    "-v",
    "optional_prefixes_and_file_paths",
    type=OPTIONAL_PREFIX_AND_FILE_PATH,
    multiple=True,
    callback=to_list,
)
@option(
    "--auto-prefixes",
    "-a",
    "auto_prefixes",
    is_flag=True,
    default=False,
)
@option("--override-suffix", "-s", "override_suffix", type=str, default="local")
@option("--no-override", "no_override", is_flag=True, default=False)
@argument(
    "command",
    type=UNPROCESSED,
    required=True,
    nargs=-1,
    callback=to_list,
)
@pass_context
def exec(
    context: Context,
    command: Command,
    optional_prefixes_and_file_paths: list[OptionalPrefixAndFilePath],
    auto_prefixes: bool,
    override_suffix: str,
    no_override: bool,
) -> None:
    backend = get_backend(context)

    def yield_variables() -> Generator[Variable, None, None]:
        for optional_prefix, file_path in optional_prefixes_and_file_paths:
            if optional_prefix is None and auto_prefixes:
                optional_prefix = file_path.stem.upper()

            variables = load_variables(
                file_path, 
                override_suffix=None if no_override else override_suffix,
            )
            variables = variables.with_prefix(prefix) if (prefix := optional_prefix) is not None else variables
            variables = decrypt_variables(backend, variables)
            yield from variables

    if not optional_prefixes_and_file_paths:
        optional_prefixes_and_file_paths = [(None, find_variables_file())]

    variables = Variables(yield_variables())

    try:
        execute_with_variables(
            command,
            variables,
            override_suffix=override_suffix,
        )
    except CalledProcessError as error:
        raise SystemExit(error.returncode) from error



@app.command()
@option(
    "--target",
    "-t",
    "target",
    type=ExportTarget,
    required=True,
)
@option(
    "--config",
    "-c",
    "config",
    multiple=True,
    type=KEY_VALUE,
    callback=to_dict,
)
@option(
    "--include",
    "-i",
    "include",
    type=REGEXP,
    required=False,
    default=None,
    help="Only export variables whose name matches this regular expression.",
)
@option(
    "--exclude",
    "-e",
    "exclude",
    type=REGEXP,
    required=False,
    default=None,
    help="Don't export variables whose name matches this regular expression.",
)
@option("--override-suffix", "-s", "override_suffix", type=str, default="local")
@option("--no-override", "no_override", is_flag=True, default=False)
@argument("file_path", type=Path, required=False, default=None)
@pass_context
def export(context: Context, file_path: Path | None, target: ExportTarget, config: dict[str, str], include: re.Pattern[str] | None, exclude: re.Pattern[str] | None, override_suffix: str, no_override: bool) -> None:
    backend = get_backend(context)
    file_path = file_path or find_variables_file()

    variables = load_variables(
        file_path,
        override_suffix=None if no_override else override_suffix,
    )
    if include is not None:
        variables = variables.filter_by_name(include)
    if exclude is not None:
        variables = variables.exclude_by_name(exclude)
    variables = decrypt_variables(backend, variables)
    output = export_variables(
        variables, 
        target, 
        config,
        override_suffix=None if no_override else override_suffix,
    )
    print(output)


@app.command()
@option(
    "--variables",
    "-v",
    "file_path",
    type=Path,
    required=False,
    default=None,
)
@option(
    "--visibility",
    type=VariableVisibility,
    required=False,
)
@option(
    "--type",
    "variable_type",
    type=VariableType,
    required=False,
)
@option("--override-suffix", "-s", "override_suffix", type=str, default="local")
@option("--no-override", "no_override", is_flag=True, default=False)
@argument("variable_name", type=str, required=True)
@argument("variable_value", type=str, required=True)
@pass_context
def set(
    context: Context,
    file_path: Path | None,
    variable_name: str,
    variable_value: str,
    visibility: VariableVisibility | None,
    variable_type: VariableType | None,
    override_suffix: str,
    no_override: bool,
) -> None:
    file_path = file_path or find_variables_file()
    # Read from stdin if value is "-"
    if variable_value == "-":
        variable_value = sys.stdin.read()

    # Load existing variables
    variables = load_variables(
        file_path, 
        override_suffix=None if no_override else override_suffix,
    )

    # Set the variable
    variables = set_variable(
        variables,
        name=variable_name,
        value=variable_value,
        visibility=visibility,
        type=variable_type,
    )

    # Encrypt if visibility is secret
    final_var = variables.by_name(variable_name)
    if final_var and final_var.visibility == VariableVisibility.SECRET:
        # Encrypt just this variable
        encrypted_var = encrypt_variable(get_backend(context), final_var)
        # Replace in list
        variables = Variables([encrypted_var if v.name == variable_name else v for v in variables])

    # Write back to file
    dump_variables(variables, file_path)


@app.command()
@option(
    "--to-backend",
    "-t",
    "to_backend_name",
    type=str,
    default="age",
    help="Destination backend to encrypt with",
)
@option(
    "--to-backend-config",
    "to_backend_config",
    multiple=True,
    type=KEY_VALUE,
    callback=to_dict,
    help="Destination backend configuration (key=value)",
)
@option("--override-suffix", "-s", "override_suffix", type=str, default="local")
@option("--no-override", "no_override", is_flag=True, default=False)
@argument("file_path", type=Path, required=False, default=None)
@pass_context
def migrate(
    context: Context,
    file_path: Path | None,
    to_backend_name: str,
    to_backend_config: dict[str, str],
    override_suffix: str,
    no_override: bool,
) -> None:
    from_backend = get_backend(context)
    file_path = file_path or find_variables_file()

    factories = list_factories()
    to_factory = next((f for f in factories if f.name == to_backend_name), None)
    assert to_factory is not None, f"Destination backend '{to_backend_name}' not found. Available backends: {[f.name for f in factories]}"
    to_config = to_factory.parse_config(to_backend_config)

    variables = load_variables(
        file_path, 
        override_suffix=None if no_override else override_suffix,
    )
    variables = decrypt_variables(from_backend, variables)

    with to_factory.create_backend(to_config) as to_backend:
        variables = encrypt_variables(to_backend, variables)

    dump_variables(variables, file_path)


@app.command()
@option("--override-suffix", "-s", "override_suffix", type=str, default="local")
@option("--no-override", "no_override", is_flag=True, default=False)
@argument("file_path", type=Path, required=False, default=None)
@pass_context
def check(context: Context, file_path: Path | None, override_suffix: str, no_override: bool) -> None:
    backend = get_backend(context)
    file_path = file_path or find_variables_file()

    variables = load_variables(
        file_path, 
        override_suffix=None if no_override else override_suffix,
    )
    try:
        decrypt_variables(backend, variables, raise_when_not_encrypted=True)
    except VariableNotEncryptedError as e:
        raise SystemExit(f"Check failed: {e}") from e