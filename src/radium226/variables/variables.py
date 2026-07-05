from typing import Generator, Any
from pathlib import Path
import yaml
from subprocess import run, CompletedProcess
from base64 import b64encode, b64decode
from loguru import logger
from os import environ
from contextlib import ExitStack
from io import StringIO
from jinja2 import Environment
from jinja2.meta import find_undeclared_variables
from textwrap import dedent
from urllib.parse import quote

from .types import (
    Variable,
    Variables,
    VariableVisibility,
    Command,
    VariableType,
    ExportTarget,
    VariableNotEncryptedError,
    CircularVariableReferenceError,
    OverrideSuffix,
)

from .files import create_temp_file
from .types import VariableName, VariableValue, mask_value
from .spi import Backend



ENCRYPTION_PREFIX = "encrypted:"

DEFAULT_VARIABLES_FILE_NAME = "variables.yaml"


def find_variables_file() -> Path:
    folder_path = Path.cwd()
    while True:
        if (file_path := folder_path / DEFAULT_VARIABLES_FILE_NAME).exists():
            return file_path

        if (folder_path / ".git").exists():
            break

        folder_path = folder_path.parent

    return Path.cwd() / DEFAULT_VARIABLES_FILE_NAME



def merge_variables(base_variables: Variables, overriden_variables: Variables | None) -> Variables:
    if overriden_variables is None:
        return base_variables
    
    def yield_merged_variables() -> Generator[Variable, None, None]:
        variable_names = set(base_variables.names) | set(overriden_variables.names)
        for variable_name in variable_names:
            base_variable = base_variables.by_name(variable_name)
            overriden_variable = overriden_variables.by_name(variable_name)

            if base_variable is None:
                assert overriden_variable is not None
                yield overriden_variable
                continue
            
            if overriden_variable is None:
                yield base_variable
                continue
            
            merged_variable = base_variable.merge_values(overriden_variable.values)

            if overriden_variable.visibility != base_variable.visibility:
                logger.warning("Variable {variable_name!r} visibility overridden from {old_visibility!r} to {new_visibility!r}", variable_name=variable_name, old_visibility=base_variable.visibility, new_visibility=overriden_variable.visibility)
                merged_variable = merged_variable.with_visibility(overriden_variable.visibility)

            if overriden_variable.type != base_variable.type:
                logger.warning("Variable {variable_name!r} type overridden from {old_type!r} to {new_type!r}", variable_name=variable_name, old_type=base_variable.type, new_type=overriden_variable.type)
                merged_variable = merged_variable.with_type(overriden_variable.type)

            yield merged_variable

    return Variables(yield_merged_variables())


def _load_variables_from_text(
    text: str,
    override_suffix: OverrideSuffix | None,
) -> Variables:
    obj = yaml.safe_load(text)
    def yield_variables() -> Generator[Variable, None, None]:
        for variable_obj in obj["variables"]:
            variable_name = variable_obj["name"]
            variable_value = variable_obj["value"]
            variable_visibility = VariableVisibility(variable_obj.get("visibility", "plain"))
            variable_type = VariableType(variable_obj.get("type", "text"))
            variable = Variable(
                name=variable_name,
                values={ override_suffix: variable_value },
                visibility=variable_visibility,
                type=variable_type,
            )
            yield variable
    return Variables(yield_variables())


def load_variables(
    file_path: Path,
    /,
    *,
    override_suffix: OverrideSuffix | None = None,
) -> Variables:
    base_file_path = file_path
    base_variables = _load_variables_from_text(
        base_file_path.read_text(encoding="utf-8"),
        override_suffix=None,
    )

    overriden_variables: Variables | None = None
    if override_suffix is not None:
        overriden_file_path = base_file_path.with_name(f"{base_file_path.stem}.{override_suffix}.yaml")
        if overriden_file_path.exists():
            overriden_variables = _load_variables_from_text(
                overriden_file_path.read_text(encoding="utf-8"),
                override_suffix=override_suffix,
            )
        else:
            logger.info("Override file {override_file_path} does not exist. Skipping override.", override_file_path=overriden_file_path)
    
    variables = merge_variables(base_variables, overriden_variables)
    return variables




def encrypt_variable(backend: Backend, variable: Variable) -> Variable:
    if variable.visibility != VariableVisibility.SECRET:
        return variable
    
    def encrypt_value(value: VariableValue, override_suffix: OverrideSuffix | None) -> VariableValue:
        if value.startswith(ENCRYPTION_PREFIX):
            logger.warning(f"Variable {variable.name!r} with override suffix {override_suffix!r} is already encrypted. Skipping encryption.")
            return value

        return ENCRYPTION_PREFIX + b64encode(backend.encrypt_value(value.encode("utf-8"))).decode("utf-8")

    return variable.map_values(encrypt_value)


def decrypt_variable(backend: Backend, variable: Variable, *, raise_when_not_encrypted: bool = False) -> Variable:
    if variable.visibility != VariableVisibility.SECRET:
        return variable
    
    def decrypt_value(value: VariableValue, override_suffix: OverrideSuffix | None) -> VariableValue:
        if not value.startswith(ENCRYPTION_PREFIX):
            if raise_when_not_encrypted:
                raise VariableNotEncryptedError(variable.name)
            logger.warning(f"Variable {variable.name!r} with override suffix {override_suffix!r} is not encrypted. Skipping decryption.")
            return value

        variable_value = value[len(ENCRYPTION_PREFIX):]
        variable_value_bytes = b64decode(variable_value.encode("utf-8"))
        variable_value = backend.decrypt_value(variable_value_bytes).decode("utf-8")
        return variable_value

    return variable.map_values(decrypt_value)


def encrypt_variables(backend: Backend, variables: Variables) -> Variables:
    return variables.map(lambda variable: encrypt_variable(backend, variable))



def decrypt_variables(backend: Backend, variables: Variables, *, raise_when_not_encrypted: bool = False) -> Variables:
    return variables.map(lambda variable: decrypt_variable(backend, variable, raise_when_not_encrypted=raise_when_not_encrypted))


def dump_variables(variables: Variables, base_file_path: Path) -> None:
    override_suffixes: list[OverrideSuffix | None] = [None] + variables.override_suffixes
    for override_suffix in override_suffixes:
        # Let's handle the base variables
        obj: dict[str, Any] = {
            "variables": []
        }
        for variable in variables:
            variable_value = variable.values.get(override_suffix)
            if variable_value is not None:
                obj["variables"].append({
                    "name": variable.name,
                    "value": variable_value,
                    "visibility": variable.visibility.value,
                    "type": variable.type.value,
                })
        content = "---\n"
        content += yaml.dump(obj)
        file_path = (
            base_file_path 
            if override_suffix is None 
            else base_file_path.with_name(f"{base_file_path.stem}.{override_suffix}.yaml")
        )
        file_path.write_text(content, encoding="utf-8")
    

def export_variables(variables: Variables, target: ExportTarget, config: dict[str, str], override_suffix: OverrideSuffix | None) -> str:
    def display_name(variable: Variable) -> str:
        return variable.name if variable.prefix is None else f"{variable.prefix}_{variable.name}"

    rendered_values_by_name = render_variable_values({
        display_name(variable): variable_value
        for variable in variables
        if (variable_value := variable.value(override_suffix=override_suffix)) is not None
    })

    def rendered_value(variable: Variable) -> str | None:
        return rendered_values_by_name.get(display_name(variable))

    match target:
        case ExportTarget.KUBECTL:
            variables_for_secret: list[Variable] = []
            variables_for_configmap: list[Variable] = []
            for variable in variables:
                if variable.type != VariableType.TEXT:
                    logger.warning(f"Variable {variable.name!r} has type {variable.type!r} which is not supported for kubectl export. Using variable as is.")

                if variable.visibility == VariableVisibility.SECRET:
                    variables_for_secret.append(variable)
                else:
                    variables_for_configmap.append(variable)

            configmap_name = config.get("configmap_name") or config.get("name") or "variables"
            configmap = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": configmap_name
                },
                "data": {
                    variable.name: variable_value
                    for variable in variables_for_configmap
                    if (variable_value := rendered_value(variable)) is not None
                },
            }

            secret_name = config.get("secret_name") or config.get("name") or "variables"
            secret = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": secret_name
                },
                "data": {
                    variable.name: b64encode(variable_value.encode("utf-8")).decode("utf-8")
                    for variable in variables_for_secret
                    if (variable_value := rendered_value(variable)) is not None
                },
            }

            buffer = StringIO()
            for manifest_obj in [configmap, secret]:
                print("---", file=buffer)
                print(yaml.dump(manifest_obj, default_flow_style=False, sort_keys=False), file=buffer)

            return buffer.getvalue()
        
        case ExportTarget.BASH:
            lines = []
            for variable in variables:
                if (variable_value := rendered_value(variable)) is not None:
                    variable_value = b64encode(variable_value.encode("utf-8")).decode("utf-8")
                    match variable.type:
                        case VariableType.FILE:
                            line = dedent("""\
                                export {variable_name}="$( 
                                declare file_path
                                file_path="$( mktemp )"
                                base64 --decode <<<'{value}' >"${{file_path}}"
                                echo "${{file_path}}"
                            )"
                            """).format(
                                variable_name=variable.name,
                                value=variable_value,
                            )
                        
                        case VariableType.TEXT:
                            line = f'export {variable.name}="$( base64 --decode <<<\'{variable_value}\' )"'
                    

                    lines.append(line)

            return "\n".join(lines)
        
        case _:
            raise NotImplementedError(f"Export target {target} is not implemented yet.")



def execute_with_variables(command: Command, variables: Variables, /, *, override_suffix: OverrideSuffix | None, **kwargs: Any) -> CompletedProcess:
    variable_values_by_name: dict[str, str] = {}
    secret_variable_names: set[str] = set()
    exit_stack = ExitStack()
    try:
        raw_values_by_name: dict[str, str] = {}
        variables_by_name: dict[str, Variable] = {}
        for variable in variables:
            variable_value = variable.value(override_suffix=override_suffix)
            if variable_value is not None:
                if variable.visibility == VariableVisibility.SECRET and variable_value.startswith(ENCRYPTION_PREFIX):
                    logger.warning(f"Variable {variable.name!r} is still encrypted. It should be decrypted before execution.")
                    continue

                variable_name = variable.name if variable.prefix is None else f"{variable.prefix}_{variable.name}"
                if variable.visibility == VariableVisibility.SECRET:
                    secret_variable_names.add(variable_name)
                raw_values_by_name[variable_name] = variable_value
                variables_by_name[variable_name] = variable

        rendered_values_by_name = render_variable_values(raw_values_by_name)

        for variable_name, variable in variables_by_name.items():
            variable_value = rendered_values_by_name[variable_name]
            match variable.type:
                case VariableType.FILE:
                    temp_file_path = exit_stack.enter_context(create_temp_file(variable_value))
                    logger.debug("Writing variable {variable_name!r} to temporary file {temp_file_path}", variable_name=variable_name, temp_file_path=temp_file_path)
                    variable_values_by_name[variable_name] = str(temp_file_path)

                case VariableType.TEXT:
                    variable_values_by_name[variable_name] = variable_value


        command, variable_values_by_name = _interpolate_command(command, variable_values_by_name)

        logger.debug(
            "variable_values_by_name={variable_values_by_name}",
            variable_values_by_name={variable_name: mask_value(variable_value) if variable_name in secret_variable_names else variable_value for variable_name, variable_value in variable_values_by_name.items()},
        )


        env = {
            **environ,
            **variable_values_by_name,
        }

        return run(
            command,
            env=env,
            check=True,
            **kwargs,
        )
    finally:
        exit_stack.close()


def set_variable(
    variables: Variables,
    name: VariableName,
    value: VariableValue,
    visibility: VariableVisibility | None = None,
    type: VariableType | None = None,
    override_suffix: OverrideSuffix | None = None,
) -> Variables:
    """
    Set a variable's value, creating it if it doesn't exist.

    Args:
        variables: Existing variables list
        name: Variable name to set
        value: New value
        visibility: Optional visibility override
        type: Optional type override

    Returns:
        Updated Variables list with modified/new variable
    """
    old_variable = variables.by_name(name)

    if old_variable is not None:
        logger.debug("Updating existing variable {variable_name!r}", variable_name=name)
        if override_suffix is None:
            new_variable = old_variable.with_value(value)
        else:
            new_variable = old_variable.with_value(value, override_suffix=override_suffix)

        if visibility is not None:
            if new_variable.visibility != visibility:
                logger.info("Changing visibility of variable {variable_name!r} from {old_visibility!r} to {new_visibility!r}", variable_name=name, old_visibility=new_variable.visibility, new_visibility=visibility)
            new_variable = new_variable.with_visibility(visibility)

        if type is not None:
            if new_variable.type != type:
                logger.info("Changing type of variable {variable_name!r} from {old_type!r} to {new_type!r}", variable_name=name, old_type=new_variable.type, new_type=type)
            
            new_variable = new_variable.with_type(type)

    else:
        logger.debug("Creating new variable {variable_name!r}", variable_name=name)
        new_variable = Variable(
            name=name,
            values={ override_suffix: value },
            visibility=visibility if visibility is not None else VariableVisibility.PLAIN,
            type=type if type is not None else VariableType.TEXT,
        )

    logger.debug("New variable state: {new_variable}", new_variable=new_variable)
    return variables.update(new_variable)
    

    

def _url_encode(value: str) -> str:
    return quote(str(value), safe="")


def _create_environment() -> Environment:
    environment = Environment()
    environment.filters["url_encode"] = _url_encode
    return environment


def render_variable_values(raw_values_by_name: dict[str, str]) -> dict[str, str]:
    """
    Render each variable value as a Jinja template referencing the other variables.

    References are resolved in dependency order so that chained references
    (A -> B -> C) fully resolve. Circular references raise a
    ``CircularVariableReferenceError``. Names that are referenced but unknown are
    left to Jinja's default (rendered as an empty string).
    """
    environment = _create_environment()

    dependencies_by_name: dict[str, set[str]] = {
        name: find_undeclared_variables(environment.parse(value)) & raw_values_by_name.keys()
        for name, value in raw_values_by_name.items()
    }

    rendered_values_by_name: dict[str, str] = {}
    visiting: list[str] = []

    def resolve(name: str) -> None:
        if name in rendered_values_by_name:
            return
        if name in visiting:
            cycle = visiting[visiting.index(name):] + [name]
            raise CircularVariableReferenceError(cycle)

        visiting.append(name)
        for dependency in dependencies_by_name[name]:
            resolve(dependency)
        visiting.pop()

        template = environment.from_string(raw_values_by_name[name])
        rendered_values_by_name[name] = template.render(**rendered_values_by_name)

    for name in raw_values_by_name:
        resolve(name)

    return rendered_values_by_name


def _interpolate_command(command: Command, variable_values_by_name: dict[str, str]) -> tuple[Command, dict[str, str]]:
    environment = _create_environment()
    asts = [environment.parse(arg) for arg in command]
    code_types = [environment.compile(ast, name="<command>", filename="<command>") for ast in asts]
    templates = [environment.template_class.from_code(environment, code_type, environment.globals) for code_type in code_types]
    variable_names_going_to_be_used = [
        variable_name
        for ast in asts
        for variable_name in find_undeclared_variables(ast)
    ]

    logger.debug("The variables that are going to be used are: {variable_names}", variable_names=list(variable_names_going_to_be_used))

    command = [
        template.render(**variable_values_by_name)
        for template in templates
    ]

    variable_values_by_name = {
        variable_name: variable_value
        for variable_name, variable_value in variable_values_by_name.items()
        if variable_name not in variable_names_going_to_be_used
    }

    return command, variable_values_by_name
