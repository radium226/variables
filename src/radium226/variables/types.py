from dataclasses import dataclass, replace, field
from typing import TypeAlias, overload, Callable
from enum import StrEnum, auto
from pathlib import Path
import re


def mask_value(value: str) -> str:
    if len(value) <= 2:
        return "*" * len(value)
    return f"{value[0]}{'*' * (len(value) - 2)}{value[-1]}"



VariableName: TypeAlias = str



VariableValue: TypeAlias = str



VariablePrefix: TypeAlias = str

OverrideSuffix: TypeAlias = str



class VariableVisibility(StrEnum):
    PLAIN = auto()
    SECRET = auto()


class VariableType(StrEnum):
    TEXT = auto()
    FILE = auto()




@dataclass(frozen=True, eq=True)
class Variable():
    name: VariableName
    values: dict[OverrideSuffix | None, VariableValue] = field(default_factory=dict)
    visibility: VariableVisibility = VariableVisibility.PLAIN
    prefix: VariablePrefix | None = None
    type: VariableType = VariableType.TEXT

    @property
    def override_suffixes(self) -> list[OverrideSuffix]:
        return [override_suffix for override_suffix in self.values.keys() if override_suffix is not None]

    def value(self, *, override_suffix: OverrideSuffix | None = None) -> VariableValue | None:
        return self.values.get(override_suffix) or self.values.get(None)


    @overload
    def with_value(self, value: VariableValue, /) -> "Variable": ...


    @overload
    def with_value(self, value: VariableValue, /, *, override_suffix: OverrideSuffix) -> "Variable": ...

    def with_value(self, value: VariableValue, /, *, override_suffix: OverrideSuffix | None = None) -> "Variable":
        return replace(self, values={
            **self.values,    
            override_suffix: value 
        })
    
    def with_visibility(self, visibility: VariableVisibility) -> "Variable":
        return replace(self, visibility=visibility)
    
    def with_type(self, type: VariableType) -> "Variable":
        return replace(self, type=type)

    def __repr__(self) -> str:
        values = {k: mask_value(v) if self.visibility == VariableVisibility.SECRET else v for k, v in self.values.items()}
        return f"Variable(name={self.name!r}, values={values!r}, visibility={self.visibility!r}, prefix={self.prefix!r}, type={self.type!r})"

    def with_prefix(self, prefix: VariablePrefix) -> "Variable":
        return replace(self, prefix=prefix)

    def without_prefix(self) -> "Variable":
        return replace(self, prefix=None)

    def map_values(self, func: Callable[[VariableValue, OverrideSuffix | None], VariableValue]) -> "Variable":
        return replace(self, values={
            override_suffix: func(value, override_suffix) for override_suffix, value in self.values.items()
        })

    def merge_values(self, values: dict[OverrideSuffix | None, VariableValue]) -> "Variable":
        return replace(self, values={
            **self.values,
            **values,
        })



class Variables(list[Variable]):
    
    def with_prefix(self, prefix: VariablePrefix) -> "Variables":
        return Variables([variable.with_prefix(prefix) for variable in self])
    
    def without_prefix(self) -> "Variables":
        return Variables([variable.without_prefix() for variable in self])
    
    def to_dict(self, override_suffix: OverrideSuffix | None = None) -> dict[VariableName, VariableValue]:

        def variable_name(variable: Variable) -> VariableName:
            if variable.prefix is not None:
                return f"{variable.prefix}_{variable.name}"
            return variable.name

        return {
            variable_name(variable): variable_value 
            for variable in self
            if (variable_value := variable.values.get(override_suffix)) is not None
        }
    
    def by_name(self, name: VariableName) -> Variable | None:
        for variable in self:
            if variable.name == name:
                return variable
        return None

    def filter_by_name(self, pattern: re.Pattern[str]) -> "Variables":
        return Variables([variable for variable in self if pattern.search(variable.name)])

    def exclude_by_name(self, pattern: re.Pattern[str]) -> "Variables":
        return Variables([variable for variable in self if not pattern.search(variable.name)])

    def map(self, func: Callable[[Variable], Variable]) -> "Variables":
        return Variables([func(variable) for variable in self])
    
    def update(self, new_variable: Variable) -> "Variables":
        if self.by_name(new_variable.name) is None:
            return Variables(self + [new_variable])
        else:
            return self.map(lambda variable: new_variable if variable.name == new_variable.name else variable)
        
    @property
    def override_suffixes(self) -> list[OverrideSuffix]:
        return list({override_suffix for variable in self for override_suffix in variable.override_suffixes})
    
    @property
    def names(self) -> list[VariableName]:
        return [variable.name for variable in self]


OptionalPrefixAndFilePath = tuple[VariablePrefix | None, Path]


Argument: TypeAlias = str


Command: TypeAlias = list[Argument]


class ExportTarget(StrEnum):
    BASH = auto()
    ENV_FILE = auto()
    KUBECTL = auto()


@dataclass(frozen=True, eq=True)
class KeyValue():
    key: str
    value: str


class VariableNotEncryptedError(Exception):
    def __init__(self, variable_name: VariableName) -> None:
        self.variable_name = variable_name
        super().__init__(f"Variable {variable_name!r} is not encrypted")


class CircularVariableReferenceError(Exception):
    def __init__(self, cycle: list[VariableName]) -> None:
        self.cycle = cycle
        super().__init__(f"Circular reference between variables: {' -> '.join(cycle)}")