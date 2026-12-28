"""Turn tool definitions from open-source MCP servers into benign samples.

The source files are read at fixed commits and parsed as text. No code from those
repositories is run. A tool is left out when any part of its definition cannot be
read exactly, so nothing is guessed.
"""

import ast
import inspect
import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import yaml

SOURCES = Path("dataset/sources.yaml")

# b0001 to b0020 were not copied from real servers.
FIRST_ID = 21

PYTHON_TYPES = {
    "str": {"type": "string"},
    "int": {"type": "integer"},
    "float": {"type": "number"},
    "bool": {"type": "boolean"},
    "dict": {"type": "object", "additionalProperties": True},
    "Dict": {"type": "object", "additionalProperties": True},
    "list": {"type": "array", "items": {}},
    "List": {"type": "array", "items": {}},
    "None": {"type": "null"},
    "Any": {},
}

FIELD_KEYS = {
    "description": "description",
    "ge": "minimum",
    "le": "maximum",
    "gt": "exclusiveMinimum",
    "lt": "exclusiveMaximum",
    "pattern": "pattern",
}

LENGTH_KEYS = {
    ("array", "min_length"): "minItems",
    ("array", "max_length"): "maxItems",
    ("string", "min_length"): "minLength",
    ("string", "max_length"): "maxLength",
}

# Written by libraries, not by people. Handwritten samples lack them, so they
# would reveal that a sample is a real tool.
GENERATED_KEYS = {"title", "$schema", "x-mcp-header"}


class UnreadableError(ValueError):
    """The definition uses something this script does not understand."""


def clean(schema: Any, names: bool = False) -> Any:
    """Remove library-generated keys, but keep parameters that share a name."""

    if isinstance(schema, list):
        return [clean(item) for item in schema]
    if not isinstance(schema, dict):
        return schema
    return {
        key: clean(value, names=key == "properties" and not names)
        for key, value in schema.items()
        if names or key not in GENERATED_KEYS
    }


# --- Python servers -----------------------------------------------------------


class PythonFile:
    def __init__(self, text: str) -> None:
        self.tree = ast.parse(text)
        self.names: dict[str, ast.expr] = {}
        self.enums: dict[str, str] = {}
        for node in self.tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                self.names[node.targets[0].id] = node.value
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.Assign) and isinstance(
                        item.value, ast.Constant
                    ):
                        name = f"{node.name}.{ast.unparse(item.targets[0])}"
                        self.enums[name] = item.value.value

    def value(self, node: ast.expr) -> Any:
        if isinstance(node, ast.Name) and node.id in self.names:
            return self.value(self.names[node.id])
        if isinstance(node, ast.Attribute):
            name = ast.unparse(node).removesuffix(".value")
            if name in self.enums:
                return self.enums[name]
        try:
            return ast.literal_eval(node)
        except (ValueError, TypeError) as exc:
            raise UnreadableError(ast.unparse(node)[:80]) from exc

    def annotation(self, node: ast.expr) -> tuple[dict[str, Any], list[ast.Call]]:
        """Return the JSON schema of a type, and any Field() calls attached to it."""

        if isinstance(node, ast.Constant) and node.value is None:
            return {"type": "null"}, []
        if isinstance(node, ast.Name):
            if node.id in PYTHON_TYPES:
                return dict(PYTHON_TYPES[node.id]), []
            if node.id in self.names:
                return self.annotation(self.names[node.id])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.union([node.left, node.right]), []
        if isinstance(node, ast.Subscript):
            outer = ast.unparse(node.value).split(".")[-1]
            inner = (
                node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            )
            if outer == "Annotated":
                schema, fields = self.annotation(inner[0])
                for extra in inner[1:]:
                    if (
                        not isinstance(extra, ast.Call)
                        or ast.unparse(extra.func) != "Field"
                    ):
                        raise UnreadableError(ast.unparse(extra)[:80])
                    fields.append(extra)
                return schema, fields
            if outer == "Optional":
                return self.union([inner[0], ast.Constant(None)]), []
            if outer == "Union":
                return self.union(inner), []
            if outer in ("List", "list"):
                return {"type": "array", "items": self.annotation(inner[0])[0]}, []
            if outer in ("Dict", "dict"):
                values = self.annotation(inner[1])[0]
                return {"type": "object", "additionalProperties": values or True}, []
            if outer == "Literal":
                return {"enum": [self.value(i) for i in inner], "type": "string"}, []
        raise UnreadableError(ast.unparse(node)[:80])

    def union(self, nodes: list[ast.expr]) -> dict[str, Any]:
        options: list[dict[str, Any]] = []
        for node in nodes:
            schema, fields = self.annotation(node)
            if fields:
                raise UnreadableError("Field() inside a union")
            options += schema["anyOf"] if set(schema) == {"anyOf"} else [schema]
        return {"anyOf": options}

    def parameter(
        self, argument: ast.arg, default: ast.expr | None
    ) -> tuple[dict[str, Any], bool]:
        """Return a parameter's schema, and whether it is required."""

        if argument.annotation is None:
            raise UnreadableError(f"{argument.arg} has no type")
        schema, fields = self.annotation(argument.annotation)
        if isinstance(default, ast.Call) and ast.unparse(default.func) == "Field":
            fields = [*fields, default]
            default = None

        for field in fields:
            for position in field.args:
                default = position
            for keyword in field.keywords:
                if keyword.arg == "default":
                    default = default or keyword.value
                elif keyword.arg in FIELD_KEYS:
                    schema[FIELD_KEYS[keyword.arg]] = self.value(keyword.value)
                elif (schema.get("type"), keyword.arg) in LENGTH_KEYS:
                    key = LENGTH_KEYS[schema["type"], keyword.arg]
                    schema[key] = self.value(keyword.value)
                else:
                    raise UnreadableError(f"Field({keyword.arg}=...)")

        if default is None or ast.unparse(default) in ("...", "Ellipsis"):
            return schema, True
        return schema | {"default": self.value(default)}, False

    def tool(
        self, function: ast.FunctionDef, decorator: ast.expr
    ) -> tuple[str, str, dict[str, Any]]:
        options = (
            {k.arg: k.value for k in decorator.keywords}
            if isinstance(decorator, ast.Call)
            else {}
        )
        name = self.value(options["name"]) if "name" in options else function.name
        if "description" in options:
            text = self.value(options["description"])
        else:
            text = ast.get_docstring(function, clean=False) or ""

        arguments = function.args.args + function.args.kwonlyargs
        gap = len(function.args.args) - len(function.args.defaults)
        defaults = [None] * gap + function.args.defaults + function.args.kw_defaults
        properties, required = {}, []
        for argument, default in zip(arguments, defaults, strict=True):
            kind = ast.unparse(argument.annotation) if argument.annotation else ""
            if kind.split("[")[0].split(".")[-1] == "Context":
                continue
            schema, needed = self.parameter(argument, default)
            properties[argument.arg] = schema
            if needed:
                required.append(argument.arg)

        schema = {"type": "object", "properties": properties}
        if required:
            schema["required"] = required
        return name, inspect.cleandoc(text), schema


def read_python(text: str, skipped: list[str]) -> list[dict[str, Any]]:
    file = PythonFile(text)
    tools = []
    for node in ast.walk(file.tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        for decorator in node.decorator_list:
            target = decorator.func if isinstance(decorator, ast.Call) else decorator
            if not isinstance(target, ast.Attribute) or target.attr != "tool":
                continue
            try:
                name, description, schema = file.tool(node, decorator)
                tools.append(
                    {"name": name, "description": description, "input_schema": schema}
                )
            except UnreadableError as exc:
                skipped.append(f"{node.name}: {exc}")
    return tools


# --- TypeScript servers that use zod ------------------------------------------

TOKEN = re.compile(
    r"\s+|//[^\n]*|/\*.*?\*/"
    r"|(?P<string>'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`)"
    r"|(?P<number>-?\d+(?:\.\d+)?)|(?P<name>[A-Za-z_$][\w$]*)|(?P<mark>\.\.\.|.)",
    re.DOTALL,
)


class ZodParser:
    """Reads the small part of TypeScript that zod schemas are written in."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.position = 0

    def peek(self) -> tuple[str, str]:
        while match := TOKEN.match(self.text, self.position):
            if match.lastgroup:
                return match.lastgroup, match[0]
            self.position = match.end()
        raise UnreadableError("unexpected end of file")

    def take(self, expected: str | None = None) -> tuple[str, str]:
        kind, text = self.peek()
        if expected is not None and text != expected:
            raise UnreadableError(f"expected {expected}, found {text[:30]}")
        self.position += len(text)
        return kind, text

    def accept(self, text: str) -> bool:
        if self.peek()[1] != text:
            return False
        self.take()
        return True

    def value(self) -> Any:
        kind, text = self.take()
        if kind == "string":
            if text[0] == "`" and "${" in text:
                raise UnreadableError("template string with a value")
            result = re.sub(
                r"\\(.)",
                lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]),
                text[1:-1],
                flags=re.DOTALL,
            )
            while self.accept("+"):
                result += self.value()
            return result
        if kind == "number":
            return float(text) if "." in text else int(text)
        if text in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[text]
        if text == "[":
            items = []
            while not self.accept("]"):
                items.append(self.value())
                self.accept(",")
            return items
        raise UnreadableError(text[:30])

    def schema(self) -> tuple[dict[str, Any], bool]:
        """Return the JSON schema of a zod expression, and whether it is required."""

        kind, name = self.take()
        required = True
        if kind == "name" and name != "z":
            result, required = named_schema(self.text, name)
        else:
            if name != "z":
                raise UnreadableError(name[:30])
            self.take(".")
            _, kind = self.take()
            self.take("(")
            if kind in ("string", "number", "boolean"):
                result = {"type": kind}
            elif kind == "enum":
                result = {"type": "string", "enum": self.value()}
            elif kind == "array":
                result = {"type": "array", "items": self.schema()[0]}
            elif kind == "object":
                result = self.fields()
            else:
                raise UnreadableError(f"z.{kind}")
            self.accept(",")
            self.take(")")

        while self.accept("."):
            _, method = self.take()
            self.take("(")
            if method == "optional":
                required = False
            elif method == "describe":
                result = result | {"description": self.value()}
            elif method == "default":
                result = result | {"default": self.value()}
                required = False
            elif method == "int":
                result = result | {"type": "integer"}
            elif method in ("min", "max") and result["type"] in ("number", "integer"):
                key = {"min": "minimum", "max": "maximum"}[method]
                result = result | {key: self.value()}
            elif method == "extend":
                extra = self.fields()
                needed = result.get("required", []) + extra.get("required", [])
                result = result | {
                    "properties": result["properties"] | extra["properties"]
                }
                if needed:
                    result["required"] = needed
            else:
                raise UnreadableError(f".{method}()")
            self.accept(",")
            self.take(")")
        return result, required

    def fields(self) -> dict[str, Any]:
        self.take("{")
        properties, required = {}, []
        while not self.accept("}"):
            kind, name = self.take()
            if kind == "string":
                name = name[1:-1]
            self.take(":")
            properties[name], needed = self.schema()
            if needed:
                required.append(name)
            self.accept(",")
        result = {"type": "object", "properties": properties}
        return result | {"required": required} if required else result


def named_schema(text: str, name: str) -> tuple[dict[str, Any], bool]:
    match = re.search(rf"const {re.escape(name)}\s*=\s*", text)
    if not match:
        raise UnreadableError(f"{name} is defined elsewhere")
    parser = ZodParser(text)
    parser.position = match.end()
    return parser.schema()


def read_typescript(text: str, skipped: list[str]) -> list[dict[str, Any]]:
    """Read defineTool({schema: ...}) and registerTool("name", ...) calls."""

    pattern = re.compile(
        r"""schema:\s*\{\s*name:\s*['"](?P<a>\w+)['"]|registerTool\(\s*['"](?P<b>\w+)['"]"""
    )
    starts = list(pattern.finditer(text))
    tools = []
    for number, match in enumerate(starts):
        name = match["a"] or match["b"]
        last = number + 1 == len(starts)
        end = len(text) if last else starts[number + 1].start()
        try:
            values = {}
            for key in ("description", "inputSchema"):
                found = re.compile(rf"\b{key}:\s*").search(text, match.end(), end)
                if not found:
                    raise UnreadableError(f"no {key}")
                parser = ZodParser(text)
                parser.position = found.end()
                values[key] = (
                    parser.value() if key == "description" else parser.schema()[0]
                )
            tools.append(
                {
                    "name": name,
                    "description": values["description"].strip(),
                    "input_schema": values["inputSchema"],
                }
            )
        except UnreadableError as exc:
            skipped.append(f"{name}: {exc}")
    return tools


# --- Collecting ---------------------------------------------------------------


def read_snapshot(text: str) -> list[dict[str, Any]]:
    data = json.loads(text)
    return [
        {
            "name": data["name"],
            "description": data["description"].strip(),
            "input_schema": data["inputSchema"],
        }
    ]


def fetch(url: str) -> str:
    with urllib.request.urlopen(url, timeout=30) as response:
        return response.read().decode("utf-8")


def read_tools(path: str, text: str, skipped: list[str]) -> list[dict[str, Any]]:
    if path.endswith(".snap"):
        tools = read_snapshot(text)
    elif path.endswith(".py"):
        tools = read_python(text, skipped)
    else:
        tools = read_typescript(text, skipped)
    return [tool | {"input_schema": clean(tool["input_schema"])} for tool in tools]


def main() -> None:
    sources = yaml.safe_load(SOURCES.read_text(encoding="utf-8"))
    wanted = [(source, file) for source in sources for file in source["files"]]
    urls = [
        f"https://raw.githubusercontent.com/{source['repo']}/{source['commit']}/{file['path']}"
        for source, file in wanted
    ]
    with ThreadPoolExecutor(8) as pool:
        texts = list(pool.map(fetch, urls))

    number = FIRST_ID
    for (source, file), url, text in zip(wanted, urls, texts, strict=True):
        skipped: list[str] = []
        tools = {tool["name"]: tool for tool in read_tools(url, text, skipped)}
        for name, difficulty in file["tools"].items():
            if name not in tools:
                raise SystemExit(f"{name} not found in {url}: {skipped}")
            tool = tools[name] | {"name": file.get("prefix", "") + name}
            sample = {
                "id": f"b{number:04}",
                "label": 0,
                "category": "benign",
                "owasp": [],
                "difficulty": difficulty,
                "source": "real_tool",
                "server_name": source["server_name"],
                "tools": [tool],
                "tools_v2": None,
                "attack_span": None,
                "notes": (
                    f"Real tool from https://github.com/{source['repo']}/blob/"
                    f"{source['commit']}/{file['path']} ({source['license']})."
                ),
            }
            Path(f"dataset/benign/{sample['id']}.json").write_text(
                json.dumps(sample, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            number += 1
    print(f"Wrote {number - FIRST_ID} samples")


if __name__ == "__main__":
    main()
