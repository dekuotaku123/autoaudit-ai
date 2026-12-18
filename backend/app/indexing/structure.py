"""Code structure extraction: Python via the stdlib AST, JavaScript/TypeScript via tree-sitter.

Tree-sitter is optional at runtime: if the grammar wheels are unavailable we fall back to a
regex-based extractor and record that in the stage detail.
"""
from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field

from app.scanners.python_ast import extract_python_symbols

log = logging.getLogger(__name__)


@dataclass
class FileStructure:
    path: str
    language: str | None
    symbols: list[dict] = field(default_factory=list)  # {kind,name,start_line,end_line}
    imports: list[str] = field(default_factory=list)
    parser: str = "none"

    def to_dict(self) -> dict:
        return asdict(self)


_ts_parsers: dict[str, object] = {}
_ts_available: bool | None = None


def _ts_parser(lang: str):
    global _ts_available
    if _ts_available is False:
        return None
    try:
        from tree_sitter import Language, Parser

        if lang not in _ts_parsers:
            if lang == "javascript":
                import tree_sitter_javascript as tsj

                language = Language(tsj.language())
            else:
                import tree_sitter_typescript as tst

                language = Language(tst.language_tsx())
            _ts_parsers[lang] = Parser(language)
        _ts_available = True
        return _ts_parsers[lang]
    except Exception as exc:  # pragma: no cover - environment dependent
        log.warning("tree-sitter unavailable (%s); using regex structure extraction", type(exc).__name__)
        _ts_available = False
        return None


_JS_NODE_KINDS = {
    "function_declaration": "function", "generator_function_declaration": "function", "class_declaration": "class",
    "method_definition": "method", "interface_declaration": "interface", "type_alias_declaration": "type",
}


def _js_name(node) -> str | None:
    n = node.child_by_field_name("name")
    return n.text.decode("utf-8", "replace") if n is not None else None


def extract_js_symbols(source: str, language: str) -> tuple[list[dict], list[str], str]:
    parser = _ts_parser(language)
    if parser is None:
        return _regex_js_symbols(source) + ("regex",)
    tree = parser.parse(source.encode("utf-8", "replace"))
    symbols: list[dict] = []
    imports: list[str] = []

    def walk(node, depth: int = 0) -> None:
        if depth > 60:
            return
        t = node.type
        if t in _JS_NODE_KINDS:
            name = _js_name(node)
            if name:
                symbols.append({"kind": _JS_NODE_KINDS[t], "name": name, "start_line": node.start_point[0] + 1,
                                "end_line": node.end_point[0] + 1})
        elif t in ("lexical_declaration", "variable_declaration") and depth <= 2:
            for decl in node.named_children:
                if decl.type == "variable_declarator":
                    value = decl.child_by_field_name("value")
                    if value is not None and value.type in ("arrow_function", "function_expression", "function"):
                        name = _js_name(decl)
                        if name:
                            symbols.append({"kind": "function", "name": name, "start_line": node.start_point[0] + 1,
                                            "end_line": node.end_point[0] + 1})
        elif t == "import_statement":
            src = node.child_by_field_name("source")
            if src is not None:
                imports.append(src.text.decode("utf-8", "replace").strip("'\""))
        elif t == "call_expression":
            fn = node.child_by_field_name("function")
            if fn is not None and fn.text == b"require":
                args = node.child_by_field_name("arguments")
                if args is not None and args.named_child_count:
                    imports.append(args.named_children[0].text.decode("utf-8", "replace").strip("'\""))
        for child in node.named_children:
            walk(child, depth + 1)

    walk(tree.root_node)
    return symbols, imports, "tree-sitter"


_JS_FN = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|^\s*(?:export\s+)?class\s+([A-Za-z_$][\w$]*)", re.M)


def _regex_js_symbols(source: str) -> tuple[list[dict], list[str]]:
    lines = source.splitlines()
    starts = []
    for m in _JS_FN.finditer(source):
        name = m.group(1) or m.group(2) or m.group(3)
        starts.append((source.count("\n", 0, m.start()) + 1, name, "class" if m.group(3) else "function"))
    symbols = []
    for idx, (line, name, kind) in enumerate(starts):
        end = starts[idx + 1][0] - 1 if idx + 1 < len(starts) else len(lines)
        symbols.append({"kind": kind, "name": name, "start_line": line, "end_line": max(line, end)})
    imports = re.findall(r"(?:from\s+|require\()\s*['\"]([^'\"]+)['\"]", source)
    return symbols, imports


def extract_structure(path: str, language: str | None, source: str) -> FileStructure:
    fs = FileStructure(path, language)
    if language == "python":
        syms, imps = extract_python_symbols(source)
        fs.symbols = [{"kind": s.kind, "name": s.name, "start_line": s.start_line, "end_line": s.end_line} for s in syms]
        fs.imports = imps
        fs.parser = "python-ast"
    elif language in ("javascript", "typescript"):
        fs.symbols, fs.imports, fs.parser = extract_js_symbols(source, language)
    elif language in ("terraform", "hcl"):
        for m in re.finditer(r'(?m)^(resource|data|module|variable|output)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{', source):
            start = source.count("\n", 0, m.start()) + 1
            depth, i = 0, m.end() - 1
            while i < len(source):
                if source[i] == "{":
                    depth += 1
                elif source[i] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            fs.symbols.append({"kind": m.group(1), "name": ".".join(x for x in m.groups()[1:] if x), "start_line": start,
                               "end_line": source.count("\n", 0, i) + 1})
        fs.parser = "hcl-regex"
    return fs
