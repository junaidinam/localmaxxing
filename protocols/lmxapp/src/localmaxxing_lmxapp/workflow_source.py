"""Compile-only intake for pure business code; WASI is the execution boundary."""
import ast

BUILTINS = frozenset(('abs', 'all', 'any', 'bool', 'dict', 'enumerate', 'int', 'isinstance', 'len',
                      'list', 'max', 'min', 'range', 'reversed', 'round', 'set', 'sorted', 'str',
                      'sum', 'tuple', 'zip'))
METHODS = frozenset(('get', 'items', 'keys', 'values', 'copy', 'append', 'extend', 'pop', 'setdefault',
                     'strip', 'lower', 'upper', 'startswith', 'endswith', 'split', 'join', 'replace', 'count',
                     'sort', 'update', 'add', 'discard', 'remove', 'intersection', 'difference', 'union',
                     'isdigit', 'casefold', 'partition', 'rsplit', 'rpartition', 'zfill'))
DENIED = (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.ClassDef, ast.AsyncFunctionDef,
          ast.Await, ast.Yield, ast.YieldFrom, ast.Delete, ast.With, ast.AsyncWith)


def validate_source(source, symbol):
    if not isinstance(source, str) or len(source.encode()) > 24000:
        raise ValueError('workflow_source_limit')
    tree = ast.parse(source)
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.FunctionDef):
        raise ValueError('workflow_single_function_required')
    fn = tree.body[0]
    if (fn.name != symbol or [arg.arg for arg in fn.args.args] != ['state', 'command', 'environment']
            or fn.decorator_list or fn.args.defaults or fn.args.kw_defaults or fn.args.kwonlyargs
            or fn.args.posonlyargs or fn.args.vararg or fn.args.kwarg or fn.returns
            or any(arg.annotation is not None for arg in fn.args.args)):
        raise ValueError('workflow_signature_invalid')
    for node in ast.walk(tree):
        if isinstance(node, DENIED) or isinstance(node, ast.FunctionDef) and node is not fn:
            raise ValueError('workflow_ambient_authority_denied')
        if isinstance(node, ast.Name) and (node.id.startswith('__') or node.id in ('eval', 'exec', 'open', 'globals', 'locals', 'getattr', 'setattr', 'type', 'super')):
            raise ValueError('workflow_ambient_authority_denied')
        if isinstance(node, ast.Attribute) and node.attr not in METHODS:
            raise ValueError('workflow_attribute_denied')
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id not in BUILTINS:
                raise ValueError('workflow_callable_denied')
            if not isinstance(node.func, (ast.Name, ast.Attribute)):
                raise ValueError('workflow_callable_denied')
    compile(tree, '<workflow-domain>', 'exec')
    return source
