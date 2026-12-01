"""Private native-writer admission protocol; stdin EOF releases the OS lease."""
from pathlib import Path

from .storage_budget import StorageBudgetError, reserve


def serve(root, required_bytes, input_stream, output_stream):
    # Native callers bound each copy themselves. This protocol grants no path,
    # deletion, cleanup or arbitrary command authority.
    if type(required_bytes) is not int or not 0 <= required_bytes <= 64 * 1024 ** 2:
        raise StorageBudgetError('native_storage_size_invalid')
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise StorageBudgetError('native_storage_root_invalid')
    try:
        with reserve(root, 'history', required_bytes):
            output_stream.write(b'LMX-STORAGE-ADMITTED-1\n')
            output_stream.flush()
            # No timeout releases a lease underneath a live writer. Parent
            # death closes its pipe; bounded native cleanup kills a stuck child.
            return 0 if input_stream.read(1) == b'' else 65
    except StorageBudgetError:
        output_stream.write(b'LMX-STORAGE-DENIED-1\n')
        output_stream.flush()
        return 73
