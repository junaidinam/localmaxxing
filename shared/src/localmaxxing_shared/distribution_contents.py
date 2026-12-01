"""Reject private/developer runtime debris from staged product distributions."""
from pathlib import Path


FORBIDDEN_DIRECTORIES = frozenset({'.git', '.codex', '.localmaxxing', '.venv',
                                   '_to_delete'})
FORBIDDEN_FILES = frozenset({'.env', 'auth.json', '.DS_Store'})


def remove_finder_metadata(root):
    """Exclude Finder's generated files before sealing a staging bundle.

    Do not follow links or remove any other private content; validation must
    still reject those files rather than silently publishing them.
    """
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('distribution_root_unsafe')
    for path in root.rglob('.DS_Store'):
        if path.is_symlink() or not path.is_file():
            raise ValueError('distribution_finder_metadata_unsafe')
        path.unlink()


def validate_distribution_contents(root):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError('distribution_root_unsafe')
    for path in root.rglob('*'):
        relative = path.relative_to(root)
        parts = relative.parts
        if (FORBIDDEN_DIRECTORIES.intersection(parts) or path.name in FORBIDDEN_FILES
                or any(parts[index:index + 2] == ('runs', 'localmaxxing') for index in range(len(parts) - 1))
                or path.name in {'run.db', 'debug.log'} or path.suffix in {'.key', '.p12'}):
            # Report only the path, never potentially sensitive file contents.
            raise ValueError('distribution_private_or_generated_content:' + relative.as_posix())
