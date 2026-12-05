"""
recognize Go standard library functions using the pclntab.

Go binaries keep a table of function entry points and names (the pclntab), even when stripped.
this module reads it from a vivisect workspace, names the functions vivisect found,
and marks the ones from Go's standard library and runtime as library functions,
so that `viv_utils.flirt.is_library_function` reports them.

supported pclntab layouts: go1.2-1.15, go1.16-1.17 and go1.18 and later.
"""

import bisect
import struct
import logging
from typing import List, Tuple, Optional
from dataclasses import dataclass

import viv_utils
import viv_utils.flirt

logger = logging.getLogger(__name__)

MAGIC_12 = 0xFFFFFFFB
MAGIC_116 = 0xFFFFFFFA
MAGIC_118 = 0xFFFFFFF0
MAGIC_120 = 0xFFFFFFF1
MAGICS = (MAGIC_12, MAGIC_116, MAGIC_118, MAGIC_120)

# a real Go program has well over a thousand functions, mostly the runtime.
# requiring at least this many entries rejects most byte sequences that only look like a header.
MIN_FUNCTION_COUNT = 100


@dataclass
class GoFunction:
    entry: int
    end: int
    name: str


def _read_cstring(buf: bytes, offset: int) -> str:
    end = buf.index(b"\x00", offset)
    return buf[offset:end].decode("utf-8", "replace")


def _parse_pclntab(buf: bytes, offset: int, text_start: int) -> List[GoFunction]:
    """
    parse the pclntab at `buf[offset:]`.
    `text_start` is the address of .text, used by go1.18+ tables whose header leaves textStart as 0.

    raises ValueError if this doesn't look like a pclntab.
    """
    magic, pad, min_lc, ptr_size = struct.unpack_from("<IHBB", buf, offset)
    if magic not in MAGICS or pad != 0 or min_lc not in (1, 2, 4) or ptr_size not in (4, 8):
        raise ValueError("not a pclntab header")
    ptr_format = "<I" if ptr_size == 4 else "<Q"

    def read_ptr(o: int) -> int:
        return struct.unpack_from(ptr_format, buf, o)[0]

    header = offset + 8
    functions: List[GoFunction] = []
    if magic == MAGIC_12:
        count = read_ptr(header)
        functab = header + ptr_size
        rows = [
            (read_ptr(functab + i * 2 * ptr_size), read_ptr(functab + i * 2 * ptr_size + ptr_size))
            for i in range(count)
        ]
        end_pc = read_ptr(functab + count * 2 * ptr_size)
        for i, (entry, func_offset) in enumerate(rows):
            name_offset = struct.unpack_from("<i", buf, offset + func_offset + ptr_size)[0]
            end = rows[i + 1][0] if i + 1 < count else end_pc
            functions.append(GoFunction(entry, end, _read_cstring(buf, offset + name_offset)))

    elif magic == MAGIC_116:
        count = read_ptr(header)
        funcnames = offset + read_ptr(header + 2 * ptr_size)
        pcln = offset + read_ptr(header + 6 * ptr_size)
        rows = [(read_ptr(pcln + i * 2 * ptr_size), read_ptr(pcln + i * 2 * ptr_size + ptr_size)) for i in range(count)]
        end_pc = read_ptr(pcln + count * 2 * ptr_size)
        for i, (entry, func_offset) in enumerate(rows):
            name_offset = struct.unpack_from("<i", buf, pcln + func_offset + ptr_size)[0]
            end = rows[i + 1][0] if i + 1 < count else end_pc
            functions.append(GoFunction(entry, end, _read_cstring(buf, funcnames + name_offset)))

    else:
        # go1.18+: entries are uint32 offsets from the header's textStart
        count = read_ptr(header)
        text = read_ptr(header + 2 * ptr_size) or text_start
        if text == 0:
            # go1.26+ leave the header's textStart as 0, and the entries can't be placed without .text
            raise ValueError("no text start")
        funcnames = offset + read_ptr(header + 3 * ptr_size)
        pcln = offset + read_ptr(header + 7 * ptr_size)
        rows = [struct.unpack_from("<II", buf, pcln + i * 8) for i in range(count + 1)]
        for i in range(count):
            entry_offset, func_offset = rows[i]
            name_offset = struct.unpack_from("<i", buf, pcln + func_offset + 4)[0]
            functions.append(
                GoFunction(text + entry_offset, text + rows[i + 1][0], _read_cstring(buf, funcnames + name_offset))
            )

    if not functions or any(f.end < f.entry for f in functions):
        raise ValueError("implausible pclntab")

    return functions


def _get_text_start(vw) -> int:
    for va, _, name, _ in vw.getSegments():
        if name == ".text":
            return va
    return 0


def _find_candidates(buffers: List[Tuple[int, bytes]], text_start: int) -> List[Tuple[int, int, List[GoFunction]]]:
    """find every pclntab that parses, as (header address, pointer size, functions)."""
    candidates = []
    for va, buf in buffers:
        for magic in MAGICS:
            needle = struct.pack("<I", magic)
            i = buf.find(needle)
            while i != -1:
                try:
                    functions = _parse_pclntab(buf, i, text_start)
                except (ValueError, struct.error, IndexError, OverflowError):
                    pass
                else:
                    if len(functions) >= MIN_FUNCTION_COUNT:
                        candidates.append((va + i, buf[i + 7], functions))
                i = buf.find(needle, i + 4)
    return candidates


def _is_referenced(buffers: List[Tuple[int, bytes]], va: int, ptr_size: int) -> bool:
    # the program's own table is referenced by its runtime module data:
    # moduledata.pcHeader (go1.16+) or the data pointer of moduledata.pclntable (go1.2-1.15).
    # a Go binary embedded as data, like a dropper's payload, has a table too, but nothing points to it.
    needle = struct.pack("<I" if ptr_size == 4 else "<Q", va)
    return any(needle in buf for _, buf in buffers)


def get_go_functions(vw) -> List[GoFunction]:
    """
    read the functions from the Go pclntab of the program in the workspace.
    only little-endian programs are supported.

    args:
      vw (vivisect.Workspace):

    returns:
      List[GoFunction]: the functions, or an empty list if the program has no pclntab,
        such as when it's not written in Go.
    """
    text_start = _get_text_start(vw)
    buffers = [(va, vw.readMemory(va, size)) for va, size, _, _ in vw.getMemoryMaps()]
    return _get_go_functions_from_buffers(buffers, text_start)


def _get_go_functions_from_buffers(buffers: List[Tuple[int, bytes]], text_start: int) -> List[GoFunction]:
    candidates = _find_candidates(buffers, text_start)

    for va, ptr_size, functions in candidates:
        if _is_referenced(buffers, va, ptr_size):
            return functions

    if text_start == 0 and any(struct.pack("<I", MAGIC_120) in buf for _, buf in buffers):
        # go1.26+ leave the table's textStart as 0, and then entries are relative to .text
        logger.warning("go: found what may be a pclntab but no .text segment to place its functions")

    # a table that the program doesn't reference belongs to embedded data, like a Go payload in a dropper
    if candidates:
        logger.debug("go: found %d pclntab(s), but none is referenced by the program", len(candidates))
    return []


# the top-level elements of the import paths in Go's standard library (`go list std`)
STD_PACKAGE_ROOTS = {
    "archive",
    "bufio",
    "bytes",
    "cmp",
    "compress",
    "container",
    "context",
    "crypto",
    "database",
    "debug",
    "embed",
    "encoding",
    "errors",
    "expvar",
    "flag",
    "fmt",
    "go",
    "hash",
    "html",
    "image",
    "index",
    "internal",
    "io",
    "iter",
    "log",
    "maps",
    "math",
    "mime",
    "net",
    "os",
    "path",
    "plugin",
    "reflect",
    "regexp",
    "runtime",
    "slices",
    "sort",
    "strconv",
    "strings",
    "structs",
    "sync",
    "syscall",
    "testing",
    "text",
    "time",
    "unicode",
    "unique",
    "unsafe",
    "uuid",
    "vendor",
    "weak",
    # behind GOEXPERIMENT
    "arena",
    "simd",
}


def _get_package_path(name: str) -> Optional[str]:
    # type arguments may contain package paths, like slices.SortFunc[go.shape.*github.com/a/b.T]
    name = name.split("[", 1)[0]
    slash = name.rfind("/")
    dot = name.find(".", slash + 1)
    if dot == -1:
        return None
    return name[:dot]


def is_go_std_function(name: str) -> bool:
    """
    is the function with the given pclntab name from Go's standard library or runtime?
    everything else, like the program's own packages and third-party modules, is not.

    args:
      name (str): the function name from the pclntab, like `runtime.mallocgc`.

    returns:
      bool: if the function is from Go's standard library or runtime.
    """
    if name.startswith(("type:", "type..", "go:")):
        # compiler-generated helpers
        return True

    package = _get_package_path(name)
    if package is None:
        # assembly helpers in the runtime, like memeqbody
        return True

    # vendor/ holds third-party code vendored into the standard library, like vendor/golang.org/x/crypto
    return package.split("/", 1)[0] in STD_PACKAGE_ROOTS


def mark_go_library_functions(vw):
    """
    name the functions vivisect found using the Go pclntab,
    and mark those that lie in Go's standard library and runtime as library functions.

    has no effect on programs not written in Go.

    args:
      vw (vivisect.Workspace):
    """
    functions = get_go_functions(vw)
    if not functions:
        return

    by_entry = {f.entry: f for f in functions}
    std = sorted((f.entry, f.end, f.name) for f in functions if is_go_std_function(f.name))
    std_entries = [entry for entry, _, _ in std]

    count = 0
    for va in vw.getFunctions():
        function = by_entry.get(va)
        if function is not None:
            viv_utils.set_function_name(vw, va, function.name)

        # vivisect may also find functions that start inside a Go function, like entry points into runtime.duffzero
        i = bisect.bisect_right(std_entries, va) - 1
        if i >= 0 and va < std[i][1]:
            entry, _, name = std[i]
            if va != entry:
                # a library function should also have a name, see `viv_utils.flirt.is_library_function`
                viv_utils.set_function_name(vw, va, f"{name}+0x{va - entry:x}")
            viv_utils.flirt.make_library_function(vw, va)
            count += 1

    logger.debug("go: marked %d library functions", count)
