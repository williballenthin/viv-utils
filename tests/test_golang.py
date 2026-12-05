import struct

from fixtures import *

import viv_utils.flirt
import viv_utils.golang


def test_is_go_std_function():
    assert viv_utils.golang.is_go_std_function("runtime.mallocgc")
    assert viv_utils.golang.is_go_std_function("internal/abi.Name.IsBlank")
    assert viv_utils.golang.is_go_std_function("crypto/sha256.block")
    assert viv_utils.golang.is_go_std_function("go/ast.Walk")
    assert viv_utils.golang.is_go_std_function("vendor/golang.org/x/crypto/chacha20.hChaCha20")
    # assembly helpers in the runtime have no package prefix
    assert viv_utils.golang.is_go_std_function("memeqbody")
    # compiler-generated helpers
    assert viv_utils.golang.is_go_std_function("type:.eq.[2]interface {}")
    assert viv_utils.golang.is_go_std_function("go:buildid")
    # a slash inside a type argument doesn't make it third-party
    assert viv_utils.golang.is_go_std_function("slices.SortFunc[go.shape.*github.com/a/b.T]")

    assert not viv_utils.golang.is_go_std_function("main.main")
    assert not viv_utils.golang.is_go_std_function("main.main.func1")
    assert not viv_utils.golang.is_go_std_function("golang.org/x/crypto/ssh.(*mux).newChannel")
    assert not viv_utils.golang.is_go_std_function("github.com/jpillora/chisel/client.(*Client).Start")
    # third-party modules hosted under go.* domains
    assert not viv_utils.golang.is_go_std_function("go.uber.org/zap.(*Logger).Info")
    assert not viv_utils.golang.is_go_std_function("go.yaml.in/yaml/v3.Unmarshal")
    # the program's own packages, in a module whose path has no dot (`go mod init myapp`)
    assert not viv_utils.golang.is_go_std_function("myapp/internal/c2.Beacon")


def _build_pclntab(magic, ptr_size, functions, end_pc, header_text=0):
    """
    build a minimal pclntab with the given (entry, name) functions, following the layout of each Go version.
    for go1.18+ tables, entries are offsets from `header_text`, or from .text when it's 0.
    """
    ptr = "<I" if ptr_size == 4 else "<Q"
    count = len(functions)
    names = b"".join(name.encode() + b"\x00" for _, name in functions)
    name_offsets = []
    o = 0
    for _, name in functions:
        name_offsets.append(o)
        o += len(name) + 1

    header = struct.pack("<IHBB", magic, 0, 1, ptr_size)
    if magic == viv_utils.golang.MAGIC_12:
        # header, nfunc, functab: (entry, funcoff) rows and end pc, then func records, then names
        functab_size = (2 * count + 1) * ptr_size
        funcs_start = 8 + ptr_size + functab_size
        names_start = funcs_start + count * (ptr_size + 4)
        rows = b"".join(
            struct.pack(ptr, entry) + struct.pack(ptr, funcs_start + i * (ptr_size + 4))
            for i, (entry, _) in enumerate(functions)
        )
        records = b"".join(
            struct.pack(ptr, entry) + struct.pack("<i", names_start + name_offsets[i])
            for i, (entry, _) in enumerate(functions)
        )
        return header + struct.pack(ptr, count) + rows + struct.pack(ptr, end_pc) + records + names

    # go1.16+: header fields, then names, then pcln (rows, func records)
    fields_size = 8 * ptr_size
    names_start = 8 + fields_size
    pcln_start = names_start + len(names)
    if magic == viv_utils.golang.MAGIC_116:
        rows_size = (2 * count + 1) * ptr_size
        rows = b"".join(
            struct.pack(ptr, entry) + struct.pack(ptr, rows_size + i * (ptr_size + 4))
            for i, (entry, _) in enumerate(functions)
        )
        rows += struct.pack(ptr, end_pc)
        records = b"".join(
            struct.pack(ptr, entry) + struct.pack("<i", name_offsets[i]) for i, (entry, _) in enumerate(functions)
        )
        fields = [count, 0, names_start, 0, 0, 0, pcln_start, 0]
    else:
        rows_size = (count + 1) * 8
        rows = b"".join(
            struct.pack("<II", entry - header_text, rows_size + i * 8) for i, (entry, _) in enumerate(functions)
        )
        rows += struct.pack("<II", end_pc - header_text, 0)
        records = b"".join(
            struct.pack("<I", entry - header_text) + struct.pack("<i", name_offsets[i])
            for i, (entry, _) in enumerate(functions)
        )
        fields = [count, 0, header_text, names_start, 0, 0, 0, pcln_start]
    return header + b"".join(struct.pack(ptr, f) for f in fields) + names + rows + records


FUNCTIONS = [(0x401000, "runtime.main"), (0x401100, "main.main"), (0x401180, "github.com/a/b.F")]


@pytest.mark.parametrize(
    "magic,ptr_size,header_text,text_start",
    [
        (viv_utils.golang.MAGIC_12, 4, 0, 0),
        (viv_utils.golang.MAGIC_116, 8, 0, 0),
        (viv_utils.golang.MAGIC_120, 8, 0x401000, 0),
        # go1.26+ leave textStart as 0: entries are relative to .text
        (viv_utils.golang.MAGIC_120, 8, 0, 0x401000),
    ],
)
def test_parse_pclntab_layouts(magic, ptr_size, header_text, text_start):
    if magic == viv_utils.golang.MAGIC_120 and header_text == 0:
        functions = [(entry - 0x401000, name) for entry, name in FUNCTIONS]
        buf = _build_pclntab(magic, ptr_size, functions, 0x401200 - 0x401000)
    else:
        buf = _build_pclntab(magic, ptr_size, FUNCTIONS, 0x401200, header_text=header_text)

    parsed = viv_utils.golang._parse_pclntab(buf, 0, text_start)
    assert [(f.entry, f.end, f.name) for f in parsed] == [
        (0x401000, 0x401100, "runtime.main"),
        (0x401100, 0x401180, "main.main"),
        (0x401180, 0x401200, "github.com/a/b.F"),
    ]


def test_is_referenced():
    buffers = [(0x400000, b"\x00" * 16 + struct.pack("<Q", 0x500000)), (0x500000, b"\xf1\xff\xff\xff")]
    assert viv_utils.golang._is_referenced(buffers, 0x500000, 8)
    assert not viv_utils.golang._is_referenced(buffers, 0x600000, 8)


def test_get_go_functions(sample_3da7c2):
    # expected values from Go's debug/gosym on this sample
    funcs = viv_utils.golang.get_go_functions(sample_3da7c2)
    assert len(funcs) == 1181

    assert funcs[0].entry == 0x8049000
    assert funcs[0].end == 0x8049080
    assert funcs[0].name == "internal/abi.Name.IsBlank"

    main = [f for f in funcs if f.name == "main.main"]
    assert len(main) == 1
    assert main[0].entry == 0x80A6EE0
    assert main[0].end == 0x80A6FFE


def test_get_go_functions_not_go(pma01):
    assert viv_utils.golang.get_go_functions(pma01) == []


def test_mark_go_library_functions(sample_3da7c2):
    viv_utils.golang.mark_go_library_functions(sample_3da7c2)

    assert not viv_utils.flirt.is_library_function(sample_3da7c2, 0x80A6EE0)
    assert viv_utils.get_function_name(sample_3da7c2, 0x80A6EE0) == "main.main"

    # every function vivisect found at a std entry point is marked, and named
    funcs = {f.entry: f for f in viv_utils.golang.get_go_functions(sample_3da7c2)}
    std = [
        va for va in sample_3da7c2.getFunctions() if va in funcs and viv_utils.golang.is_go_std_function(funcs[va].name)
    ]
    assert len(std) > 100
    for va in std:
        assert viv_utils.flirt.is_library_function(sample_3da7c2, va)
        assert viv_utils.get_function_name(sample_3da7c2, va) == funcs[va].name

    # every library function has a name, as `viv_utils.flirt.is_library_function` documents,
    # including those vivisect found inside a Go function, like entry points into runtime.duffzero
    inside = [
        va
        for va in sample_3da7c2.getFunctions()
        if va not in funcs and viv_utils.flirt.is_library_function(sample_3da7c2, va)
    ]
    assert inside
    by_name = {f.name: f for f in funcs.values()}
    for va in inside:
        # named after the Go function it starts in, like runtime.duffzero+0x1c
        name, _, offset = viv_utils.get_function_name(sample_3da7c2, va).rpartition("+")
        assert by_name[name].entry + int(offset, 16) == va
        assert by_name[name].entry < va < by_name[name].end

    for va in sample_3da7c2.getFunctions():
        if viv_utils.flirt.is_library_function(sample_3da7c2, va):
            assert viv_utils.get_function_name(sample_3da7c2, va)


def _many_functions(base, count=viv_utils.golang.MIN_FUNCTION_COUNT):
    return [(base + i * 0x10, f"runtime.f{i}") for i in range(count)]


def test_pclntab_selection():
    # two tables, like a Go dropper that carries a Go payload: only the one the program points to is used
    program = _build_pclntab(viv_utils.golang.MAGIC_120, 8, _many_functions(0x401000), 0x402000, header_text=0x401000)
    payload = _build_pclntab(viv_utils.golang.MAGIC_120, 8, _many_functions(0x601000), 0x602000, header_text=0x601000)
    moduledata = struct.pack("<Q", 0x500000)  # pcHeader points to the program's table
    buffers = [(0x400000, payload), (0x500000, program), (0x700000, moduledata)]

    functions = viv_utils.golang._get_go_functions_from_buffers(buffers, 0x401000)
    assert functions[0].entry == 0x401000

    # a table nothing points to, like a Go payload in a non-Go program, isn't used
    assert viv_utils.golang._get_go_functions_from_buffers(buffers[:2], 0x401000) == []


def test_pclntab_without_text_start(caplog):
    # go1.26+ leave textStart as 0: without a .text segment, the entries can't be placed
    table = _build_pclntab(viv_utils.golang.MAGIC_120, 8, _many_functions(0), 0x1000)
    buffers = [(0x500000, table), (0x700000, struct.pack("<Q", 0x500000))]

    with pytest.raises(ValueError):
        viv_utils.golang._parse_pclntab(table, 0, 0)

    assert viv_utils.golang._get_go_functions_from_buffers(buffers, 0) == []
    assert "no .text segment" in caplog.text


def test_pclntab_malformed_header():
    # a header with huge offsets, planted in a non-Go program, must not raise
    buf = b"\x00" * 64 + b"\xfa\xff\xff\xff\x00\x00\x01\x08" + struct.pack("<Q", 200) + b"\xff" * 1024
    assert viv_utils.golang._get_go_functions_from_buffers([(0x400000, buf)], 0x401000) == []
