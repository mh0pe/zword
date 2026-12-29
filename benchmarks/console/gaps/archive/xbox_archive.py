"""Exercise the release's miniz archive library in an emulated Xbox CPU."""
from collections import Counter
import argparse
import hashlib
import io
import zipfile
import json
from pathlib import Path
import struct
import sys
import tempfile

DIGEST = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"

def check(value, message):
    if not value:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()



def fixture():
    out = io.BytesIO()
    files = [b"Testabc123\n" * 37, b"level test\0" * 60, bytes(range(100)) * 4]
    with zipfile.ZipFile(out, "w", allowZip64=True) as f:
        for i, raw in enumerate(files):
            entry = zipfile.ZipInfo(f"part{i}.dat")
            entry.compress_type = zipfile.ZIP_DEFLATED if i else zipfile.ZIP_STORED
            with f.open(entry, "w", force_zip64=i == 2) as w:
                w.write(raw)
    data = out.getvalue()
    # Emit standard ZIP64 end records independent of total archive size.
    end = struct.unpack("<I4H2IH", data[-22:])
    extended = struct.pack("<IQHHIIQQQQ", 0x06064b50, 44, 45, 45, 0, 0, *end[3:7])
    locator = struct.pack("<IIQI", 0x07064b50, 0, len(data) - 22, 1)
    archive = data[:-22] + extended + locator + data[-22:]
    with zipfile.ZipFile(io.BytesIO(archive)) as f:
        check([f.read(name) for name in f.namelist()] == files, "fixture verification")
    return archive, files


def run(U, image, kernel):
    archive, files = fixture()
    z, source, size, data = 0x400000, 0x401000, 0x410000, 0x420000
    name, output, input_handle, output_handle = 0x430000, 0x430100, 0x430200, 0x430300
    services = {0xd24b0: "fopen", 0xd2160: "fclose", 0xd2830: "fseek",
                0xd28c0: "ftell", 0xd2660: "fread", 0xd2940: "fwrite"}

    class ZipGuest(U.Guest):
        def observe(self, u, pc, inst_size, opaque):
            super().observe(u, pc, inst_size, opaque)
            if pc not in services:
                return
            sp = u.reg_read(U.x.UC_X86_REG_ESP)
            a, b, c, d = struct.unpack_from("<4I", self.ram, sp + 4)
            label = services[pc]
            self.stdio[label] += 1
            result = 0
            if label == "fopen":
                check(a in (name, output), "unexpected file")
                result = input_handle if a == name else output_handle
                check(result not in self.handles, "reopened stream")
                check(self.ram[b:b + 2] == (b"rb" if a == name else b"wb"), "mode")
                if result == output_handle:
                    self.saved = bytearray()
                self.handles[result] = 0
            elif label == "fclose":
                self.handles.pop(a)
            elif label == "ftell":
                result = self.handles[a]
            elif label == "fseek":
                check(a == input_handle and c in (0, 1, 2), "seek")
                delta, = struct.unpack("<i", struct.pack("<I", b))
                self.handles[a] = (0, self.handles[a], len(archive))[c] + delta
                check(0 <= self.handles[a] <= len(archive), "seek bounds")
            else:
                n = b * c
                check(0x1de000 <= a and a + n <= U.RAM and b > 0, "stdio buffer")
                offset = self.handles[d]
                if label == "fread":
                    check(d == input_handle, "wrong read handle")
                    chunk = archive[offset:offset + n]
                    n = len(chunk)
                    self.ram[a:a + n] = chunk
                else:
                    check(d == output_handle and offset == len(self.saved), "write offset")
                    self.saved += self.ram[a:a + n]
                self.handles[d] += n
                result = n // b
            u.reg_write(U.x.UC_X86_REG_EAX, result)
            u.reg_write(U.x.UC_X86_REG_ESP, sp + 4)
            u.reg_write(U.x.UC_X86_REG_EIP, self.word(sp))

    m = ZipGuest(image, kernel)
    m.stdio, m.handles = Counter(), {}
    cases = []

    def invoke(label, pc, *args):
        begin = len(m.edges)
        m.put(U.SP, 0)
        for i, value in enumerate(args):
            m.put(U.SP + (i + 1) * 4, value)
        ret = m.execute(pc, 5000000, U.SP)
        check(ret["reason"] == "return" and m.u.reg_read(U.x.UC_X86_REG_ESP) == U.SP + 4,
              (hex(pc), ret))
        events = m.edges[begin:]
        cases.append(dict(label=label, pc=pc, instructions=ret["count"],
                          transfers=len(events), pairs=len(set(events))))
        return m.u.reg_read(U.x.UC_X86_REG_EAX)

    def ok(label, pc, *args):
        check(invoke(label, pc, *args) == 1, label)

    try:
        m.init()
        m.ram[source:source + len(archive)] = archive
        m.ram[name:name + 9] = b"test.zip\0"
        m.ram[output:output + 8] = b"out.dat\0"
        for method in ("memory", "file"):
            invoke("zip_zero_struct", 0x75900, z)
            if method == "memory":
                ok("reader_init_mem", 0x77050, z, source, len(archive), 0)
            else:
                ok("reader_init_file", 0x77260, z, name, 0)
            ok("validate_archive", 0x7c7b0, z, 0)
            for i, raw in enumerate(files):
                ptr = invoke("extract_to_heap", 0x79140, z, i, size, 0)
                check(ptr and m.word(size) == len(raw) and m.ram[ptr:ptr + len(raw)] == raw,
                      "heap extraction")
                invoke("free", 0xccdf0, ptr)
                iterator = invoke("extract_iter_new", 0x7a360, z, i, 0)
                check(iterator, "iterator")
                m.ram[data:data + len(raw)] = bytes(len(raw))
                for j in range(0, len(raw), 157):
                    count = min(157, len(raw) - j)
                    check(invoke("extract_iter_read", 0x7a950, iterator, data + j, count) == count,
                          "short iterator read")
                check(m.ram[data:data + len(raw)] == raw, "iterator content")
                ok("extract_iter_free", 0x7ae60, iterator)
                ok("extract_to_file", 0x7afd0, z, i, output, 0)
                check(m.saved == raw and output_handle not in m.handles, "file output")
            ok("reader_end", 0x75940, z)
            check(not m.handles and m.ram[source:source + len(archive)] == archive, "cleanup")

        # A non-seekable output stream places the CRC and lengths in a data descriptor.
        class Stream(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation()

        for codec in (zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
            out = Stream()
            with zipfile.ZipFile(out, "w") as packed:
                member = zipfile.ZipInfo("sample.txt")
                member.compress_type = codec
                packed.writestr(member, files[0])
            raw = out.getvalue()
            with zipfile.ZipFile(io.BytesIO(raw)) as ref:
                check(ref.read("sample.txt") == files[0], "stream reference")
            m.ram[source:source + len(raw)] = raw
            invoke("zip_zero_struct", 0x75900, z)
            ok("reader_init_mem stream", 0x77050, z, source, len(raw), 0)
            if codec == zipfile.ZIP_DEFLATED:
                ok("validate descriptor", 0x7c7b0, z, 0)
                check(not invoke("iterator past last member", 0x7a360, z, 1, 0), "index check")
            else:
                check(not invoke("unsupported BZIP2 iterator", 0x7a360, z, 0, 0), "method check")
                check(not invoke("unsupported BZIP2 heap", 0x79140, z, 0, size, 0), "heap cleanup")
            ok("reader_end", 0x75940, z)

        for base, text, flags in image.sections:
            if flags & 4:
                check(m.ram[base:base + len(text)] == text, "guest text changed")
        rows = []
        for (site, kind, dest), hits in sorted(Counter(m.edges).items()):
            check(image.transfer(site).mnemonic == ("call" if kind == "call" else "jmp"),
                  "opcode")
            check(image.read(dest, 1, True), "outside guest text")
            rows.append(dict(site=site, kind=kind, target=dest, count=hits))
        check(sum(r["transfers"] for r in cases) == len(m.edges), "missing events")
        return dict(xbe_sha256=DIGEST, samples=cases, stdio=dict(m.stdio),
                    zip_sha256=sha(archive), member_sha256=[sha(x) for x in files], transfers=len(m.edges), pairs=len(rows),
                    sites=len(set(a for a, _, _ in m.edges)), services=dict(m.calls),
                    instructions=sum(c["instructions"] for c in cases), observations=rows)
    finally:
        m.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--bench", type=Path, default=Path("benchmarks/console"))
    args = parser.parse_args()
    bench = args.bench.resolve()
    sys.path.insert(0, str(bench))
    import uc_xbox as U
    check(sha(args.image.read_bytes()) == DIGEST, "wrong executable")
    with tempfile.TemporaryDirectory() as temp:
        kernel = U.kernel(Path(temp), bench.parents[1] / "src/console")
        result = run(U, U.Xbe(args.image), kernel)
    edges = [dict(site=r["site"], target=r["target"], kind=r["kind"])
             for r in result["observations"]]
    manifest = dict(version=1, platform="xbox", sha256=DIGEST, edges=edges)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "xbox.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (args.out / "archive.json").write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
