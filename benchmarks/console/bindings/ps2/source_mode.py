"""Audit linked source choices for the PS2 release, with no game files in the report."""
from hashlib import sha1, sha256
import json
from pathlib import Path
import re
import sys


def check(cond, what):
    if not cond:
        raise ValueError(what)


def check_source(root):
    paths = [p for p in sorted(root.glob("source/**/*"))
             if re.fullmatch(r"source/(framework/(ps2_math/|third_party/)?|demos/dungeon_game/)"
                             r"([^/]+\.(cpp|c|hpp|h)|Makefile)", p.relative_to(root).as_posix())]
    sources = {p.relative_to(root).as_posix(): p.read_bytes() for p in paths}
    blob = lambda b: sha1(b"blob " + str(len(b)).encode() + b"\0" + b).hexdigest()
    manifest = "".join(blob(raw) + " " + path + "\n" for path, raw in sorted(sources.items()))
    digest = sha256(manifest.encode()).hexdigest()
    check(len(sources)==48 and digest=="54cf8f6cf69f8b67a3b5d3104296c08ce5db19945c1a6cefa151aec0adee77f7",
          "Use an unmodified full source checkout of glampert/ps2-homebrew at 602441a6877a3136709d6320664340d52e3027a1")
    files = {path: data.decode() for path, data in sources.items()}
    make = files["source/demos/dungeon_game/Makefile"]
    compiled = re.findall(r"\$\(SOURCE_PATH\)/([\w/]+)\.o", make.split("EE_LIBS")[0])
    check(compiled.count("demos/dungeon_game/audsrv_irx")==1, "IRX object")
    units = {str(Path(path[len("source/"):]).with_suffix("")) for path in files if path.endswith((".cpp",".c"))}
    check(set(compiled)-units == {"demos/dungeon_game/audsrv_irx"}, "application translation unit missing")
    stb = files.pop("source/framework/third_party/stb_image.h")
    wrapper = "source/framework/texture.cpp"
    texture = files[wrapper]
    check(texture.index("#define STBI_NO_STDIO") < texture.index('#include "third_party/stb_image.h"'),
          "file reader enabled")
    check(stb.index("#ifndef STBI_NO_STDIO\n\nstatic int stbi__stdio_read") < stb.index("stbi__stdio_callbacks"),
          "file table guard")
    references = [(path, i, sym) for path, code in files.items() for i, line in enumerate(code.splitlines(),1)
                  for sym in re.findall(r"\b(?:stbi_\w+_from_\w+|audsrv_on_\w+|(?:__cxa_)?atexit|on_exit)\b", line)]
    check(references==[(wrapper,494,"stbi_load_from_memory")], "source references changed")
    writes = [i for i,line in enumerate(stb.splitlines(),1) if
              re.search(r"->(?:io(?:\.\w+)?|read_from_callbacks)\s*=(?!=)",line)]
    check(writes==[746,747,755,758,1128], "reader state writes")
    return dict(revision="602441a6877a3136709d6320664340d52e3027a1", source_manifest_sha256=digest,
                files=len(sources), application_units=len(compiled)-1, references=references,
                stbi_no_stdio_line=461, memory_initializer=writes[:2], callback_initializer=writes[2:4],
                clear_on_eof=writes[-1], stdio_callbacks_linked=False)


if __name__=="__main__":
    print(json.dumps(check_source(Path(sys.argv[1])), indent=2))
