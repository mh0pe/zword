"""Re-run each conditional dispatch against the final expanded graph."""
from pathlib import Path
import json
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE=Path(__file__).resolve().parent


def check(image,build):
    with TemporaryDirectory() as d:
        for script,out in [("switches","tables"),("indirect","spill"),("decoder","dec"),
                           ("registered","registered"),("codec_tables","vorbis"),("blit","blit")]:
            target=Path(d)/out
            extra=[HERE/"registrations.json"] if script=="registered" else []
            subprocess.run([sys.executable,HERE/(script+".py"),image,build,*extra,target],check=True)
            for expected in (HERE/out).glob("*.json"):
                if json.loads(expected.read_text())!=json.loads((target/expected.name).read_text()):
                    raise RuntimeError(f"changed result in {expected}")


if __name__=="__main__":
    check(*sys.argv[1:])
