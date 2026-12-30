#!/usr/bin/env python3
"""Stage a private Neverball NXDK guest with its own font in a stored ZIP."""
import argparse
import hashlib
from pathlib import Path
import shutil
import zipfile

XBE_SHA256 = "10c7c715239ce10daca8679cd693af8e4f6867a40ab729269a05ff5cef50ab47"
FONT_SHA256 = "e6476c1b80502924294eed40894c5b18e06c181444ca953e5334262df9c27724"
MEMBER = "ttf/DejaVuSans-Bold.ttf"


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage(src, dst):
    src = src.resolve(strict=True)
    require(src.is_dir() and src not in dst.resolve().parents, "Use separate guest directories")
    require(not dst.exists() and not dst.is_symlink(), "Destination already exists")
    require(not any(p.is_symlink() for p in src.rglob("*")), "Source must contain no symlinks")
    data = src / "Neverball"
    font = data / MEMBER
    require(digest(src / "default.xbe") == XBE_SHA256, "Unexpected XBE")
    require(digest(font) == FONT_SHA256, "Unexpected font")
    require(all(p.name.casefold() != "fonts.zip" for p in data.iterdir()), "Archive already present")
    require((data / "no-audio").is_file(), "Missing no-audio marker")
    options = (data / "neverballrc").read_text().splitlines()
    require(any(line.split() == ["vsync", "0"] for line in options), "Expected vsync 0")

    def omit_font(directory, names):
        return [font.name] if Path(directory) == font.parent else []

    dst.mkdir()
    shutil.copytree(src, dst, ignore=omit_font, dirs_exist_ok=True)
    archive = dst / "Neverball/fonts.zip"
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_STORED) as out:
        out.write(font, MEMBER)
    with zipfile.ZipFile(archive) as check:
        require(check.namelist() == [MEMBER] and hashlib.sha256(check.read(MEMBER)).hexdigest()
                == FONT_SHA256, "Archive verification failed")
    require(not (dst / "Neverball" / MEMBER).exists(), "Loose font still present")
    require(digest(dst / "default.xbe") == XBE_SHA256, "Copied XBE failed verification")
    print("Staged guest", dst, "archive SHA-256", digest(archive))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        stage(args.source, args.destination)
    except (OSError, zipfile.BadZipFile) as exc:
        parser.error(str(exc))
