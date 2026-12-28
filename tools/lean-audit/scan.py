"""Collect source review sites and typed word operations, preserving locations."""
import argparse
from collections import Counter, defaultdict
import csv
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import subprocess


def dump_tsv(path, columns, rows):
    with path.open("w", newline="") as out:
        w = csv.writer(out, delimiter="\t", lineterminator="\n")
        w.writerow(columns)
        w.writerows(rows)


# These are review candidates, not dynamic counts or confirmed defects.
GROUPS = {
    "copy": "clone cloned to_owned to_vec into_owned",
    "render": "format to_string to_string_lossy format_args",
    "alloc": "with_capacity collect reserve reserve_exact resize resize_with",
    "codec": "serialize deserialize to_writer from_slice from_reader to_vec_pretty",
    "search": "find find_map position rposition any all",
    "ordering": "sort sort_by_key sort_by sort_unstable sort_unstable_by_key sort_unstable_by",
    "lock": "lock try_lock read_lock write_lock",
    "storage": "sync_all sync_data flush write_all write_all_at rename read_exact read_exact_at",
    "state": "get_or_init get_or_try_init or_insert_with or_default",
}
CLASS = {name: group for group, labels in GROUPS.items() for name in labels.split()}
OPS = {"/": "udiv", "%": "urem", "&": "and", "|": "or", "^": "xor", ">>": "lshr", "<<": "shl"}
WRAP = {"wrapping_mul": "mul", "wrapping_add": "add", "wrapping_sub": "sub"}
SUFFIX = re.compile(r"^([0-9a-fA-Fxob_]+?)(?:_?u(8|16|32|64))?$")
CAST = re.compile(r"\bas\s+u(8|16|32|64)\s*\)*$")


def unsigned(name, bits, rhs):
    return (name and bits in {8, 16, 32, 64} and 0 <= rhs < 2**bits
            and (name not in ("udiv", "urem") or rhs > 0)
            and (name not in ("shl", "lshr") or rhs < bits))


def word(name, left, right):
    # Restrict source hypotheses to an explicit width and literal RHS.
    if not name or left is None or right is None or right.type != "integer_literal":
        return None
    m = SUFFIX.fullmatch(right.text.decode())
    if not m:
        return None
    cast = CAST.search(left.text.decode()[-55:]) if left.type in ("parenthesized_expression", "type_cast_expression") else None
    width = m[2] or (cast[1] if cast else "")
    if not width:
        return None
    value = m[1].replace("_", "")
    base = 0 if value[:2] in {"0x", "0o", "0b"} else 10
    val, bits = int(value, base), int(width)
    return (name, bits, val) if unsigned(name, bits, val) else None


def excluded(node):
    prev = node.prev_named_sibling
    while prev and prev.type in ("attribute_item", "line_comment", "block_comment"):
        if prev.type == "attribute_item":
            raw = re.sub(rb"\s+", b"", prev.text)
            if raw.startswith((b"#[test]", b"#[cfg(test)]", b"#[bench]", b"#[tokio::test")):
                return True
        prev = prev.prev_named_sibling
    return False


def source(root):
    from tree_sitter import Language, Parser
    import tree_sitter_rust
    parser = Parser(Language(tree_sitter_rust.language()))
    count = Counter()
    errors, sites, words = [], [], []
    digest = sha256()
    for path in sorted((root / "src").rglob("*.rs")):
        name = path.relative_to(root).as_posix()
        raw = path.read_bytes()
        count["files"] += 1
        digest.update(name.encode() + b"\0" + sha256(raw).digest())
        if "tests" in path.parts or path.name.endswith(("_tests.rs", "tests.rs")):
            count["test_files_skipped"] += 1
            continue
        tree = parser.parse(raw)
        if tree.root_node.has_error:
            # Tree-sitter Rust 0.24 can treat &raw (a borrowed local named raw)
            # as the prefix of &raw const/mut. It also rejects Rust 2024's
            # unsafe extern blocks. Preserve line numbers, skip actual raw addresses,
            # and use this second parse only when it removes all errors.
            patched = re.sub(rb"&raw\b(?!\s+(?:const|mut)\b)", b"&rw_", raw)
            patched = re.sub(rb'\bunsafe(?=\s+extern\s+"[^"]+"\s*\{)', b'      ', patched)
            # The range upper bound in dwarf.rs starts with an array literal.
            # Group it explicitly, preserving line numbers and expressions.
            patched = re.sub(rb"\b0\.\.(\[[^\]\n]*\]\.[^\n{}]+\?) *\{", rb"0..(\1) {", patched)
            retry = parser.parse(patched)
            if retry.root_node.has_error:
                errors.append(name)
            else:
                count["parser_compatibility_paths"] += 1
                tree = retry
        count["parsed"] += 1
        stack = [(tree.root_node, "", 0)]
        while stack:
            node, fn, depth = stack.pop()
            t = node.type
            if t in {"mod_item", "impl_item", "function_item"} and excluded(node):
                continue
            if t == "function_item":
                label = node.child_by_field_name("name")
                if label is None:
                    continue
                count["functions"] += 1
                fn, depth = f"{label.text.decode()}@{node.start_point.row+1}", 0
            elif t in {"for_expression", "while_expression", "loop_expression"}:
                depth += 1
            elif t == "binary_expression":
                op = node.child_by_field_name("operator")
                v = word(OPS.get(op.text.decode()) if op else None,
                         node.child_by_field_name("left"), node.child_by_field_name("right"))
                if v:
                    words.append((*v, name, node.start_point.row+1, fn))
            elif t in ("call_expression", "macro_invocation") and fn:
                callee = node.child_by_field_name("function" if t == "call_expression" else "macro")
                if callee is not None:
                    if callee.type == "generic_function":
                        callee = callee.child_by_field_name("function")
                    if callee is None:
                        continue
                    tail = callee.child_by_field_name("field") or callee.child_by_field_name("name") or callee
                    func = tail.text.decode() if tail.end_byte - tail.start_byte < 70 else ""
                    if func in CLASS:
                        group = CLASS[func]
                        if callee.type == "scoped_identifier" and b"serde_json" in callee.text:
                            group = "codec"
                        sites.append((name, node.start_point.row+1, fn, depth, group, func))
                    if func in WRAP:
                        args = node.child_by_field_name("arguments")
                        if args and len(args.named_children) == 1:
                            v = word(WRAP[func], callee.child_by_field_name("value"), args.named_children[0])
                            if v:
                                words.append((*v, name, node.start_point.row+1, fn))
            stack.extend((ch, fn, depth) for ch in reversed(node.named_children) if ch.named_child_count)
    if not count["functions"]:
        raise ValueError("no Rust function bodies found")
    return {**count, "parse_errors": errors, "source_sha256": digest.hexdigest()}, sites, words


# Parse only one-line scalar operations with no nuw/nsw/exact or other flags.
# LLVM integer constants may be signed in text, use the actual fixed-width bits.
LLVM = re.compile(r"^\s*%[-$.\w]+\s*=\s*(udiv|urem|mul|add|sub|and|or|xor|shl|lshr)\s+i(8|16|32|64)\s+%[-$.\w]+,\s*(-?\d+)\s*(?:,.*)?$")
DEFINE = re.compile(r"^define\s+.*?@([^ (]+)\(")


CALL = re.compile(r"\b(?:call|invoke)\b[^@%]*@([^ (]+)\(")
CALLS = (
    ("copy", ("llvm.memcpy.", "llvm.memmove.", "memcpy", "memmove")),
    ("fill", ("llvm.memset.", "memset")),
    ("allocate", ("__rust_alloc", "__rust_realloc", "alloc::raw_vec", "RawVecInner")),
    ("free", ("__rust_dealloc",)),
    ("render", ("core::fmt::", "alloc::fmt::")),
    ("lock", ("::Mutex::lock", "lock_contended", "pthread_mutex_")),
    ("codec", ("serde_json::", "flate2::", "miniz_oxide::")),
    ("file", ("::sync_all", "fsync", "fdatasync", "write_all", "read_exact")),
)


def llvm(inputs, calls=None):
    rows = []
    for path in inputs:
        label, fn, hint = "", "", ""
        with path.open() as f:
            for line_no, line in enumerate(f, 1):
                if line.startswith("; "):
                    if line.startswith(("; call ", "; invoke ")):
                        hint = line[2:].strip()
                    elif not line.startswith("; Function Attrs:"):
                        label = line[2:].strip()
                    continue
                if calls is not None and fn and ("call " in line or "invoke " in line):
                    hit = CALL.search(line)
                    if hit:
                        target = hit[1] + " " + hint
                        for group, names in CALLS:
                            if any(n in target for n in names):
                                calls[(group, fn[:240])] += 1
                                break
                hint = ""
                if line.startswith("define "):
                    m = DEFINE.match(line)
                    fn = label if label else (m[1] if m else "")
                    label = ""
                elif line.startswith("}"):
                    fn = ""
                elif fn and (m := LLVM.match(line)):
                    name, bits = m[1], int(m[2])
                    rhs = int(m[3]) % (1 << bits)
                    if unsigned(name, bits, rhs):
                        rows.append((name, bits, rhs, path.name, line_no, fn))
    if inputs and not rows:
        raise ValueError("no supported scalar instructions found in given LLVM inputs")
    return rows


def analyze(root, output, project, inputs=(), timings=()):
    output.mkdir(exist_ok=True, parents=True)
    meta, sites, source_words = source(root)
    calls = Counter()
    if len({p.name for p in inputs}) != len(inputs):
        raise ValueError("duplicate LLVM input basename")
    before = {p: p.stat() for p in inputs}
    rows = llvm(inputs, calls) if inputs else source_words
    if inputs:
        meta["ir_sha256"] = {}
        for path in inputs:
            with path.open("rb") as f:
                meta["ir_sha256"][path.name] = file_digest(f, "sha256").hexdigest()
            after = path.stat()
            if (after.st_ino, after.st_size, after.st_mtime_ns) != (
                    before[path].st_ino, before[path].st_size, before[path].st_mtime_ns):
                raise RuntimeError(f"LLVM input changed during analysis {path.name}")
        dump_tsv(output / "calls.tsv", ("class", "function", "static_call_sites"),
                 ((*key, n) for key, n in calls.most_common()))
        meta["ir_calls"] = {
            group: {"sites": sum(n for (g, _), n in calls.items() if g == group),
                    "leaders": [(fn, n) for (g, fn), n in calls.most_common() if g == group][:5]}
            for group, _ in CALLS}

    meta.update(word_input="llvm" if inputs else "source", ir_files=[p.name for p in inputs],
                source_words=len(source_words), word_sites=len(rows), review_sites=len(sites))
    dump_tsv(output / "review.tsv", ("path", "line", "function", "loop_depth", "class", "operation"), sites)
    by_group = defaultdict(Counter)
    for path, line, fn, depth, group, func in sites:
        if depth:
            by_group[group][(path, fn)] += 1
    meta["loop_sites"] = {k: {"sites": sum(v.values()), "leaders": [(*key, count) for key, count in v.most_common(5)]}
                          for k, v in sorted(by_group.items())}
    counts = Counter(row[:3] for row in rows)
    cases = [("op", *key, n) for key, n in sorted(counts.items())]
    observed = {}
    for name, same, before, after in timings:
        if name in observed or same not in {"0", "1"} or not name:
            raise ValueError("invalid or duplicate timing row")
        observed[name] = (same, int(before), int(after))
        cases.append(("timing", name, same, before, after))
    if not cases:
        raise ValueError("no inputs to evaluate")
    query = output / "input.tsv"
    query.write_text("".join("\t".join(map(str, row)) + "\n" for row in cases))
    proc = subprocess.run(["lake", "env", "lean", "--run", "Audit.lean", str(query.resolve())],
                          cwd=project, capture_output=True, text=True)
    if proc.returncode:
        raise SystemExit(proc.stdout + proc.stderr)
    result = list(csv.reader(proc.stdout.splitlines(), delimiter="\t"))
    if [list(map(str, row)) for row in cases] != [row[:-1] for row in result]:
        raise ValueError("Lean dropped, reordered or added inputs")
    (output / "audit.tsv").write_text(proc.stdout)
    verdicts = {(op, int(w), int(rhs)): label for kind, op, w, rhs, _, label in result if kind == "op"}
    tally = Counter()
    for key, n in counts.items():
        tally[verdicts[key]] += n
    meta["verdicts"] = dict(tally)
    meta["timings_ns"] = [
        dict(label=label, matched=m=="1", before=int(b), after=int(a), saved=int(s))
        for kind, label, m, b, a, s in result if kind == "timing"]
    dump_tsv(output / "words.tsv", ("opcode", "width", "rhs", "path", "line", "function", "verdict"),
             ((*row, verdicts[row[:3]]) for row in rows))
    (output / "summary.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in meta.items() if k not in ("loop_sites", "ir_calls", "ir_files", "ir_sha256")}, sort_keys=True))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--project", type=Path, required=True)
    ap.add_argument("--llvm", type=Path, nargs="+")
    ap.add_argument("--timings", type=Path)
    args = ap.parse_args()
    timings = []
    if args.timings:
        timings = list(csv.reader(args.timings.read_text().splitlines(), delimiter="\t"))
    analyze(args.root, args.output, args.project, args.llvm or (), timings)


if __name__ == "__main__":
    main()
