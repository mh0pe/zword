# Xbox image and font callback proof

The analysis covers the 37 unresolved library sites after removing the independently bound PNG writer flush. Its unit of evidence is a transfer instruction on the original executable. No marker value or guessed code pointer counts as a target.

## Consumer proof

Build a predecessor graph over the combined release and startup modules. Include every direct branch, ordinary fall-through, import return, observed indirect edge, startup entry, trace root, reference PC and represented code addresses found at any byte alignment in the release. The resulting model has 71,086 starting PCs. At each site, independently remove only the edge requiring a nonzero optional callback. Reverse the graph from the call and require that no starting point remains in its predecessor set. The guard’s zero successor must agree with the generated C and Unicorn comparison in lifetime.json. The two PS name calls share a guard. For JPEG backing array reads and writes, also remove the impossible normal return of the fatal error path. All other optional guards are left unconstrained.

One four-byte pattern reads as 0x1278e9 at 0x1cc64c, inside the executable section. It is the beginning of a five-byte relative jump to 0x1cd8c9. The checker validates the bytes, the decoded target and absence of an overlapping decode. It omits only that occurrence as a pointer source. A synthetic entry at 0x1278e9 would bypass the check for two JPEG operations. Their exclusion depends on code being used as instructions there. The scan still accepts all other occurrences, trace entries and recorded edges.

## Producer checks and assumptions

- The four active PNG constructor call sites pass seven stack arguments. Each supplies zero for both memory methods and their context. All use one setter. The simplified interfaces provide two nonzero diagnostic functions in different argument slots. The transform setter at 0xe6300 has no incoming caller. Assume ordinary libpng API use, no caller writes into private fields, and normal copies of the destructor object.
- The Vorbis wrapper passes zero in the filter and context slots. The inflate constructor clears the window on the allocation path and reloads this object through its owning stream. The independent width matrix checks all 35 accepted encodings.
- The JPEG application opens the decoder in a cleared stack object. Its constructor clears the progress pointer again. Both virtual arrays start with no backing store. Only successful return from the memory backend enables backing. The compiled backend reports a fatal error through 0x16630. That function performs nonlocal exit. The two other error calls on failed access use the same handler. Assume valid library objects and ordinary nonlocal error handling.
- FreeType uses a fixed linked module set, a single TrueType driver, four writing systems and stream-based opening. Externally supplied incremental records, client finalizers, new services and direct writes to library objects are outside this model.

Direct branch coverage is relative to recorded indirect destinations and normal call and return conventions. New indirect destinations, runtime code, additional module providers or a caller changing its configuration require rerunning the proof. This is not a license to erase conditional branches.

## Reproduction

From this directory with the original XBE, the new 410,151-node build and the same six-file startup proof directory used by roots.py, run

~~~sh
python3 -B codec_proof.py "$xbe" "$build" "$proof" > "$out/codec_proof.json"
cmp codec_proof.json "$out/codec_proof.json"
python3 -B test_codec_proof.py
~~~

## Supplemental traces

The [guest codec matrix](codec_matrix.py) exercised 70 PNG output combinations, ten JPEG decodes, and a font initialization and autohint run on Unicorn. The [trace summary](codec_matrix.json) records 3269 visits to 20 conditional branches. None took the optional callback path. These observations provide a separate exercise check. They do not prove the static exclusions.

~~~sh
python3 -B codec_matrix.py "$xbe" > "$out/codec_matrix.json"
cmp codec_matrix.json "$out/codec_matrix.json"
~~~
