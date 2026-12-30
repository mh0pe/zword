# PS2 release callback exclusions

[The certificate](certify.json) accounts for all 48 optional calls in the pinned EE release under the graph, source and ABI assumptions below. **Zero new guest destinations** were found. Keep the 93 bound sites and their 167 recorded pairs unchanged.

| Sites | Evidence |
|---:|---|
| 2 | No graph edge enters either callback API, including its interior. Starting at each API reaches its own first reader call. |
| 43 | The sole application reader initializes both selector fields to zero. The decoder's permitted field updates preserve that state. Each site's zero test alone excludes its dispatch. |
| 3 | The two audio registrars have no incoming edge. All three identified slot stores are outside the expanded walk. The shutdown index starts at zero and its decrement takes the negative branch. |

## What changed

[certify.py](certify.py) rechecks the compiled branches and pinned inputs, then builds predecessor and successor sets over **46,141 nodes and 51,184 edges**. All 181 candidate pairs participate. The release walk initially imposes no optional callback constraints. It reaches 37 of the 48 sites. The other 11 have no path even before applying the optional guards.

Adding all 13 guarded function entries as roots brings the total to 46. For each of these 46 sites, a fresh traversal removes **only its own enabled edge**. Its site disappears and all 45 other guarded calls remain reachable. This detects an independent path around the guard and avoids relying on one guard to justify a different guard. Each enabled edge comes from the original branch operation and its input. The prior observed successor serves as a cross-check.

Three guards have a second incoming load beyond the one in the earlier site list. The checker follows the taken delay slots at `0x104974` and `0x105700`, plus the PNG back edge carrying the load from `0x109738`. Across 43 tests, 35 read the refill flag and eight test the read function pointer.

A forward register analysis checks the base of all 46 selector loads in ten decoder functions. It starts with the typed first parameter, follows the first field of JPEG and PNG containers to the reader, handles branch delay slots, and discards volatile register facts on return from calls. A pointer fact survives a merge only when all incoming paths agree. The checker rejects any entry into a decoder interior from outside its function.

The source check lowers the selected header into GCC GIMPLE with the release decoder switches and the fixed-width type substitutions used by the prior reference test. It examines 103 function bodies, four local context constructors and five selector writes. Only the callback initializer can enable the reader. The only application entry into these four routines is the call from `0x102f94` to `0x102610`. Both zero stores precede any control transfer in that loader. The remaining refill update can only clear the flag.

## Scope and reproduction

This is a closed-world result for the pinned generated graph with its 1,307 enforced branch constants, documented entry points, call/return convention and recorded or candidate indirect destinations. Calls may return. Optional calls have no assumed destination. The argument concerns the path up to the first such call. It assumes the private decoder objects obey the pinned source layouts and the SDK state changes through normal registration. The address audit covers direct, immediate and GP-relative references. Arbitrary aliasing, external callers, injected code, corruption and unrecorded indirect destinations are outside the claim. The earlier [enabled callback tests](README.md) remain useful independent controls.

From this directory, with the inputs used by [the cold entry check](COLD.md) and [the pinned source checkout](README.md), run the following. GCC 13.3 and GNU nm were used to regenerate the evidence. The offline tests use only the Python standard library.

```sh
python3 -B certify.py "$elf" "$build/ps2.mod" "$source" > /tmp/ps2-certificate.json
cmp certify.json /tmp/ps2-certificate.json
python3 -B test_certify.py
```
