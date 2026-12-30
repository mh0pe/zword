# Xbox optional provider audit

[Evidence](vacant.json) covers 92 transfer sites in the pinned homebrew image. The generated host checks 152 global words on each step boundary, plus 32 method offsets whenever SDL has a current video device. This captures 257,268,536 boundaries including the final stop. The second scanout and all ordered transfer and service digests must match the [six-file replay](cold/README.md).

The global sweep checks the exit count, the read-only termination sentinel, both 64-entry destructor arrays, six signal entries, seven mouse fields, one event filter, two USB callbacks and the six extra USB class pointers. The first two USB classes were present at 249,290,967 boundaries. Replay of the two linked registration wrappers in Unicorn reaches a fixed point after five distinct tables and ten transitions. Duplicate registrations never fill a third position.

The renderer method and timer callback have no stable global address. A software renderer created by the guest leaves the method null. The linked image contains no direct rel32 call, rel32 jump or literal pointer to the timer registration entry. The transfer log contains neither dispatch. These checks do not exclude computed addresses, untested constructors or different gameplay. All 92 sites retain their conditional status. An empty table supplies no call target.

## Reproduce

Run the six-file comparison first. Keep the same Vulkan environment, guest module, device and original inputs. Set `proof` to that run's directory containing `reference.edges` and `extra.mod/extra.so`, with `neverballrc` in its parent directory. Set `assets` to the same private archive. Choose a new path for `private.img`.

~~~sh
d=benchmarks/console/live/xbox
python3 -B "$d/vacant.py" "$xbe" "$build/xbox.mod" "$device" "$v" \
    "$proof" "$scratch/private.img" "$scratch/vacant.json" --assets "$assets"
cmp "$scratch/vacant.json" "$d/vacant.json"
python3 -B "$d/test_vacant.py"
~~~

Omit `--assets` to reuse an existing private input with the exact expected digest. The observer compiles a temporary copy of the host CPU loop. It does not patch guest instructions or assign any callback. Keep the input image and replay files private. The offline tests use synthetic memory to ensure every monitored field independently trips the check.
