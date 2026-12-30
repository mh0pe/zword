# Wii callback review

[The review](review.json) covers all 39 sites still lacking a destination inside the DOL. The [Unicorn run](checks.json) confirms 2 loader transfers, one physical exception return and 36 conditional cases. Branches into the loader stop at the entry address. This test does not execute the loader.

The [initialization checks](../ppc/initializers.py) cover 9 sites with audio and control objects, USB owners and channels. They begin with nonzero storage, give the guest an allocation and run the original initialization instructions before testing the field. These are controlled object lifetimes. They establish which methods are absent for those inputs. They do not imply the callbacks can never be registered.

[Generated C](branches.json) matched Unicorn on 58 branch observations associated with 36 sites, including the external loader transfers. Each comparison checks the next PC, condition register, count register and link register. One preceding Wii guard at `0x80027ce4` was outside the main module. The comparison translates it separately from the same DOL and checks both exit addresses. The constructor sentinel, empty destructor list and physical exception each use separate guest checks. [Graph verification](graph.json) compares all indirect instructions and every previously recorded destination on this platform.

From the repository root, use an existing [build](../) and the pinned release.

~~~sh
p=benchmarks/console/live
python3 -B "$p/join.py" wii
python3 -B "$p/ppc/inspect_sites.py" "$fixtures/ppc" wii | cmp - "$p/wii/checks.json"
python3 -B "$p/ppc/branches.py" "$fixtures/ppc" "$build" wii | cmp - "$p/wii/branches.json"
python3 -B "$p/verify_graph.py" wii "$fixtures" "$build" | cmp - "$p/wii/graph.json"
~~~
