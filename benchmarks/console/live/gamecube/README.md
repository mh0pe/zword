# GameCube callback review

[The review](review.json) covers all 31 sites still lacking a destination inside the DOL. The [Unicorn run](checks.json) confirms 4 loader transfers, one physical exception return and 26 conditional cases. Branches into the loader stop at the entry address. This test does not execute the loader.

The [initialization checks](../ppc/initializers.py) cover 1 sites with an audio object. They begin with nonzero storage, give the guest an allocation and run the original initialization instructions before testing the field. These are controlled object lifetimes. They establish which methods are absent for those inputs. They do not imply the callbacks can never be registered.

[Generated C](branches.json) matched Unicorn on 36 branch observations associated with 28 sites, including the external loader transfers. Each comparison checks the next PC, condition register, count register and link register. The constructor sentinel, empty destructor list and physical exception each use separate guest checks. [Graph verification](graph.json) compares all indirect instructions and every previously recorded destination on this platform.

From the repository root, use an existing [build](../) and the pinned release.

~~~sh
p=benchmarks/console/live
python3 -B "$p/join.py" gamecube
python3 -B "$p/ppc/inspect_sites.py" "$fixtures/ppc" gamecube | cmp - "$p/gamecube/checks.json"
python3 -B "$p/ppc/branches.py" "$fixtures/ppc" "$build" gamecube | cmp - "$p/gamecube/branches.json"
python3 -B "$p/verify_graph.py" gamecube "$fixtures" "$build" | cmp - "$p/gamecube/graph.json"
~~~
