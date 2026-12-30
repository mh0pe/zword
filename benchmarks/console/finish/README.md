# Four-console callback and service checks

The [updated graph](sites.csv) has 1,860 of 2,141 sites with an observed in-image target. The 42 newly bound sites add 48 distinct pairs. All 3,934 pairs in the [previous build](../bindings/) remain, bringing the total to 3,982. The four builds translated 719,572 instruction nodes with zero instruction gaps. Instruction coverage applies to the discovered graph only.

| Release | Bound sites | All sites | Without in-image target | Pairs | Nodes |
|---|---:|---:|---:|---:|---:|
| GameCube Wiicross | 195 | 226 | 31 | 455 | 117,843 |
| Wii Wiicross | 229 | 268 | 39 | 523 | 145,832 |
| PS2 Dungeon Game | 93 | 141 | 48 | 167 | 46,141 |
| Xbox Neverball | 1,343 | 1,506 | 163 | 2,837 | 409,756 |

The Xbox probes resolved 20 old sites. Following their targets exposed 24 additional sites, including three SDL thread entry points and their downstream calls. Of these 24, 22 dispatched and two skipped under the tested conditions. Of the original 758 open sites, 482 have observed in-image targets and 276 still lack one. The [current list](remaining.csv) also includes five sites discovered later.

## What remains

| Evidence at sites without in-image targets | Sites |
|---|---:|
| Optional dispatch skipped, disabled method or empty table under tested conditions | 232 |
| Test object supplied with empty fields, branch behavior only | 9 |
| Xbox kernel imports | 30 |
| Nintendo external loader addresses | 6 |
| Nintendo physical exception returns | 2 |
| PS2 entry points requiring caller-supplied tables | 2 |

Every instruction has a recorded disposition. A skipped branch cannot establish unreachability under other inputs. In particular, one GameCube and eight Wii cases still need live object evidence. The [Nintendo probes](ppc/) distinguish these cases explicitly. No guessed callbacks, external services or synthetic control addresses enter the in-image numerator.

## Recovered Xbox paths

* [Runtime and image handling](low/) produced 13 pairs at nine instructions. The compression callback passed a round-trip check against zlib.
* [Thread creation, image processing and conversion](high/observations.json) produced 16 pairs at 14 instructions. The guest supplies timer, playback and capture entry addresses. Two allocations are represented by scratch objects. The probe carries the actual callback through the guest store and reload, omitting thread scheduling and synchronization. It follows the SDL filter chain with a four-byte constant input. JPEG error handling is tested at the error block. The [guard trials](high/empty.json) include the initial empty timer list and the end of the filter chain.
* The [driver probe](driver/driver.py) executes the XBE's backend initializer and default method selection. It skips the separate mutex factory. Sixteen independent call instructions then use the installed table. The [audio probe](audio/audio.py) follows three application calls through the default queue callbacks. These tests assert the call destinations and return links. They do not play audio or establish which methods are used in gameplay.

## Drive service

The [Xbox profile](../../../src/console/services/xbox.h) now handles IoCreateSymbolicLink and IoDeleteSymbolicLink for uppercase DOS drives and counted device names up to 256 bytes. Give each guest its own zeroed ZXDrives table and bind it via ZXbox.drives. Resolution is limited to mounted RAM files. Unsupported names and malformed descriptors leave the operation unresolved. Duplicate creation and missing deletion return distinct NT statuses. The namespace is opt-in, and the original startup probes with no device context retain their recorded behavior.

The [guest comparison](drive-result.json) starts at the actual E drive caller and separately invokes the unmount routine. All 491 mount and 475 unmount instruction addresses matched Unicorn in order. Both implementations checked the low-byte result, stack balance, device path and removal. The listed import sequence is from the Unicorn reference. The unmount test stops before RET. The additional isolated unmount entry does not expand the main graph.

## Validation and scope

* The four builds completed the 65,536-step control and startup checks for 6,376 entry points. Normal returns remained at 4,295. The merge and differential tests covered all 3,982 pairs and 2,141 control cases. [Source comparisons](source-checks.json) matched the prior 326,328 cases across 23 routines.
* Fresh Dolphin captures for [GameCube](ppc/gamecube-play.json) and [Wii](ppc/wii-play.json) matched generated C on all 38 board states, 38 framebuffers and 87 ordered switch transfers per platform. Both reached the first puzzle, changed marks, recorded two mistakes and filled a square. [The checkpoint guide](ppc/README.md) describes the startup boundary. A separate [branch replay](dolphin-steps.json) checked 2,063 GameCube and 6,098 Wii single instructions with retained operands.
* The [PS2 audit](../bindings/ps2/) reproduced the 46 bypasses and two caller-supplied APIs with the unmodified ELF. The linked EE module matched the previous module byte for byte. A [fresh mixed Play! run](receipt.json) matched all 208 player samples, eight frame hashes and 47,523 transfers in the generated region. A separate SDK call from 0x12abb4 to 0x12adac ran 5,124 times in the mixed attack run and 5,131 in Play! alone. No unresolved PS2 callback fired. The idle transfer counts agreed throughout.
* The Xbox test with the compiled Cxbx USB model uses a pre-enumerated controller, cached Easy 1 geometry and a Unicorn reference. Both the [base](play.json) and [tuned](tuned.json) final builds matched all 93 DMA reports and 93 physics samples. [Three runs per configuration](performance.json) gave median API times of 3.230 seconds and 1.470 seconds respectively, a 2.20× speedup. These times cover all three input sequences on a shared host. The final build matched the [software renderer checks](../bindings/render.json) at 246 stages and 15 pixel readbacks.
* No game file was modified. These tests do not establish autonomous launch from reset on all four systems. Hardware 3D rendering in the Xbox gameplay scene remains unverified. See the [scene diagnostics](../next/render/).

## Reproduce

Run the offline tests with Python 3 from the repository root.

~~~sh
python3 benchmarks/console/finish/test_finish.py
~~~

For live replay, supply the [pinned releases and toolchains](../README.md), [Cxbx USB build](../gaps/xid/DEVICE.md) and [Easy 1 level](../next/xbox/). Use a fresh scratch folder. The clean build recompiles all objects. The incremental run reused objects only for identical C and replay header bytes. The tests check committed results offline and compare fresh outputs when ZWORD_FINISH_RUN points to the scratch folder.

~~~sh
bash benchmarks/console/finish/rerun.sh "$fixtures" "$scratch" "$level" "$device"
~~~

The [Play! comparison](../bindings/ps2/README.md) and [Dolphin checkpoint captures](ppc/README.md) require separate emulator builds. The repository contains test code, hashes, numerical results and transfer records. Game files, guest C translations, original media, checkpoints and emulator binaries stay outside the repository.
