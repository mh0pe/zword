# Conditional serial interface callback probes

Run with Unicorn 2.1.4 and the original Wiicross images. Use a fresh output
directory so the new manifests stay separate from other evidence.

```bash
for k in gamecube wii; do
  python3 serial.py "$k" "$fixtures/ppc/$k.dol" "$output"
done
```

Two pad routines in each image pass different callbacks to the same
asynchronous serial interface query. The probe executes both original
callers, selects the pending-query path on channel 0, then runs the guest
queue search, store and matched-device completion. The host never supplies
a callback pointer. The queue's BSS page and scratch areas are writable.
DOL text is read-only and the image digest is checked.

Each run checks the stored pointer against the caller's argument, consumption
of the same slot, CTR, link state and the PC at callback entry. No interrupt
timing, peripheral access, callback body or full controller session is modeled.
The result covers conditional transfers, without proving gameplay reachability.
