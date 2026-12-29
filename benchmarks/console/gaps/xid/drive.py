"""Drive an isolated Xvfb Cxbx window from its read-only observer stream."""
import argparse
import csv
import json
from pathlib import Path
import time
from Xlib import X, XK, display
from Xlib.ext import xtest

MENU = {"0x211474", "0x211408", "0x211440", "0x211250", "0x2112b8"}
READY = {"0x211328", "0x21135c"}
PLAY = "0x211390"


def main(samples, output, limit):
    d = display.Display()
    root = d.screen().root
    deadline = time.monotonic() + limit
    key = None
    last = None
    until = 0
    steps = iter([("i", 34), (None, 6), ("j", 55), (None, 7), ("d", 25), ("s", 45)])
    with output.open("x") as log:
        def change(value):
            nonlocal key
            if not value and not key:
                return
            code = d.keysym_to_keycode(XK.string_to_keysym(value or key))
            xtest.fake_input(d, X.KeyPress if value else X.KeyRelease, code)
            d.sync()
            print(json.dumps(dict(t=row["elapsed"], state=row["state"], frame=row["frames"],
                                  key=value or key, action="press" if value else "release")),
                  file=log, flush=True)
            key = value

        try:
            while time.monotonic() < deadline:
                time.sleep(.2)
                if not samples.exists():
                    continue
                with samples.open() as stream:
                    rows = [item for item in csv.DictReader(stream)
                            if item.get("display_sha256") is not None]
                if not rows:
                    continue
                row = rows[-1]
                state = row["state"]
                now = time.monotonic()
                if key and (now >= until or last != state):
                    change(None)
                    until = now + 2
                if now < until or row["xid_present"] != "True" or row["drawn"] != "1":
                    continue
                windows = [w for w in root.query_tree().children
                           if w.get_wm_name() == "Cxbx-Reloaded"
                           and w.get_attributes().map_state == X.IsViewable]
                if len(windows) != 1:
                    continue
                windows[0].set_input_focus(X.RevertToPointerRoot, X.CurrentTime)
                d.sync()
                if state in MENU or state in READY:
                    if float(row["state_time"]) < .02:
                        continue
                    change("a")
                    until = now + 3
                elif state == PLAY:
                    step = next(steps, None)
                    if step is None:
                        return
                    change(step[0])
                    until = now + step[1]
                last = state
        finally:
            change(None)
            d.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--limit", type=int, default=750)
    opts = parser.parse_args()
    main(opts.samples, opts.output, opts.limit)
