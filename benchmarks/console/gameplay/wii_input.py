"""Select GameCube input in Wiicross and play the first Wii puzzle via X11."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time
from PIL import ImageGrab

OUT = Path(sys.argv[1])
ACTIONS = ("wait Right Return Left Up Return wait Left Return Return wait "
           "Return wait Right Return wait Right Down space Right Return Down space")


def grab():
    return ImageGrab.grab(xdisplay=os.environ["DISPLAY"]).crop((0, 0, 640, 480))


time.sleep(5)
for trial in range(600):
    colors = list(grab().resize((32, 24)).getdata())
    if (sum(r > 170 and g < 95 and b < 85 for r, g, b in colors) > 3 and
            sum(b > 170 and g > 90 and r < 125 for r, g, b in colors) > 80):
        break
    time.sleep(.25)
else:
    raise SystemExit("title palette absent")
time.sleep(2)
for index, key in enumerate(ACTIONS.split()):
    if key != "wait":
        subprocess.run(["xdotool", "keydown", key], check=True)
        time.sleep(.27)
        subprocess.run(["xdotool", "keyup", key], check=True)
    time.sleep(2.1)
    frame = grab()
    frame.save(OUT / f"moves{index}.png")
    print(index, key, hashlib.sha256(frame.tobytes()).hexdigest(), flush=True)
