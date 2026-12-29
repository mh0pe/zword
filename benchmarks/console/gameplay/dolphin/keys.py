"""Send normal GCPad keyboard actions via X11 and sample the display."""
import ctypes as ct
import json
import sys
import time
from pathlib import Path
from PIL import ImageGrab, ImageStat
from os import environ

X=ct.CDLL("libX11.so.6")
xt=ct.CDLL("libXtst.so.6")
ptr=ct.c_void_p
X.XOpenDisplay.argtypes=[ct.c_char_p]
X.XOpenDisplay.restype=ptr
X.XFlush.argtypes=[ptr]
X.XStringToKeysym.argtypes=[ct.c_char_p]
X.XStringToKeysym.restype=ct.c_ulong
X.XKeysymToKeycode.argtypes=[ptr,ct.c_ulong]
X.XKeysymToKeycode.restype=ct.c_uint
xt.XTestFakeKeyEvent.argtypes=[ptr,ct.c_uint,ct.c_int,ct.c_ulong]
d=X.XOpenDisplay(None)
if not d: raise RuntimeError("no X11 display")

X.XDefaultRootWindow.argtypes=[ptr]
X.XDefaultRootWindow.restype=ct.c_ulong
X.XQueryTree.argtypes=[ptr,ct.c_ulong,ct.POINTER(ct.c_ulong),ct.POINTER(ct.c_ulong),ct.POINTER(ct.POINTER(ct.c_ulong)),ct.POINTER(ct.c_uint)]
X.XSetInputFocus.argtypes=[ptr,ct.c_ulong,ct.c_int,ct.c_ulong]
X.XGetGeometry.argtypes=[ptr,ct.c_ulong,ct.POINTER(ct.c_ulong),ct.POINTER(ct.c_int),ct.POINTER(ct.c_int)]+[ct.POINTER(ct.c_uint)]*4

def focus():
    root=ct.c_ulong()
    parent=ct.c_ulong()
    children=ct.POINTER(ct.c_ulong)()
    count=ct.c_uint()
    X.XQueryTree(d,X.XDefaultRootWindow(d),ct.byref(root),ct.byref(parent),ct.byref(children),ct.byref(count))
    for idx in reversed(range(count.value)):
        w,h,depth,border=[ct.c_uint() for _ in range(4)]
        x,y=ct.c_int(),ct.c_int()
        if X.XGetGeometry(d,children[idx],*map(ct.byref,(root,x,y,w,h,border,depth))) and w.value>=480 and h.value>=320:
            X.XSetInputFocus(d,children[idx],1,0)
            X.XFlush(d)
            break
    if children: X.XFree(children)

def press(name):
    focus()
    key=X.XKeysymToKeycode(d,X.XStringToKeysym(name.encode()))
    if not key: raise ValueError(name)
    for state in (1,0):
        xt.XTestFakeKeyEvent(d,key,state,0)
        X.XFlush(d)
        time.sleep(.3)


def snap(dest):
    im=ImageGrab.grab(xdisplay=environ["DISPLAY"]).convert("RGB")
    im.save(dest)
    print(dest,im.size,ImageStat.Stat(im.resize((128,96))).mean,flush=True)


if __name__=="__main__":
    dest=Path(sys.argv[1])
    dest.mkdir(exist_ok=True)
    for i,action in enumerate(sys.argv[2:]):
        if action.startswith("wait"):
            time.sleep(float(action[4:]))
        else:
            press(action)
            time.sleep(1.7)
        snap(dest/f"{i:02}-{action}.png")
