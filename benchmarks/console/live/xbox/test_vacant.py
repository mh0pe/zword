"""Offline checks for the optional Xbox provider evidence."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import vacant as v


class Vacant(unittest.TestCase):
    def test_scope(self):
        receipt = json.loads((v.HERE/"vacant.json").read_text())
        video = json.loads((v.HERE/"cold/media.json").read_text())
        sites = v.inventory(v.HERE)
        self.assertEqual(len(sites), 92)
        self.assertFalse(receipt["bindings"])
        self.assertFalse(receipt["exhaustive_gameplay"])
        self.assertEqual(receipt["sha256"], video["sha256"])
        self.assertEqual(set(sites), set(receipt["sites"]))
        for pc, slot in sites.items():
            evidence = receipt["sites"][pc].copy()
            self.assertEqual(evidence.pop("evidence"), v.EVIDENCE[slot["via"]])
            self.assertTrue(evidence.pop("operand"))
            self.assertEqual(evidence, slot)
        run = receipt["replay"]
        self.assertEqual(run["observations"], video["generated_steps"]+1)
        self.assertEqual(run["transfer_digest"], video["ordered_transfers_sha256"])
        self.assertEqual(run["records_digest"], video["ordered_records_sha256"])
        self.assertEqual(run["global_words"], len(v.globals_to_watch(sites)))
        self.assertEqual(run["device_words"], len(v.slots(sites, "SDL video")))
        self.assertGreater(run["device_present"], 0)
        self.assertGreater(run["both_usb_classes_present"], 0)
        self.assertFalse(set(sites).intersection(a for a,b in video["cold_pairs"]))

    def test_usb_fixpoint(self):
        receipt = json.loads((v.HERE/"vacant.json").read_text())
        transitions = receipt["registration"]["usb"]
        choices = {"0x1804e0":"0x213398","0x17f9d0":"0x213388"}
        states = {tuple(s) for s, _, _ in transitions}
        self.assertEqual(len(states), 5)
        self.assertEqual(len(transitions), 10)
        self.assertEqual({(tuple(s),w) for s,w,_ in transitions},
                         {(s,w) for s in states for w in choices})
        for state, wrapper, nxt in transitions:
            p = choices[wrapper]
            self.assertEqual(nxt, state if p in state else state+[p])
            self.assertIn(tuple(nxt), states)
            self.assertLessEqual(len(nxt), 2)

    def test_private_pack(self):
        from unittest.mock import patch
        from zipfile import ZipFile
        import struct
        import hashlib
        names = ("gui/neverputt-modern-256.png", "gui/cursor.png", "png/part.png",
                 "png/shadow.png", "icon/neverball.png", "ttf/DejaVuSans-Bold.ttf")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config, archive, image = (root/s for s in ("rc", "test.zip", "private.img"))
            config.write_bytes(b"test")
            with ZipFile(archive,"w") as z:
                for name in reversed(names):
                    z.writestr("sample/data/"+name,name.encode())
            expected = b"mock"+b"".join(struct.pack("<I",len(s))+s.encode() for s in ("test",*names))
            with self.assertRaises(ValueError):
                v.package(b"mock",config,archive,image)
            self.assertFalse(image.exists())
            with patch.object(v,"PAYLOAD",hashlib.sha256(expected).hexdigest()):
                v.package(b"mock",config,archive,image)
                self.assertEqual(image.read_bytes(),expected)
                with self.assertRaises(FileExistsError):
                    v.package(b"mock",config,archive,image)

    def test_reject_nonzero(self):
        fields = v.inventory(v.HERE)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            # Independent synthetic host memory. No image or guest data needed.
            source = """
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define LOW_RAM (4<<20)
typedef unsigned u32;
static unsigned steps;
static unsigned char ram[LOW_RAM];
""" + v.monitor(fields) + """
int main(int argc,char **argv){
    u32 d=0x300000;
    memcpy(ram+0x273d1c,&d,4);
    watch_slots();
    if(argc>1)ram[strtoul(argv[1],NULL,0)]=1;
    watch_slots();
    return checked!=2 || with_device!=2;
}
"""
            (path/"host.c").write_text(source)
            exe = path/"host"
            subprocess.run(["cc", "-std=c11", path/"host.c", "-o", exe],check=True)
            subprocess.run([exe],check=True)
            for addr in v.globals_to_watch(fields):
                p = subprocess.run([exe,hex(addr)],capture_output=True)
                self.assertEqual(p.returncode,22)
            for offset in v.slots(fields,"SDL video"):
                p = subprocess.run([exe,hex(0x300000+offset)],capture_output=True)
                self.assertEqual(p.returncode,21)


if __name__ == "__main__":
    unittest.main()
