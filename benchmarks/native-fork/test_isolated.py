import itertools
import unittest

from isolated import load, rotate


class IsolationTests(unittest.TestCase):
    def test_balanced_order_per_image(self):
        for n in (2, 3, 4):
            keys = list(range(n))
            for image, reverse in itertools.product(range(7), (True, False)):
                order = [rotate(keys, image, r, reverse) for r in keys]
                for positions in [*order, *zip(*order)]:
                    self.assertEqual(sorted(positions), keys)

    def test_interference_on_workers_siblings_and_steal(self):
        a = {i: (0, 0, 0) for i in range(8)}
        b = {i: (800 if i < 4 else 0, 0, 4) for i in range(8)}
        def check(snapshot, cpu=32):
            return load(a, snapshot, [0, 1, 2, 3], 100, 10, cpu)
        self.assertTrue(check(b)["eligible"])
        self.assertFalse(check(b, 30)["eligible"])
        self.assertFalse(check(b | {6: (190, 0, 0)})["eligible"])
        self.assertFalse(check(b | {0: (800, 88, 0)})["eligible"])
        self.assertTrue(check(b | {4: (5, 0, 100)})["eligible"])
        with self.assertRaises(RuntimeError):
            check({0: (0, 0, 0)})

    def test_lane_check_still_records_other_cpu_and_checks_selected_steal(self):
        a = {i: (0, 0, 0) for i in range(8)}
        b = {i: (200, 0, 0) for i in range(8)}
        self.assertFalse(load(a, b, range(4), 100, 10, 8)["eligible"])
        data = load(a, b, range(4), 100, 10, 8, check_siblings=False)
        self.assertTrue(data["eligible"])
        self.assertEqual(data["other_busy_s"], 8)
        b[1] = (200, 120, 0)
        self.assertFalse(load(a, b, range(4), 100, 10, 8, check_siblings=False)["eligible"])

    def test_clock_tick_rounding(self):
        a = {i: (0, 0, 0) for i in range(8)}
        b = {i: (1, 0, 0) for i in range(8)}
        self.assertTrue(load(a, b, [0, 1, 2, 3], 100, .02, .01)["eligible"])
