#!/usr/bin/env python3
"""Synthetic regressions for provenance across x86 ABI and alias boundaries."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from setup_pcode_flow import Node, Trace
from setup_variable_calls import find_calls


def node(offset, size=8, space="register"):
    return Node(space, offset, size)


def constant(value, size=8):
    return node(value, size, "const")


def location(rva):
    return node(rva, 8, "ram")


RAX, RCX, RDX, RBX, RSP, RBP = map(node, (0, 8, 16, 24, 32, 40))
RAM = constant(1, 4)


def call(site, target, indirect=False):
    return [
        ("INT_SUB", RSP, (RSP, constant(8))),
        ("STORE", None, (RAM, RSP, constant(site + 1))),
        ("CALLIND" if indirect else "CALL", None, (target,)),
    ]


def returned(source):
    temporary = node(0, 8, "unique")
    return [
        ("LOAD", temporary, (RAM, RSP)),
        ("INT_ADD", RSP, (RSP, constant(8))),
        ("COPY", RAX, (source,)),
        ("RETURN", None, (temporary,)),
    ]


class FlowTests(unittest.TestCase):
    def test_variable_candidate_requires_a_same_state_pair(self):
        r8, r9 = node(0x80), node(0x88)
        store = {"name": "Store", "guid": "id", "names": [0x400], "guids": [0x500],
                 "ids": ["VS:test"]}
        code = {
            1: [("CBRANCH", None, (location(4), node(0, 1)))],
            2: [("COPY", RCX, (constant(0x400),)), ("COPY", RDX, (constant(0x501),)),
                ("BRANCH", None, (location(6),))],
            4: [("COPY", RCX, (constant(0x401),)), ("COPY", RDX, (constant(0x500),)),
                ("BRANCH", None, (location(6),))],
            6: call(6, location(0x900)),
            8: [("INT_SUB", RSP, (RSP, constant(64))),
                ("INT_ADD", r9, (RSP, constant(48))),
                ("STORE", None, (RAM, r9, constant(341))),
                ("INT_ADD", RAX, (RSP, constant(32))),
                ("STORE", None, (RAM, RAX, constant(0))),
                ("COPY", RCX, (constant(0x400),)), ("COPY", RDX, (constant(0x500),))],
            9: call(9, location(0x900)),
        }
        program = (0, 8, RSP, RAX, (RCX, RDX, r8, r9), (RBP, RBX),
                   {pc: (1, ops) for pc, ops in code.items()})
        candidates, _, _ = find_calls(program, [store], {1, 8})
        self.assertEqual([9], [row["site_rva"] for row in candidates])
        self.assertEqual(["VS:test"], candidates[0]["store_ids"])
        self.assertEqual(341, candidates[0]["argument_4_pointed_value"])
        self.assertEqual(("null", 0), candidates[0]["argument_5"])

    def run_x64(self, code, callees=(), status=0, output="caller_buffer"):
        program = (0, 8, RSP, RAX, (RCX, RDX, node(0x80), node(0x88)), (RBP, RBX),
                   {pc: (1, ops) for pc, ops in code.items()})
        return Trace(program, {0xf0: {"argument": 0, "size": 8, "store": "test", "output": output}},
                     callees=callees).run(1, status)

    def test_saved_pointer_partial_overwrite_and_indirect_callee(self):
        code = {
            1: [("INT_SUB", RSP, (RSP, constant(80))), ("INT_ADD", RBX, (RSP, constant(32))),
                ("COPY", RCX, (RBX,))],
            2: call(2, location(0xf0)),
            3: [("STORE", None, (RAM, RSP, RBX)), ("INT_SUB", RSP, (RSP, constant(16)))],
            4: [("INT_ADD", RDX, (RSP, constant(16))), ("LOAD", RCX, (RAM, RDX)),
                ("COPY", RDX, (constant(20),))],
            5: call(5, RDX, indirect=True),
            6: [("INT_SUB", RCX, (RAX, constant(1))), ("LOAD", RAX, (RAM, RCX))],
            7: [("RETURN", None, (constant(0),))],
            20: [("INT_ADD", RAX, (RCX, constant(1))), ("STORE", None, (RAM, RAX, constant(0, 1)))],
            21: [("INT_ADD", RAX, (RCX, constant(1)))],
            22: returned(RAX),
        }
        report = self.run_x64(code, [20])
        reads = [event for event in report["events"] if event["kind"] == "read"]
        self.assertEqual([(6, tuple(("test", i) for i in (0, 2, 3, 4, 5, 6, 7)))],
                         [(e["rva"], e["origins"]) for e in reads])
        self.assertEqual([], report["unresolved"])
        self.assertEqual([], self.run_x64(code, [20], status=1)["events"])

    def test_killed_memory_and_unresolved_call(self):
        code = {
            1: [("INT_SUB", RSP, (RSP, constant(80))), ("INT_ADD", RBX, (RSP, constant(32))),
                ("COPY", RCX, (RBX,))],
            2: call(2, location(0xf0)),
            3: [("STORE", None, (RAM, RCX, constant(0))), ("LOAD", RAX, (RAM, RBX))],
            4: call(4, RDX, indirect=True),
        }
        report = self.run_x64(code)
        self.assertEqual([], report["events"])
        self.assertEqual([{"rva": 3, "reason": "unresolved_store_address"},
                          {"rva": 4, "reason": "indirect_call"}], report["unresolved"])

    def test_constant_branch_does_not_visit_other_arm(self):
        code = {
            1: [("INT_ADD", RBX, (RSP, constant(32))), ("COPY", RCX, (RBX,))],
            2: call(2, location(0xf0)),
            3: [("CBRANCH", None, (location(5), constant(0, 1)))],
            4: [("RETURN", None, (constant(0),))],
            5: [("LOAD", RAX, (RAM, RBX))],
        }
        self.assertEqual([], self.run_x64(code)["events"])

    def test_partial_copy_and_masked_result(self):
        low = node(0, 2)
        code = {
            1: [("INT_SUB", RSP, (RSP, constant(96))), ("INT_ADD", RBX, (RSP, constant(32))),
                ("COPY", RCX, (RBX,))],
            2: call(2, location(0xf0)),
            3: [("INT_ADD", RDX, (RBX, constant(3))), ("LOAD", low, (RAM, RDX)),
                ("INT_AND", low, (low, constant(0xff00, 2))),
                ("STORE", None, (RAM, RSP, low))],
            4: [("LOAD", low, (RAM, RSP)), ("INT_ZEXT", RAX, (low,)),
                ("RETURN", None, (constant(0),))],
        }
        report = self.run_x64(code)
        effect = next(e for e in report["events"] if e["kind"] == "return")
        self.assertEqual((("test", 4),), effect["origins"])

    def test_released_frame_does_not_leak_into_new_allocation(self):
        code = {
            1: [("INT_SUB", RSP, (RSP, constant(48))), ("COPY", RCX, (RSP,))],
            2: call(2, location(0xf0)),
            3: [("INT_ADD", RSP, (RSP, constant(48))), ("INT_SUB", RSP, (RSP, constant(48)))],
            4: [("LOAD", RAX, (RAM, RSP)), ("RETURN", None, (constant(0),))],
        }
        self.assertEqual([], self.run_x64(code)["events"])

    def test_allocated_out_pointer_reaches_callee_and_preserves_object_bounds(self):
        low = node(0, 1)
        code = {
            1: [("INT_SUB", RSP, (RSP, constant(80))), ("INT_ADD", RBX, (RSP, constant(32))),
                ("STORE", None, (RAM, RBX, constant(0))), ("COPY", RCX, (RBX,))],
            2: call(2, location(0xf0)),
            3: [("LOAD", RCX, (RAM, RBX)), ("INT_EQUAL", low, (RCX, constant(0))),
                ("CBRANCH", None, (location(6), low))],
            4: call(4, location(20)),
            5: [("LOAD", RAX, (RAM, RAX))],
            6: [("RETURN", None, (constant(0),))],
            20: [("INT_ADD", RDX, (RCX, constant(8))), ("LOAD", low, (RAM, RDX)),
                 ("INT_ADD", RDX, (RCX, constant(3))), ("LOAD", low, (RAM, RDX))],
            21: returned(RCX),
        }
        report = self.run_x64(code, [20], output="allocated_pointer")
        self.assertTrue(any(e["rva"] == 20 and e["origins"] == (("test", 3),) for e in report["events"]))
        self.assertTrue(any(e["rva"] == 5 and len(e["origins"]) == 8 for e in report["events"]))
        self.assertEqual([{"rva": 20, "reason": "unresolved_load_address"}], report["unresolved"])
        failed = self.run_x64(code, [20], status=1, output="allocated_pointer")
        self.assertEqual([], failed["events"])
        self.assertEqual([], failed["unresolved"])

    def test_allocated_out_pointer_does_not_reuse_object_on_same_site(self):
        code = {
            1: [("INT_SUB", RSP, (RSP, constant(80))), ("INT_ADD", RBX, (RSP, constant(32)))],
            2: [("COPY", RCX, (RBX,))],
            3: call(3, location(0xf0)),
            4: [("BRANCH", None, (location(2),))],
        }
        report = self.run_x64(code, output="allocated_pointer")
        self.assertEqual([{"rva": 3, "reason": "repeated_allocation_site"}], report["unresolved"])


if __name__ == "__main__":
    result = unittest.main(exit=False).result
    print(json.dumps({"run": result.testsRun, "skipped": len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
