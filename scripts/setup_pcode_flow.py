#!/usr/bin/env python3
"""Trace scoped setup-buffer provenance in Ghidra raw x86 p-code exports."""

import argparse
from collections import deque
import json
from pathlib import Path
from typing import NamedTuple


class Node(NamedTuple):
    space: str
    offset: int
    size: int

    @classmethod
    def parse(cls, text):
        space, offset, size = text.split(":")
        return cls(space, int(offset, 16), int(size))


def load_pcode(path):
    with path.open() as file:
        kind, base, width, stack, result, *arguments = file.readline().split()
        if kind != "image" or int(width) not in (4, 8):
            raise ValueError("not an x86 p-code export")
        kind, *preserved = file.readline().split()
        if kind != "preserved":
            raise ValueError("missing ABI register declaration")
        code = {}
        for line in file:
            name, *parts = line.split()
            if name == "ins":
                rva, size = int(parts[0], 16), int(parts[1])
                if rva in code:
                    raise ValueError(f"duplicate RVA {rva:#x}")
                ops = []
                code[rva] = (size, ops)
            else:
                output, *inputs = parts
                ops.append((name, Node.parse(output) if output != "-" else None,
                            tuple(map(Node.parse, inputs))))
    return (int(base, 16), int(width), Node.parse(stack), Node.parse(result),
            tuple(map(Node.parse, arguments)), tuple(map(Node.parse, preserved)), code)


class PointerByte(NamedTuple):
    allocation: int | None
    offset: int
    index: int
    width: int


class Byte(NamedTuple):
    value: int | PointerByte | None = None
    origins: frozenset = frozenset()


UNKNOWN = Byte()


def unknown(size, origins=frozenset()):
    return (Byte(origins=origins),) * size


def const(value, size):
    return tuple(Byte((value >> (8 * i)) & 255) for i in range(size))


def pointer(offset, size, allocation=None):
    return tuple(Byte(PointerByte(allocation, offset, i, size)) for i in range(size))


def number(value):
    if all(type(byte.value) is int for byte in value):
        return sum(byte.value << (8 * i) for i, byte in enumerate(value))
    return None


def pointer_value(value):
    first = value[0].value
    if isinstance(first, PointerByte) and value == pointer(first.offset, len(value), first.allocation):
        return first
    return None


def stack_offset(value):
    address = pointer_value(value)
    return address.offset if address is not None and address.allocation is None else None


def sources(value):
    return frozenset().union(*(byte.origins for byte in value))


def signed(value, width):
    sign = 1 << (8 * width - 1)
    return (value ^ sign) - sign


def put(cells, start, value):
    for index, byte in enumerate(value, start):
        if byte == UNKNOWN:
            cells.pop(index, None)
        else:
            cells[index] = byte


def take(cells, start, size):
    return tuple(cells.get(index, UNKNOWN) for index in range(start, start + size))


class Allocation(NamedTuple):
    size: int
    cells: dict


class State(NamedTuple):
    registers: dict
    temps: dict
    stack: dict
    memory: dict
    heap: dict

    def copy(self):
        heap = {site: Allocation(obj.size, obj.cells.copy()) for site, obj in self.heap.items()}
        return State(self.registers.copy(), self.temps.copy(), self.stack.copy(), self.memory.copy(), heap)

    def key(self):
        ordinary = tuple(frozenset(cells.items()) for cells in
                         (self.registers, self.temps, self.stack, self.memory))
        return ordinary + (frozenset((site, obj.size, frozenset(obj.cells.items()))
                                     for site, obj in self.heap.items()),)


def evaluate(name, inputs, size):
    if name == "COPY":
        return inputs[0]
    if name == "PIECE":
        return inputs[1] + inputs[0]
    if name == "SUBPIECE" and (offset := number(inputs[1])) is not None:
        return inputs[0][offset:offset + size]
    if name == "INT_ZEXT":
        return inputs[0] + const(0, size - len(inputs[0]))
    if name == "INT_SEXT":
        first = inputs[0]
        high = first[-1]
        upper = Byte(255 if type(high.value) is int and high.value & 128 else 0,
                     high.origins) if type(high.value) is int else Byte(origins=high.origins)
        return first + (upper,) * (size - len(first))
    args = [number(v) for v in inputs]
    if name in {"INT_ADD", "INT_SUB"}:
        first, second = map(pointer_value, inputs)
        if first is not None and args[1] is not None:
            delta = signed(args[1], len(inputs[1]))
            return pointer(first.offset + (delta if name == "INT_ADD" else -delta), size, first.allocation)
        if name == "INT_ADD" and second is not None and args[0] is not None:
            return pointer(second.offset + signed(args[0], len(inputs[0])), size, second.allocation)
        if (name == "INT_SUB" and first is not None and second is not None
                and first.allocation == second.allocation):
            return const(first.offset - second.offset, size)
    if name in {"INT_EQUAL", "INT_NOTEQUAL"} and (args[0] is None) != (args[1] is None):
        const_index = 0 if args[0] is not None else 1
        address = pointer_value(inputs[1 - const_index])
        if (args[const_index] == 0 and address is not None
                and address.allocation is not None and address.offset == 0):
            return const(int(name == "INT_NOTEQUAL"), size)
    if name in {"INT_AND", "INT_OR", "INT_XOR"}:
        if name != "INT_XOR" and inputs[0] == inputs[1]:
            return inputs[0]
        if name == "INT_XOR" and inputs[0] == inputs[1] and all(b.value is not None for b in inputs[0]):
            return const(0, size)
        result = []
        for a, b in zip(*inputs, strict=True):
            if name == "INT_AND" and (a.value == 0 or b.value == 0):
                result.append(Byte(0))
            elif name == "INT_OR" and (a.value == 255 or b.value == 255):
                result.append(Byte(255))
            elif type(a.value) is type(b.value) is int:
                operation = {"INT_AND": int.__and__, "INT_OR": int.__or__, "INT_XOR": int.__xor__}[name]
                result.append(Byte(operation(a.value, b.value)))
            else:
                result.append(Byte(origins=a.origins | b.origins))
        return tuple(result)
    if name in {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"} and args[1] is not None and args[1] % 8 == 0:
        value, shift = inputs[0], min(args[1] // 8, size)
        if name == "INT_LEFT":
            return const(0, shift) + value[:size - shift]
        if name == "INT_RIGHT":
            return value[shift:] + const(0, shift)
    if None not in args:
        result = constant_result(name, args, [len(v) for v in inputs])
        if result is not None:
            return const(result, size)
    return unknown(size, frozenset().union(*(sources(value) for value in inputs)))


def constant_result(name, args, widths):
    a, *other = args
    if not other:
        return {"INT_2COMP": -a, "INT_NEGATE": ~a, "BOOL_NEGATE": int(not a),
                "POPCOUNT": a.bit_count(), "LZCOUNT": widths[0] * 8 - a.bit_length()}.get(name)
    b = other[0]
    sa, sb = signed(a, widths[0]), signed(b, widths[1])
    limit = widths[0] * 8
    if name in {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"}:
        shift = min(b, limit)
        return {"INT_LEFT": a << shift, "INT_RIGHT": a >> shift, "INT_SRIGHT": sa >> shift}[name]
    return {"INT_ADD": a + b, "INT_SUB": a - b, "INT_MULT": a * b,
            "INT_EQUAL": a == b, "INT_NOTEQUAL": a != b, "INT_LESS": a < b,
            "INT_LESSEQUAL": a <= b, "INT_SLESS": sa < sb, "INT_SLESSEQUAL": sa <= sb,
            "INT_CARRY": a + b >= (1 << limit),
            "INT_SCARRY": signed((a + b) % (1 << limit), widths[0]) != sa + sb,
            "INT_SBORROW": signed((a - b) % (1 << limit), widths[0]) != sa - sb,
            "BOOL_AND": a & b, "BOOL_OR": a | b, "BOOL_XOR": a ^ b,
            "INT_DIV": a // b if b else None, "INT_REM": a % b if b else None}.get(name)


# Unsupported instructions stop the path. Guessing at their side effects can
# attribute a read to the wrong store after opaque memory or register writes.
SCALAR = set("""
    COPY PIECE SUBPIECE INT_ZEXT INT_SEXT INT_ADD INT_SUB INT_MULT INT_DIV INT_REM
    INT_EQUAL INT_NOTEQUAL INT_LESS INT_LESSEQUAL INT_SLESS INT_SLESSEQUAL
    INT_CARRY INT_SCARRY INT_SBORROW INT_2COMP INT_NEGATE INT_AND INT_OR INT_XOR
    INT_LEFT INT_RIGHT INT_SRIGHT BOOL_NEGATE BOOL_AND BOOL_OR BOOL_XOR POPCOUNT LZCOUNT
""".split())


class Trace:
    def __init__(self, program, readers, reader_sites=None, callees=(), budget=12000, depth=4,
                 observe_call=None):
        self.base, self.width, self.sp, self.result, self.arguments, saved, self.code = program
        self.frame = saved[0]
        self.readers = readers
        self.reader_sites = reader_sites or {}
        self.preserved = {i for reg in saved for i in range(reg.offset, reg.offset + reg.size)}
        self.callees = set(callees)
        self.budget, self.depth = budget, depth
        self.observe_call = observe_call
        self.events = set()
        self.unresolved = set()

    def record(self, pc, kind, value, detail=None):
        origins = sources(value)
        if origins:
            self.events.add((pc, kind, len(value), tuple(sorted(origins)), detail))

    def access(self, state, address, size):
        symbolic = pointer_value(address)
        if symbolic is not None:
            if symbolic.allocation is None:
                return state.stack, symbolic.offset
            obj = state.heap.get(symbolic.allocation)
            if obj is not None and 0 <= symbolic.offset <= obj.size - size:
                return obj.cells, symbolic.offset
            return None, None
        absolute = number(address)
        if absolute is not None:
            return state.memory, absolute
        return None, None

    def read(self, state, node, pc):
        if node.space == "const":
            return const(node.offset, node.size)
        if node.space == "register":
            return take(state.registers, node.offset, node.size)
        if node.space == "unique":
            return take(state.temps, node.offset, node.size)
        if node.space == "ram":
            value = take(state.memory, node.offset, node.size)
            self.record(pc, "read", value)
            return value
        raise ValueError(f"unexpected p-code operand space {node.space}")

    def write(self, state, node, value):
        if len(value) != node.size:
            raise ValueError("p-code output width mismatch")
        cells = {"register": state.registers, "unique": state.temps, "ram": state.memory}[node.space]
        old_sp = (stack_offset(take(cells, self.sp.offset, self.width))
                  if node.space == "register" and node.offset < self.sp.offset + self.width
                  and self.sp.offset < node.offset + node.size else None)
        put(cells, node.offset, value)
        if old_sp is not None:
            sp = stack_offset(take(cells, self.sp.offset, self.width))
            if sp is not None and sp > old_sp:
                for offset in tuple(state.stack):
                    if old_sp <= offset < sp:
                        del state.stack[offset]

    def argument(self, state, index, fastcall=False):
        if (self.width == 8 or fastcall) and index < len(self.arguments):
            return take(state.registers, self.arguments[index].offset, self.width)
        sp = stack_offset(take(state.registers, self.sp.offset, self.width))
        # x64 includes the return address and all four home slots. IA-32 EFIAPI
        # uses stack arguments immediately above the return address.
        stack_index = index - len(self.arguments) if fastcall else index
        return (unknown(self.width) if sp is None else
                take(state.stack, sp + (1 + stack_index) * self.width, self.width))

    def reader_call(self, state, pc, seed, status):
        output = self.argument(state, seed["argument"], fastcall=seed.get("abi") == "ia32_fastcall")
        allocated = seed.get("output") == "allocated_pointer"
        cells, offset = self.access(state, output, self.width if allocated else seed["size"])
        if cells is None:
            self.unresolved.add((pc, "reader_output_pointer"))
            return False
        sp = stack_offset(take(state.registers, self.sp.offset, self.width))
        if sp is None:
            self.unresolved.add((pc, "reader_return_stack"))
            return False
        if status == 0:
            payload = tuple(Byte(origins=frozenset({(seed["store"], i)})) for i in range(seed["size"]))
            if allocated:
                if pc in state.heap:
                    self.unresolved.add((pc, "repeated_allocation_site"))
                    return False
                state.heap[pc] = Allocation(len(payload), dict(enumerate(payload)))
                put(cells, offset, pointer(0, self.width, pc))
            else:
                put(cells, offset, payload)
        # The read summary is an explicit synthetic outcome. Track only the
        # callee-saved registers and modeled return status after this boundary.
        for offset in state.registers.keys() - self.preserved:
            del state.registers[offset]
        self.write(state, self.sp, pointer(sp + self.width, self.width))
        self.write(state, self.result, const(status, self.width))
        return True

    def run(self, entry, status, frame_offset=None):
        self.events.clear()
        self.unresolved.clear()
        initial = State({}, {}, {}, {}, {})
        self.write(initial, self.sp, pointer(0, self.width))
        if frame_offset is not None:
            self.write(initial, self.frame, pointer(frame_offset, self.width))
        queue = deque([(entry, 0, (), initial)])
        seen = set()
        while queue and len(seen) < self.budget:
            pc, index, returns, state = queue.popleft()
            if pc not in self.code:
                self.unresolved.add((pc, "outside_export"))
                continue
            key = (pc, index, returns, state.key())
            if key in seen:
                continue
            seen.add(key)
            length, ops = self.code[pc]
            following = pc + length
            if index == len(ops):
                state.temps.clear()
                queue.append((following, 0, returns, state))
                continue
            name, output, operands = ops[index]
            if name in {"BRANCH", "CBRANCH", "BRANCHIND", "CALL", "CALLIND", "RETURN"}:
                self.control(queue, pc, index, following, returns, state, name, operands, status)
                continue
            if name in {"LOAD", "STORE"}:
                address = self.read(state, operands[1], pc)
                size = output.size if name == "LOAD" else operands[2].size
                cells, offset = self.access(state, address, size)
                if cells is None:
                    self.record(pc, "computed_address", address, name)
                    self.unresolved.add((pc, f"unresolved_{name.lower()}_address"))
                if name == "LOAD":
                    value = take(cells, offset, output.size) if cells is not None else unknown(output.size)
                    self.record(pc, "read", value)
                    self.write(state, output, value)
                else:
                    value = self.read(state, operands[2], pc)
                    self.record(pc, "write", value, "unknown_address" if cells is None else None)
                    if cells is None:
                        # An unresolved pointer can overwrite any tracked object.
                        state.stack.clear()
                        state.memory.clear()
                        for obj in state.heap.values():
                            obj.cells.clear()
                    else:
                        put(cells, offset, value)
            elif name in SCALAR:
                inputs = tuple(self.read(state, operand, pc) for operand in operands)
                # Same storage in both operands is an exact identity even when
                # its current contents are abstract.
                if name in {"INT_XOR", "INT_SUB", "INT_EQUAL", "INT_NOTEQUAL"} and operands[0] == operands[1]:
                    value = const(int(name == "INT_EQUAL"), output.size)
                else:
                    value = evaluate(name, inputs, output.size)
                if output.space == "ram":
                    self.record(pc, "write", value)
                self.write(state, output, value)
            else:
                self.unresolved.add((pc, f"unsupported_{name}"))
                continue
            queue.append((pc, index + 1, returns, state))
        if queue:
            self.unresolved.add((entry, "state_budget"))
        return {
            "states": len(seen),
            "events": [{"rva": pc, "kind": kind, "width": width, "origins": origins, "detail": detail}
                       for pc, kind, width, origins, detail in sorted(self.events, key=repr)],
            "unresolved": [{"rva": pc, "reason": reason} for pc, reason in sorted(self.unresolved)],
        }

    def control(self, queue, pc, index, following, returns, state, name, operands, status):
        destination = operands[0]
        if name == "CBRANCH":
            cond = self.read(state, operands[1], pc)
            predicate = number(cond)
            self.record(pc, "predicate", cond, "unknown" if predicate is None else str(bool(predicate)))
            if not predicate:
                queue.append((pc, index + 1, returns, state.copy() if predicate is None else state))
            if predicate == 0:
                return
        if name in {"BRANCH", "CBRANCH"} and destination.space == "const":
            queue.append((pc, index + signed(destination.offset, destination.size), returns, state))
            return
        if name in {"CALL", "BRANCH", "CBRANCH"}:
            target = destination.offset - self.base
        else:
            value = self.read(state, destination, pc)
            address = number(value)
            target = address - self.base if address is not None else None
        state.temps.clear()
        if name == "RETURN":
            if not returns:
                self.record(pc, "return", take(state.registers, self.result.offset, self.width))
            elif target != returns[-1]:
                self.unresolved.add((pc, "return_address"))
            else:
                queue.append((target, 0, returns[:-1], state))
        elif name in {"CALL", "CALLIND"}:
            if self.observe_call is not None:
                self.observe_call(self, state, pc, target, name)
            seed = self.reader_sites.get(pc) if name == "CALLIND" else self.readers.get(target)
            if seed is not None:
                if self.reader_call(state, pc, seed, status):
                    queue.append((following, 0, returns, state))
            elif target in self.callees and len(returns) < self.depth:
                queue.append((target, 0, returns + (following,), state))
            else:
                self.unresolved.add((pc, "indirect_call" if target is None else f"call_{target:#x}"))
        elif target is not None:
            queue.append((target, 0, returns, state))
        else:
            self.unresolved.add((pc, "indirect_branch"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcode", type=Path)
    parser.add_argument("scope", type=Path)
    args = parser.parse_args()
    program = load_pcode(args.pcode)
    spec = json.loads(args.scope.read_text())
    output = analyze(program, spec)
    print(json.dumps(output, indent=2))


def analyze(program, spec):
    trace = Trace(program, {int(k, 0): v for k, v in spec.get("readers", {}).items()},
                  {int(k, 0): v for k, v in spec.get("reader_sites", {}).items()},
                  [int(a, 0) for a in spec.get("callees", [])])
    output = {"status": "CANDIDATE", "entries": {}}
    for entry, frame_offset in spec["entries"].items():
        output["entries"][entry] = {
            label: trace.run(int(entry, 0), status, frame_offset)
            for label, status in (("success", 0), ("warning_1", 1),
                                  ("efi_not_found", (1 << (8 * trace.width - 1)) | 14))}
    return output


if __name__ == "__main__":
    main()
