#!/usr/bin/env python3
"""Prove the hand-lifted selector model, not automatic binary equivalence."""
import ctypes, hashlib, pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
def main():
    lib=pathlib.Path(sys.argv[1])
    if hashlib.sha256(lib.read_bytes()).hexdigest()!='7accc397d4ac387468b09489bdaff9d82bfac4ca6a7e339b8fbb2167edf9c1c0': raise ValueError('unexpected tested Z3 library')
    z=ctypes.CDLL(str(lib.resolve()))
    ptr=ctypes.c_void_p
    z.Z3_mk_config.argtypes=[]; z.Z3_mk_config.restype=ptr
    z.Z3_mk_context.argtypes=[ptr]; z.Z3_mk_context.restype=ptr
    z.Z3_del_config.argtypes=[ptr]; z.Z3_del_config.restype=None
    z.Z3_del_context.argtypes=[ptr]; z.Z3_del_context.restype=None
    z.Z3_eval_smtlib2_string.argtypes=[ptr,ctypes.c_char_p]; z.Z3_eval_smtlib2_string.restype=ctypes.c_char_p
    z.Z3_get_full_version.argtypes=[]; z.Z3_get_full_version.restype=ctypes.c_char_p
    cfg=z.Z3_mk_config(); ctx=z.Z3_mk_context(cfg); z.Z3_del_config(cfg)
    try:
        result=z.Z3_eval_smtlib2_string(ctx,(ROOT/'verification/spd-selector.smt2').read_bytes()).decode().strip()
        print('Z3',z.Z3_get_full_version().decode(),result)
        if result!='unsat': raise SystemExit(1)
    finally: z.Z3_del_context(ctx)
if __name__=='__main__':main()
