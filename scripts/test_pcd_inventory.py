#!/usr/bin/env python3
"""Negative tests on local synthetic mutations; no firmware modification."""
import json, pathlib, struct, sys
from pcd_inventory import amd_stream, parse, sha


def main():
    streams=[(pathlib.Path(sys.argv[1]).read_bytes(),0x8ccdc,65936,'af511166fa776d311de4c905412f942a3c52c9e6f7b1ae6bdd821667ff979db2'),(amd_stream(pathlib.Path(sys.argv[2]).read_bytes()),0x6c84,14944,'ff62ad77228f13b1826fda0075af03aaf1ee8e6add6ef8c8ac2b8f2da732e160')]
    results=[]
    for data,p,n,h in streams:
        original=data[p:p+n]
        if sha(original)!=h:raise ValueError('wrong database')
        good=parse(original);o=good['table_offsets'];passed=[]
        def mutate(label,off,fmt,value):
            b=bytearray(original);struct.pack_into(fmt,b,off,value)
            try:parse(bytes(b))
            except ValueError:passed.append(label)
            else:raise AssertionError('accepted '+label)
        mutate('signature',0,'<B',0)
        mutate('version',16,'<I',8)
        mutate('default-length',20,'<I',n-1)
        mutate('all-sku-length',32,'<I',n+1)
        mutate('local-offset',40,'<I',n+1)
        mutate('local-count',68,'<H',0)
        mutate('sku-count',o['sku'],'<Q',2**63)
        mutate('namespace-index',o['ex_map']+6,'<H',good['counts']['namespaces'])
        mutate('local-index',o['ex_map']+4,'<H',0)
        mutate('duplicate-local',o['ex_map']+8+4,'<H',1)
        mutate('unknown-storage',o['local'],'<I',0x41000060)
        mutate('out-of-bounds-data',o['local'],'<I',0x010effff)
        string=next(d for d in good['descriptors'] if d['storage']=='STRING')
        mutate('out-of-bounds-string',string['offset'],'<I',0xffffffff)
        try:parse(original[:-1])
        except ValueError:passed.append('truncation')
        else:raise AssertionError('accepted truncation')
        results.append(dict(database_sha256=h,valid_original=True,negative_tests=passed))
    print(json.dumps(dict(databases=results,total_rejected=sum(len(r['negative_tests']) for r in results),scope='parser negative tests, not firmware execution or equivalence'),indent=2))
if __name__=='__main__':main()
