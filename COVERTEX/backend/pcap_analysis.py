"""Fresh Wireshark PCAPNG/PCAP to SQLite and summary using the installed tshark."""
import collections
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path


def tshark_path():
    found=shutil.which('tshark')
    if found:return found
    candidate=Path(os.environ.get('ProgramFiles','C:/Program Files'))/'Wireshark'/'tshark.exe'
    if candidate.is_file():return str(candidate)
    raise ValueError('TShark not found. Install Wireshark with TShark, then restart PowerShell.')


def parse_capture(path, output_db):
    args=[tshark_path(),'-n','-r',str(path),'-T','fields','-e','frame.time_epoch',
          '-e','frame.protocols','-e','ip.src','-e','ip.dst','-e','frame.len']
    try:
        result=subprocess.run(args,capture_output=True,text=True,timeout=60,check=False)
    except subprocess.TimeoutExpired:
        raise ValueError('TShark timed out reading capture') from None
    if result.returncode:
        raise ValueError('TShark could not read capture: '+result.stderr.strip()[:300])
    records=[];counts=collections.Counter();endpoints=collections.Counter()
    for line in result.stdout.splitlines():
        fields=line.split('\t')
        if len(fields)!=5:continue
        stamp,stack,source,dest,length=fields
        try:size=int(length)
        except ValueError:continue
        layers=stack.lower().split(':')
        protocol=next((name.upper() for name in ('http','http2','tls','quic','wireguard','tcp','udp') if name in layers),
                      (layers[-1] or 'unknown').upper())
        records.append((stamp,protocol,source,dest,size));counts[protocol]+=1
        if source:endpoints[source]+=1
        if dest:endpoints[dest]+=1
    capture_id=str(int(time.time()*1000))
    con=sqlite3.connect(output_db)
    try:
        con.execute('CREATE TABLE IF NOT EXISTS packets (id INTEGER PRIMARY KEY, capture_id TEXT, timestamp TEXT, protocol TEXT, source_ip TEXT, destination_ip TEXT, packet_length INTEGER)')
        con.executemany('INSERT INTO packets(capture_id,timestamp,protocol,source_ip,destination_ip,packet_length) VALUES(?,?,?,?,?,?)',[(capture_id,*row) for row in records])
        con.commit()
    finally:con.close()
    return {'capture_id':capture_id,'packet_count':len(records),'protocol_counts':counts.most_common(12),
            'top_endpoints':endpoints.most_common(8),'bytes_total':sum(x[-1] for x in records),
            'database':str(output_db)}

if __name__=='__main__':
    if len(sys.argv)!=2:
        print('Usage: python pcap_to_sqlite.py demo_capture.pcapng');sys.exit(2)
    result=parse_capture(Path(sys.argv[1]),Path(__file__).resolve().parent/'state'/'capture.sqlite')
    print(json.dumps(result,indent=2))
