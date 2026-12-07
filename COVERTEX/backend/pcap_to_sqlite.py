"""Compatibility entry point for live-demo capture analysis."""
from pcap_analysis import parse_capture
from pathlib import Path
import json
import sys

if __name__=='__main__':
    if len(sys.argv)!=2:
        print('Usage: python pcap_to_sqlite.py demo_capture.pcapng');sys.exit(2)
    state=Path(__file__).resolve().parent/'state';state.mkdir(exist_ok=True)
    print(json.dumps(parse_capture(Path(sys.argv[1]),state/'capture.sqlite'),indent=2))
