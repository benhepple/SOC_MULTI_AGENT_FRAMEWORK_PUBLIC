from soc_framework.tools.pcap.tshark_runner import TsharkRunner
from pathlib import Path
import pytest

def test_tshark_runner():
    tshark = TsharkRunner(Path("C:\\Users\\Ben\\Documents\\2026-10-01-traffic-analysis-exercise.pcap"), tshark_path=Path("C:\\Program Files\\Wireshark\\tshark.exe"))
    result = tshark.run(["-Y","frame.number == 187","-V"])

    print(result.stdout)

def test_tshark_runner_change_pcap():
    with pytest.raises(ValueError):
        tshark = TsharkRunner(Path("C:\\Users\\Ben\\Documents\\2026-10-01-traffic-analysis-exercise.pcap"),
                              tshark_path=Path("C:\\Program Files\\Wireshark\\tshark.exe"))
        result = tshark.run(["-r", "different_pcap.pcap"])

        print(result.stdout)

def test_tshark_runner_live_capture():
    with pytest.raises(ValueError):
        tshark = TsharkRunner(Path("C:\\Users\\Ben\\Documents\\2026-10-01-traffic-analysis-exercise.pcap"),
                              tshark_path=Path("C:\\Program Files\\Wireshark\\tshark.exe"))
        result = tshark.run(["-i", "1"])

        print(result.stdout)

def test_tshark_runner_invalid_filter():

    tshark = TsharkRunner(Path("C:\\Users\\Ben\\Documents\\2026-10-01-traffic-analysis-exercise.pcap"),
                              tshark_path=Path("C:\\Program Files\\Wireshark\\tshark.exe"))
    result = tshark.run(["-Y", "invalid_error"])

    assert(result.returncode != 0)