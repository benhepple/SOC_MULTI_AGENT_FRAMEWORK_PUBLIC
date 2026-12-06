import shutil
import subprocess
from pathlib import Path

class TsharkRunner:

    def __init__(self, pcap_path: Path, tshark_path:Path, timeout: int = 60):
        self.pcap_path = pcap_path
        self.tshark_path = tshark_path
        if not self.pcap_path.is_file():
            raise FileNotFoundError("PCAP File Not Found")

        if not self.tshark_path:
            raise FileNotFoundError("tshark executable not found")
        self.timeout = timeout

    def run(self, arguments: list[str]):

        blocked = {"-r", "-i", "--read-file", "--interface"}

        if not isinstance(arguments, list):
            raise TypeError("Arguments must be a list")

        for argument in arguments:
            if argument in blocked:
                raise ValueError("Input out of valid arguments")

        command=[self.tshark_path, "-r", str(self.pcap_path), *arguments]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=self.timeout, shell=False, check=False)

        except subprocess.TimeoutExpired as e:
            raise TimeoutError("Tshark timed out")
        return result